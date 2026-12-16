from triagegraph.graph_state import TriageState
from triagegraph.models import Alert
from triagegraph.classifier import classify_alert
from triagegraph.enricher import enrich_and_classify, gather_evidence
from triagegraph.attack_index import search_attack
from triagegraph.injection import looks_like_injection
from triagegraph.responder import propose_response
from langgraph.types import interrupt

# Low-severity alerts are only auto-closed when the classifier is at least
# this confident. Anything less certain goes to a human instead.
# Tune this against your eval set (Day 11).
AUTO_CLOSE_MIN_CONFIDENCE = 0.8

# Never auto-closed, whatever the model says. The model reads text an
# attacker may have written; these checks read only facts from code.
NEVER_AUTO_CLOSE_EVENTS = {"brute_force", "malware_beacon", "impossible_travel"}
BAD_REPUTATIONS = {"malicious", "suspicious"}

# --- node 1: normalise ------------------------------------

def normalize_node(state: TriageState) -> dict:

    """
    Take the raw alert dict and validate it through the Alert model.
    Flatten the key fields into state so other nodes can access them directly.
    """

    alert = Alert.model_validate(state["alert_raw"])

    return {
        "alert_id":   alert.id,
        "source":     str(alert.source),
        "event_type": alert.event_type,
        "source_ip":  str(alert.source_ip),
        "username":   alert.username or "unknown",
        "message":    alert.message,
        "status":     "open",
    }

# ── node 1b: retrieve (RAG) ──────────────────────────────────────

RETRIEVE_K = 3


def retrieve_node(state: TriageState) -> dict:
    """
    Semantic search over MITRE ATT&CK for techniques that match this alert.
    The results are leads for the enricher, not answers: they are ranked by
    how similar the text SOUNDS, which is not always what is happening.
    If the index has not been built, triage carries on without it.
    """
    query = f"{state['event_type'].replace('_', ' ')}: {state['message']}"
    try:
        candidates = search_attack(query, k=RETRIEVE_K)
    except Exception:
        candidates = []
    return {"attack_candidates": candidates}


# ── node 1c: evidence (direct mode) ──────────────────────────────

def evidence_node(state: TriageState) -> dict:
    """
    Run all three tools in code, no LLM: IP reputation, past incidents,
    MITRE mapping. Each result lands in its own state field.
    """
    alert = Alert.model_validate(state["alert_raw"])
    evidence, tool_log = gather_evidence(alert)
    return {**evidence, "tool_call_log": tool_log}


# ── node 2: classify ─────────────────────────────────────────────

def classify_node(state: TriageState) -> dict:
    """
    Ask the LLM for severity, category, confidence, and reasoning.

    Direct mode: runs AFTER evidence_node, so it judges with all the tool
    results and ATT&CK leads in hand. One LLM call, final verdict.
    Agent mode: runs BEFORE any tools, so it is a first-pass guess that
    the enrich node revises.
    """
    alert = Alert.model_validate(state["alert_raw"])
    evidence = {k: state[k] for k in ("ip_reputation", "past_incidents", "mitre")
                if k in state}
    result = classify_alert(
        alert,
        evidence=evidence or None,
        attack_candidates=state.get("attack_candidates") if evidence else None,
    )

    return {
        "severity":                 result.severity,
        "category":                 result.category,
        "confidence":               result.confidence,
        "classification_reasoning": result.reasoning,
    }


# ── node 3: enrich ───────────────────────────────────────────────

def _extract_evidence(tool_log: list[dict]) -> dict:
    """
    Pull each tool's result out of the raw tool-call log and into its own
    clean state field, so later nodes and the dashboard can read
    state["ip_reputation"] instead of digging through a log.
    Results of the wrong type (such as an error string) are skipped.
    """
    evidence: dict = {}
    for call in tool_log:
        tool = call["tool"]
        result = call["result"]
        if tool == "lookup_ip_reputation" and isinstance(result, dict):
            evidence["ip_reputation"] = result
        elif tool == "search_past_incidents" and isinstance(result, list):
            evidence["past_incidents"] = result
        elif tool == "map_to_mitre" and isinstance(result, dict):
            evidence["mitre"] = result
    return evidence


def enrich_node(state: TriageState) -> dict:
    """
    Run the tool-calling enricher on the alert.
    Gets the first-pass verdict as a hint, looks up IP reputation, past
    incidents, and MITRE mapping, then returns a revised classification
    plus the evidence, each in its own state field.
    """
    alert = Alert.model_validate(state["alert_raw"])

    preliminary = {
        "severity":   state.get("severity"),
        "category":   state.get("category"),
        "confidence": state.get("confidence"),
        "reasoning":  state.get("classification_reasoning"),
    }

    classification, tool_log = enrich_and_classify(
        alert, preliminary, state.get("attack_candidates")
    )

    return {
        "severity":                 classification.severity,
        "category":                 classification.category,
        "confidence":               classification.confidence,
        "classification_reasoning": classification.reasoning,
        "tool_call_log":            tool_log,
        **_extract_evidence(tool_log),
    }

# ── node 4: router ───────────────────────────────────────────────

def router_node(state: TriageState) -> dict:
    """
    Decide where the alert goes and record why, so the decision shows up
    in the trace. The conditional edge just reads state["route"].
    """
    blockers = auto_close_blockers(state)
    route = route_by_severity(state)
    if route == "auto_close":
        reason = "low severity, confident verdict, no risk signals"
    elif blockers:
        reason = "; ".join(blockers)
    else:
        reason = (f"{state.get('severity', 'unknown')} severity at "
                  f"{state.get('confidence', 0):.0%} confidence needs a human")
    return {"route": route, "route_reason": reason}

# ── node 5: auto close ───────────────────────────────────────────

def auto_close_node(state: TriageState) -> dict:
    """
    For low severity, high confidence alerts that don't need human review.
    Writes a close reason and marks the alert as auto_closed.
    """
    reason = (
        f"Alert auto-closed: severity '{state.get('severity', 'unknown')}' "
        f"is below threshold. "
        f"Category: {state.get('category', 'unknown')}. "
        f"Confidence: {state.get('confidence', 0):.0%}. "
        f"Reasoning: {state.get('classification_reasoning', 'N/A')}"
    )
    return {
        "status":       "auto_closed",
        "close_reason": reason,
        "action":       "none",
    }


# ── node 6: propose action ───────────────────────────────────────

def propose_action_node(state: TriageState) -> dict:
    """
    For alerts that need a human: ask the LLM to propose ONE response
    action. Nothing is executed here; the next node pauses for approval.
    """
    proposal = propose_response(state)
    return {
        "proposed_action": proposal.model_dump(),
        "action":          proposal.action,
        "status":          "awaiting_review",
    }


# ── node 7: human review (the interrupt) ─────────────────────────

def human_review_node(state: TriageState) -> dict:
    """
    Pause the graph and wait for a human decision.

    interrupt() saves the whole state to the checkpointer and stops. The
    payload is what the reviewer sees. When someone resumes the graph with
    Command(resume={"decision": "approve" | "reject", "note": "...",
    "reviewer": "who"}),
    this node runs again from the top and interrupt() returns that value.

    Anything other than an explicit "approve" counts as a rejection:
    when in doubt, do nothing.
    """
    decision = interrupt({
        "alert_id":        state.get("alert_id"),
        "severity":        state.get("severity"),
        "category":        state.get("category"),
        "confidence":      state.get("confidence"),
        "reasoning":       state.get("classification_reasoning"),
        "proposed_action": state.get("proposed_action"),
    })

    if not isinstance(decision, dict):
        decision = {"decision": decision}
    approved = decision.get("decision") == "approve"

    return {
        "approved":      approved,
        "reviewer_note": str(decision.get("note", "")),
        "reviewed_by":   str(decision.get("reviewer", "")),
        "status":        "awaiting_review" if approved else "rejected",
    }


# ── node 8: execute action ───────────────────────────────────────

def execute_action_node(state: TriageState) -> dict:
    """
    Carry out the approved action. SIMULATED: this project has no real
    firewall or identity provider, so it only records what it would do.
    Swap this body for real API calls in a real deployment.
    """
    proposal = state.get("proposed_action") or {}
    return {
        "status": "resolved",
        "execution_result": (
            f"[SIMULATED] {proposal.get('action')} on {proposal.get('target')}"
        ),
    }


def route_after_review(state: TriageState) -> str:
    """Only an explicit approval reaches execute_action."""
    return "execute_action" if state.get("approved") is True else "end"


# ── routing function (used by conditional edge in graph.py) ──────

def auto_close_blockers(state: TriageState) -> list[str]:
    """Facts that forbid auto-closing, however low the model rates the alert."""
    blockers = []
    if state.get("event_type") in NEVER_AUTO_CLOSE_EVENTS:
        blockers.append(f"{state['event_type']} is never auto-closed")
    reputation = (state.get("ip_reputation") or {}).get("reputation")
    if reputation in BAD_REPUTATIONS:
        blockers.append(f"source IP has {reputation} reputation")
    raw = state.get("alert_raw") or {}
    if looks_like_injection(raw.get("message"), raw.get("username"),
                            *(raw.get("details") or {}).values()):
        blockers.append("alert text looks like a prompt-injection attempt")
    return blockers


def route_by_severity(state: TriageState) -> str:
    """
    Returns the name of the next node.
    Auto-close ONLY when severity is low AND the classifier is confident
    AND no risk signal forbids it. Anything uncertain, or anything
    missing, goes toward a human: fail toward review, never toward silence.
    """
    severity = state.get("severity", "unknown")
    confidence = state.get("confidence", 0.0)

    if (severity == "low" and confidence >= AUTO_CLOSE_MIN_CONFIDENCE
            and not auto_close_blockers(state)):
        return "auto_close"
    return "propose_action"