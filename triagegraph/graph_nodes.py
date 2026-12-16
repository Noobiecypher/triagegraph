from triagegraph.graph_state import TriageState
from triagegraph.models import Alert
from triagegraph.classifier import classify_alert
from triagegraph.enricher import enrich_and_classify

# Low-severity alerts are only auto-closed when the classifier is at least
# this confident. Anything less certain goes to a human instead.
# Tune this against your eval set (Day 11).
AUTO_CLOSE_MIN_CONFIDENCE = 0.8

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

# ── node 2: classify ─────────────────────────────────────────────

def classify_node(state: TriageState) -> dict:
    """
    First-pass classification, made WITHOUT tool evidence.
    Adds severity, category, confidence, and reasoning to state.
    The enrich node receives this as a hint and may revise it.
    """
    alert = Alert.model_validate(state["alert_raw"])
    result = classify_alert(alert)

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

    classification, tool_log = enrich_and_classify(alert, preliminary)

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
    Does not change anything, just prepares state for the conditional edge.
    The actual routing logic lives in route_by_severity() below.
    """
    # nothing to compute here, routing is done by the conditional edge
    # this node exists to make the graph structure explicit
    return {}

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


# ── routing function (used by conditional edge in graph.py) ──────

def route_by_severity(state: TriageState) -> str:
    """
    Returns the name of the next node.
    Auto-close ONLY when severity is low AND the classifier is confident.
    Anything uncertain, or anything missing, goes toward a human:
    when in doubt, fail toward review, never toward silence.
    """
    severity = state.get("severity", "unknown")
    confidence = state.get("confidence", 0.0)

    if severity == "low" and confidence >= AUTO_CLOSE_MIN_CONFIDENCE:
        return "auto_close"
    return "propose_action"     # placeholder, built on Day 6