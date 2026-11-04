from triagegraph.graph_state import TriageState
from triagegraph.models import Alert
from triagegraph.classifier import classify_alert
from triagegraph.enricher import enrich_and_classify

# --- node 1: normalise ------------------------------------

def normalize_node(state: TriageState) -> dict:
    
    """
    Take the raw alert dict and validate it through the Alert model.
    Flatten the key fields into state so other nodes can access them directly.
    """

    alert = Alert.model_validate(state["alert_raw"])


    return{
        "alert_id":  alert.id,
        "source":    str(alert.source),
        "event_type": alert.event_type,
        "source_ip": str(alert.source_ip),
        "username":  alert.username or "unknown",
        "message":   alert.message,
        "status":    "open",
    }

# ── node 2: classify ─────────────────────────────────────────────

def classify_node(state: TriageState) -> dict:
    """
    Run the LLM classifier on the normalized alert.
    Uses Day 3's classify_alert function.
    Adds severity, category, confidence, and reasoning to state.
    """
    # rebuild a minimal Alert object from state for the classifier
    alert = Alert.model_validate(state["alert_raw"])
    result = classify_alert(alert)

    return {
        "severity":                result.severity,
        "category":                result.category,
        "confidence":              result.confidence,
        "classification_reasoning": result.reasoning,
    }


# ── node 3: enrich ───────────────────────────────────────────────

def enrich_node(state: TriageState) -> dict:
    """
    Run the tool-calling enricher on the alert.
    Looks up IP reputation, past incidents, and MITRE mapping.
    Updates severity and reasoning based on tool results.
    Uses Day 4's enrich_and_classify function.
    """
    alert = Alert.model_validate(state["alert_raw"])
    classification, tool_log = enrich_and_classify(alert)

    return {
        "severity":                classification.severity,
        "category":                classification.category,
        "confidence":              classification.confidence,
        "classification_reasoning": classification.reasoning,
        "tool_call_log":           tool_log,
    }

# ── node 4: router ───────────────────────────────────────────────

def router_node(state: TriageState) -> dict:
    """
    Reads severity from state and sets the routing decision.
    Does not change severity, just prepares state for the conditional edge.
    The actual routing logic lives in route_by_severity() in graph.py.
    """
    # nothing to compute here, routing is done by the conditional edge
    # this node exists to make the graph structure explicit
    return {}

# ── node 5: auto close ───────────────────────────────────────────

def auto_close_node(state: TriageState) -> dict:
    """
    For low severity alerts that don't need human review.
    Writes a close reason and marks the alert as auto_closed.
    """
    reason = (
        f"Alert auto-closed: severity '{state['severity']}' is below threshold. "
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
    Returns the name of the next node based on severity.
    Called by LangGraph's conditional edge, not by you directly.
    """
    severity = state.get("severity", "low")
    if severity == "low":
        return "auto_close"
    return "propose_action"     # placeholder, built on Day 6