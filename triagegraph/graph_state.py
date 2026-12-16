from typing import TypedDict

class TriageState(TypedDict, total = False):
    """
    The single dict that travels through every node in the graph.
    Each node reads what it needs and returns only what it changed.
    total=False means every field is optional at creation time,
    since fields get filled in as the graph progresses.
    """

    # set at the start
    alert_raw: dict

    # filled by normalize_node
    alert_id: str
    source: str
    event_type: str
    source_ip: str
    username: str
    message: str

    # filled by retrieve_node (RAG over MITRE ATT&CK)
    attack_candidates: list

    # filled by classify_node
    severity: str
    category: str
    confidence: float
    classification_reasoning: str

    # filled by enrich_node
    ip_reputation: dict
    past_incidents: list
    mitre: dict
    tool_call_log: list

    # filled by router_node
    route: str               # "auto_close" | "propose_action"
    route_reason: str        # why, in words (shown in the trace)

    # filled by auto_close / propose nodes
    action: str              # the proposed action name, or "none"
    proposed_action: dict    # ProposedAction as a dict: action, target, rationale
    status: str              # "open" | "auto_closed" | "awaiting_review"
                             # | "resolved" | "rejected"
    close_reason: str        # only for auto-closed alerts

    # filled by human_review_node (the interrupt)
    approved: bool
    reviewer_note: str
    reviewed_by: str

    # filled by execute_action_node
    execution_result: str