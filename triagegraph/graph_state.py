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

    # filled by router / auto_close / propose nodes
    action: str
    status: str         # "open" | "auto_closed" | "resolved"
    close_reason: str   # only for auto-closed alerts

    # filled by report_node (Day 8)
    report: str

    # filled by human approval (Day 8)
    approved: bool