"""
The human side of triage: approving or rejecting a paused alert.

One implementation shared by the CLI and the API, so both record a
decision the same way: resume the graph, append it to the decisions audit
log, and mark the live queue row if the real-time pipeline handled it.
"""
import threading
from pathlib import Path

from langgraph.types import Command

from triagegraph.graph import thread_config
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH

DECISIONS = ("approve", "reject")

# Two reviewers clicking at once must not both resume the same alert:
# the second would run the action twice. Checking "is it still waiting?"
# and resuming happen under one lock. (One process serves the API, so a
# process-level lock is enough.)
_review_lock = threading.Lock()


class NotAwaitingReview(Exception):
    """The alert does not exist, or it is not paused for a decision."""


def is_awaiting_review(graph, alert_id: str) -> bool:
    return bool(graph.get_state(thread_config(alert_id)).interrupts)


def review_alert(graph, alert_id: str, decision: str, note: str = "",
                 reviewer: str = "", queue_path: Path = DEFAULT_QUEUE_PATH) -> dict:
    """
    Resume a paused alert with a human decision. Returns the final state.
    Anything but "approve" is a rejection: the graph does nothing.
    Raises NotAwaitingReview if there is nothing to decide.
    """
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {DECISIONS}")
    config = thread_config(alert_id)

    with _review_lock:
        if not is_awaiting_review(graph, alert_id):
            raise NotAwaitingReview(alert_id)
        graph.invoke(
            Command(resume={"decision": decision, "note": note,
                            "reviewer": reviewer}),
            config,
        )
        values = graph.get_state(config).values

    _record(alert_id, decision, values, queue_path)
    return values


def _record(alert_id: str, decision: str, values: dict, queue_path: Path) -> None:
    """
    Append the decision to the audit log, and if the real-time pipeline
    queued this alert, mark its queue row finished too.
    """
    alert = values.get("alert_raw") or {}
    proposal = values.get("proposed_action") or {}
    queue = AlertQueue(queue_path)
    try:
        queue.record_decision(
            alert_id=alert_id, event_type=alert.get("event_type"),
            source_ip=alert.get("source_ip"), decision=decision,
            reviewer=values.get("reviewed_by", ""), note=values.get("reviewer_note", ""),
            action=proposal.get("action"), target=proposal.get("target"),
            status=values["status"], execution_result=values.get("execution_result"),
        )
        if queue.get(alert_id):
            by = f" by {values['reviewed_by']}" if values.get("reviewed_by") else ""
            note = values.get("reviewer_note") or "no note"
            queue.finish(alert_id, values["status"],
                         f"human {values['status']}{by}: {note}")
    finally:
        queue.close()
