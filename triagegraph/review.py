"""
The human side of triage: approving or rejecting a paused alert.

One implementation shared by the CLI and the API, so both record a
decision the same way: resume the graph, then mirror the result into the
live queue if the real-time pipeline handled that alert.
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

    _mirror_to_queue(alert_id, values, queue_path)
    return values


def _mirror_to_queue(alert_id: str, values: dict, queue_path: Path) -> None:
    """If the real-time pipeline queued this alert, record the decision there too."""
    if not queue_path.exists():
        return
    queue = AlertQueue(queue_path)
    try:
        if queue.get(alert_id):
            by = f" by {values['reviewed_by']}" if values.get("reviewed_by") else ""
            note = values.get("reviewer_note") or "no note"
            queue.finish(alert_id, values["status"],
                         f"human {values['status']}{by}: {note}")
    finally:
        queue.close()
