"""
Tail an alert log file (one JSON alert per line) into the queue.

This plays the part of a SIEM forwarder. Details that matter in real life:
  - the read position is saved in SQLite, so a restart resumes where it
    stopped instead of re-reading (or skipping) the whole file
  - a line the producer is still writing (no newline yet) is left alone
    until it is complete
  - if the file shrinks, it was rotated or truncated: start from the top
  - a bad line goes to the dead-letter table; it never stops the pipeline
"""
import json
import threading
import time
from pathlib import Path
from typing import Callable

from pydantic import ValidationError

from triagegraph.models import Alert
from triagegraph.realtime import prefilter
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH

DEFAULT_LOG_PATH = Path(__file__).parent.parent.parent / "data" / "live" / "alerts.jsonl"

EventFn = Callable[..., None]


def _noop(kind: str, **data) -> None:
    pass


def ingest_line(queue: AlertQueue, line: str, on_event: EventFn = _noop) -> str:
    """
    Validate, pre-filter, deduplicate, and store one log line.
    Returns what happened: invalid | rule_closed | duplicate | queued,
    or "already_seen" if this alert id was ingested before.
    """
    try:
        raw = json.loads(line)
        Alert.model_validate(raw)          # reject anything malformed
    except (json.JSONDecodeError, ValidationError) as e:
        queue.dead_letter(line, str(e)[:500])
        on_event("invalid", line=line[:120], error=str(e)[:300])
        return "invalid"

    decision = prefilter.decide(raw)
    key = prefilter.dedup_key(raw)

    if decision.status == "rule_closed":
        if queue.add(raw, priority=decision.priority, status="rule_closed",
                     dedup_key=key, outcome=decision.reason):
            on_event("rule_closed", alert=raw, reason=decision.reason)
            return "rule_closed"
        return "already_seen"

    parent = queue.find_active_duplicate(
        key, since=time.time() - prefilter.DEDUP_WINDOW_SECONDS
    )
    if parent and parent != raw["id"]:
        if queue.add(raw, priority=decision.priority, status="duplicate",
                     dedup_key=key, duplicate_of=parent,
                     outcome=f"duplicate of {parent}"):
            on_event("duplicate", alert=raw, parent=parent)
            return "duplicate"
        return "already_seen"

    if queue.add(raw, priority=decision.priority, status="queued", dedup_key=key):
        on_event("queued", alert=raw, priority=decision.priority)
        return "queued"
    return "already_seen"


def ingest_available(queue: AlertQueue, log_path: Path,
                     on_event: EventFn = _noop) -> int:
    """Read every complete new line since the saved offset. Returns lines read."""
    if not log_path.exists():
        return 0

    key = str(log_path.resolve())
    offset = queue.get_offset(key)
    size = log_path.stat().st_size
    if size < offset:                       # rotated or truncated
        offset = 0
    if size == offset:
        return 0

    with log_path.open("rb") as f:
        f.seek(offset)
        chunk = f.read(size - offset)

    # only consume up to the last newline: the rest may be half-written
    end = chunk.rfind(b"\n")
    if end == -1:
        return 0
    complete = chunk[: end + 1]

    count = 0
    for line in complete.decode("utf-8", errors="replace").splitlines():
        if line.strip():
            ingest_line(queue, line, on_event)
            count += 1

    queue.set_offset(key, offset + len(complete))
    return count


def run_ingester(stop: threading.Event, log_path: Path = DEFAULT_LOG_PATH,
                 queue_path: Path = DEFAULT_QUEUE_PATH,
                 on_event: EventFn = _noop, poll_seconds: float = 0.5) -> None:
    """Poll the log file until `stop` is set. Runs in its own thread."""
    queue = AlertQueue(queue_path)
    try:
        while not stop.is_set():
            try:
                ingest_available(queue, log_path, on_event)
            except Exception as e:                 # keep tailing no matter what
                on_event("ingest_error", error=str(e))
            stop.wait(poll_seconds)
    finally:
        queue.close()
