"""
Workers: take alerts off the queue and run them through the triage graph.

A fixed number of workers means a fixed ceiling on LLM spend and API load,
however fast alerts arrive. If they arrive faster than workers can triage,
the queue grows, and the stats show it (oldest_waiting_s climbs). That is
the honest behaviour: never drop alerts silently.
"""
import json
import re
import threading
import time
from pathlib import Path
from typing import Callable

from triagegraph.graph import open_graph, thread_config, DEFAULT_DB_PATH
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH
from triagegraph.trace import summarize
from triagegraph.usage import UsageTracker

EventFn = Callable[..., None]


def _noop(kind: str, **data) -> None:
    pass


# Errors that mean "the LLM provider is unavailable", not "this alert is bad"
OUTAGE_PATTERN = re.compile(
    r"\b(429|500|502|503|504)\b|RESOURCE_EXHAUSTED|UNAVAILABLE|"
    r"DEADLINE_EXCEEDED|RateLimit|Timeout|ConnectError"
)


def is_provider_outage(error: Exception) -> bool:
    return bool(OUTAGE_PATTERN.search(f"{type(error).__name__} {error}"))


class CircuitBreaker:
    """
    Shared by all workers. When the LLM provider fails (quota, overload,
    timeouts), the circuit "opens": every worker stops claiming alerts for
    a cooldown, so they don't all hammer a provider that is down and burn
    every alert's retry attempts. Alerts simply wait in the queue.
    The cooldown doubles on each consecutive outage, up to a cap, and
    resets after the first success.
    """

    def __init__(self, base_seconds: float = 60, max_seconds: float = 600):
        self.base, self.max = base_seconds, max_seconds
        self._lock = threading.Lock()
        self._open_until = 0.0
        self._consecutive = 0

    def is_open(self) -> bool:
        return time.time() < self._open_until

    def seconds_left(self) -> float:
        return max(0.0, self._open_until - time.time())

    def trip(self) -> float:
        """Record an outage. Returns the cooldown in seconds."""
        with self._lock:
            self._consecutive += 1
            cooldown = min(self.base * 2 ** (self._consecutive - 1), self.max)
            self._open_until = max(self._open_until, time.time() + cooldown)
            return cooldown

    def success(self) -> None:
        with self._lock:
            self._consecutive = 0


def outcome_from_state(values: dict) -> tuple[str, str]:
    """Turn the graph's final state into a queue status and a one-line outcome."""
    status = values.get("status", "unknown")
    severity = values.get("severity", "?")
    proposal = values.get("proposed_action")

    if status == "auto_closed":
        return "auto_closed", f"auto-closed ({severity}, {values.get('confidence', 0):.0%})"
    if status == "awaiting_review" and proposal:
        return "awaiting_review", (
            f"{severity}: proposes {proposal['action']} on {proposal['target']}"
        )
    return status, f"{severity}: {status}"


def process_one(graph, queue: AlertQueue, row, worker: str,
                on_event: EventFn = _noop,
                breaker: CircuitBreaker | None = None) -> None:
    """
    Run one claimed alert through the graph and record the result.
    Emits a "node" event as each graph node finishes: the live trace.
    """
    alert_id = row["id"]
    config = thread_config(alert_id)
    on_event("started", alert_id=alert_id, worker=worker,
             event_type=row["event_type"], attempt=row["attempts"])
    t0 = time.time()
    tracker = UsageTracker()

    try:
        snapshot = graph.get_state(config)
        if not snapshot.interrupts:                # else: already waiting for a human
            # if a previous attempt died part-way (snapshot.next is set),
            # input None resumes from its last checkpoint, so LLM calls
            # that already succeeded are not repeated
            inputs = None if snapshot.next else {"alert_raw": json.loads(row["raw"])}
            run_config = {**config, "callbacks": [tracker]}
            for chunk in graph.stream(inputs, run_config, stream_mode="updates"):
                for node, update in chunk.items():
                    if node == "__interrupt__":
                        node, summary = "human_review", "waiting for a human"
                    else:
                        summary = summarize(node, update)
                    on_event("node", alert_id=alert_id, worker=worker,
                             node=node, summary=summary)

        status, outcome = outcome_from_state(graph.get_state(config).values)
        usage = tracker.as_dict()
        queue.add_usage(alert_id, usage)
        queue.finish(alert_id, status, outcome)
        if breaker:
            breaker.success()
        on_event("finished", alert_id=alert_id, worker=worker, status=status,
                 outcome=outcome, seconds=round(time.time() - t0, 1), usage=usage)

    except Exception as e:
        error = f"{type(e).__name__}: {e}"[:2000]
        short = f"{type(e).__name__}: {str(e)[:120]}"
        queue.add_usage(alert_id, tracker.as_dict())   # failed calls still cost
        if breaker and is_provider_outage(e):
            # not this alert's fault: give it back, pause everyone
            queue.release(alert_id, error)
            cooldown = breaker.trip()
            on_event("llm_paused", alert_id=alert_id, worker=worker,
                     error=short, seconds=round(cooldown))
            return
        new_status = queue.fail(alert_id, error)
        on_event("error", alert_id=alert_id, worker=worker,
                 error=short, next=new_status)


def run_worker(name: str, stop: threading.Event,
               queue_path: Path = DEFAULT_QUEUE_PATH,
               db_path: Path = DEFAULT_DB_PATH,
               on_event: EventFn = _noop, idle_seconds: float = 0.5,
               graph=None, breaker: CircuitBreaker | None = None) -> None:
    """
    Claim and process alerts until `stop` is set. An alert in progress is
    always finished before the worker exits. Runs in its own thread with
    its own database connections.
    """
    queue = AlertQueue(queue_path)
    conn = None
    if graph is None:
        graph, conn = open_graph(db_path)
    try:
        while not stop.is_set():
            if breaker and breaker.is_open():
                stop.wait(min(breaker.seconds_left(), 5))  # provider down: wait
                continue
            row = queue.claim(name)
            if row is None:
                stop.wait(idle_seconds)            # nothing ready: wait a bit
                continue
            process_one(graph, queue, row, name, on_event, breaker)
    finally:
        queue.close()
        if conn is not None:
            conn.close()
