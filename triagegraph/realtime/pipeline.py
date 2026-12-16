"""
The running pipeline as one object: ingester + workers (+ optional stream).

Both front ends start it the same way:
    live.py   prints every event to the terminal
    api/      publishes every event to browsers over SSE
"""
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from triagegraph.graph import DEFAULT_DB_PATH
from triagegraph.realtime.ingest import DEFAULT_LOG_PATH, run_ingester
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH
from triagegraph.realtime.worker import CircuitBreaker, run_worker

EventFn = Callable[..., None]


def _noop(kind: str, **data) -> None:
    pass


def run_stream(stop: threading.Event, log_path: Path = DEFAULT_LOG_PATH,
               mean_gap: float = 6.0) -> None:
    """Produce simulated alerts into the log file until `stop` is set."""
    from triagegraph.realtime.stream import AlertStream, write_alert
    log_path.parent.mkdir(parents=True, exist_ok=True)
    for delay, alert, _ in AlertStream(mean_gap):
        if stop.wait(delay):
            return
        # stamp with the real time it "happened", not the simulated clock
        alert["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        write_alert(log_path, alert)


class Pipeline:
    def __init__(self, workers: int = 1, *, with_stream: bool = False,
                 mean_gap: float = 6.0, on_event: EventFn = _noop,
                 queue_path: Path = DEFAULT_QUEUE_PATH,
                 db_path: Path = DEFAULT_DB_PATH,
                 log_path: Path = DEFAULT_LOG_PATH):
        self.workers = workers
        self.with_stream = with_stream
        self.mean_gap = mean_gap
        self.on_event = on_event
        self.queue_path, self.db_path, self.log_path = queue_path, db_path, log_path
        self.breaker = CircuitBreaker()      # shared: one outage pauses every worker
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []

    def start(self) -> int:
        """Start every thread. Returns how many interrupted alerts were re-queued."""
        queue = AlertQueue(self.queue_path)
        try:
            recovered = queue.recover_interrupted()
        finally:
            queue.close()

        # daemon threads: a hard exit never hangs on a worker stuck in a slow
        # LLM call. Whatever it was doing is re-queued by the next start().
        self.threads = [threading.Thread(
            target=run_ingester, args=(self.stop_event, self.log_path, self.queue_path),
            kwargs={"on_event": self.on_event}, name="ingest", daemon=True)]
        self.threads += [threading.Thread(
            target=run_worker, args=(f"w{i}", self.stop_event, self.queue_path, self.db_path),
            kwargs={"on_event": self.on_event, "breaker": self.breaker},
            name=f"w{i}", daemon=True)
            for i in range(1, self.workers + 1)]
        if self.with_stream:
            self.threads.append(threading.Thread(
                target=run_stream, args=(self.stop_event, self.log_path, self.mean_gap),
                name="stream", daemon=True))
        for t in self.threads:
            t.start()
        return recovered

    def stop(self, timeout: float | None = None) -> bool:
        """
        Ask every thread to stop; workers finish the alert they are on.
        Returns False if some thread was still busy after `timeout` seconds.
        """
        self.stop_event.set()
        for t in self.threads:
            t.join(timeout)
        return not any(t.is_alive() for t in self.threads)

    def status(self) -> dict:
        alive = {t.name: t.is_alive() for t in self.threads}
        return {
            "running": bool(self.threads) and not self.stop_event.is_set(),
            "workers": self.workers,
            "workers_alive": sum(alive.get(f"w{i}", False)
                                 for i in range(1, self.workers + 1)),
            "ingester_alive": alive.get("ingest", False),
            "stream": self.with_stream,
            "llm_paused": self.breaker.is_open(),
            "llm_paused_seconds_left": round(self.breaker.seconds_left()),
        }
