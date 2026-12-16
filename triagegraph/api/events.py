"""
Pipeline events → browsers, over Server-Sent Events.

Workers and the ingester run in ordinary threads; each browser connection
is an asyncio task. The bus sits between them:

    publish()    called from any thread, never blocks
    subscribe()  called from the event loop, returns an asyncio.Queue

Every event gets an increasing id and the last HISTORY events are kept,
so a browser that reconnects (EventSource does this by itself, sending
Last-Event-ID) gets what it missed instead of a gap.

Event types:
    queued, rule_closed, duplicate, invalid, ingest_error   (ingester)
    started, finished, error, llm_paused                    (workers)
    reviewed                                                (a human decided)
    stats                                                   (every few seconds)
"""
import asyncio
import json
import threading
import time
from collections import deque

HISTORY = 500            # events kept for reconnecting clients
CLIENT_BUFFER = 1000     # events queued per client before it is cut off


class EventBus:
    def __init__(self, history: int = HISTORY, first_id: int = 1):
        self._lock = threading.Lock()
        self._next_id = first_id   # carry on after ids saved by an earlier run
        self._history: deque[dict] = deque(maxlen=history)
        self._subscribers: dict[asyncio.Queue, asyncio.AbstractEventLoop] = {}

    def publish(self, kind: str, **data) -> dict:
        """Safe to call from any thread. Same signature as the pipeline's on_event."""
        with self._lock:
            event = {
                "id": self._next_id,
                "type": kind,
                "ts": time.time(),
                # round-trip through JSON now, so a subscriber never sees an
                # object a worker thread might still change
                "data": json.loads(json.dumps(data, default=str)),
            }
            self._next_id += 1
            self._history.append(event)
            subscribers = list(self._subscribers.items())

        for queue, loop in subscribers:
            try:
                loop.call_soon_threadsafe(_offer, queue, event)
            except RuntimeError:          # that client's loop has shut down
                self.unsubscribe(queue)
        return event

    def subscribe(self, last_id: int | None = None
                  ) -> tuple[asyncio.Queue, list[dict], int]:
        """
        Register a client. Returns its queue, the events it missed since
        `last_id` (none if None: a fresh client starts from now), and the
        id of the newest event at this moment, all taken atomically so no
        event falls between the backlog and the live queue.
        Must be called from inside the event loop.
        """
        queue: asyncio.Queue = asyncio.Queue(maxsize=CLIENT_BUFFER)
        with self._lock:
            backlog = ([e for e in self._history if e["id"] > last_id]
                       if last_id is not None else [])
            self._subscribers[queue] = asyncio.get_running_loop()
            return queue, backlog, self._next_id - 1

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers.pop(queue, None)

    def close(self) -> None:
        """Server shutting down: end every open stream so connections close
        cleanly instead of being cancelled. Safe to call from any thread."""
        with self._lock:
            subscribers = list(self._subscribers.items())
        for queue, loop in subscribers:
            try:
                loop.call_soon_threadsafe(_force, queue, CLOSED)
            except RuntimeError:
                pass

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @property
    def last_id(self) -> int:
        with self._lock:
            return self._next_id - 1


# put on the queue of a client that has fallen this far behind: the stream
# ends, the browser reconnects with Last-Event-ID and catches up from history
OVERFLOW = {"type": "_overflow"}
# put on every queue at shutdown: the stream ends
CLOSED = {"type": "_closed"}


def _offer(queue: asyncio.Queue, event: dict) -> None:
    """Runs on the event loop. A client that stops reading is cut off
    instead of letting its queue grow without limit."""
    if queue.full():
        return
    if queue.qsize() == queue.maxsize - 1:
        queue.put_nowait(OVERFLOW)
    else:
        queue.put_nowait(event)


def _force(queue: asyncio.Queue, item: dict) -> None:
    """Deliver even to a full queue, dropping the oldest event to make room."""
    if queue.full():
        queue.get_nowait()
    queue.put_nowait(item)


def format_sse(event: dict) -> str:
    """One event in the text/event-stream wire format."""
    payload = json.dumps({"ts": event["ts"], **event["data"]})
    return f"id: {event['id']}\nevent: {event['type']}\ndata: {payload}\n\n"
