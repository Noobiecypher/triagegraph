"""
Run the real-time pipeline: ingester + workers, printing every event.

    # terminal 1: the alert source
    python -m triagegraph.realtime.stream
    # terminal 2: the SOC pipeline
    python -m triagegraph.realtime.live --workers 2

    # or both in one terminal
    python -m triagegraph.realtime.live --with-stream

    # terminal 3, any time: the human side
    python -m triagegraph.cli pending
    python -m triagegraph.cli review <alert_id> approve

Ctrl+C stops gracefully: workers finish the alert they are on. If the
process is killed instead, alerts left 'processing' are re-queued at the
next start and resume from their last graph checkpoint.
"""
import argparse
import threading
import time
from datetime import datetime

from triagegraph import llm
from triagegraph.realtime.ingest import DEFAULT_LOG_PATH, run_ingester
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH
from triagegraph.realtime.worker import CircuitBreaker, run_worker

_print_lock = threading.Lock()


def _say(text: str) -> None:
    with _print_lock:
        print(f"{datetime.now():%H:%M:%S}  {text}", flush=True)


def print_event(kind: str, **d) -> None:
    """The single place pipeline events become text. Day 8's SSE stream
    will subscribe here instead of printing."""
    a = d.get("alert") or {}
    who = f"{a.get('event_type', ''):<18} {a.get('source_ip', ''):<16}"
    short = lambda i: str(i)[:8]

    if kind == "queued":
        _say(f"IN    {short(a['id'])}  {who} queued P{d['priority']}")
    elif kind == "rule_closed":
        _say(f"IN    {short(a['id'])}  {who} closed by rule")
    elif kind == "duplicate":
        _say(f"IN    {short(a['id'])}  {who} duplicate of {short(d['parent'])}")
    elif kind == "llm_paused":
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  LLM UNAVAILABLE ({d['error']}) "
             f"-> requeued, all workers pause {d['seconds']}s")
    elif kind == "invalid":
        _say(f"IN    invalid line -> dead letter: {d['line']}")
    elif kind == "started":
        retry = f" (attempt {d['attempt']})" if d["attempt"] > 1 else ""
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  triaging {d['event_type']}{retry}")
    elif kind == "finished":
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  {d['outcome']}  [{d['seconds']}s]")
    elif kind == "error":
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  ERROR {d['error']} -> {d['next']}")
    else:
        _say(f"{kind}: {d}")


def print_stats(queue: AlertQueue) -> None:
    s = queue.stats()
    c = s["counts"]
    _say(
        f"STATS queued={c.get('queued', 0)} processing={c.get('processing', 0)} "
        f"review={c.get('awaiting_review', 0)} auto={c.get('auto_closed', 0)} "
        f"rule={c.get('rule_closed', 0)} dup={c.get('duplicate', 0)} "
        f"failed={c.get('failed', 0)} | p50 "
        f"{'n/a' if s['p50_latency_s'] is None else str(s['p50_latency_s']) + 's'}, "
        f"oldest waiting {s['oldest_waiting_s']}s"
    )


def _run_stream(stop: threading.Event, mean_gap: float) -> None:
    from triagegraph.realtime.stream import AlertStream, write_alert
    from datetime import timezone
    DEFAULT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    for delay, alert, _ in AlertStream(mean_gap):
        if stop.wait(delay):
            return
        alert["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        write_alert(DEFAULT_LOG_PATH, alert)


def main() -> None:
    parser = argparse.ArgumentParser(description="real-time triage pipeline")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--stats-every", type=float, default=15.0)
    parser.add_argument("--with-stream", action="store_true",
                        help="also run the alert producer in this process")
    parser.add_argument("--mean-gap", type=float, default=6.0)
    args = parser.parse_args()

    queue = AlertQueue(DEFAULT_QUEUE_PATH)
    recovered = queue.recover_interrupted()
    if recovered:
        _say(f"recovered {recovered} alert(s) interrupted by the last shutdown")

    stop = threading.Event()
    breaker = CircuitBreaker()          # shared: one outage pauses every worker
    threads = [threading.Thread(target=run_ingester, args=(stop,),
                                kwargs={"on_event": print_event}, name="ingest")]
    threads += [threading.Thread(target=run_worker, args=(f"w{i}", stop),
                                 kwargs={"on_event": print_event, "breaker": breaker},
                                 name=f"w{i}")
                for i in range(1, args.workers + 1)]
    if args.with_stream:
        threads.append(threading.Thread(target=_run_stream,
                                        args=(stop, args.mean_gap), name="stream"))
    for t in threads:
        t.start()

    _say(f"live: {args.workers} worker(s) on {llm.describe()}, "
         f"tailing {DEFAULT_LOG_PATH}  (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(args.stats_every)
            print_stats(queue)
    except KeyboardInterrupt:
        _say("stopping: workers will finish their current alert...")
        stop.set()
        for t in threads:
            t.join()
        print_stats(queue)
        queue.close()


if __name__ == "__main__":
    main()
