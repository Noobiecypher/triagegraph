"""
Run the real-time pipeline: ingester + workers, printing every event.

    # terminal 1: the alert source
    python -m triagegraph.realtime.stream
    # terminal 2: the SOC pipeline
    python -m triagegraph.realtime.live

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
from triagegraph.realtime.pipeline import Pipeline
from triagegraph.realtime.queue import AlertQueue

_print_lock = threading.Lock()


def _say(text: str) -> None:
    with _print_lock:
        print(f"{datetime.now():%H:%M:%S}  {text}", flush=True)


def print_event(kind: str, **d) -> None:
    """The single place pipeline events become text. (The API publishes
    the same events to browsers instead: see triagegraph/api/events.py.)"""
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
    elif kind == "reviewed":
        _say(f"HUMAN {short(d['alert_id'])}  {d['decision']} -> {d['status']}")
    elif kind == "invalid":
        _say(f"IN    invalid line -> dead letter: {d['line']}")
    elif kind == "started":
        retry = f" (attempt {d['attempt']})" if d["attempt"] > 1 else ""
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  triaging {d['event_type']}{retry}")
    elif kind == "node":
        pass                                # too chatty for a terminal; the dashboard shows it
    elif kind == "finished":
        u = d.get("usage") or {}
        _say(f"{d['worker']:<5} {short(d['alert_id'])}  {d['outcome']}  "
             f"[{d['seconds']}s, {u.get('llm_calls', 0)} LLM calls, "
             f"{u.get('input_tokens', 0) + u.get('output_tokens', 0)} tokens]")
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


def main() -> None:
    parser = argparse.ArgumentParser(description="real-time triage pipeline")
    parser.add_argument("--workers", type=int, default=1,
                        help="parallel triage workers (1 for a local model on a laptop)")
    parser.add_argument("--stats-every", type=float, default=15.0)
    parser.add_argument("--with-stream", action="store_true",
                        help="also run the alert producer in this process")
    parser.add_argument("--mean-gap", type=float, default=6.0)
    args = parser.parse_args()

    pipeline = Pipeline(args.workers, with_stream=args.with_stream,
                        mean_gap=args.mean_gap, on_event=print_event)
    recovered = pipeline.start()
    if recovered:
        _say(f"recovered {recovered} alert(s) interrupted by the last shutdown")
    _say(f"live: {args.workers} worker(s) on {llm.describe()}, "
         f"tailing {pipeline.log_path}  (Ctrl+C to stop)")

    queue = AlertQueue(pipeline.queue_path)
    try:
        while True:
            time.sleep(args.stats_every)
            print_stats(queue)
    except KeyboardInterrupt:
        _say("stopping: workers will finish their current alert "
             "(Ctrl+C again to quit now)...")
        try:
            pipeline.stop()
        except KeyboardInterrupt:
            _say("quitting now: unfinished alerts resume at the next start")
        print_stats(queue)
        queue.close()


if __name__ == "__main__":
    main()
