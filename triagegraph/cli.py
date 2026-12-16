"""
Command line for the triage graph, backed by SQLite (data/triage.db).

    python -m triagegraph.cli triage --limit 5          # run alerts through the graph
    python -m triagegraph.cli triage --type brute_force --limit 1
    python -m triagegraph.cli pending                   # alerts paused for review
    python -m triagegraph.cli show <alert_id>           # full state of one alert
    python -m triagegraph.cli review <alert_id> approve --note "confirmed"
    python -m triagegraph.cli review <alert_id> reject  --note "known scanner"

Paused alerts live in the database, so you can triage, quit, and approve
later from a fresh process: that is the whole point of the checkpointer.
"""
import argparse
import json
from pathlib import Path

from langgraph.types import Command
from triagegraph.graph import open_graph, thread_config
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH

ALERTS_PATH = Path(__file__).parent.parent / "data" / "alerts_60.json"


def _summary(values: dict) -> str:
    line = (f"{values.get('status', '?'):<16} {values.get('severity', '?'):<9}"
            f"{values.get('confidence', 0):>4.0%}  {values.get('category', '?')}")
    proposal = values.get("proposed_action")
    if proposal:
        line += f"  → {proposal['action']} on {proposal['target']}"
    return line


def cmd_triage(graph, args) -> None:
    raw = json.loads(ALERTS_PATH.read_text())
    if args.type:
        raw = [a for a in raw if a["event_type"] == args.type]
    for alert in raw[: args.limit]:
        config = thread_config(alert["id"])
        if graph.get_state(config).values:
            print(f"{alert['id'][:8]}  already triaged, skipping")
            continue
        graph.invoke({"alert_raw": alert}, config)
        print(f"{alert['id'][:8]}  {_summary(graph.get_state(config).values)}")


def _paused_threads(graph) -> list[str]:
    """Every thread whose latest checkpoint is waiting at an interrupt."""
    thread_ids = {c.config["configurable"]["thread_id"]
                  for c in graph.checkpointer.list(None)}
    return sorted(t for t in thread_ids
                  if graph.get_state(thread_config(t)).interrupts)


def cmd_pending(graph, args) -> None:
    paused = _paused_threads(graph)
    if not paused:
        print("No alerts awaiting review.")
    for thread_id in paused:
        values = graph.get_state(thread_config(thread_id)).values
        print(f"{thread_id}  {_summary(values)}")


def cmd_show(graph, args) -> None:
    values = graph.get_state(thread_config(args.alert_id)).values
    if not values:
        print("No such alert in the database.")
        return
    print(json.dumps(values, indent=2, default=str))


def cmd_review(graph, args) -> None:
    config = thread_config(args.alert_id)
    if not graph.get_state(config).interrupts:
        print("That alert is not waiting for review.")
        return
    graph.invoke(
        Command(resume={"decision": args.decision, "note": args.note}),
        config,
    )
    values = graph.get_state(config).values
    _update_live_queue(args.alert_id, values)
    print(_summary(values))
    if values.get("execution_result"):
        print(values["execution_result"])


def _update_live_queue(alert_id: str, values: dict) -> None:
    """If the real-time pipeline queued this alert, record the decision there too."""
    if not DEFAULT_QUEUE_PATH.exists():
        return
    queue = AlertQueue(DEFAULT_QUEUE_PATH)
    try:
        if queue.get(alert_id):
            note = values.get("reviewer_note") or "no note"
            queue.finish(alert_id, values["status"],
                         f"human {values['status']}: {note}")
    finally:
        queue.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="triagegraph")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("triage", help="run alerts through the graph")
    p.add_argument("--limit", type=int, default=5)
    p.add_argument("--type", help="only this event_type, e.g. brute_force")
    p.set_defaults(fn=cmd_triage)

    p = sub.add_parser("pending", help="list alerts paused for review")
    p.set_defaults(fn=cmd_pending)

    p = sub.add_parser("show", help="print the saved state of one alert")
    p.add_argument("alert_id")
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser("review", help="approve or reject a paused alert")
    p.add_argument("alert_id")
    p.add_argument("decision", choices=["approve", "reject"])
    p.add_argument("--note", default="")
    p.set_defaults(fn=cmd_review)

    args = parser.parse_args()
    graph, conn = open_graph()
    try:
        args.fn(graph, args)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
