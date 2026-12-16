"""
Manual test: run 2 alerts through the full graph and print state at the end.
Uses an in-memory checkpointer, so nothing is saved. For the persistent
version with approve/reject, use: python -m triagegraph.cli
Run with: python -m triagegraph.demo_graph
"""
import json
from pathlib import Path
from langgraph.checkpoint.memory import InMemorySaver
from triagegraph.graph import build_graph, thread_config


def print_state(state: dict) -> None:
    print(f"  status:    {state.get('status')}")
    print(f"  severity:  {state.get('severity')}")
    print(f"  category:  {state.get('category')}")
    print(f"  confidence:{state.get('confidence', 0):.0%}")
    print(f"  action:    {state.get('action', 'none')}")
    if state.get("close_reason"):
        print(f"  reason:    {state['close_reason']}")
    if state.get("attack_candidates"):
        print("  RAG candidates:")
        for c in state["attack_candidates"]:
            print(f"    · {c['technique_id']} {c['technique_name']} (dist {c['distance']})")
    if state.get("tool_call_log"):
        print(f"  tools used:{len(state['tool_call_log'])} calls")
        for entry in state["tool_call_log"]:
            print(f"    → {entry['tool']}({entry['args']})")


def main():
    graph = build_graph(InMemorySaver())
    raw = json.loads(Path("data/alerts_60.json").read_text())

    # pick one low severity and one high severity alert
    alerts_raw = [a for a in raw if a["event_type"] == "normal_activity"][:1]
    alerts_raw += [a for a in raw if a["event_type"] == "brute_force"][:1]

    for raw_alert in alerts_raw:
        print(f"\n{'='*60}")
        print(f"INPUT:  {raw_alert['event_type']} from {raw_alert['source_ip']}")
        print(f"{'─'*60}")

        config = thread_config(raw_alert["id"])
        graph.invoke({"alert_raw": raw_alert}, config)
        snapshot = graph.get_state(config)

        print("OUTPUT:")
        print_state(snapshot.values)

        if snapshot.interrupts:
            proposal = snapshot.values.get("proposed_action", {})
            print(f"  PAUSED for human review: {proposal.get('action')} "
                  f"on {proposal.get('target')}")
            print(f"    rationale: {proposal.get('rationale')}")


if __name__ == "__main__":
    main()
