"""
Manual test: run 2 alerts through the full graph and print state at the end.
Run with: python -m triagegraph.test_graph
"""
import json
from pathlib import Path
from triagegraph.models import Alert
from triagegraph.graph import triage_graph


def print_state(state: dict) -> None:
    print(f"  status:    {state.get('status')}")
    print(f"  severity:  {state.get('severity')}")
    print(f"  category:  {state.get('category')}")
    print(f"  confidence:{state.get('confidence', 0):.0%}")
    print(f"  action:    {state.get('action', 'none')}")
    if state.get("close_reason"):
        print(f"  reason:    {state['close_reason']}")
    if state.get("tool_call_log"):
        print(f"  tools used:{len(state['tool_call_log'])} calls")
        for entry in state["tool_call_log"]:
            print(f"    → {entry['tool']}({entry['args']})")


def main():
    raw = json.loads(Path("data/alerts_60.json").read_text())

    # pick one low severity and one high severity alert
    alerts_raw = [a for a in raw if a["event_type"] == "normal_activity"][:1]
    alerts_raw += [a for a in raw if a["event_type"] == "brute_force"][:1]

    for raw_alert in alerts_raw:
        print(f"\n{'='*60}")
        print(f"INPUT:  {raw_alert['event_type']} from {raw_alert['source_ip']}")
        print(f"{'─'*60}")

        # invoke the graph with the raw dict
        final_state = triage_graph.invoke({"alert_raw": raw_alert})

        print("OUTPUT:")
        print_state(final_state)


if __name__ == "__main__":
    main()