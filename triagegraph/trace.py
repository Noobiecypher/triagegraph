"""
The trace of one alert: which node ran, when, and what it decided.

Nothing extra is stored for this. Every checkpoint LangGraph saves
records which node ran and what it returned, so the trace is rebuilt
from the checkpoint history. summarize() turns a node's output into
one line for people; the live event stream uses the same function.
"""
from datetime import datetime

from triagegraph.graph import thread_config


def summarize(node: str, out: dict) -> str:
    """One readable line for what a node decided."""
    out = out or {}
    if node == "normalize":
        return f"parsed {out.get('event_type')} from {out.get('source_ip')}"
    if node == "retrieve":
        leads = out.get("attack_candidates") or []
        return ("ATT&CK leads: " + ", ".join(c["technique_id"] for c in leads)
                if leads else "no ATT&CK leads (index unavailable)")
    if node == "evidence":
        parts = []
        if rep := out.get("ip_reputation"):
            parts.append(f"IP {rep.get('reputation')} (risk {rep.get('risk_score')}/10)")
        if (past := out.get("past_incidents")) is not None:
            parts.append(f"{len(past)} past incidents")
        if (mitre := out.get("mitre")) and mitre.get("technique_id"):
            parts.append(f"MITRE {mitre.get('technique_id')}")
        return ", ".join(parts) or "no evidence gathered"
    if node in ("classify", "enrich"):
        verdict = (f"{out.get('severity')} {out.get('category')} "
                   f"({out.get('confidence', 0):.0%})")
        tools = out.get("tool_call_log")
        return f"{verdict} after {len(tools)} tool calls" if tools else verdict
    if node == "router":
        return f"→ {out.get('route')}: {out.get('route_reason')}"
    if node == "auto_close":
        return "closed without a human"
    if node == "propose_action":
        p = out.get("proposed_action") or {}
        return f"proposes {p.get('action')} on {p.get('target')}"
    if node == "human_review":
        by = f" by {out['reviewed_by']}" if out.get("reviewed_by") else ""
        return f"{'approved' if out.get('approved') else 'rejected'}{by}"
    if node == "execute_action":
        return out.get("execution_result", "")
    return ", ".join(out)


def build_trace(graph, alert_id: str) -> list[dict]:
    """
    Every node run for this alert, oldest first:
    {node, summary, output, started_at, seconds, waiting}
    `waiting` marks the node paused for a human.
    """
    history = list(graph.get_state_history(thread_config(alert_id)))[::-1]
    steps = []
    for i, snapshot in enumerate(history):
        nxt = history[i + 1].created_at if i + 1 < len(history) else None
        for task in snapshot.tasks:
            if task.name.startswith("__"):
                continue
            waiting = bool(task.interrupts) and task.result is None
            if task.result is None and not waiting:
                continue                     # not run yet, or failed mid-way
            steps.append({
                "node": task.name,
                "summary": "waiting for a human" if waiting
                           else summarize(task.name, task.result),
                "output": task.result,
                "started_at": snapshot.created_at,
                "seconds": _seconds_between(snapshot.created_at, nxt),
                "waiting": waiting,
            })
    return steps


def _seconds_between(start: str, end: str | None) -> float | None:
    if end is None:
        return None
    return round((datetime.fromisoformat(end) - datetime.fromisoformat(start))
                 .total_seconds(), 2)
