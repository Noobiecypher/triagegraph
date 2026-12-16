import os
import sqlite3
from pathlib import Path

from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.sqlite import SqliteSaver

from triagegraph.graph_state import TriageState
from triagegraph.graph_nodes import (
    normalize_node,
    retrieve_node,
    evidence_node,
    classify_node,
    enrich_node,
    router_node,
    auto_close_node,
    propose_action_node,
    human_review_node,
    execute_action_node,
    route_after_review,
)

# where paused alerts live between runs (ignored by git via *.db)
DEFAULT_DB_PATH = Path(__file__).parent.parent / "data" / "triage.db"

# How evidence is gathered (set ENRICH_MODE in .env):
#   direct  code runs all tools, then ONE LLM call judges     (~1-2 LLM calls)
#   agent   the LLM decides which tools to call, in a loop    (~6 LLM calls)
ENRICH_MODES = ("direct", "agent")


def build_graph(checkpointer=None, mode: str | None = None):
    """
    Assemble and compile the triage graph.

    direct: START → normalize → retrieve → evidence → classify → router
    agent:  START → normalize → retrieve → classify → enrich   → router
        router ─ low + confident ─→ auto_close → END
               └ everything else ─→ propose_action → human_review (PAUSE)
                    human_review ─ approve ─→ execute_action → END
                                 └ reject ──→ END

    human_review uses interrupt(), which needs a checkpointer to save the
    paused state. Without one the graph still compiles, but any alert that
    reaches human_review will raise an error.
    """
    mode = mode or os.getenv("ENRICH_MODE", "direct")
    if mode not in ENRICH_MODES:
        raise ValueError(f"ENRICH_MODE={mode!r} is not one of {ENRICH_MODES}")

    builder = StateGraph(TriageState)

    # --- add nodes -----------------------------------
    builder.add_node("normalize",      normalize_node)
    builder.add_node("retrieve",       retrieve_node)
    builder.add_node("classify",       classify_node)
    if mode == "direct":
        builder.add_node("evidence",   evidence_node)
    else:
        builder.add_node("enrich",     enrich_node)
    builder.add_node("router",         router_node)
    builder.add_node("auto_close",     auto_close_node)
    builder.add_node("propose_action", propose_action_node)
    builder.add_node("human_review",   human_review_node)
    builder.add_node("execute_action", execute_action_node)

    # --- add edges -----------------------------------
    builder.add_edge(START,       "normalize")
    builder.add_edge("normalize", "retrieve")
    if mode == "direct":
        builder.add_edge("retrieve",  "evidence")
        builder.add_edge("evidence",  "classify")
        builder.add_edge("classify",  "router")
    else:
        builder.add_edge("retrieve",  "classify")
        builder.add_edge("classify",  "enrich")
        builder.add_edge("enrich",    "router")

    # router looks at severity + confidence and branches
    builder.add_conditional_edges(
        "router",
        lambda state: state.get("route", "propose_action"),
        {
            "auto_close":     "auto_close",
            "propose_action": "propose_action",
        },
    )
    builder.add_edge("auto_close", END)

    builder.add_edge("propose_action", "human_review")

    # only an explicit approval reaches execute_action
    builder.add_conditional_edges(
        "human_review",
        route_after_review,
        {
            "execute_action": "execute_action",
            "end":            END,
        },
    )
    builder.add_edge("execute_action", END)

    # ── compile ──────────────────────────────────────────────────
    return builder.compile(checkpointer=checkpointer)


def open_graph(db_path: Path = DEFAULT_DB_PATH):
    """
    Build the graph backed by a SQLite checkpointer, so a paused alert
    survives a restart. Returns (graph, connection): close the connection
    when you are done.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=30)
    return build_graph(SqliteSaver(conn)), conn


def thread_config(alert_id: str) -> dict:
    """One alert = one thread: its checkpoints are stored under its id."""
    return {"configurable": {"thread_id": alert_id}}
