from langgraph.graph import StateGraph, START, END
from triagegraph.graph_state import TriageState
from triagegraph.graph_nodes import (
    normalize_node,
    classify_node,
    enrich_node, 
    router_node,
    auto_close_node,
    route_by_severity,
)


def build_graph():
    """
    Assemble and compile the triage graph.
    Returns a compiled graph ready to invoke.
    """
    builder = StateGraph(TriageState)

    #--- add nodes -----------------------------------
    builder.add_node("normalize", normalize_node)
    builder.add_node("classify",     classify_node)
    builder.add_node("enrich",       enrich_node)
    builder.add_node("router",       router_node)
    builder.add_node("auto_close",   auto_close_node)

    # --- add edges -----------------------------------
    builder.add_edge(START,       "normalize")
    builder.add_edge("normalize", "classify")
    builder.add_edge("classify",  "enrich")
    builder.add_edge("enrich",    "router")

    # conditiona; edge: router looks at severity and branches
    builder.add_conditional_edges(
        "router",
        route_by_severity,
        {
            "auto_close":     "auto_close",
            "propose_action": END,          # placeholder until Day 6
        }
    )

    builder.add_edge("auto_close", END)

    # ── compile ──────────────────────────────────────────────────
    return builder.compile()


# build once at module level so other files can import it directly
triage_graph = build_graph()