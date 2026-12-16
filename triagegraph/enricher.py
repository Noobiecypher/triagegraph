from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from triagegraph.classifier import needs_human
from triagegraph.injection import UNTRUSTED_DATA_RULE, fence
from triagegraph.llm import get_llm, invoke_structured
from triagegraph.models import Alert, Classification
from triagegraph.tools import ALL_TOOLS, lookup_ip_reputation, search_past_incidents, map_to_mitre

# map tool name -> actual function so we can call it
TOOL_REGISTRY = {
    "lookup_ip_reputation": lookup_ip_reputation,
    "search_past_incidents": search_past_incidents,
    "map_to_mitre": map_to_mitre,
}

# safety cap: the model gets at most this many rounds of tool use per alert
MAX_TOOL_ROUNDS = 5

SYSTEM_PROMPT = """You are a security analyst enriching alerts before triage.

For every alert you receive, you MUST use the available tools to:
1. Look up the reputation of the source IP
2. Search for similar past incidents
3. Map the event type to MITRE ATT&CK

You may also be given candidate ATT&CK techniques found by semantic search
over the ATT&CK knowledge base. Treat them as leads, not facts: semantic
search returns techniques that SOUND similar, which are not always correct.

After gathering this information, provide a final Classification with:
- severity: low / medium / high / critical
- category: the event type label
- confidence: 0.0 to 1.0
- reasoning: 2-3 sentences using the tool results as evidence

Do not guess. Use the tools first, then reason from what they return.

""" + UNTRUSTED_DATA_RULE


def _trusted_args(alert: Alert) -> dict[str, dict]:
    """
    Arguments the SYSTEM stamps onto tool calls, overriding anything the
    model supplied. The model chooses which tool to call and with what
    search terms, but never which alert to exclude or what counts as "past".
    """
    return {
        "search_past_incidents": {
            "exclude_alert_id": str(alert.id),
            "before": alert.timestamp.isoformat(),
        },
    }


def gather_evidence(alert: Alert) -> tuple[dict, list[dict]]:
    """
    Direct mode: run all three tools in code, no LLM involved.

    The agent prompt REQUIRES all three tools on every alert anyway, so
    letting the model choose them adds LLM round-trips (and, on small
    models, repeated calls) without adding judgment. Code calls each tool
    exactly once, with the right arguments, every time.

    Returns (evidence, tool_call_log), the log in the same format as the
    agent loop's so traces look the same in either mode.
    """
    trusted = _trusted_args(alert)
    calls = [
        ("lookup_ip_reputation", "ip_reputation", {"ip": str(alert.source_ip)}),
        ("search_past_incidents", "past_incidents",
         {"event_type": alert.event_type, "username": alert.username or "",
          **trusted["search_past_incidents"]}),
        ("map_to_mitre", "mitre", {"event_type": alert.event_type}),
    ]

    evidence: dict = {}
    log: list[dict] = []
    for tool_name, field, args in calls:
        try:
            result = TOOL_REGISTRY[tool_name].invoke(args)
            evidence[field] = result
        except Exception as e:
            # one broken tool must not stop triage: the LLM sees what's missing
            result = f"Error running {tool_name}: {e}"
        log.append({"tool": tool_name, "args": args, "result": result})
    return evidence, log


def enrich_and_classify(
    alert: Alert,
    preliminary: dict | None = None,
    attack_candidates: list[dict] | None = None,
) -> tuple[Classification, list[dict]]:
    """
    Run the tool-calling loop for one alert.
    Returns the final Classification and a log of every tool call made.

    preliminary (optional): the first-pass verdict, as a dict with keys
    severity, category, confidence, reasoning. It is shown to the model
    as a hint that was made WITHOUT tool evidence.

    attack_candidates (optional): ATT&CK techniques retrieved by the RAG
    node, shown to the model as leads it may confirm or reject.
    """
    llm = get_llm()
    llm_with_tools = llm.bind_tools(ALL_TOOLS)

    trusted = _trusted_args(alert)

    # optional hint from the first-pass classifier
    preliminary_text = ""
    if preliminary:
        preliminary_text = f"""
    Preliminary assessment from a first-pass classifier. It was made WITHOUT
    tool evidence, so revise it if the tool results disagree:
    - Severity: {preliminary.get('severity')}
    - Category: {preliminary.get('category')}
    - Confidence: {preliminary.get('confidence')}
    - Reasoning: {preliminary.get('reasoning')}
    """

    # optional leads from the ATT&CK retrieval (RAG) node
    candidates_text = ""
    if attack_candidates:
        lines = "\n".join(
            f"    - {c['technique_id']} {c['technique_name']} "
            f"[{c['tactic']}] (distance {c['distance']})"
            for c in attack_candidates
        )
        candidates_text = f"""
    Candidate ATT&CK techniques from semantic search (lower distance = closer
    match; may be imprecise):
{lines}
    """

    # build the initial message
    human_message = HumanMessage(content=f"""
    Alert to enrich and classify:
    - ID: {alert.id}
    - Source: {alert.source}
    - Event type: {alert.event_type}
    - Source IP: {str(alert.source_ip)}
    - Username, message and details (untrusted):
{fence(f"username: {alert.username or 'unknown'}\nmessage: {alert.message}\ndetails: {alert.details}")}
    {preliminary_text}
    {candidates_text}
    """)

    messages = [SystemMessage(content=SYSTEM_PROMPT), human_message]
    tool_call_log: list[dict] = []

    # --- tool calling loop --------------------------------------------------
    # keep going until the LLM stops asking for tools, but never more than
    # MAX_TOOL_ROUNDS rounds, so a confused model cannot loop forever

    for _ in range(MAX_TOOL_ROUNDS):
        response = llm_with_tools.invoke(messages)
        messages.append(response)

        # if no tool calls, the LLM is done gathering data
        if not response.tool_calls:
            break

        # run each tool the LLM asked for
        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = dict(tool_call["args"])
            tool_fn = TOOL_REGISTRY.get(tool_name)

            # system-stamped arguments always win over whatever the model sent
            tool_args.update(trusted.get(tool_name, {}))

            if tool_fn is None:
                # the model asked for a tool that does not exist:
                # tell it so, as text, and let it recover
                tool_result = (
                    f"Error: unknown tool '{tool_name}'. "
                    f"Available tools: {', '.join(TOOL_REGISTRY)}"
                )
            else:
                try:
                    # actually run the tool
                    tool_result = tool_fn.invoke(tool_args)
                except Exception as e:
                    # a crashing tool should not crash the whole alert
                    tool_result = f"Error running {tool_name}: {e}"

            # log it for visibility
            tool_call_log.append({
                "tool": tool_name,
                "args": tool_args,
                "result": tool_result,
            })

            # send result back to LLM as a ToolMessage
            messages.append(ToolMessage(
                content=str(tool_result),
                tool_call_id=tool_call["id"],
            ))

    # ── final structured classification ──────────────────────────
    # now ask for structured output based on everything gathered
    final_messages = messages + [
        HumanMessage(content="Based on the tool results above, provide your final Classification.")
    ]
    classification = invoke_structured(
        Classification, final_messages,
        fallback=lambda e: needs_human(alert.event_type, e))

    return classification, tool_call_log