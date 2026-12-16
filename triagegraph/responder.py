"""
Propose a response action for an alert that needs a human.

The LLM picks an action from a closed list (see ActionType in models.py).
Then plain Python checks the target: the model may only act on things that
actually appear in the alert. Anything else becomes an escalation.
"""
from triagegraph.netutil import is_internal_ip

from langchain_core.prompts import ChatPromptTemplate
from triagegraph.injection import UNTRUSTED_DATA_RULE, fence
from triagegraph.llm import invoke_structured
from triagegraph.models import ProposedAction

SYSTEM_PROMPT = """You are a SOC analyst proposing ONE response action for a triaged alert.
A human will approve or reject it before anything runs.

Choose exactly one action:
- block_ip: block an EXTERNAL IP at the firewall (target = the IP; never
  an internal/private address such as 10.x, 172.16-31.x, 192.168.x)
- disable_account: disable a user account (target = the username)
- reset_password: force a password reset (target = the username)
- isolate_host: cut an internal host off the network (target = its IP)
- escalate: hand to a senior analyst when unsure (target = "soc_tier2")
- monitor: keep watching, no change yet (target = the IP or username)

Rules:
- The target MUST be an IP or username that appears in the alert below.
- Prefer the least disruptive action that contains the threat.
- If the evidence is weak or conflicting, choose escalate.
- rationale: 1-2 sentences citing the evidence.

""" + UNTRUSTED_DATA_RULE

HUMAN_PROMPT = """Alert:
- Event type: {event_type}
- Source IP: {source_ip}
- Username and message (untrusted):
{untrusted}
- Other entities in the alert: {other_entities}

Triage verdict:
- Severity: {severity} (confidence {confidence})
- Category: {category}
- Reasoning: {reasoning}

Evidence:
- IP reputation: {ip_reputation}
- MITRE ATT&CK: {mitre}
- Similar past incidents: {past_count}

Propose one action."""

prompt_template = ChatPromptTemplate.from_messages([
    ("system", SYSTEM_PROMPT),
    ("human", HUMAN_PROMPT),
])

# targets that are always allowed because they are not alert entities
SAFE_TARGETS = {"escalate": {"soc_tier2"}}


def allowed_targets(state: dict) -> set[str]:
    """Every entity the alert actually mentions: the only things we may act on."""
    raw = state.get("alert_raw", {})
    details = raw.get("details", {}) or {}
    entities = {
        state.get("source_ip"),
        state.get("username"),
        details.get("destination"),
    }
    return {str(e) for e in entities if e and e != "unknown"}




def _escalate(proposal: ProposedAction, why: str) -> ProposedAction:
    return ProposedAction(
        action="escalate",
        target="soc_tier2",
        rationale=(f"Model proposed {proposal.action} on '{proposal.target}', "
                   f"{why} Escalating instead. "
                   f"Original rationale: {proposal.rationale}"),
    )


def enforce_target(proposal: ProposedAction, state: dict) -> ProposedAction:
    """
    Plain-code checks the model cannot talk its way past:
    1. the target must appear in the alert (not a typo, a hallucination,
       or text an attacker planted in the log message)
    2. block_ip is for EXTERNAL addresses: firewall-blocking one of our
       own hosts cuts off a colleague, so internal IPs get a human instead
    Anything that fails becomes an escalation.

    One leniency: whitespace is ignored (a small model once wrote
    '203.0. 113.9'). The cleaned target must still match the alert exactly.
    """
    ok = allowed_targets(state) | SAFE_TARGETS.get(proposal.action, set())
    cleaned = "".join(proposal.target.split())
    if cleaned != proposal.target and cleaned in ok:
        proposal = proposal.model_copy(update={"target": cleaned})
    if proposal.target not in ok:
        return _escalate(proposal, "which does not appear in the alert.")
    if proposal.action == "block_ip" and is_internal_ip(proposal.target):
        return _escalate(proposal, "which is one of our own internal hosts.")
    return proposal


def propose_response(state: dict) -> ProposedAction:
    """Ask the LLM for one action, then enforce the target rule.
    An unusable answer becomes an escalation."""
    details = state.get("alert_raw", {}).get("details", {}) or {}
    inputs = {
        "event_type":     state.get("event_type"),
        "source_ip":      state.get("source_ip"),
        "untrusted":      fence(f"username: {state.get('username')}\n"
                                f"message: {state.get('message')}"),
        "other_entities": details.get("destination", "none"),
        "severity":       state.get("severity"),
        "confidence":     state.get("confidence"),
        "category":       state.get("category"),
        "reasoning":      state.get("classification_reasoning"),
        "ip_reputation":  state.get("ip_reputation", "not looked up"),
        "mitre":          state.get("mitre", "not mapped"),
        "past_count":     len(state.get("past_incidents", []) or []),
    }
    proposal = invoke_structured(
        ProposedAction, inputs, prompt=prompt_template,
        fallback=lambda e: ProposedAction(
            action="escalate", target="soc_tier2",
            rationale=f"The model returned no valid proposal ({type(e).__name__})."),
    )
    return enforce_target(proposal, state)
