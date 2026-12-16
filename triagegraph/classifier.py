from langchain_core.prompts import ChatPromptTemplate
from triagegraph.llm import get_llm
from triagegraph.models import Alert, Classification

#-----prompt------------------------------------------------

SYSTEM_PROMPT = """You are a security analyst triaging alerts for a SOC team.

Your job is to classify each alert with:
- severity: one of low / medium / high / critical
- category: a short label like brute_force, port_scan, impossible_travel, malware_beacon, failed_login, or normal_activity
- confidence: a float between 0.0 and 1.0 indicating how certain you are
- reasoning: one or two sentences explaining your classification

Severity guidelines:
- critical: active breach, data exfiltration, ransomware
- high: strong indicators of attack (brute force success, port scan, C2 beacon)
- medium:   suspicious but ambiguous (unusual login location, single failed attempt on privileged account)
- low: almost certainly benign noise (single failed login on normal account)

Assign severity based on the likely impact and evidence; express uncertainty through confidence and explicit caveats."""

#C2 = command and control beacon: a communication between a compromised system and attacker controlled infra

HUMAN_PROMPT = """Alert Details:
- Source: {source}
- Event Type: {event_type}
- Source IP: {source_ip}
- Username: {username}
- Message: {message}
- Details: {details}

Evidence gathered by the system:
{evidence}

Classify this alert. If evidence is provided, base your severity and
reasoning on it, and cite it."""

prompt_template = ChatPromptTemplate.from_messages([
    ("system", SYSTEM_PROMPT),
    ("human", HUMAN_PROMPT),
])


# -- chain -----------------------------------------------------

def build_classifier_chain():
    """
    Build the classification chain.
    prompt | model | structured output parser
    """
    llm = get_llm()
    structured_llm = llm.with_structured_output(Classification)
    return prompt_template | structured_llm



def format_evidence(evidence: dict | None,
                    attack_candidates: list[dict] | None = None) -> str:
    """Turn tool results into compact text for the prompt. Short on purpose:
    every extra token costs time on a local model."""
    if not evidence and not attack_candidates:
        return "None. This is a first-pass judgment without tool evidence."

    evidence = evidence or {}
    lines = []

    rep = evidence.get("ip_reputation")
    if rep:
        tags = ", ".join(rep.get("tags") or []) or "none"
        lines.append(f"- IP reputation: {rep.get('reputation')} "
                     f"(risk {rep.get('risk_score')}/10, tags: {tags}, "
                     f"country: {rep.get('country')})")

    past = evidence.get("past_incidents")
    if past is not None:
        lines.append(f"- Similar past incidents: {len(past)}")
        for p in past[:3]:
            lines.append(f"    * {p['timestamp'][:16]} {p['source_ip']} "
                         f"{p.get('username') or '-'}: {p['message']}")

    mitre = evidence.get("mitre")
    if mitre:
        lines.append(f"- MITRE ATT&CK mapping: {mitre.get('technique_id')} "
                     f"{mitre.get('technique_name')} [{mitre.get('tactic')}] "
                     f"(match: {mitre.get('match', 'exact')})")

    if attack_candidates:
        leads = "; ".join(f"{c['technique_id']} {c['technique_name']}"
                          for c in attack_candidates)
        lines.append(f"- Semantic search leads (may be imprecise): {leads}")

    return "\n".join(lines)


def classify_alert(alert: Alert, evidence: dict | None = None,
                   attack_candidates: list[dict] | None = None) -> Classification:
    """
    Classify a single alert. Returns a Classification object.
    With evidence (direct mode) this is the one and only verdict.
    Without it (agent mode) it is a first-pass guess the enricher revises.
    """
    chain = build_classifier_chain()
    return chain.invoke({
        "source": str(alert.source),
        "event_type": alert.event_type,
        "source_ip": str(alert.source_ip),
        "username": alert.username or "unknown",
        "message": alert.message,
        "details": str(alert.details),
        "evidence": format_evidence(evidence, attack_candidates),
    })