"""Shared test data and a fake LLM, so graph tests run free and offline."""
import triagegraph.graph_nodes as nodes
from triagegraph.models import Classification, ProposedAction

BRUTE_FORCE = {
    "id": "bf-1",
    "timestamp": "2026-10-18T09:15:00Z",
    "source": "ssh",
    "event_type": "brute_force",
    "source_ip": "203.0.113.9",
    "username": "admin",
    "message": "47 failed SSH logins followed by 1 success",
    "details": {"failed_attempts": 47},
}

NORMAL = {
    "id": "n-1",
    "timestamp": "2026-10-18T09:20:00Z",
    "source": "auth",
    "event_type": "normal_activity",
    "source_ip": "10.0.0.15",
    "username": "priya",
    "message": "Routine failed login, correct password on retry",
    "details": {"failed_attempts": 1},
}

VERDICTS = {
    "brute_force":     Classification(severity="high", category="brute_force",
                                      confidence=0.9, reasoning="fake"),
    "normal_activity": Classification(severity="low", category="normal_activity",
                                      confidence=0.95, reasoning="fake"),
}


def install_fake_llm(monkeypatch) -> dict:
    """Replace every LLM-backed function the nodes call. Returns call counts."""
    calls = {"classify": 0, "propose": 0, "enrich": 0, "evidence_seen": []}

    def fake_classify(alert, evidence=None, attack_candidates=None):
        calls["classify"] += 1
        calls["evidence_seen"].append(evidence)
        return VERDICTS[alert.event_type]

    def fake_enrich(alert, prelim, cands):
        calls["enrich"] += 1
        return VERDICTS[alert.event_type], []

    def fake_propose(state):
        calls["propose"] += 1
        return ProposedAction(action="block_ip", target=state["source_ip"],
                              rationale="fake")

    monkeypatch.setattr(nodes, "classify_alert", fake_classify)
    monkeypatch.setattr(nodes, "enrich_and_classify", fake_enrich)
    monkeypatch.setattr(nodes, "search_attack", lambda q, k: [
        {"technique_id": "T1110", "technique_name": "Brute Force",
         "tactic": "credential-access", "url": "", "distance": 0.9, "snippet": ""},
    ])
    monkeypatch.setattr(nodes, "propose_response", fake_propose)
    return calls
