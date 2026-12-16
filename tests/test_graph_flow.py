"""
End-to-end graph tests with every LLM call replaced by a fake.
They check the WIRING (which node runs, where the graph pauses, what
resume does, that a pause survives a restart) for free and offline.
Whether the LLM's judgments are any good is a job for evals (Day 10).
"""
import sqlite3

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

import triagegraph.graph_nodes as nodes
from triagegraph.graph import build_graph, thread_config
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


@pytest.fixture
def fake_llm(monkeypatch):
    """Replace every LLM-backed function the nodes call."""
    calls = {"propose": 0}

    monkeypatch.setattr(nodes, "classify_alert",
                        lambda alert: VERDICTS[alert.event_type])
    monkeypatch.setattr(nodes, "enrich_and_classify",
                        lambda alert, prelim, cands: (VERDICTS[alert.event_type], []))
    monkeypatch.setattr(nodes, "search_attack", lambda q, k: [
        {"technique_id": "T1110", "technique_name": "Brute Force",
         "tactic": "credential-access", "url": "", "distance": 0.9, "snippet": ""},
    ])

    def fake_propose(state):
        calls["propose"] += 1
        return ProposedAction(action="block_ip", target=state["source_ip"],
                              rationale="fake")
    monkeypatch.setattr(nodes, "propose_response", fake_propose)
    return calls


def test_low_confident_alert_auto_closes(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("n-1")
    graph.invoke({"alert_raw": NORMAL}, config)

    snap = graph.get_state(config)
    assert snap.values["status"] == "auto_closed"
    assert not snap.interrupts
    assert fake_llm["propose"] == 0


def test_rag_candidates_land_in_state(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("n-1")
    graph.invoke({"alert_raw": NORMAL}, config)
    assert graph.get_state(config).values["attack_candidates"][0]["technique_id"] == "T1110"


def test_missing_index_does_not_break_triage(fake_llm, monkeypatch):
    def boom(q, k):
        raise RuntimeError("ATT&CK index not found")
    monkeypatch.setattr(nodes, "search_attack", boom)

    graph = build_graph(InMemorySaver())
    config = thread_config("n-1")
    graph.invoke({"alert_raw": NORMAL}, config)
    values = graph.get_state(config).values
    assert values["attack_candidates"] == []
    assert values["status"] == "auto_closed"


def test_high_alert_pauses_for_review(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("bf-1")
    graph.invoke({"alert_raw": BRUTE_FORCE}, config)

    snap = graph.get_state(config)
    assert snap.next == ("human_review",)
    assert snap.values["status"] == "awaiting_review"
    assert snap.interrupts[0].value["proposed_action"]["action"] == "block_ip"
    assert "execution_result" not in snap.values     # nothing ran yet


def test_approve_executes(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("bf-1")
    graph.invoke({"alert_raw": BRUTE_FORCE}, config)
    graph.invoke(Command(resume={"decision": "approve", "note": "ok"}), config)

    values = graph.get_state(config).values
    assert values["status"] == "resolved"
    assert values["approved"] is True
    assert values["execution_result"] == "[SIMULATED] block_ip on 203.0.113.9"


def test_reject_does_not_execute(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("bf-1")
    graph.invoke({"alert_raw": BRUTE_FORCE}, config)
    graph.invoke(Command(resume={"decision": "reject", "note": "pentest"}), config)

    values = graph.get_state(config).values
    assert values["status"] == "rejected"
    assert values["reviewer_note"] == "pentest"
    assert "execution_result" not in values


def test_garbage_resume_counts_as_reject(fake_llm):
    graph = build_graph(InMemorySaver())
    config = thread_config("bf-1")
    graph.invoke({"alert_raw": BRUTE_FORCE}, config)
    graph.invoke(Command(resume="sure why not"), config)
    assert graph.get_state(config).values["status"] == "rejected"


def test_paused_alert_survives_restart(fake_llm, tmp_path):
    db = tmp_path / "triage.db"
    config = thread_config("bf-1")

    # process 1: triage, pause, shut down
    conn = sqlite3.connect(db, check_same_thread=False)
    build_graph(SqliteSaver(conn)).invoke({"alert_raw": BRUTE_FORCE}, config)
    conn.close()

    # process 2: brand new connection and graph, same database
    conn = sqlite3.connect(db, check_same_thread=False)
    graph = build_graph(SqliteSaver(conn))
    assert graph.get_state(config).interrupts          # still waiting
    graph.invoke(Command(resume={"decision": "approve"}), config)
    assert graph.get_state(config).values["status"] == "resolved"
    conn.close()

    # the LLM proposal ran once: resuming did not re-run earlier nodes
    assert fake_llm["propose"] == 1
