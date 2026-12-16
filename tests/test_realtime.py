"""
Tests for the real-time pipeline: queue, pre-filter, ingester, workers,
and the producer. The LLM is faked, so all of this runs offline.
"""
import json
import random
import threading
import time
from datetime import datetime, timezone

import pytest
from langgraph.checkpoint.memory import InMemorySaver

import triagegraph.graph_nodes as nodes
import triagegraph.tools as tools
from triagegraph.graph import build_graph, thread_config
from triagegraph.models import Alert
from triagegraph.realtime import prefilter
from triagegraph.realtime.ingest import ingest_available, ingest_line
from triagegraph.realtime.queue import AlertQueue, MAX_ATTEMPTS
from triagegraph.realtime.stream import AlertStream, brute_force_burst, recon_then_attack
from triagegraph.realtime.worker import process_one, run_worker
from tests.fakes import BRUTE_FORCE, NORMAL, VERDICTS


def alert(**overrides) -> dict:
    return {**BRUTE_FORCE, **overrides}


@pytest.fixture
def q(tmp_path):
    queue = AlertQueue(tmp_path / "queue.db")
    yield queue
    queue.close()


def enqueue(q, a, priority=None):
    q.add(a, priority=prefilter.decide(a).priority if priority is None else priority,
          status="queued", dedup_key=prefilter.dedup_key(a))


# ── queue ────────────────────────────────────────────────────────

def test_claim_takes_most_urgent_first(q):
    enqueue(q, alert(id="scan", event_type="port_scan"))            # P1
    enqueue(q, alert(id="login", event_type="failed_login"))        # P2
    enqueue(q, alert(id="bf"))                                      # P0
    assert [q.claim("w")["id"] for _ in range(3)] == ["bf", "scan", "login"]
    assert q.claim("w") is None


def test_same_priority_is_first_in_first_out(q):
    for i in range(3):
        enqueue(q, alert(id=f"a{i}"))
    assert [q.claim("w")["id"] for _ in range(3)] == ["a0", "a1", "a2"]


def test_reingesting_same_id_is_ignored(q):
    enqueue(q, alert(id="x"))
    assert q.add(alert(id="x"), priority=0, status="queued", dedup_key="k") is False


def test_two_workers_never_claim_the_same_alert(tmp_path):
    path = tmp_path / "queue.db"
    setup = AlertQueue(path)
    for i in range(40):
        enqueue(setup, alert(id=f"a{i}"))
    setup.close()

    claimed, lock = [], threading.Lock()

    def worker(name):
        own = AlertQueue(path)
        while (row := own.claim(name)) is not None:
            with lock:
                claimed.append(row["id"])
        own.close()

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(claimed) == sorted(f"a{i}" for i in range(40))   # each exactly once


def test_failure_retries_with_backoff_then_gives_up(q):
    enqueue(q, alert(id="x"))
    for attempt in range(1, MAX_ATTEMPTS):
        assert q.claim("w")["attempts"] == attempt
        assert q.fail("x", "503") == "queued"
        assert q.claim("w") is None                       # backing off, not ready yet
        q.conn.execute("UPDATE alerts SET next_attempt_at = 0")  # skip the wait
    q.claim("w")
    assert q.fail("x", "503") == "failed"
    assert q.get("x")["status"] == "failed"


def test_recover_interrupted_requeues_processing(q):
    enqueue(q, alert(id="x"))
    q.claim("w")                         # ... and then the process dies
    assert q.recover_interrupted() == 1
    assert q.get("x")["status"] == "queued"


def test_stats_report_backlog(q):
    enqueue(q, alert(id="x"))
    s = q.stats()
    assert s["counts"] == {"queued": 1}
    assert s["oldest_waiting_s"] >= 0


# ── pre-filter ───────────────────────────────────────────────────

def test_internal_routine_activity_is_rule_closed():
    assert prefilter.decide(NORMAL).status == "rule_closed"


def test_single_internal_failed_login_is_rule_closed():
    a = {**NORMAL, "event_type": "failed_login", "username": "priya"}
    assert prefilter.decide(a).status == "rule_closed"


def test_failed_login_on_privileged_account_is_queued():
    a = {**NORMAL, "event_type": "failed_login", "username": "root"}
    assert prefilter.decide(a).status == "queued"


def test_external_ip_is_never_rule_closed():
    a = {**NORMAL, "source_ip": "185.220.101.47"}
    assert prefilter.decide(a).status == "queued"


def test_unknown_event_type_is_queued_not_dropped():
    d = prefilter.decide(alert(event_type="ransomware_note_found"))
    assert d.status == "queued" and d.priority == prefilter.DEFAULT_PRIORITY


# ── ingester ─────────────────────────────────────────────────────

def write_lines(path, *alerts, raw_tail=""):
    with path.open("a") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
        f.write(raw_tail)


def test_burst_is_folded_into_one_incident(q):
    for i in range(5):
        ingest_line(q, json.dumps(alert(id=f"bf{i}")))
    assert q.stats()["counts"] == {"queued": 1, "duplicate": 4}
    assert q.get("bf0")["duplicate_count"] == 4


def test_same_ip_different_attack_is_not_a_duplicate(q):
    ingest_line(q, json.dumps(alert(id="bf")))
    ingest_line(q, json.dumps(alert(id="scan", event_type="port_scan")))
    assert q.stats()["counts"] == {"queued": 2}


def test_repeat_after_incident_closed_is_triaged_again(q):
    ingest_line(q, json.dumps(alert(id="first")))
    q.finish("first", "resolved", "done")
    ingest_line(q, json.dumps(alert(id="second")))
    assert q.get("second")["status"] == "queued"


def test_invalid_line_goes_to_dead_letter(q):
    ingest_line(q, "{not json")
    ingest_line(q, json.dumps(alert(id="x", source_ip="not-an-ip")))
    assert q.conn.execute("SELECT COUNT(*) FROM dead_letter").fetchone()[0] == 2
    assert q.stats()["counts"] == {}


def test_half_written_line_waits_until_complete(q, tmp_path):
    log = tmp_path / "alerts.jsonl"
    line = json.dumps(alert(id="x"))
    write_lines(log, raw_tail=line[:20])             # producer mid-write
    assert ingest_available(q, log) == 0
    write_lines(log, raw_tail=line[20:] + "\n")      # producer finishes
    assert ingest_available(q, log) == 1
    assert q.get("x")["status"] == "queued"


def test_restart_resumes_from_saved_offset(tmp_path):
    log, db = tmp_path / "alerts.jsonl", tmp_path / "queue.db"
    write_lines(log, alert(id="a"), alert(id="b", event_type="port_scan"))
    q1 = AlertQueue(db)
    assert ingest_available(q1, log) == 2
    q1.close()

    write_lines(log, alert(id="c", event_type="malware_beacon"))
    q2 = AlertQueue(db)                               # "after a restart"
    assert ingest_available(q2, log) == 1             # only the new line
    q2.close()


def test_truncated_file_is_read_from_the_top(q, tmp_path):
    log = tmp_path / "alerts.jsonl"
    write_lines(log, alert(id="a"), alert(id="b", event_type="port_scan"))
    ingest_available(q, log)
    log.write_text(json.dumps(alert(id="c", event_type="malware_beacon")) + "\n")
    assert ingest_available(q, log) == 1
    assert q.get("c") is not None


# ── workers ──────────────────────────────────────────────────────

def test_worker_triages_to_awaiting_review(q, fake_llm):
    graph = build_graph(InMemorySaver())
    enqueue(q, alert(id="bf"))
    process_one(graph, q, q.claim("w1"), "w1")
    row = q.get("bf")
    assert row["status"] == "awaiting_review"
    assert "block_ip on 203.0.113.9" in row["outcome"]


def test_worker_records_auto_close(q, fake_llm):
    graph = build_graph(InMemorySaver())
    enqueue(q, {**NORMAL}, priority=3)       # bypass the rule to reach the graph
    process_one(graph, q, q.claim("w1"), "w1")
    assert q.get("n-1")["status"] == "auto_closed"


def test_failed_alert_resumes_from_checkpoint(q, fake_llm, monkeypatch):
    """A 503 halfway through must not redo the LLM calls that already worked."""
    graph = build_graph(InMemorySaver())
    real_propose = nodes.propose_response
    state = {"failed_once": False}

    def flaky_propose(s):
        if not state["failed_once"]:
            state["failed_once"] = True
            raise RuntimeError("503 UNAVAILABLE")
        return real_propose(s)
    monkeypatch.setattr(nodes, "propose_response", flaky_propose)

    enqueue(q, alert(id="bf"))
    process_one(graph, q, q.claim("w1"), "w1")
    assert q.get("bf")["status"] == "queued"          # scheduled for retry

    q.conn.execute("UPDATE alerts SET next_attempt_at = 0")
    process_one(graph, q, q.claim("w1"), "w1")
    assert q.get("bf")["status"] == "awaiting_review"
    assert fake_llm["classify"] == 1                  # not repeated on retry


def test_worker_loop_drains_queue_and_stops(tmp_path, fake_llm, monkeypatch):
    for ev in ["port_scan", "malware_beacon"]:
        monkeypatch.setitem(VERDICTS, ev, VERDICTS["brute_force"])
    path = tmp_path / "queue.db"
    q = AlertQueue(path)
    for i, ev in enumerate(["brute_force", "port_scan", "malware_beacon"]):
        enqueue(q, alert(id=f"a{i}", event_type=ev))

    stop = threading.Event()
    t = threading.Thread(target=run_worker, args=("w1", stop),
                         kwargs={"queue_path": path, "idle_seconds": 0.05,
                                 "graph": build_graph(InMemorySaver())})
    t.start()
    deadline = time.time() + 10
    while q.stats()["counts"].get("awaiting_review", 0) < 3 and time.time() < deadline:
        time.sleep(0.05)
    stop.set()
    t.join(timeout=5)
    assert q.stats()["counts"] == {"awaiting_review": 3}
    q.close()


# ── producer ─────────────────────────────────────────────────────

def test_stream_emits_valid_alerts_with_forward_time():
    stream = AlertStream(mean_gap=5, seed=1)
    for _ in range(200):
        delay, a, _ = next(stream)
        assert delay >= 0
        Alert.model_validate(a)


def test_stream_eventually_plays_attack_scenarios():
    stream = AlertStream(mean_gap=5, seed=3)
    labels = {next(stream)[2] for _ in range(500)}
    assert {"brute_force_burst", "recon_then_attack"} <= labels


def test_scenarios_pin_one_attacker():
    rng = random.Random(0)
    now = datetime.now(timezone.utc)
    burst = [build(now) for _, build in brute_force_burst(rng)]
    assert len({(a["source_ip"], a["username"]) for a in burst}) == 1

    alerts = [build(now) for _, build in recon_then_attack(rng)]
    assert alerts[0]["event_type"] == "port_scan"
    assert {a["source_ip"] for a in alerts} == {alerts[0]["source_ip"]}


# ── tools see live history ───────────────────────────────────────

def test_past_incidents_include_live_alerts(tmp_path, monkeypatch):
    path = tmp_path / "queue.db"
    q = AlertQueue(path)
    enqueue(q, alert(id="live-1", timestamp="2030-01-01T00:00:00Z", username="zed"))
    q.close()
    monkeypatch.setattr(tools, "LIVE_QUEUE_PATH", path)

    hits = tools.search_past_incidents.invoke(
        {"event_type": "brute_force", "username": "zed"})
    assert [h["id"] for h in hits] == ["live-1"]


# ── circuit breaker ──────────────────────────────────────────────

from triagegraph.realtime.worker import CircuitBreaker, is_provider_outage


def test_outage_errors_are_recognised():
    assert is_provider_outage(RuntimeError("429 RESOURCE_EXHAUSTED quota"))
    assert is_provider_outage(RuntimeError("503 UNAVAILABLE"))
    assert not is_provider_outage(ValueError("schema validation failed"))


def test_breaker_cooldown_doubles_and_resets():
    b = CircuitBreaker(base_seconds=10, max_seconds=25)
    assert b.trip() == 10 and b.is_open()
    assert b.trip() == 20
    assert b.trip() == 25                      # capped
    b.success()
    assert b.trip() == 10


def test_outage_requeues_without_using_an_attempt(q, fake_llm, monkeypatch):
    def quota(state):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")
    monkeypatch.setattr(nodes, "propose_response", quota)
    graph, breaker = build_graph(InMemorySaver()), CircuitBreaker()

    enqueue(q, alert(id="bf"))
    for _ in range(MAX_ATTEMPTS + 2):          # more outages than attempts allowed
        q.conn.execute("UPDATE alerts SET next_attempt_at = 0")
        process_one(graph, q, q.claim("w1"), "w1", breaker=breaker)

    row = q.get("bf")
    assert row["status"] == "queued"           # still waiting, never "failed"
    assert row["attempts"] == 0
    assert breaker.is_open()


def test_workers_do_not_claim_while_breaker_open(tmp_path, fake_llm):
    path = tmp_path / "queue.db"
    q = AlertQueue(path)
    enqueue(q, alert(id="bf"))
    breaker = CircuitBreaker(base_seconds=60)
    breaker.trip()

    stop = threading.Event()
    t = threading.Thread(target=run_worker, args=("w1", stop),
                         kwargs={"queue_path": path, "idle_seconds": 0.05,
                                 "graph": build_graph(InMemorySaver()),
                                 "breaker": breaker})
    t.start()
    time.sleep(0.3)
    stop.set()
    t.join(timeout=10)
    assert q.get("bf")["status"] == "queued"
    q.close()


def test_status_code_must_be_a_whole_number():
    assert not is_provider_outage(KeyError("alert-a5042b"))
    assert is_provider_outage(RuntimeError("GoogleRateLimitError: quota"))
