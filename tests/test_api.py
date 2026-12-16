"""
API tests: real FastAPI app, real worker threads, temporary databases,
fake LLM. Covers the whole loop a dashboard drives: submit → triage →
review → resolved, plus auth and the live event stream.
"""
import asyncio
import json
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from triagegraph.api.app import Settings, create_app
from triagegraph.api.events import EventBus, format_sse
from tests.fakes import BRUTE_FORCE, NORMAL


def alert(**overrides) -> dict:
    return {**BRUTE_FORCE, "id": str(uuid.uuid4()), **overrides}


def settings(tmp_path, **overrides) -> Settings:
    base = dict(queue_path=tmp_path / "queue.db", db_path=tmp_path / "triage.db",
                log_path=tmp_path / "alerts.jsonl", run_pipeline=False,
                log_events=False, stats_every=0.1)
    return Settings(**{**base, **overrides})


@pytest.fixture
def client(tmp_path, fake_llm):
    with TestClient(create_app(settings(tmp_path))) as c:
        yield c


@pytest.fixture
def live_client(tmp_path, fake_llm):
    """With the pipeline running: one real worker thread."""
    with TestClient(create_app(settings(tmp_path, run_pipeline=True))) as c:
        yield c


def wait_for_status(client, alert_id, wanted, timeout=10.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        body = client.get(f"/api/alerts/{alert_id}").json()
        if body.get("queue", {}).get("status") in wanted:
            return body
        time.sleep(0.05)
    raise AssertionError(f"{alert_id} never reached {wanted}: {body}")


# ── submit & read ────────────────────────────────────────────────

def test_submitted_alert_is_queued_and_listed(client):
    a = alert()
    r = client.post("/api/alerts", json=a)
    assert r.status_code == 202
    assert r.json() == {"id": a["id"], "result": "queued"}

    items = client.get("/api/alerts").json()["items"]
    assert [i["id"] for i in items] == [a["id"]]
    assert items[0]["message"] == a["message"]
    assert "raw" not in items[0]


def test_resubmitting_same_alert_is_not_queued_twice(client):
    a = alert()
    client.post("/api/alerts", json=a)
    assert client.post("/api/alerts", json=a).json()["result"] == "already_seen"


def test_noise_is_closed_by_rule(client):
    r = client.post("/api/alerts", json={**NORMAL, "id": "noise"})
    assert r.json()["result"] == "rule_closed"


def test_invalid_alert_is_rejected_with_reasons(client):
    r = client.post("/api/alerts", json=alert(source_ip="not-an-ip"))
    assert r.status_code == 422
    assert any("source_ip" in e["loc"] for e in r.json()["detail"])


def test_unknown_alert_is_404(client):
    assert client.get("/api/alerts/nope").status_code == 404


def test_list_filters_by_status_and_pages(client):
    for _ in range(3):
        client.post("/api/alerts", json=alert(event_type="port_scan",
                                              source_ip=f"198.51.100.{_}"))
    client.post("/api/alerts", json={**NORMAL, "id": "noise"})

    queued = client.get("/api/alerts", params={"status": "queued"}).json()["items"]
    assert len(queued) == 3

    page1 = client.get("/api/alerts", params={"limit": 2}).json()
    assert len(page1["items"]) == 2 and page1["next_before"] is not None
    page2 = client.get("/api/alerts", params={"limit": 2,
                                              "before": page1["next_before"]}).json()
    ids = [i["id"] for i in page1["items"] + page2["items"]]
    assert len(ids) == len(set(ids)) == 4


# ── the full loop, with a real worker ────────────────────────────

def test_triage_then_approve_resolves(live_client):
    a = alert()
    live_client.post("/api/alerts", json=a)
    body = wait_for_status(live_client, a["id"], {"awaiting_review"})
    assert body["awaiting_review"] is True
    assert body["triage"]["severity"] == "high"
    assert body["triage"]["ip_reputation"]          # direct mode gathered evidence
    assert [s["node"] for s in body["trace"]][-2:] == ["propose_action", "human_review"]
    assert body["trace"][-1]["waiting"] is True
    assert body["usage"]["llm_calls"] == 0          # fake LLM

    reviews = live_client.get("/api/reviews").json()["items"]
    assert [r["id"] for r in reviews] == [a["id"]]
    assert reviews[0]["proposed_action"]["action"] == "block_ip"

    r = live_client.post(f"/api/alerts/{a['id']}/review",
                         json={"decision": "approve", "note": "confirmed",
                               "reviewer": "dana"})
    assert r.status_code == 200
    assert r.json()["status"] == "resolved"
    assert r.json()["execution_result"].startswith("[SIMULATED] block_ip")

    after = live_client.get(f"/api/alerts/{a['id']}").json()
    assert after["queue"]["status"] == "resolved"
    assert "dana" in after["queue"]["outcome"]
    assert after["triage"]["reviewed_by"] == "dana"
    assert live_client.get("/api/reviews").json()["items"] == []

    [d] = live_client.get("/api/decisions").json()["items"]
    assert (d["alert_id"], d["decision"], d["reviewer"], d["note"]) == (a["id"], "approve", "dana", "confirmed")
    assert (d["event_type"], d["source_ip"]) == (a["event_type"], a["source_ip"])
    assert (d["action"], d["status"]) == ("block_ip", "resolved")
    assert d["execution_result"].startswith("[SIMULATED]")


def test_activity_is_saved_without_step_noise(live_client):
    a = alert()
    live_client.post("/api/alerts", json=a)
    wait_for_status(live_client, a["id"], {"awaiting_review"})
    live_client.post(f"/api/alerts/{a['id']}/review", json={"decision": "reject"})

    items = live_client.get("/api/activity").json()["items"]
    kinds = [i["type"] for i in reversed(items)]          # oldest first
    assert kinds == ["queued", "started", "finished", "reviewed"]
    assert [i["id"] for i in items] == sorted((i["id"] for i in items), reverse=True)
    assert items[0]["data"]["alert_id"] == a["id"]
    assert items[0]["data"]["proposed_action"]["action"] == "block_ip"


def test_activity_survives_a_restart(tmp_path, fake_llm):
    with TestClient(create_app(settings(tmp_path))) as c:
        c.post("/api/alerts", json=alert())
        [before] = c.get("/api/activity").json()["items"]
    with TestClient(create_app(settings(tmp_path))) as c:
        c.post("/api/alerts", json=alert())
        items = c.get("/api/activity").json()["items"]
    assert items[1] == before                        # still there after the restart
    assert items[0]["id"] > before["id"]             # new ids carry on, never reused


def test_reject_does_nothing(live_client):
    a = alert()
    live_client.post("/api/alerts", json=a)
    wait_for_status(live_client, a["id"], {"awaiting_review"})
    r = live_client.post(f"/api/alerts/{a['id']}/review", json={"decision": "reject"})
    assert r.json()["status"] == "rejected"
    assert r.json()["execution_result"] is None
    [d] = live_client.get("/api/decisions").json()["items"]
    assert (d["decision"], d["status"], d["execution_result"]) == ("reject", "rejected", None)


def test_second_review_conflicts(live_client):
    a = alert()
    live_client.post("/api/alerts", json=a)
    wait_for_status(live_client, a["id"], {"awaiting_review"})
    ok = live_client.post(f"/api/alerts/{a['id']}/review", json={"decision": "approve"})
    again = live_client.post(f"/api/alerts/{a['id']}/review", json={"decision": "approve"})
    assert ok.status_code == 200 and again.status_code == 409


def test_concurrent_approvals_execute_once(live_client, fake_llm):
    a = alert()
    live_client.post("/api/alerts", json=a)
    wait_for_status(live_client, a["id"], {"awaiting_review"})

    codes = []
    def approve():
        codes.append(live_client.post(f"/api/alerts/{a['id']}/review",
                                      json={"decision": "approve"}).status_code)
    threads = [threading.Thread(target=approve) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 409, 409, 409]
    assert len(live_client.get("/api/decisions").json()["items"]) == 1


def test_review_validation(client):
    assert client.post("/api/alerts/x/review",
                       json={"decision": "maybe"}).status_code == 422
    assert client.post("/api/alerts/x/review",
                       json={"decision": "approve"}).status_code == 404


def test_review_before_triage_is_conflict(client):
    a = alert()
    client.post("/api/alerts", json=a)      # queued, no worker running
    r = client.post(f"/api/alerts/{a['id']}/review", json={"decision": "approve"})
    assert r.status_code == 409


def test_low_confident_alert_auto_closes(live_client):
    a = {**NORMAL, "id": "n-2", "source_ip": "203.0.113.50"}   # external: not rule-closed
    assert live_client.post("/api/alerts", json=a).json()["result"] == "queued"
    body = wait_for_status(live_client, a["id"], {"auto_closed"})
    assert body["awaiting_review"] is False


# ── auth ─────────────────────────────────────────────────────────

def test_api_key_guards_writes_not_reads(tmp_path, fake_llm):
    with TestClient(create_app(settings(tmp_path, api_key="s3cret"))) as c:
        assert c.post("/api/alerts", json=alert()).status_code == 401
        assert c.post("/api/alerts", json=alert(),
                      headers={"X-API-Key": "wrong"}).status_code == 401
        assert c.post("/api/alerts", json=alert(),
                      headers={"X-API-Key": "s3cret"}).status_code == 202
        assert c.post("/api/alerts/x/review", json={"decision": "approve"}
                      ).status_code == 401
        assert c.get("/api/alerts").status_code == 200
        assert c.get("/api/health").json()["auth_required"] is True


# ── status ───────────────────────────────────────────────────────

def test_health_and_stats(live_client):
    health = live_client.get("/api/health").json()
    assert health["pipeline"]["running"] is True
    assert health["pipeline"]["workers_alive"] == 1
    stats = live_client.get("/api/stats").json()
    assert {"counts", "oldest_waiting_s", "p50_latency_s", "pipeline"} <= stats.keys()


# ── event bus / SSE ──────────────────────────────────────────────

def test_events_from_threads_reach_async_subscribers():
    bus = EventBus()

    async def main():
        queue, backlog, cursor = bus.subscribe()
        assert backlog == [] and cursor == 0
        threading.Thread(target=bus.publish, args=("queued",),
                         kwargs={"alert": {"id": "a"}}).start()
        return await asyncio.wait_for(queue.get(), 2)

    event = asyncio.run(main())
    assert event["type"] == "queued" and event["data"]["alert"]["id"] == "a"


def test_reconnect_replays_missed_events():
    bus = EventBus()
    for i in range(5):
        bus.publish("started", alert_id=str(i))

    async def main():
        return bus.subscribe(last_id=3)

    _, backlog, cursor = asyncio.run(main())
    assert [e["id"] for e in backlog] == [4, 5] and cursor == 5


def test_sse_wire_format():
    bus = EventBus()
    event = bus.publish("finished", alert_id="a", outcome="ok")
    text = format_sse(event)
    assert text.startswith("id: 1\nevent: finished\ndata: ")
    assert text.endswith("\n\n")
    assert json.loads(text.split("data: ", 1)[1])["outcome"] == "ok"


def test_slow_client_is_cut_off_not_buffered_forever(monkeypatch):
    import triagegraph.api.events as events
    monkeypatch.setattr(events, "CLIENT_BUFFER", 3)
    bus = EventBus()

    async def main():
        queue, _, _ = bus.subscribe()
        for i in range(10):
            bus.publish("started", alert_id=str(i))
        await asyncio.sleep(0.05)            # let call_soon_threadsafe callbacks run
        return [queue.get_nowait() for _ in range(queue.qsize())]

    got = asyncio.run(main())
    assert len(got) == 3 and got[-1] is events.OVERFLOW


def test_pipeline_events_published(live_client):
    bus = live_client.app.state.bus
    a = alert()
    live_client.post("/api/alerts", json=a)
    wait_for_status(live_client, a["id"], {"awaiting_review"})
    live_client.post(f"/api/alerts/{a['id']}/review", json={"decision": "approve"})
    mine = [e for e in bus._history
            if e["data"].get("alert_id") == a["id"]
            or e["data"].get("alert", {}).get("id") == a["id"]]
    assert [e["type"] for e in mine if e["type"] != "node"] == [
        "queued", "started", "finished", "reviewed"]
    assert [e["data"]["node"] for e in mine if e["type"] == "node"] == [
        "normalize", "retrieve", "evidence", "classify", "router",
        "propose_action", "human_review"]
    finished = next(e for e in mine if e["type"] == "finished")
    assert finished["data"]["usage"]["llm_calls"] == 0     # fake LLM: no real calls


def test_close_ends_every_stream_even_a_full_one(monkeypatch):
    import triagegraph.api.events as events
    monkeypatch.setattr(events, "CLIENT_BUFFER", 2)
    bus = EventBus()

    async def main():
        idle, _, _ = bus.subscribe()
        full, _, _ = bus.subscribe()
        for i in range(5):
            bus.publish("started", alert_id=str(i))
        await asyncio.sleep(0.05)
        idle.get_nowait(), idle.get_nowait()          # drain one client
        bus.close()
        await asyncio.sleep(0.05)
        return [q.get_nowait() for q in (idle, full)
                for _ in range(q.qsize())]

    got = asyncio.run(main())
    assert got.count(events.CLOSED) == 2
