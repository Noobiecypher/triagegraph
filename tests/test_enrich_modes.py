"""Direct mode (tools in code, one LLM verdict) vs agent mode (LLM picks tools)."""
import pytest
from langgraph.checkpoint.memory import InMemorySaver

import triagegraph.enricher as enricher
from triagegraph.classifier import format_evidence
from triagegraph.enricher import gather_evidence
from triagegraph.graph import build_graph, thread_config
from triagegraph.models import Alert
from tests.fakes import BRUTE_FORCE


def run(mode, fake_llm):
    graph = build_graph(InMemorySaver(), mode=mode)
    config = thread_config("bf-1")
    graph.invoke({"alert_raw": BRUTE_FORCE}, config)
    return graph.get_state(config).values


def test_direct_mode_classifies_once_with_evidence(fake_llm):
    values = run("direct", fake_llm)
    assert fake_llm["classify"] == 1
    assert fake_llm["enrich"] == 0                       # no agent loop
    seen = fake_llm["evidence_seen"][0]
    assert seen["ip_reputation"]["reputation"] == "malicious"
    assert seen["mitre"]["technique_id"] == "T1110"
    assert [c["tool"] for c in values["tool_call_log"]] == [
        "lookup_ip_reputation", "search_past_incidents", "map_to_mitre"]


def test_agent_mode_keeps_the_old_path(fake_llm):
    run("agent", fake_llm)
    assert fake_llm["evidence_seen"] == [None]           # first pass is blind
    assert fake_llm["enrich"] == 1


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        build_graph(mode="vibes")


def test_gather_evidence_uses_trusted_arguments():
    alert = Alert.model_validate(BRUTE_FORCE)
    _, log = gather_evidence(alert)
    args = log[1]["args"]
    assert args["exclude_alert_id"] == "bf-1"
    assert args["before"] == alert.timestamp.isoformat()


def test_a_broken_tool_does_not_stop_evidence(monkeypatch):
    class Broken:
        def invoke(self, args):
            raise RuntimeError("feed offline")
    monkeypatch.setitem(enricher.TOOL_REGISTRY, "lookup_ip_reputation", Broken())

    evidence, log = gather_evidence(Alert.model_validate(BRUTE_FORCE))
    assert "ip_reputation" not in evidence
    assert "feed offline" in log[0]["result"]
    assert "mitre" in evidence                           # the others still ran


def test_format_evidence_without_evidence_says_so():
    assert "without tool evidence" in format_evidence(None)


def test_format_evidence_is_compact():
    text = format_evidence({
        "ip_reputation": {"reputation": "malicious", "risk_score": 9,
                          "tags": ["C2"], "country": "DE"},
        "past_incidents": [],
        "mitre": {"technique_id": "T1110", "technique_name": "Brute Force",
                  "tactic": "Credential Access"},
    })
    assert "malicious (risk 9/10, tags: C2" in text
    assert "Similar past incidents: 0" in text
    assert "T1110 Brute Force" in text
