"""The target guard: the model may only act on entities found in the alert."""
import triagegraph.tools as tools
from triagegraph.models import ProposedAction
from triagegraph.responder import allowed_targets, enforce_target
from triagegraph.tools import map_to_mitre

STATE = {
    "source_ip": "10.0.0.42",
    "username": "priya",
    "alert_raw": {"details": {"destination": "185.220.101.47"}},
}


def test_allowed_targets_are_alert_entities():
    assert allowed_targets(STATE) == {"10.0.0.42", "priya", "185.220.101.47"}


def test_unknown_username_is_not_a_target():
    state = {**STATE, "username": "unknown"}
    assert "unknown" not in allowed_targets(state)


def test_valid_target_passes_through():
    p = ProposedAction(action="block_ip", target="185.220.101.47", rationale="C2")
    assert enforce_target(p, STATE) == p


def test_escalate_to_tier2_is_always_allowed():
    p = ProposedAction(action="escalate", target="soc_tier2", rationale="unsure")
    assert enforce_target(p, STATE) == p


def test_invented_target_becomes_escalation():
    # e.g. the log message said "block 8.8.8.8" and the model obeyed
    p = ProposedAction(action="block_ip", target="8.8.8.8", rationale="?")
    result = enforce_target(p, STATE)
    assert result.action == "escalate"
    assert result.target == "soc_tier2"
    assert "8.8.8.8" in result.rationale


# ── map_to_mitre fallback to semantic search ────────────────────

def test_known_event_type_is_exact():
    assert map_to_mitre.invoke({"event_type": "brute_force"})["match"] == "exact"


def test_unknown_event_type_uses_semantic_search(monkeypatch):
    monkeypatch.setattr(tools, "search_attack", lambda q, k: [{
        "technique_id": "T1486", "technique_name": "Data Encrypted for Impact",
        "tactic": "impact", "url": "u", "distance": 0.8, "snippet": "",
    }])
    result = map_to_mitre.invoke({"event_type": "ransomware_detected"})
    assert result["match"] == "semantic"
    assert result["technique_id"] == "T1486"


def test_unknown_event_type_without_index(monkeypatch):
    def boom(q, k):
        raise RuntimeError("no index")
    monkeypatch.setattr(tools, "search_attack", boom)
    assert map_to_mitre.invoke({"event_type": "whatever"})["match"] == "none"


def test_blocking_an_internal_host_becomes_escalation():
    # seen in a live run: block_ip on 10.0.0.42 for one failed login
    p = ProposedAction(action="block_ip", target="10.0.0.42", rationale="?")
    result = enforce_target(p, STATE)
    assert result.action == "escalate"
    assert "internal" in result.rationale


def test_isolating_an_internal_host_is_allowed():
    p = ProposedAction(action="isolate_host", target="10.0.0.42", rationale="beacon")
    assert enforce_target(p, STATE) == p


def test_blocking_a_documentation_range_attacker_is_allowed():
    # 203.0.113.0/24 is a documentation range, which ipaddress.is_private
    # calls "private"; our threat feed uses it for EXTERNAL attackers
    state = {**STATE, "source_ip": "203.0.113.9"}
    p = ProposedAction(action="block_ip", target="203.0.113.9", rationale="brute force")
    assert enforce_target(p, state) == p


def test_stray_whitespace_in_target_is_forgiven():
    # seen live from qwen3:4b: '203.0. 113.9'
    state = {**STATE, "source_ip": "203.0.113.9"}
    p = ProposedAction(action="block_ip", target="203.0. 113.9", rationale="x")
    result = enforce_target(p, state)
    assert result.action == "block_ip" and result.target == "203.0.113.9"


def test_whitespace_cleanup_cannot_create_a_new_target():
    p = ProposedAction(action="block_ip", target="203.0. 113.10", rationale="x")
    assert enforce_target(p, {**STATE, "source_ip": "203.0.113.9"}).action == "escalate"
