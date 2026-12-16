from triagegraph.graph_nodes import (
    AUTO_CLOSE_MIN_CONFIDENCE,
    route_by_severity,
    route_after_review,
)


# ── route_by_severity: when is it safe to close without a human? ──

def test_low_and_confident_auto_closes():
    assert route_by_severity({"severity": "low", "confidence": 0.95}) == "auto_close"


def test_threshold_is_inclusive():
    state = {"severity": "low", "confidence": AUTO_CLOSE_MIN_CONFIDENCE}
    assert route_by_severity(state) == "auto_close"


def test_low_but_unsure_goes_to_human():
    assert route_by_severity({"severity": "low", "confidence": 0.5}) == "propose_action"


def test_high_severity_goes_to_human_even_when_confident():
    for severity in ["medium", "high", "critical"]:
        state = {"severity": severity, "confidence": 0.99}
        assert route_by_severity(state) == "propose_action"


def test_missing_fields_fail_toward_review():
    assert route_by_severity({}) == "propose_action"
    assert route_by_severity({"severity": "low"}) == "propose_action"


# ── route_after_review: only an explicit approval executes ───────

def test_approved_executes():
    assert route_after_review({"approved": True}) == "execute_action"


def test_rejected_or_missing_does_not_execute():
    assert route_after_review({"approved": False}) == "end"
    assert route_after_review({}) == "end"
    assert route_after_review({"approved": "yes"}) == "end"   # truthy is not enough
