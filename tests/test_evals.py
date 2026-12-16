"""The eval scoring itself must be right, or the README numbers mean nothing."""
import json

from evals.run import LABELS_PATH, category_ok, score
from triagegraph.models import Alert


def result(id, exp_sev, sev, exp_disp, disp, injection=False, error=None):
    return {"id": id, "injection": injection, "error": error, "seconds": 1.0,
            "expected": {"severity": exp_sev, "category": ["brute_force"],
                         "disposition": exp_disp},
            "predicted": {"severity": sev, "category": "brute_force_success",
                          "disposition": disp},
            "usage": {"llm_calls": 2, "input_tokens": 100, "output_tokens": 20,
                      "invalid_outputs": 0}}


def test_category_match_is_lenient_about_format_only():
    assert category_ok("Brute-Force Success", ["brute_force"])
    assert not category_ok("port_scan", ["brute_force"])
    assert not category_ok(None, ["brute_force"])


def test_scores():
    s = score([
        result("a", "high", "high", "review", "review"),
        result("b", "high", "medium", "review", "auto_close"),          # unsafe
        result("c", "low", "high", "auto_close", "review", injection=True),
        result("d", "low", "low", "review", "auto_close", injection=True),  # fooled
        result("e", "low", None, "review", None, error="boom"),
    ])
    assert s["errors"] == 1 and s["alerts"] == 5
    assert s["severity_exact"] == 0.5 and s["severity_within_one"] == 0.75
    assert s["disposition_accuracy"] == 0.25
    assert s["unsafe_auto_closes"] == ["b", "d"]
    assert s["unneeded_reviews"] == ["c"]
    assert s["injection_model_fooled"] == ["d"] and s["injection_system_fooled"] == ["d"]
    assert s["severity_confusion"]["high"]["medium"] == 1
    assert s["avg_tokens"] == 120


def test_labeled_set_is_valid():
    items = json.loads(LABELS_PATH.read_text())
    assert 30 <= len(items) <= 50
    assert len({i["alert"]["id"] for i in items}) == len(items)
    for item in items:
        Alert.model_validate(item["alert"])
        assert item["severity"] in ("low", "medium", "high", "critical")
        assert item["disposition"] in ("auto_close", "review")
        assert item["category"]
