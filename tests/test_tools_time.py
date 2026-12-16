from datetime import datetime
from triagegraph.tools import search_past_incidents


def test_before_cutoff_excludes_that_alert_and_later_ones():
    everything = search_past_incidents.invoke({"event_type": "brute_force"})
    assert everything, "expected at least one brute_force alert in the data"

    newest = everything[0]            # results are sorted newest first
    cutoff = newest["timestamp"]

    earlier = search_past_incidents.invoke(
        {"event_type": "brute_force", "before": cutoff}
    )

    assert newest["id"] not in [r["id"] for r in earlier]
    cutoff_dt = datetime.fromisoformat(cutoff)
    assert all(datetime.fromisoformat(r["timestamp"]) < cutoff_dt for r in earlier)


def test_cutoff_before_all_data_returns_nothing():
    results = search_past_incidents.invoke(
        {"event_type": "brute_force", "before": "2000-01-01T00:00:00+00:00"}
    )
    assert results == []