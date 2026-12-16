import json
from pathlib import Path

import pytest

from triagegraph.netutil import is_internal_ip
from triagegraph.realtime import prefilter


@pytest.mark.parametrize("ip", ["10.0.0.42", "172.16.5.1", "172.31.255.255",
                                "192.168.1.10", "127.0.0.1", "fd00::1", "::1"])
def test_internal(ip):
    assert is_internal_ip(ip)


@pytest.mark.parametrize("ip", ["203.0.113.9", "198.51.100.23", "192.0.2.1",
                                "185.220.101.47", "8.8.8.8", "172.32.0.1",
                                "2001:db8::1", "not-an-ip", "", "soc_tier2"])
def test_external_or_not_an_ip(ip):
    assert not is_internal_ip(ip)


def test_no_threat_feed_ip_counts_as_internal():
    feed = json.loads((Path(__file__).parent.parent / "data" / "threat_feed.json").read_text())
    ips = list(feed) if isinstance(feed, dict) else [e["ip"] for e in feed]
    assert ips and not any(is_internal_ip(ip) for ip in ips)


def test_attacker_routine_activity_is_not_rule_closed():
    a = {"event_type": "normal_activity", "source_ip": "203.0.113.9",
         "username": "priya", "details": {}}
    assert prefilter.decide(a).status == "queued"
