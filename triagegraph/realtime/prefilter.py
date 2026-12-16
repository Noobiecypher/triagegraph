"""
Cheap, deterministic rules that run on every alert BEFORE the LLM.

Real SOCs see thousands of alerts a day and cannot afford an LLM call on
each one. Most are noise, so:
  1. obvious noise is closed by a rule (and labelled as such, so evals
     can check the rule never closes something it shouldn't),
  2. repeats of an alert that is already being handled are folded into it,
  3. everything else is queued with a priority, most dangerous first.

Every rule here is deliberately conservative: when unsure, queue it.
"""
import ipaddress
from dataclasses import dataclass

# lower number = triaged sooner
PRIORITY = {
    "malware_beacon":    0,   # possible active compromise
    "brute_force":       0,
    "impossible_travel": 1,
    "port_scan":         1,
    "failed_login":      2,
}
DEFAULT_PRIORITY = 1          # unknown event types are taken seriously

PRIVILEGED_USERS = {"admin", "root", "administrator", "deploy"}

# repeats of the same (event, ip, user) within this window are one incident
DEDUP_WINDOW_SECONDS = 10 * 60


@dataclass
class Decision:
    status: str                  # "queued" | "rule_closed"
    priority: int
    reason: str | None = None


def dedup_key(alert: dict) -> str:
    return f"{alert['event_type']}|{alert['source_ip']}|{alert.get('username') or '-'}"


def _is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def decide(alert: dict) -> Decision:
    """Close by rule, or queue with a priority."""
    event = alert["event_type"]
    internal = _is_internal(alert["source_ip"])
    user = (alert.get("username") or "").lower()

    if event == "normal_activity" and internal:
        return Decision("rule_closed", 3, "rule: routine activity from an internal host")

    if (event == "failed_login" and internal and user not in PRIVILEGED_USERS
            and int((alert.get("details") or {}).get("failed_attempts", 99)) <= 1):
        return Decision("rule_closed", 3,
                        "rule: single failed login, internal host, non-privileged user")

    return Decision("queued", PRIORITY.get(event, DEFAULT_PRIORITY))
