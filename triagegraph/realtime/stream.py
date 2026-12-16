"""
Produce a live stream of alerts into a log file, like a sensor would.

    python -m triagegraph.realtime.stream                 # ~1 alert every 6s, forever
    python -m triagegraph.realtime.stream --mean-gap 2 --count 50
    python -m triagegraph.realtime.stream --seed 7        # reproducible run

Real traffic is not evenly spaced, so:
  - background alerts arrive as a Poisson process (random gaps, average
    --mean-gap seconds), drawn from the same weighted templates as
    generate_alerts.py, so most of it is noise
  - now and then an attack scenario plays out over the next minute:
      brute_force_burst : one IP hammers one account, many alerts in a row
      recon_then_attack : a port scan, then a brute force from the SAME IP
"""
import argparse
import heapq
import itertools
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from triagegraph.generate_alerts import (
    TEMPLATES, MALICIOUS_IPS, USERNAMES, _brute_force, _port_scan,
)
from triagegraph.models import Alert
from triagegraph.realtime.ingest import DEFAULT_LOG_PATH

SCENARIO_CHANCE = 0.08      # per background alert, chance an attack starts


# ── attack scenarios: each returns [(delay_seconds, alert_builder), ...] ──

def _pinned(builder: Callable, **fields) -> Callable:
    """Wrap a template so the alert keeps the given ip/username."""
    def build(ts: datetime) -> dict:
        return {**builder(ts), **fields}
    return build


def brute_force_burst(rng: random.Random) -> list[tuple[float, Callable]]:
    ip, user = rng.choice(MALICIOUS_IPS), rng.choice(USERNAMES)
    t, steps = 0.0, []
    for _ in range(rng.randint(4, 10)):
        steps.append((t, _pinned(_brute_force, source_ip=ip, username=user)))
        t += rng.uniform(1, 5)
    return steps


def recon_then_attack(rng: random.Random) -> list[tuple[float, Callable]]:
    ip, user = rng.choice(MALICIOUS_IPS), rng.choice(USERNAMES)
    steps = [(0.0, _pinned(_port_scan, source_ip=ip))]
    t = rng.uniform(15, 45)                  # attacker reads the scan results
    for _ in range(rng.randint(2, 5)):
        steps.append((t, _pinned(_brute_force, source_ip=ip, username=user)))
        t += rng.uniform(2, 6)
    return steps


SCENARIOS = [brute_force_burst, recon_then_attack]


# ── the stream ───────────────────────────────────────────────────

class AlertStream:
    """
    Yields (delay_seconds, alert_dict) forever. Keeps a schedule (a heap)
    of future alerts so attack scenarios can interleave with background
    noise, as they would in real life.
    """

    def __init__(self, mean_gap: float = 6.0, seed: int | None = None):
        self.rng = random.Random(seed)
        self.mean_gap = mean_gap
        self._schedule: list = []
        self._order = itertools.count()      # tie-breaker for the heap
        self._clock = 0.0                    # stream-relative seconds
        self._weights = [w for w, _ in TEMPLATES]
        self._templates = [f for _, f in TEMPLATES]
        self._schedule_background()

    def _push(self, at: float, builder: Callable, label: str) -> None:
        heapq.heappush(self._schedule, (at, next(self._order), builder, label))

    def _schedule_background(self) -> None:
        gap = self.rng.expovariate(1 / self.mean_gap)
        builder = self.rng.choices(self._templates, weights=self._weights)[0]
        self._push(self._clock + gap, builder, "background")

    def __iter__(self):
        return self

    def __next__(self) -> tuple[float, dict, str]:
        at, _, builder, label = heapq.heappop(self._schedule)
        delay, self._clock = at - self._clock, at

        if label == "background":
            self._schedule_background()                 # keep noise flowing
            if self.rng.random() < SCENARIO_CHANCE:
                scenario = self.rng.choice(SCENARIOS)
                for offset, b in scenario(self.rng):
                    self._push(self._clock + offset, b, scenario.__name__)

        alert = builder(datetime.now(timezone.utc))
        Alert.model_validate(alert)          # a template bug fails loudly here
        return delay, alert, label


def write_alert(path: Path, alert: dict) -> None:
    """Append one line and flush, so a tailing reader sees it right away."""
    with path.open("a") as f:
        f.write(json.dumps(alert) + "\n")
        f.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="stream live alerts to a log file")
    parser.add_argument("--mean-gap", type=float, default=6.0,
                        help="average seconds between background alerts")
    parser.add_argument("--count", type=int, default=0, help="stop after N (0 = forever)")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--out", type=Path, default=DEFAULT_LOG_PATH)
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)               # templates use the module-level rng
    args.out.parent.mkdir(parents=True, exist_ok=True)
    print(f"Streaming alerts to {args.out} (Ctrl+C to stop)")

    try:
        for n, (delay, alert, label) in enumerate(
                AlertStream(args.mean_gap, args.seed), start=1):
            time.sleep(delay)
            # stamp the real time it was emitted, not when it was planned
            alert["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            write_alert(args.out, alert)
            tag = "" if label == "background" else f"  [{label}]"
            print(f"{alert['timestamp'][11:19]}  {alert['event_type']:<18} "
                  f"{alert['source_ip']:<16} {alert.get('username') or '':<8}{tag}")
            if args.count and n >= args.count:
                break
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
