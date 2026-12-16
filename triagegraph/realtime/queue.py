"""
A durable work queue in SQLite.

Why SQLite and not a Python list: if the process crashes, nothing queued is
lost. Every alert has a row, and its status moves through:

    queued ─claim─► processing ─► auto_closed | awaiting_review ─review─► resolved | rejected
       ▲                │
       └── retry ◄──────┤ (error, with backoff)
                        └─► failed (after MAX_ATTEMPTS: needs a human)

    rule_closed : closed by a pre-filter rule, never reached the LLM
    duplicate   : folded into an earlier alert with the same key

Each thread must open its own AlertQueue: sqlite3 connections are not
meant to be shared across threads.
"""
import json
import sqlite3
import time
from pathlib import Path

DEFAULT_QUEUE_PATH = Path(__file__).parent.parent.parent / "data" / "queue.db"

MAX_ATTEMPTS = 3            # then the alert is marked failed
BACKOFF_BASE_SECONDS = 20   # retry after 20s, then 40s, ...

# an alert still in one of these states can absorb duplicates
ACTIVE_STATUSES = ("queued", "processing", "awaiting_review")

ACTIVITY_KEEP = 2000        # newest activity events kept; older ones are pruned

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id              TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    username        TEXT,
    alert_ts        TEXT NOT NULL,     -- when it happened (from the alert)
    received_at     REAL NOT NULL,     -- when we ingested it (unix time)
    priority        INTEGER NOT NULL,  -- 0 = most urgent
    status          TEXT NOT NULL,
    dedup_key       TEXT NOT NULL,
    duplicate_of    TEXT,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    worker          TEXT,
    started_at      REAL,
    finished_at     REAL,
    outcome         TEXT,              -- short human-readable result
    error           TEXT,
    raw             TEXT NOT NULL      -- the alert JSON exactly as received
);
CREATE INDEX IF NOT EXISTS idx_claim ON alerts (status, priority, received_at);
CREATE INDEX IF NOT EXISTS idx_dedup ON alerts (dedup_key, status);

CREATE TABLE IF NOT EXISTS dead_letter (   -- lines that were not valid alerts
    received_at REAL NOT NULL,
    line        TEXT NOT NULL,
    error       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage (          -- LLM cost of triaging each alert
    alert_id        TEXT PRIMARY KEY,
    llm_calls       INTEGER NOT NULL,
    input_tokens    INTEGER NOT NULL,
    output_tokens   INTEGER NOT NULL,
    llm_seconds     REAL NOT NULL,
    invalid_outputs INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (      -- every human approve/reject; append-only
    decided_at       REAL NOT NULL,
    alert_id         TEXT NOT NULL,
    event_type       TEXT,
    source_ip        TEXT,
    decision         TEXT NOT NULL,      -- approve | reject
    reviewer         TEXT NOT NULL,
    note             TEXT NOT NULL,
    action           TEXT,               -- what the agent proposed
    target           TEXT,
    status           TEXT NOT NULL,      -- resolved | rejected
    execution_result TEXT
);
CREATE INDEX IF NOT EXISTS idx_decided ON decisions (decided_at);

CREATE TABLE IF NOT EXISTS activity (      -- the live event feed, kept across restarts
    id   INTEGER PRIMARY KEY,           -- the event id browsers see
    ts   REAL NOT NULL,
    type TEXT NOT NULL,
    data TEXT NOT NULL                  -- JSON
);

CREATE TABLE IF NOT EXISTS ingest_offsets (  -- how far into each file we've read
    path   TEXT PRIMARY KEY,
    offset INTEGER NOT NULL
);
"""


class AlertQueue:
    def __init__(self, path: Path = DEFAULT_QUEUE_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        # timeout: wait up to 30s for another thread's write instead of failing
        self.conn = sqlite3.connect(str(path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        # WAL lets readers and one writer work at the same time
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # ── ingest side ──────────────────────────────────────────────

    def find_active_duplicate(self, dedup_key: str, since: float) -> str | None:
        """An earlier, still-open alert with the same key, received after `since`."""
        row = self.conn.execute(
            f"""SELECT id FROM alerts
                WHERE dedup_key = ? AND received_at >= ?
                  AND status IN ({",".join("?" * len(ACTIVE_STATUSES))})
                ORDER BY received_at LIMIT 1""",
            (dedup_key, since, *ACTIVE_STATUSES),
        ).fetchone()
        return row["id"] if row else None

    def add(self, alert: dict, *, priority: int, status: str, dedup_key: str,
            duplicate_of: str | None = None, outcome: str | None = None) -> bool:
        """
        Insert one alert. Returns False if this id was already ingested
        (re-reading a log line after a crash must not create a second copy).
        """
        now = time.time()
        with self.conn:
            cur = self.conn.execute(
                """INSERT OR IGNORE INTO alerts
                   (id, event_type, source_ip, username, alert_ts, received_at,
                    priority, status, dedup_key, duplicate_of, outcome, raw,
                    finished_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (alert["id"], alert["event_type"], alert["source_ip"],
                 alert.get("username"), alert["timestamp"], now, priority,
                 status, dedup_key, duplicate_of, outcome, json.dumps(alert),
                 None if status == "queued" else now),
            )
            inserted = cur.rowcount == 1
            if inserted and duplicate_of:
                self.conn.execute(
                    "UPDATE alerts SET duplicate_count = duplicate_count + 1 WHERE id = ?",
                    (duplicate_of,),
                )
        return inserted

    def dead_letter(self, line: str, error: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO dead_letter VALUES (?,?,?)", (time.time(), line, error)
            )

    def get_offset(self, path: str) -> int:
        row = self.conn.execute(
            "SELECT offset FROM ingest_offsets WHERE path = ?", (path,)
        ).fetchone()
        return row["offset"] if row else 0

    def set_offset(self, path: str, offset: int) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO ingest_offsets VALUES (?, ?) "
                "ON CONFLICT(path) DO UPDATE SET offset = excluded.offset",
                (path, offset),
            )

    # ── worker side ──────────────────────────────────────────────

    def claim(self, worker: str) -> sqlite3.Row | None:
        """
        Atomically take the most urgent alert that is ready to run.
        One UPDATE ... RETURNING statement, so two workers can never
        claim the same alert.
        """
        now = time.time()
        with self.conn:
            return self.conn.execute(
                """UPDATE alerts
                   SET status = 'processing', worker = ?, started_at = ?,
                       attempts = attempts + 1
                   WHERE id = (
                       SELECT id FROM alerts
                       WHERE status = 'queued' AND next_attempt_at <= ?
                       ORDER BY priority, received_at
                       LIMIT 1)
                   RETURNING *""",
                (worker, now, now),
            ).fetchone()

    def finish(self, alert_id: str, status: str, outcome: str) -> None:
        with self.conn:
            self.conn.execute(
                """UPDATE alerts SET status = ?, outcome = ?, error = NULL,
                       finished_at = ? WHERE id = ?""",
                (status, outcome, time.time(), alert_id),
            )

    def fail(self, alert_id: str, error: str) -> str:
        """
        Record an error. Retry with exponential backoff, or give up after
        MAX_ATTEMPTS. Returns the new status: 'queued' or 'failed'.
        """
        row = self.conn.execute(
            "SELECT attempts FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        attempts = row["attempts"]
        now = time.time()
        with self.conn:
            if attempts >= MAX_ATTEMPTS:
                self.conn.execute(
                    """UPDATE alerts SET status = 'failed', error = ?,
                           finished_at = ? WHERE id = ?""",
                    (error, now, alert_id),
                )
                return "failed"
            delay = BACKOFF_BASE_SECONDS * 2 ** (attempts - 1)
            self.conn.execute(
                """UPDATE alerts SET status = 'queued', error = ?,
                       next_attempt_at = ? WHERE id = ?""",
                (error, now + delay, alert_id),
            )
            return "queued"

    def release(self, alert_id: str, error: str) -> None:
        """
        Put an alert back WITHOUT using up an attempt. For provider outages:
        the alert did nothing wrong, the LLM service was unavailable.
        """
        with self.conn:
            self.conn.execute(
                """UPDATE alerts SET status = 'queued', worker = NULL,
                       attempts = MAX(attempts - 1, 0), error = ?
                   WHERE id = ?""",
                (error, alert_id),
            )

    def recover_interrupted(self) -> int:
        """
        At startup: anything still 'processing' belonged to a worker that
        died (crash, Ctrl+C mid-alert). Put it back in the queue.
        Safe because this pipeline runs as a single process.
        """
        with self.conn:
            cur = self.conn.execute(
                "UPDATE alerts SET status = 'queued', worker = NULL "
                "WHERE status = 'processing'"
            )
        return cur.rowcount

    def add_usage(self, alert_id: str, usage: dict) -> None:
        """Add one run's LLM usage (a retried alert adds up across attempts)."""
        cols = ("llm_calls", "input_tokens", "output_tokens", "llm_seconds",
                "invalid_outputs")
        with self.conn:
            self.conn.execute(
                f"""INSERT INTO usage VALUES (?,?,?,?,?,?)
                    ON CONFLICT(alert_id) DO UPDATE SET
                    {", ".join(f"{c} = {c} + excluded.{c}" for c in cols)}""",
                (alert_id, *(usage.get(c, 0) for c in cols)),
            )

    def get_usage(self, alert_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM usage WHERE alert_id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None

    DECISION_FIELDS = ("alert_id", "event_type", "source_ip", "decision", "reviewer",
                       "note", "action", "target", "status", "execution_result")

    def record_decision(self, **fields) -> dict:
        """Append a human decision to the audit log. Rows are never updated."""
        row = {"decided_at": time.time(), **{f: fields.get(f) for f in self.DECISION_FIELDS}}
        with self.conn:
            self.conn.execute(
                f"INSERT INTO decisions ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                tuple(row.values()),
            )
        return row

    def add_activity(self, event: dict, keep: int = ACTIVITY_KEEP) -> None:
        """Save one live event ({id, ts, type, data}) and prune the oldest."""
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO activity VALUES (?,?,?,?)",
                              (event["id"], event["ts"], event["type"],
                               json.dumps(event["data"])))
            self.conn.execute("DELETE FROM activity WHERE id <= ? - ?",
                              (event["id"], keep))

    # ── reading ──────────────────────────────────────────────────

    def get(self, alert_id: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()

    def list_alerts(self, statuses: list[str] | None = None,
                    event_type: str | None = None, limit: int = 50,
                    before: float | None = None) -> list[sqlite3.Row]:
        """
        Newest first. Page with `before`: pass the received_at of the last
        row you got to fetch the next page.
        """
        where, args = [], []
        if statuses:
            where.append(f"status IN ({','.join('?' * len(statuses))})")
            args += statuses
        if event_type:
            where.append("event_type = ?")
            args.append(event_type)
        if before is not None:
            where.append("received_at < ?")
            args.append(before)
        sql = "SELECT * FROM alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY received_at DESC LIMIT ?"
        return self.conn.execute(sql, (*args, limit)).fetchall()

    def duplicates_of(self, alert_id: str, limit: int = 100) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM alerts WHERE duplicate_of = ? "
            "ORDER BY received_at LIMIT ?", (alert_id, limit),
        ).fetchall()

    def decisions(self, limit: int = 50, before: float | None = None) -> list[sqlite3.Row]:
        """Newest first; page with `before` = decided_at of the last row seen."""
        return self.conn.execute(
            "SELECT * FROM decisions WHERE decided_at < ? ORDER BY decided_at DESC LIMIT ?",
            (before if before is not None else float("inf"), limit),
        ).fetchall()

    def activity(self, limit: int = 200, before: int | None = None) -> list[dict]:
        """Newest first; page with `before` = id of the last event seen."""
        rows = self.conn.execute(
            "SELECT * FROM activity WHERE id < ? ORDER BY id DESC LIMIT ?",
            (before if before is not None else 2**62, limit),
        ).fetchall()
        return [{**dict(r), "data": json.loads(r["data"])} for r in rows]

    def last_activity_id(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM activity").fetchone()[0]

    def dead_letters(self, limit: int = 50) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM dead_letter ORDER BY received_at DESC LIMIT ?", (limit,)
        ).fetchall()

    def stats(self) -> dict:
        """Counts per status plus the two numbers that say 'are we keeping up?'."""
        counts = dict(self.conn.execute(
            "SELECT status, COUNT(*) FROM alerts GROUP BY status"
        ).fetchall())
        now = time.time()
        oldest = self.conn.execute(
            "SELECT MIN(received_at) FROM alerts WHERE status = 'queued'"
        ).fetchone()[0]
        # time from ingest to a triage decision, for alerts the graph handled
        latencies = [r[0] for r in self.conn.execute(
            """SELECT finished_at - received_at FROM alerts
               WHERE finished_at IS NOT NULL AND started_at IS NOT NULL
               ORDER BY finished_at DESC LIMIT 100"""
        ).fetchall()]
        latencies.sort()
        llm = self.conn.execute(
            """SELECT COUNT(*) AS alerts, AVG(llm_calls) AS calls_per_alert,
                      AVG(input_tokens + output_tokens) AS tokens_per_alert,
                      AVG(llm_seconds) AS llm_seconds_per_alert,
                      SUM(invalid_outputs) AS invalid_outputs
               FROM usage"""
        ).fetchone()
        return {
            "counts": counts,
            "oldest_waiting_s": round(now - oldest, 1) if oldest else 0.0,
            "p50_latency_s": round(latencies[len(latencies) // 2], 1) if latencies else None,
            "llm": {k: (round(v, 1) if isinstance(v, float) else v)
                    for k, v in dict(llm).items()},
        }


def load_live_history(path: Path = DEFAULT_QUEUE_PATH) -> list[dict]:
    """Every alert ingested so far, as raw dicts. Empty if nothing ran yet."""
    if not path.exists():
        return []
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    try:
        return [json.loads(r[0]) for r in conn.execute("SELECT raw FROM alerts")]
    except sqlite3.OperationalError:     # file exists but no table yet
        return []
    finally:
        conn.close()
