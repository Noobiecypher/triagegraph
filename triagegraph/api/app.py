"""
HTTP API for the triage pipeline: what the dashboard (Day 9) talks to.

    python -m triagegraph.api                 # http://127.0.0.1:8000/docs

One process runs everything: the FastAPI server AND the real-time pipeline
(ingester + workers, optionally the simulated stream). Every pipeline event
is pushed to connected browsers over Server-Sent Events.

    GET  /api/health                 LLM, mode, pipeline threads, is the model up
    GET  /api/stats                  queue counts, latency, backlog age
    GET  /api/events                 SSE stream of live events
    GET  /api/alerts                 list, newest first (?status=&event_type=&before=)
    POST /api/alerts                 submit one alert (a SIEM webhook)
    GET  /api/alerts/{id}            queue record, triage state, node trace, LLM usage
    GET  /api/reviews                alerts paused for a human, most severe first
    POST /api/alerts/{id}/review     approve or reject
    GET  /api/activity               past live events, newest first (survives restarts)
    GET  /api/decisions              audit log of human decisions
    GET  /api/dead-letter            lines that were not valid alerts

The built dashboard is served at / when dashboard/dist exists.
Settings come from the environment (see .env.example, TRIAGE_*).
Write endpoints need the X-API-Key header when TRIAGE_API_KEY is set.
"""
import asyncio
import hmac
import json
import os
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from triagegraph import llm
from triagegraph.api.events import CLOSED, OVERFLOW, EventBus, format_sse
from triagegraph.graph import DEFAULT_DB_PATH, open_graph, thread_config
from triagegraph.models import Alert
from triagegraph.realtime.ingest import DEFAULT_LOG_PATH, ingest_line
from triagegraph.realtime.pipeline import Pipeline
from triagegraph.realtime.queue import AlertQueue, DEFAULT_QUEUE_PATH
from triagegraph.review import NotAwaitingReview, review_alert
from triagegraph.trace import build_trace

DASHBOARD_DIST = Path(__file__).resolve().parents[2] / "dashboard" / "dist"
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# per-step progress and periodic stats are live-only; the rest is saved
UNSAVED_EVENTS = {"node", "stats", "stats_error"}
KEEPALIVE_SECONDS = 15      # an SSE comment this often keeps proxies from closing idle streams


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    queue_path: Path = DEFAULT_QUEUE_PATH
    db_path: Path = DEFAULT_DB_PATH
    log_path: Path = DEFAULT_LOG_PATH
    run_pipeline: bool = True       # start ingester + workers with the server
    workers: int = 1
    with_stream: bool = False       # also simulate incoming alerts
    mean_gap: float = 6.0
    api_key: str = ""               # empty: no key needed (local use only)
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])
    stats_every: float = 5.0
    log_events: bool = True         # also print every event to the terminal
    shutdown_timeout: float = 10.0  # then quit anyway; unfinished alerts resume next start

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            run_pipeline=_env_bool("TRIAGE_RUN_PIPELINE", True),
            workers=int(os.getenv("TRIAGE_WORKERS", "1")),
            with_stream=_env_bool("TRIAGE_WITH_STREAM", False),
            mean_gap=float(os.getenv("TRIAGE_MEAN_GAP", "6")),
            api_key=os.getenv("TRIAGE_API_KEY", ""),
            cors_origins=[o.strip() for o in os.getenv(
                "TRIAGE_CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()],
            log_events=_env_bool("TRIAGE_LOG_EVENTS", True),
        )


class ReviewIn(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = Field("", max_length=2000)
    reviewer: str = Field("", max_length=100)


# ── turning database rows into JSON ──────────────────────────────

def _row_summary(row) -> dict:
    d = dict(row)
    raw = json.loads(d.pop("raw"))
    d.pop("dedup_key", None)
    d["message"] = raw.get("message")
    d["source"] = raw.get("source")
    return d


def _triage_view(values: dict) -> dict:
    """The graph state without the raw alert (returned separately)."""
    return {k: v for k, v in values.items() if k != "alert_raw"}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @contextmanager
    def open_queue():
        # one connection per request: sqlite3 connections stay in their thread
        queue = AlertQueue(settings.queue_path)
        try:
            yield queue
        finally:
            queue.close()

    with open_queue() as queue:
        bus = EventBus(first_id=queue.last_activity_id() + 1)

    def read_stats() -> dict:
        with open_queue() as queue:
            stats = queue.stats()
        pipeline = app.state.pipeline
        stats["pipeline"] = pipeline.status() if pipeline else {"running": False}
        return stats

    async def stats_loop() -> None:
        while True:
            await asyncio.sleep(settings.stats_every)
            if bus.subscriber_count:
                try:
                    bus.publish("stats", **await asyncio.to_thread(read_stats))
                except Exception as e:           # never let the ticker die
                    bus.publish("stats_error", error=str(e))

    def on_event(kind: str, **data) -> None:
        event = bus.publish(kind, **data)
        if kind not in UNSAVED_EVENTS:
            try:
                with open_queue() as queue:
                    queue.add_activity(event)
            except Exception as e:     # the feed is a convenience: never break the pipeline
                print(f"could not save activity event: {e}")
        if settings.log_events:
            from triagegraph.realtime.live import print_event
            print_event(kind, **data)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        graph, conn = open_graph(settings.db_path)      # for reads and reviews
        app.state.graph = graph
        app.state.pipeline = None
        if settings.run_pipeline:
            pipeline = Pipeline(settings.workers, with_stream=settings.with_stream,
                                mean_gap=settings.mean_gap, on_event=on_event,
                                queue_path=settings.queue_path,
                                db_path=settings.db_path, log_path=settings.log_path)
            recovered = pipeline.start()
            app.state.pipeline = pipeline
            if recovered:
                on_event("recovered", count=recovered)
        ticker = asyncio.create_task(stats_loop())
        try:
            yield
        finally:
            ticker.cancel()
            if app.state.pipeline:
                await asyncio.to_thread(app.state.pipeline.stop, settings.shutdown_timeout)
            conn.close()

    app = FastAPI(title="TriageGraph", version="0.8.0", lifespan=lifespan,
                  description="AI-assisted SOC alert triage with human approval.")
    app.state.settings = settings
    app.state.bus = bus
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key", "Last-Event-ID"],
    )

    def require_key(x_api_key: str | None = Header(None)) -> None:
        """
        Approving an alert can block an IP or disable an account, so write
        endpoints are guarded when a key is configured. Reads stay open:
        bind to 127.0.0.1 (the default) or set a key before exposing this.
        """
        if settings.api_key and not (
            x_api_key and hmac.compare_digest(x_api_key, settings.api_key)
        ):
            raise HTTPException(401, "missing or wrong X-API-Key")

    # ── status ───────────────────────────────────────────────────

    @app.get("/api/health")
    def health():
        pipeline = app.state.pipeline
        return {
            "ok": True,
            "llm": llm.describe(),
            "llm_reachable": _llm_reachable(),
            "enrich_mode": os.getenv("ENRICH_MODE", "direct"),
            "auth_required": bool(settings.api_key),
            "pipeline": pipeline.status() if pipeline else {"running": False},
        }

    @app.get("/api/stats")
    def stats():
        return read_stats()

    # ── live events ──────────────────────────────────────────────

    @app.get("/api/events")
    async def events(
        request: Request,
        last_event_id: int | None = Header(None, alias="Last-Event-ID"),
        since: int | None = Query(None, description="resume after this event id"),
    ):
        """
        text/event-stream. Browsers: new EventSource("/api/events").
        Reconnects resume from Last-Event-ID automatically. If the gap is
        older than the server's history, a `resync` event says to refetch.
        """
        resume_from = last_event_id if last_event_id is not None else since
        queue, backlog, cursor = bus.subscribe(resume_from)

        async def stream():
            try:
                yield "retry: 3000\n\n"
                gap = (resume_from is not None and resume_from < cursor
                       and (not backlog or backlog[0]["id"] > resume_from + 1))
                hello = {"id": cursor, "type": "resync" if gap else "hello",
                         "ts": 0, "data": {"cursor": cursor}}
                yield format_sse(hello)
                for event in backlog:
                    yield format_sse(event)
                while not await request.is_disconnected():
                    try:
                        event = await asyncio.wait_for(queue.get(), KEEPALIVE_SECONDS)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if event is OVERFLOW or event is CLOSED:
                        return       # too slow (it reconnects), or shutting down
                    yield format_sse(event)
            finally:
                bus.unsubscribe(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",          # nginx: don't buffer the stream
        })

    # ── alerts ───────────────────────────────────────────────────

    @app.get("/api/alerts")
    def list_alerts(
        status: list[str] | None = Query(None),
        event_type: str | None = None,
        limit: int = Query(50, ge=1, le=500),
        before: float | None = Query(None, description="received_at of the last row seen"),
    ):
        with open_queue() as queue:
            rows = queue.list_alerts(status, event_type, limit, before)
        items = [_row_summary(r) for r in rows]
        return {
            "items": items,
            "next_before": items[-1]["received_at"] if len(items) == limit else None,
        }

    @app.post("/api/alerts", status_code=202, dependencies=[Depends(require_key)])
    def submit_alert(alert: dict):
        """
        Push one alert in, as a SIEM webhook would. It goes through the same
        validation, pre-filter, and dedup as the log file, straight into
        the queue. Returns what happened to it.
        """
        try:
            Alert.model_validate(alert)
        except ValidationError as e:
            raise HTTPException(422, json.loads(e.json(include_url=False)))
        with open_queue() as queue:
            result = ingest_line(queue, json.dumps(alert), on_event)
        return {"id": alert["id"], "result": result}

    @app.get("/api/alerts/{alert_id}")
    def get_alert(alert_id: str):
        with open_queue() as queue:
            row = queue.get(alert_id)
            duplicates = queue.duplicates_of(alert_id) if row else []
            usage = queue.get_usage(alert_id)
        snapshot = app.state.graph.get_state(thread_config(alert_id))
        if row is None and not snapshot.values:
            raise HTTPException(404, "no such alert")

        raw = json.loads(row["raw"]) if row else snapshot.values.get("alert_raw")
        return {
            "id": alert_id,
            "alert": raw,
            "queue": _row_summary(row) if row else None,
            "triage": _triage_view(snapshot.values) if snapshot.values else None,
            "awaiting_review": bool(snapshot.interrupts),
            "trace": build_trace(app.state.graph, alert_id) if snapshot.values else [],
            "usage": usage,
            "duplicates": [_row_summary(d) for d in duplicates],
        }

    # ── human review ─────────────────────────────────────────────

    @app.get("/api/reviews")
    def pending_reviews():
        """Alerts paused for a decision, most severe first, oldest first within."""
        with open_queue() as queue:
            rows = queue.list_alerts(["awaiting_review"], limit=500)
        items = []
        for row in rows:
            snapshot = app.state.graph.get_state(thread_config(row["id"]))
            if not snapshot.interrupts:
                continue                  # decided elsewhere a moment ago
            v = snapshot.values
            items.append({
                **_row_summary(row),
                "severity": v.get("severity"),
                "category": v.get("category"),
                "confidence": v.get("confidence"),
                "reasoning": v.get("classification_reasoning"),
                "proposed_action": v.get("proposed_action"),
            })
        items.sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["received_at"]))
        return {"items": items}

    @app.post("/api/alerts/{alert_id}/review", dependencies=[Depends(require_key)])
    def review(alert_id: str, body: ReviewIn):
        graph = app.state.graph
        if not graph.get_state(thread_config(alert_id)).values:
            with open_queue() as queue:
                known = queue.get(alert_id) is not None
            if not known:
                raise HTTPException(404, "no such alert")
            raise HTTPException(409, "this alert has not been triaged yet")
        try:
            values = review_alert(graph, alert_id, body.decision, note=body.note,
                                  reviewer=body.reviewer,
                                  queue_path=settings.queue_path)
        except NotAwaitingReview:
            raise HTTPException(409, "this alert is not waiting for review")
        alert = values.get("alert_raw") or {}
        on_event("reviewed", alert_id=alert_id, decision=body.decision,
                 status=values.get("status"), reviewer=body.reviewer,
                 event_type=alert.get("event_type"), source_ip=alert.get("source_ip"),
                 proposed_action=values.get("proposed_action"),
                 execution_result=values.get("execution_result"))
        return {"id": alert_id, "status": values.get("status"),
                "execution_result": values.get("execution_result"),
                "triage": _triage_view(values)}

    @app.get("/api/activity")
    def activity(limit: int = Query(200, ge=1, le=2000),
                 before: int | None = Query(None, description="id of the last event seen")):
        """Saved live events, newest first, so a reloaded page keeps its feed."""
        with open_queue() as queue:
            items = queue.activity(limit, before)
        return {"items": items,
                "next_before": items[-1]["id"] if len(items) == limit else None}

    @app.get("/api/decisions")
    def decisions(
        limit: int = Query(50, ge=1, le=500),
        before: float | None = Query(None, description="decided_at of the last row seen"),
    ):
        """The audit log of human decisions, newest first."""
        with open_queue() as queue:
            items = [dict(r) for r in queue.decisions(limit, before)]
        return {
            "items": items,
            "next_before": items[-1]["decided_at"] if len(items) == limit else None,
        }

    @app.get("/api/dead-letter")
    def dead_letter(limit: int = Query(50, ge=1, le=500)):
        with open_queue() as queue:
            return {"items": [dict(r) for r in queue.dead_letters(limit)]}

    # the built dashboard (cd dashboard && npm run build), if present;
    # mounted last so every /api route above takes precedence
    if DASHBOARD_DIST.is_dir():
        app.mount("/", StaticFiles(directory=DASHBOARD_DIST, html=True), name="dashboard")

    return app


def _llm_reachable() -> bool | None:
    """Is the local model server up? None for hosted providers (not checked:
    a test call would spend quota)."""
    if llm.PROVIDER != "ollama":
        return None
    try:
        tags = httpx.get(f"{llm.OLLAMA_URL}/api/tags", timeout=1.0).json()
    except (httpx.HTTPError, ValueError):
        return False
    names = {m.get("name") for m in tags.get("models", [])}
    return llm.OLLAMA_MODEL in names or f"{llm.OLLAMA_MODEL}:latest" in names
