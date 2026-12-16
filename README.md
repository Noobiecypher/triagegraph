# TriageGraph

AI-assisted triage for security alerts, in real time, with a human in the loop.

Alerts stream in. Cheap rules close the obvious noise, and duplicates are folded into the incident already open. Everything else goes into a durable priority queue. Workers run each alert through a LangGraph pipeline: gather evidence (IP reputation, past incidents, MITRE ATT&CK), get an LLM verdict, then auto-close it or propose one response action. No action runs until a human approves it.

```
stream ─► ingest ─► prefilter ─┬─ rule-closed / duplicate (no LLM)
                               └─► queue (SQLite, priority lanes)
                                     │
                       workers ◄─────┘
                         │  normalize → retrieve ATT&CK → evidence → classify → router
                         │                                                   │
                         │                           low + confident ─► auto-close
                         │                           otherwise ─► propose action
                         │                                          │
                         │                         PAUSE: human approve / reject
                         │                                          │
                         └──────────────────────────── execute (simulated)
```

## Design choices

- **The LLM judges, code decides what is allowed.** Actions come from a closed list. A proposed target must appear in the alert, and `block_ip` never targets our own network. Anything else becomes an escalation. Text an attacker plants in a log message cannot invent a target.
- **When in doubt, fail toward a human.** Only `low` severity at ≥ 80% confidence auto-closes. Anything other than an explicit "approve" counts as a rejection.
- **Real-time means never dropping alerts.** The queue lives in SQLite, so a crash loses nothing. Workers resume interrupted alerts from their last graph checkpoint. If the LLM provider is down, a circuit breaker pauses all workers, and the waiting alerts keep their retry attempts.
- **Free to run.** By default a local model ([Ollama](https://ollama.com), `qwen3:4b`) does the triage. Tools run in code, so each alert costs 1–2 LLM calls (`ENRICH_MODE=direct`). The tool-calling agent loop is still available as `ENRICH_MODE=agent` for comparison.

## Setup

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                  # defaults work as-is for the local model

brew install ollama && brew services start ollama
ollama pull qwen3:4b

python -m triagegraph.attack_index build   # one-time: build the ATT&CK search index
```

To use Gemini instead, set `LLM_PROVIDER=gemini` and `GOOGLE_API_KEY` in `.env`. The free tier allows only a few requests per day, which is not enough for the live stream.

## Run

**API server + live pipeline** (what the dashboard uses):

```bash
python -m triagegraph.api --with-stream     # http://127.0.0.1:8000/docs
```

**Terminal only:**

```bash
python -m triagegraph.realtime.live --with-stream
python -m triagegraph.cli pending
python -m triagegraph.cli review <alert_id> approve --note "confirmed"
```

## API

| Method | Path | |
|---|---|---|
| GET | `/api/health` | model, enrichment mode, pipeline threads, whether the model is reachable |
| GET | `/api/stats` | counts per status, p50 latency, age of the oldest waiting alert |
| GET | `/api/events` | live **Server-Sent Events**; reconnects resume from `Last-Event-ID` |
| GET | `/api/alerts` | newest first; `?status=&event_type=&limit=&before=` |
| POST | `/api/alerts` | submit an alert (webhook); returns `queued`, `rule_closed`, `duplicate` or `already_seen` |
| GET | `/api/alerts/{id}` | queue record, full triage state (evidence, verdict, proposal, tool log), duplicates |
| GET | `/api/reviews` | alerts waiting for a human, most severe first |
| POST | `/api/alerts/{id}/review` | `{"decision": "approve" \| "reject", "note", "reviewer"}`; returns 409 if already decided |
| GET | `/api/dead-letter` | input lines that were not valid alerts |

SSE event types:
- `queued`, `rule_closed`, `duplicate`, `invalid`
- `started`, `finished`, `error`, `llm_paused`
- `reviewed`, `stats`
- `hello` / `resync` when a stream opens

The server listens on 127.0.0.1 by default. Set `TRIAGE_API_KEY` before exposing it. Write endpoints then need an `X-API-Key` header.

## Tests

```bash
pytest
```

The tests use a fake LLM, so they run offline in a few seconds. They cover routing, the response guards, the queue (claim order, retries, crash recovery), the ingester, and the API end to end with real worker threads.
