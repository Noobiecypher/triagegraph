// Types and calls for the TriageGraph API (triagegraph/api/app.py).
import { useEffect, useRef, useState } from "react";

export type QueueRow = {
  id: string;
  event_type: string;
  source_ip: string;
  username: string | null;
  alert_ts: string;
  received_at: number;
  priority: number;
  status: string;
  duplicate_of: string | null;
  duplicate_count: number;
  attempts: number;
  worker: string | null;
  finished_at: number | null;
  outcome: string | null;
  error: string | null;
  message: string;
  source: string;
};

export type Proposal = { action: string; target: string; rationale: string };

export type ReviewItem = QueueRow & {
  severity: string;
  category: string;
  confidence: number;
  reasoning: string;
  proposed_action: Proposal | null;
};

/** One row of the audit log of human decisions. */
export type Decision = {
  decided_at: number;
  alert_id: string;
  event_type: string | null;
  source_ip: string | null;
  decision: "approve" | "reject";
  reviewer: string;
  note: string;
  action: string | null;
  target: string | null;
  status: string;
  execution_result: string | null;
};

export type TraceStep = {
  node: string;
  summary: string;
  output: Record<string, unknown> | null;
  started_at: string;
  seconds: number | null;
  waiting: boolean;
};

export type Triage = {
  severity?: string;
  category?: string;
  confidence?: number;
  classification_reasoning?: string;
  ip_reputation?: { reputation: string; risk_score: number; tags: string[]; country: string };
  past_incidents?: { timestamp: string; source_ip: string; message: string }[];
  mitre?: { technique_id: string; technique_name: string; tactic: string; match?: string };
  route_reason?: string;
  proposed_action?: Proposal;
  status?: string;
  reviewer_note?: string;
  reviewed_by?: string;
  execution_result?: string;
};

export type Usage = {
  llm_calls: number;
  input_tokens: number;
  output_tokens: number;
  llm_seconds: number;
  invalid_outputs: number;
};

export type AlertDetail = {
  id: string;
  alert: Record<string, unknown>;
  queue: QueueRow | null;
  triage: Triage | null;
  awaiting_review: boolean;
  trace: TraceStep[];
  usage: Usage | null;
  duplicates: QueueRow[];
};

export type Stats = {
  counts: Record<string, number>;
  oldest_waiting_s: number;
  p50_latency_s: number | null;
  llm: { calls_per_alert: number | null; tokens_per_alert: number | null };
  pipeline: { running: boolean; workers_alive?: number; llm_paused?: boolean;
              llm_paused_seconds_left?: number };
};

export type Health = {
  llm: string;
  llm_reachable: boolean | null;
  enrich_mode: string;
  auth_required: boolean;
};

// `at` is when the server published the event, in epoch milliseconds.
export type LiveEvent = { id: number; type: string; at: number; data: Record<string, any> };

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof body.detail === "string" ? body.detail : res.statusText;
    throw new Error(`${res.status}: ${detail}`);
  }
  return body as T;
}

export const api = {
  health: () => request<Health>("/api/health"),
  stats: () => request<Stats>("/api/stats"),
  alerts: (status?: string) =>
    request<{ items: QueueRow[] }>(`/api/alerts?limit=100${status ? `&status=${status}` : ""}`),
  reviews: () => request<{ items: ReviewItem[] }>("/api/reviews"),
  activity: () =>
    request<{ items: { id: number; ts: number; type: string; data: Record<string, any> }[] }>(
      "/api/activity?limit=200",
    ).then((r) => r.items.map((e): LiveEvent => ({ id: e.id, type: e.type, at: e.ts * 1000, data: e.data }))),
  decisions: () => request<{ items: Decision[] }>("/api/decisions?limit=200"),
  alert: (id: string) => request<AlertDetail>(`/api/alerts/${encodeURIComponent(id)}`),
  review: (id: string, decision: "approve" | "reject", note: string,
           reviewer: string, apiKey: string) =>
    request<{ status: string }>(`/api/alerts/${encodeURIComponent(id)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json",
                 ...(apiKey ? { "X-API-Key": apiKey } : {}) },
      body: JSON.stringify({ decision, note, reviewer }),
    }),
};

const EVENT_TYPES = ["queued", "rule_closed", "duplicate", "invalid", "started", "node",
  "finished", "error", "llm_paused", "reviewed", "stats", "recovered", "resync"];

/** Subscribe to the live event stream. The browser reconnects by itself. */
export function useEvents(onEvent: (e: LiveEvent) => void): boolean {
  const [connected, setConnected] = useState(false);
  const handler = useRef(onEvent);
  handler.current = onEvent;

  useEffect(() => {
    const source = new EventSource("/api/events");
    source.onopen = () => setConnected(true);
    source.onerror = () => setConnected(false);
    const listener = (msg: MessageEvent) => {
      const data = JSON.parse(msg.data);
      handler.current({ id: Number(msg.lastEventId), type: msg.type,
                        at: data.ts ? data.ts * 1000 : Date.now(), data });
    };
    EVENT_TYPES.forEach((t) => source.addEventListener(t, listener));
    return () => source.close();
  }, []);

  return connected;
}

/** The alert id an event is about, if any. */
export function eventAlertId(e: LiveEvent): string | undefined {
  return e.data.alert_id ?? e.data.alert?.id;
}
