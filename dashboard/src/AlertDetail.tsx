import { useEffect, useState } from "react";
import { api } from "./api";
import type { AlertDetail, TraceStep } from "./api";

// Alert text is written by whoever produced the log line, possibly an
// attacker. React escapes everything rendered as {text}; never render it
// as HTML.

const NODE_LABELS: Record<string, string> = {
  normalize: "Normalize",
  retrieve: "Retrieve ATT&CK",
  evidence: "Gather evidence",
  classify: "Classify (LLM)",
  enrich: "Enrich (LLM agent)",
  router: "Route",
  auto_close: "Auto-close",
  propose_action: "Propose action (LLM)",
  human_review: "Human review",
  execute_action: "Execute",
};

type Props = { id: string; version: number; authRequired: boolean; onReviewed: () => void };

export function AlertDetailPanel({ id, version, authRequired, onReviewed }: Props) {
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    api.alert(id)
      .then((d) => { if (current) { setDetail(d); setError(null); } })
      .catch((e) => current && setError(String(e)));
    return () => { current = false; };
  }, [id, version]);

  if (error) return <p className="error">{error}</p>;
  if (!detail || detail.id !== id) return <p className="muted">Loading…</p>;

  const t = detail.triage ?? {};
  const a = detail.alert as Record<string, any>;
  const status = detail.queue?.status ?? t.status ?? "unknown";

  return (
    <div>
      <h2>
        {a.event_type} <span className="mono">{a.source_ip}</span>
        <span className={`status ${status}`}>{status.replace("_", " ")}</span>
      </h2>
      <p className="message">{a.message}</p>
      <dl className="facts">
        <dt>user</dt><dd>{a.username ?? "—"}</dd>
        <dt>source</dt><dd>{a.source}</dd>
        <dt>time</dt><dd>{a.timestamp}</dd>
        <dt>id</dt><dd className="mono">{detail.id}</dd>
        {detail.queue?.error && (<><dt>last error</dt><dd className="error">{detail.queue.error}</dd></>)}
      </dl>

      {t.severity && (
        <div className="card">
          <h3>Verdict</h3>
          <p>
            <span className={`sev ${t.severity}`}>{t.severity}</span> {t.category} ·{" "}
            {Math.round((t.confidence ?? 0) * 100)}% confident
          </p>
          <p>{t.classification_reasoning}</p>
          {t.route_reason && <p className="muted">Routing: {t.route_reason}</p>}
        </div>
      )}

      {(t.ip_reputation || t.mitre || t.past_incidents) && (
        <div className="card">
          <h3>Evidence</h3>
          {t.ip_reputation && (
            <p>IP reputation: <b>{t.ip_reputation.reputation}</b>
              {t.ip_reputation.risk_score !== undefined && ` (risk ${t.ip_reputation.risk_score}/10)`}
              {t.ip_reputation.tags?.length ? ` · ${t.ip_reputation.tags.join(", ")}` : ""}</p>
          )}
          {t.mitre && (
            <p>MITRE ATT&CK: <b>{t.mitre.technique_id}</b> {t.mitre.technique_name} [{t.mitre.tactic}]</p>
          )}
          {t.past_incidents && <p>Similar past incidents: {t.past_incidents.length}</p>}
        </div>
      )}

      <div className="card">
        <h3>Trace</h3>
        {detail.trace.length === 0
          ? <p className="muted">{status === "queued" ? "Waiting for a worker…" : "No graph run for this alert."}</p>
          : <Trace steps={detail.trace} />}
        {detail.usage && (
          <p className="muted">
            {detail.usage.llm_calls} LLM calls · {detail.usage.input_tokens + detail.usage.output_tokens} tokens ·{" "}
            {detail.usage.llm_seconds}s in the model
            {detail.usage.invalid_outputs > 0 && ` · ${detail.usage.invalid_outputs} invalid answers`}
          </p>
        )}
      </div>

      {t.proposed_action && (
        <div className="card">
          <h3>Proposed action</h3>
          <p><b>{t.proposed_action.action}</b> on <span className="mono">{t.proposed_action.target}</span></p>
          <p>{t.proposed_action.rationale}</p>
          {detail.awaiting_review
            ? <ReviewForm id={id} authRequired={authRequired} onDone={onReviewed} />
            : t.reviewed_by !== undefined && (
              <p className="muted">
                {t.status} by {t.reviewed_by || "unknown"}{t.reviewer_note && `: “${t.reviewer_note}”`}
                {t.execution_result && <><br />{t.execution_result}</>}
              </p>
            )}
        </div>
      )}

      {detail.duplicates.length > 0 && (
        <div className="card">
          <h3>Folded duplicates ({detail.duplicates.length})</h3>
          <ul className="plain">
            {detail.duplicates.map((d) => <li key={d.id} className="muted">{d.alert_ts} · {d.message}</li>)}
          </ul>
        </div>
      )}
    </div>
  );
}

function Trace({ steps }: { steps: TraceStep[] }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <ol className="trace">
      {steps.map((s, i) => (
        <li key={i} className={s.waiting ? "waiting" : ""}>
          <button className="link" onClick={() => setOpen(open === i ? null : i)}>
            <b>{NODE_LABELS[s.node] ?? s.node}</b>
          </button>
          {s.seconds !== null && <span className="muted"> {s.seconds}s</span>}
          <div>{s.summary}</div>
          {open === i && <pre>{JSON.stringify(s.output, null, 2)}</pre>}
        </li>
      ))}
    </ol>
  );
}

function ReviewForm({ id, authRequired, onDone }: { id: string; authRequired: boolean; onDone: () => void }) {
  const [note, setNote] = useState("");
  const [reviewer, setReviewer] = useState(() => localStorage.getItem("reviewer") ?? "");
  const [apiKey, setApiKey] = useState(() => sessionStorage.getItem("apiKey") ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function decide(decision: "approve" | "reject") {
    setBusy(true); setError(null);
    localStorage.setItem("reviewer", reviewer);
    sessionStorage.setItem("apiKey", apiKey);
    try {
      await api.review(id, decision, note, reviewer, apiKey);
      onDone();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="review">
      <input placeholder="your name" value={reviewer} onChange={(e) => setReviewer(e.target.value)} />
      {authRequired && (
        <input type="password" placeholder="API key" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
      )}
      <textarea placeholder="note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
      <div>
        <button className="approve" disabled={busy} onClick={() => decide("approve")}>Approve</button>
        <button className="reject" disabled={busy} onClick={() => decide("reject")}>Reject</button>
      </div>
      {error && <p className="error">{error}</p>}
    </div>
  );
}
