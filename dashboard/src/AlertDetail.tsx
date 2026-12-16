import { useEffect, useState } from "react";
import { api } from "./api";
import type { AlertDetail, TraceStep } from "./api";
import { ago, humanize, sentence } from "./format";

// Alert text is written by whoever produced the log line, possibly an
// attacker. React escapes everything rendered as {text}; never render it
// as HTML.

const STEP_NAMES: Record<string, string> = {
  normalize: "Normalize",
  retrieve: "Look up ATT&CK",
  evidence: "Gather evidence",
  classify: "Classify",
  enrich: "Investigate",
  router: "Route",
  auto_close: "Auto-close",
  propose_action: "Propose action",
  human_review: "Your review",
  execute_action: "Execute",
};
const MODEL_STEPS = new Set(["classify", "enrich", "propose_action"]);

const STATUS_TEXT: Record<string, string> = {
  awaiting_review: "Waiting for your decision",
  processing: "The agent is working on it",
  queued: "In the queue",
  auto_closed: "Closed by the agent",
  rule_closed: "Closed by a rule, no model needed",
  resolved: "Resolved",
  failed: "Failed",
  duplicate: "A repeat of another alert",
};

const NO_ROUTE: Record<string, string> = {
  queued: "Waiting for a worker to pick this up.",
  rule_closed: "A rule closed this before it reached the agent.",
  duplicate: "Not triaged on its own: it was folded into an earlier alert.",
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

  if (error) return <p className="banner">Couldn't load this alert ({error}).</p>;
  if (!detail || detail.id !== id) return <p className="empty">Loading…</p>;

  const t = detail.triage ?? {};
  const a = detail.alert as Record<string, any>;
  const q = detail.queue;
  const status = q?.status ?? t.status ?? "unknown";

  return (
    <article className="case" data-tone={t.severity ?? status}>
      <header className="case-head">
        <h2>{sentence(a.event_type)} <span className="case-ip">{a.source_ip}</span></h2>
        <p className="case-status">{STATUS_TEXT[status] ?? humanize(status)}</p>
        <dl className="facts">
          <div><dt>User</dt><dd>{a.username ?? "none"}</dd></div>
          <div><dt>Source</dt><dd>{a.source}</dd></div>
          <div><dt>Logged</dt><dd>{a.timestamp}</dd></div>
          {q && <div><dt>Received</dt><dd>{ago(q.received_at)}</dd></div>}
        </dl>
        {q?.error && <p className="banner">Last error: {q.error}</p>}
      </header>

      <figure className="raw">
        <figcaption>Alert text as received. Treat it as written by the attacker.</figcaption>
        <pre>{a.message}</pre>
      </figure>

      <section className="route">
        <h3>Route through the agent</h3>
        {detail.trace.length === 0
          ? <p className="empty">{NO_ROUTE[status] ?? "The agent hasn't run on this alert."}</p>
          : <>
              <RouteMap steps={detail.trace} />
              <p className="legend">
                <span className="key-model" aria-hidden="true" /> the model decided
                <span className="key-code" aria-hidden="true" /> plain code decided
              </p>
            </>}
        {detail.usage && (
          <p className="usage">
            {detail.usage.llm_calls} model calls, {(detail.usage.input_tokens + detail.usage.output_tokens).toLocaleString()} tokens,{" "}
            {detail.usage.llm_seconds}s waiting on the model
            {detail.usage.invalid_outputs > 0 && `, ${detail.usage.invalid_outputs} unusable answers retried`}
          </p>
        )}
      </section>

      {t.proposed_action && (
        <section className={detail.awaiting_review ? "decision open" : "decision"}>
          <h3>{detail.awaiting_review ? "The agent wants to" : "Proposed action"}</h3>
          <p className="action">
            {sentence(t.proposed_action.action)} <span className="target">{t.proposed_action.target}</span>
          </p>
          <p>{t.proposed_action.rationale}</p>
          {detail.awaiting_review
            ? <ReviewForm id={id} authRequired={authRequired} onDone={onReviewed} />
            : t.reviewed_by !== undefined && (
              <p className="note">
                {sentence(t.status ?? "")} by {t.reviewed_by || "unknown"}
                {t.reviewer_note && `: “${t.reviewer_note}”`}
                {t.execution_result && <><br />{t.execution_result}</>}
              </p>
            )}
        </section>
      )}

      {(t.severity || t.ip_reputation || t.mitre) && (
        <div className="findings">
          {t.severity && (
            <section>
              <h3>Verdict</h3>
              <p className="verdict">
                <span className="sev">{t.severity}</span> {humanize(t.category ?? "")},{" "}
                {Math.round((t.confidence ?? 0) * 100)}% sure
              </p>
              <p>{t.classification_reasoning}</p>
              {t.route_reason && <p className="note">Routing decision: {t.route_reason}.</p>}
            </section>
          )}
          {(t.ip_reputation || t.mitre || t.past_incidents) && (
            <section>
              <h3>Evidence</h3>
              <dl className="evidence">
                {t.ip_reputation && (
                  <div><dt>IP reputation</dt>
                    <dd>{t.ip_reputation.reputation}
                      {t.ip_reputation.risk_score !== undefined && `, risk ${t.ip_reputation.risk_score} of 10`}
                      {t.ip_reputation.tags?.length ? ` (${t.ip_reputation.tags.join(", ")})` : ""}</dd></div>
                )}
                {t.mitre?.technique_id && (
                  <div><dt>ATT&CK technique</dt>
                    <dd>{t.mitre.technique_id} {t.mitre.technique_name}, {t.mitre.tactic}</dd></div>
                )}
                {t.past_incidents && (
                  <div><dt>Similar past incidents</dt><dd>{t.past_incidents.length}</dd></div>
                )}
              </dl>
            </section>
          )}
        </div>
      )}

      {detail.trace.length > 0 && (
        <section>
          <h3>Step by step</h3>
          <Steps steps={detail.trace} />
        </section>
      )}

      {detail.duplicates.length > 0 && (
        <section className="repeats">
          <h3>Repeats folded into this alert ({detail.duplicates.length})</h3>
          <ul>
            {detail.duplicates.map((d) => <li key={d.id}><time>{d.alert_ts}</time> {d.message}</li>)}
          </ul>
        </section>
      )}
    </article>
  );
}

// The graph drawn on a fixed grid: the main line, then the router's fork.
const MAIN_Y = 58;
const BRANCH: Record<string, [number, number]> = {
  auto_close: [610, 20],
  propose_action: [610, 100],
  human_review: [725, 100],
  execute_action: [840, 100],
};

function RouteMap({ steps }: { steps: TraceStep[] }) {
  const visited = new Set(steps.map((s) => s.node));
  const waiting = steps.find((s) => s.waiting)?.node;
  const main = visited.has("enrich")
    ? ["normalize", "retrieve", "classify", "enrich", "router"]
    : ["normalize", "retrieve", "evidence", "classify", "router"];
  const pos: Record<string, [number, number]> = { ...BRANCH };
  main.forEach((n, i) => { pos[n] = [30 + i * 115, MAIN_Y]; });

  const edges: [string, string][] = [
    ...main.slice(1).map((n, i): [string, string] => [main[i], n]),
    ["router", "auto_close"], ["router", "propose_action"],
    ["propose_action", "human_review"], ["human_review", "execute_action"],
  ];

  return (
    <svg className="map" viewBox="0 0 880 130" role="img"
         aria-label={`Route taken: ${steps.map((s) => STEP_NAMES[s.node] ?? s.node).join(", then ")}`}>
      {edges.map(([from, to]) => {
        const [x1, y1] = pos[from], [x2, y2] = pos[to];
        const mid = (x1 + x2) / 2;
        return <path key={to} className={visited.has(from) && visited.has(to) ? "edge taken" : "edge"}
                     d={`M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`} />;
      })}
      {Object.entries(pos).map(([node, [x, y]]) => {
        const cls = node === waiting ? "node waiting" : visited.has(node) ? "node taken" : "node";
        return (
          <g key={node} className={cls} transform={`translate(${x} ${y})`}>
            {node === waiting && <circle className="halo" r="14" />}
            {MODEL_STEPS.has(node)
              ? <rect x="-7" y="-7" width="14" height="14" rx="2" />
              : <circle r="7" />}
            <text y="24">{STEP_NAMES[node]}</text>
          </g>
        );
      })}
    </svg>
  );
}

function Steps({ steps }: { steps: TraceStep[] }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <ol className="steps">
        {steps.map((s, i) => (
        <li key={i} className={s.waiting ? "waiting" : undefined}>
          <button aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>
              <span className="step-name">{STEP_NAMES[s.node] ?? s.node}</span>
              <span className="step-summary">{s.waiting ? "Waiting for you" : s.summary}</span>
              {s.seconds !== null && <span className="step-time">{s.seconds}s</span>}
            </button>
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
      <label>Your name
        <input value={reviewer} onChange={(e) => setReviewer(e.target.value)} autoComplete="name" />
      </label>
      {authRequired && (
        <label>API key
          <input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
        </label>
      )}
      <label className="wide">Note for the record (optional)
        <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
      </label>
      <div className="buttons">
        <button className="approve" disabled={busy} onClick={() => decide("approve")}>Approve and run</button>
        <button className="reject" disabled={busy} onClick={() => decide("reject")}>Reject</button>
      </div>
      {error && <p className="banner">That didn't go through: {error}</p>}
    </div>
  );
}
