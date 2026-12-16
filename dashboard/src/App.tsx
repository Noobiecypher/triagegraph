import { useCallback, useEffect, useRef, useState } from "react";
import { api, eventAlertId, useEvents } from "./api";
import type { Health, LiveEvent, QueueRow, ReviewItem, Stats } from "./api";
import { AlertDetailPanel } from "./AlertDetail";

type Tab = "review" | "all";

export function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [tab, setTab] = useState<Tab>("review");
  const [reviews, setReviews] = useState<ReviewItem[]>([]);
  const [alerts, setAlerts] = useState<QueueRow[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [feed, setFeed] = useState<LiveEvent[]>([]);
  const [detailVersion, setDetailVersion] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    Promise.all([api.reviews(), api.alerts(), api.stats()])
      .then(([r, a, s]) => {
        setReviews(r.items); setAlerts(a.items); setStats(s); setError(null);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(refresh, [refresh]);

  // health pings the model server, so poll it gently rather than on every event
  useEffect(() => {
    const load = () => api.health().then(setHealth).catch(() => setHealth(null));
    load();
    const timer = window.setInterval(load, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  // events arrive in bursts: refetch lists at most a few times a second
  const pending = useRef<number | null>(null);
  const scheduleRefresh = useCallback(() => {
    if (pending.current === null)
      pending.current = window.setTimeout(() => { pending.current = null; refresh(); }, 400);
  }, [refresh]);

  const selectedRef = useRef(selected);
  selectedRef.current = selected;

  const connected = useEvents((e) => {
    if (e.type === "stats") { setStats(e.data as unknown as Stats); return; }
    if (e.type !== "node") setFeed((f) => [e, ...f].slice(0, 200));
    if (eventAlertId(e) === selectedRef.current) setDetailVersion((v) => v + 1);
    if (e.type !== "node" && e.type !== "started") scheduleRefresh();
  });

  // review items are queue rows plus the verdict and proposed action
  const list: (QueueRow & Partial<ReviewItem>)[] = tab === "review" ? reviews : alerts;

  return (
    <div className="app">
      <header>
        <h1>TriageGraph</h1>
        <span className={connected ? "pill ok" : "pill bad"}>
          {connected ? "live" : "reconnecting…"}
        </span>
        {health && (
          <span className={health.llm_reachable === false ? "pill bad" : "pill"}>
            {health.llm} · {health.enrich_mode}
            {health.llm_reachable === false && " · model offline"}
          </span>
        )}
        {stats?.pipeline.llm_paused && (
          <span className="pill bad">
            LLM paused {stats.pipeline.llm_paused_seconds_left}s
          </span>
        )}
        {stats && <StatsBar stats={stats} />}
      </header>
      {error && <div className="error">API unreachable: {error}</div>}

      <main>
        <section className="list">
          <nav>
            <button className={tab === "review" ? "active" : ""} onClick={() => setTab("review")}>
              Needs review ({reviews.length})
            </button>
            <button className={tab === "all" ? "active" : ""} onClick={() => setTab("all")}>
              All alerts
            </button>
          </nav>
          {list.length === 0 && (
            <p className="muted">{tab === "review" ? "Nothing waiting for a human." : "No alerts yet."}</p>
          )}
          <ul>
            {list.map((a) => (
              <li key={a.id} className={a.id === selected ? "selected" : ""}
                  onClick={() => setSelected(a.id)}>
                <div className="row">
                  {a.severity
                    ? <span className={`sev ${a.severity}`}>{a.severity}</span>
                    : <span className={`status ${a.status}`}>{a.status.replace("_", " ")}</span>}
                  <strong>{a.event_type}</strong>
                  <span className="mono">{a.source_ip}</span>
                  {a.duplicate_count > 0 && <span className="pill">+{a.duplicate_count} dup</span>}
                </div>
                <div className="muted clip">
                  {a.proposed_action
                    ? `proposes ${a.proposed_action.action} on ${a.proposed_action.target}`
                    : a.outcome ?? a.message}
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="detail">
          {selected
            ? <AlertDetailPanel id={selected} version={detailVersion}
                                authRequired={!!health?.auth_required} onReviewed={refresh} />
            : <p className="muted">Select an alert to see its trace.</p>}
        </section>

        <section className="feed">
          <h2>Live events</h2>
          <ul>
            {feed.map((e) => (
              <li key={e.id} onClick={() => { const id = eventAlertId(e); if (id) setSelected(id); }}>
                <span className={`kind ${e.type}`}>{e.type}</span> {describe(e)}
              </li>
            ))}
          </ul>
        </section>
      </main>
    </div>
  );
}

function StatsBar({ stats }: { stats: Stats }) {
  const c = stats.counts;
  const items: [string, number | string][] = [
    ["queued", c.queued ?? 0],
    ["triaging", c.processing ?? 0],
    ["review", c.awaiting_review ?? 0],
    ["auto-closed", c.auto_closed ?? 0],
    ["rule-closed", c.rule_closed ?? 0],
    ["duplicates", c.duplicate ?? 0],
    ["failed", c.failed ?? 0],
    ["p50", stats.p50_latency_s === null ? "n/a" : `${stats.p50_latency_s}s`],
    ["oldest waiting", `${stats.oldest_waiting_s}s`],
  ];
  return (
    <div className="stats">
      {items.map(([label, value]) => (
        <span key={label}><b>{value}</b> {label}</span>
      ))}
    </div>
  );
}

function describe(e: LiveEvent): string {
  const d = e.data;
  const who = d.alert ? `${d.alert.event_type} from ${d.alert.source_ip}` : "";
  switch (e.type) {
    case "queued": return `${who} (P${d.priority})`;
    case "rule_closed": return `${who}: ${d.reason}`;
    case "duplicate": return `${who}, folded into ${String(d.parent).slice(0, 8)}`;
    case "started": return `${d.worker} triaging ${d.event_type}`;
    case "finished": return `${d.outcome} (${d.seconds}s, ${d.usage?.llm_calls ?? 0} LLM calls)`;
    case "reviewed": return `${d.reviewer || "someone"} ${d.decision}d → ${d.status}`;
    case "error": return `${d.error} → ${d.next}`;
    case "llm_paused": return `${d.error}; pausing ${d.seconds}s`;
    case "invalid": return d.line;
    case "resync": return "missed events while disconnected; refreshed";
    default: return JSON.stringify(d);
  }
}
