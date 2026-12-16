import { useCallback, useEffect, useRef, useState } from "react";
import { api, eventAlertId, useEvents } from "./api";
import type { Decision, Health, LiveEvent, QueueRow, ReviewItem, Stats } from "./api";
import { AlertDetailPanel } from "./AlertDetail";
import { ago, clock, humanize, sentence } from "./format";

type Tab = "review" | "all" | "decisions";
type Row = QueueRow & Partial<ReviewItem>;
const TABS: Tab[] = ["review", "all", "decisions"];

// The open tab and alert live in the address (#decisions/<alert id>),
// so a reload or a shared link comes back to the same view.
function readHash(): [Tab, string | null] {
  const [tab, id] = decodeURIComponent(window.location.hash.slice(1)).split("/");
  return [TABS.includes(tab as Tab) ? (tab as Tab) : "review", id || null];
}

/** Newest first, each event once: saved history and live events overlap. */
function mergeFeed(a: LiveEvent[], b: LiveEvent[]): LiveEvent[] {
  const byId = new Map([...a, ...b].map((e) => [e.id, e]));
  return [...byId.values()].sort((x, y) => y.id - x.id).slice(0, 200);
}

export function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [tab, setTab] = useState<Tab>(() => readHash()[0]);
  const [reviews, setReviews] = useState<ReviewItem[]>([]);
  const [alerts, setAlerts] = useState<QueueRow[]>([]);
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [selected, setSelected] = useState<string | null>(() => readHash()[1]);
  const [feed, setFeed] = useState<LiveEvent[]>([]);
  const [detailVersion, setDetailVersion] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    Promise.all([api.reviews(), api.alerts(), api.stats(), api.decisions()])
      .then(([r, a, s, d]) => {
        setReviews(r.items); setAlerts(a.items); setStats(s); setDecisions(d.items); setError(null);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(refresh, [refresh]);

  // the feed starts from the server's saved history, then grows live
  const loadActivity = useCallback(() => {
    api.activity().then((saved) => setFeed((live) => mergeFeed(live, saved))).catch(() => {});
  }, []);
  useEffect(loadActivity, [loadActivity]);

  useEffect(() => {
    const hash = `#${tab}${selected ? `/${encodeURIComponent(selected)}` : ""}`;
    if (window.location.hash !== hash) window.history.replaceState(null, "", hash);
  }, [tab, selected]);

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

  // on a phone the detail sits below the list, so bring it into view
  useEffect(() => {
    if (selected && window.matchMedia("(max-width: 760px)").matches)
      document.querySelector(".detail")?.scrollIntoView({ behavior: "smooth" });
  }, [selected]);

  const connected = useEvents((e) => {
    if (e.type === "stats") { setStats(e.data as unknown as Stats); return; }
    // missed events while disconnected: reload the saved feed and the lists
    if (e.type === "resync") { loadActivity(); scheduleRefresh(); return; }
    if (e.type !== "node") setFeed((f) => mergeFeed([e], f));
    if (eventAlertId(e) === selectedRef.current) setDetailVersion((v) => v + 1);
    if (e.type !== "node" && e.type !== "started") scheduleRefresh();
  });

  const list: Row[] = tab === "review" ? reviews : tab === "all" ? alerts : [];

  return (
    <div className="app">
      <header className="masthead">
        <h1>TriageGraph</h1>
        <p className="system">
          <span className={connected ? "lamp on" : "lamp off"} aria-hidden="true" />
          {connected ? "Live" : "Reconnecting"}
          {health && <span className="model">{health.llm}, {health.enrich_mode} mode</span>}
          {health?.llm_reachable === false && <span className="alarm">Model offline</span>}
          {stats?.pipeline.llm_paused && (
            <span className="alarm">Model paused, retrying in {stats.pipeline.llm_paused_seconds_left}s</span>
          )}
        </p>
        {stats && <Readout stats={stats} />}
      </header>
      {error && <p className="banner">Can't reach the TriageGraph server ({error}). Check that it is running.</p>}

      <main className="desk">
        <section className="bay" aria-label="Alerts">
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={tab === "review"} onClick={() => setTab("review")}>
              Waiting for you <span className="count">{reviews.length}</span>
            </button>
            <button role="tab" aria-selected={tab === "all"} onClick={() => setTab("all")}>
              All alerts
            </button>
            <button role="tab" aria-selected={tab === "decisions"} onClick={() => setTab("decisions")}>
              Decisions
            </button>
          </div>
          {tab === "decisions"
            ? <DecisionLog items={decisions} selected={selected} onSelect={setSelected} />
            : list.length === 0 && (
            <p className="empty">
              {tab === "review"
                ? "Nothing to decide. The agent puts alerts here when it needs you."
                : "No alerts yet. Start the server with --with-stream, or POST one to /api/alerts."}
            </p>
          )}
          <ul className="strips">
            {list.map((a) => (
              <li key={a.id}>
                <button className="strip" data-tone={a.severity ?? a.status}
                        aria-current={a.id === selected} onClick={() => setSelected(a.id)}>
                  <span className="strip-head">
                    <span className="strip-type">{sentence(a.event_type)}</span>
                    <span className="strip-ip">{a.source_ip}</span>
                  </span>
                  <span className="strip-line">
                    {a.proposed_action
                      ? `Wants to ${humanize(a.proposed_action.action)} ${a.proposed_action.target}`
                      : a.duplicate_of ? "Repeat of an earlier alert"
                      : a.outcome?.replace(/^rule: /, "") ?? a.message}
                  </span>
                  <span className="strip-meta">
                    <span>{a.severity ? `${a.severity} severity` : humanize(a.status)}</span>
                    {a.duplicate_count > 0 && <span>{a.duplicate_count} repeats folded in</span>}
                    <span className="age">{ago(a.received_at)}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="detail" aria-label="Selected alert">
          {selected
            ? <AlertDetailPanel id={selected} version={detailVersion}
                                authRequired={!!health?.auth_required} onReviewed={refresh} />
            : <p className="empty">Pick an alert to see the route the agent took and why.</p>}
        </section>

        <section className="log" aria-label="Activity">
          <h2>Activity</h2>
          {feed.length === 0 && <p className="empty">Events appear here as alerts arrive.</p>}
          <ol>
            {feed.map((e) => {
              const id = eventAlertId(e);
              return (
                <li key={e.id} data-kind={e.type}>
                  <time>{clock(e.at)}</time>
                  {id
                    ? <button onClick={() => setSelected(id)}>{describe(e)}</button>
                    : <span>{describe(e)}</span>}
                </li>
              );
            })}
          </ol>
        </section>
      </main>
    </div>
  );
}

function DecisionLog({ items, selected, onSelect }:
    { items: Decision[]; selected: string | null; onSelect: (id: string) => void }) {
  if (items.length === 0)
    return <p className="empty">No decisions yet. Every approve and reject is recorded here.</p>;
  return (
    <ul className="strips">
      {items.map((d) => (
        <li key={`${d.alert_id}-${d.decided_at}`}>
          <button className="strip" data-tone={d.status} aria-current={d.alert_id === selected}
                  onClick={() => onSelect(d.alert_id)}>
            <span className="strip-head">
              <span className="strip-type">{d.decision === "approve" ? "Approved" : "Rejected"}</span>
              <span className="strip-ip">{d.action ? `${humanize(d.action)} ${d.target}` : "no action"}</span>
            </span>
            <span className="strip-line">
              {d.event_type ? `${sentence(d.event_type)} from ${d.source_ip}` : d.alert_id}
              {d.note && `: “${d.note}”`}
            </span>
            <span className="strip-meta">
              <span>by {d.reviewer || "unknown"}</span>
              <span className="age">{ago(d.decided_at)}</span>
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Readout({ stats }: { stats: Stats }) {
  const c = stats.counts;
  const items: [string, number | string][] = [
    ["in the queue", (c.queued ?? 0) + (c.processing ?? 0)],
    ["closed by the agent", c.auto_closed ?? 0],
    ["closed by rules", c.rule_closed ?? 0],
    ["repeats folded", c.duplicate ?? 0],
    ["failed", c.failed ?? 0],
    ["median triage", stats.p50_latency_s === null ? "–" : `${Math.round(stats.p50_latency_s)}s`],
  ];
  return (
    <dl className="readout">
      {items.map(([label, value]) => (
        <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
      ))}
    </dl>
  );
}

function describe(e: LiveEvent): string {
  const d = e.data;
  const who = d.alert ? `${humanize(d.alert.event_type)} from ${d.alert.source_ip}` : "";
  switch (e.type) {
    case "queued": return `Queued ${who}, priority ${d.priority}`;
    case "rule_closed": return `Closed ${who}, ${d.reason}`;
    case "duplicate": return `Folded a repeat of ${who}`;
    case "started": return `${d.worker} started on ${humanize(d.event_type)}`;
    case "finished": return `Finished: ${d.outcome} in ${d.seconds}s`;
    case "reviewed": {
      const what = d.proposed_action
        ? `${humanize(d.proposed_action.action)} ${d.proposed_action.target}` : "an action";
      return `${d.reviewer || "Someone"} ${d.decision === "approve" ? "approved" : "rejected"} ${what}`;
    }
    case "error": return `Error: ${d.error}. Next: ${d.next}`;
    case "llm_paused": return `Model unavailable, pausing ${d.seconds}s`;
    case "invalid": return "Ignored a malformed line";
    case "recovered": return "Recovered unfinished alerts after a restart";
    default: return humanize(e.type);
  }
}
