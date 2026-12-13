import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";
import { IncidentList } from "./components/IncidentList";
import { IncidentDetail } from "./components/IncidentDetail";
import { StatsBar } from "./components/StatsBar";
import type { EventRecord, Incident, Stats } from "./types";

export default function App() {
  const [filter, setFilter] = useState("active");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ incident: Incident; events: EventRecord[] } | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const [now, setNow] = useState(() => new Date());
  const lastTick = useRef(0);

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // List + stats. Poll as a safety net; the stream makes it feel instant.
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const [nextStats, list] = await Promise.all([api.stats(), api.incidents(filter)]);
        if (cancelled) return;
        setStats(nextStats);
        setIncidents(list.incidents);
        setError(null);
        setSelected((prev) => {
          if (prev && list.incidents.some((i) => i.id === prev)) return prev;
          return list.incidents[0]?.id ?? null;
        });
      } catch (e) {
        if (!cancelled) setError((e as Error).message);
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [filter, version]);

  // Live updates over server-sent events.
  useEffect(() => {
    const source = new EventSource("/v1/stream");
    source.addEventListener("ready", () => setConnected(true));
    source.onmessage = () => {
      const now = Date.now();
      if (now - lastTick.current < 900) return;
      lastTick.current = now;
      setVersion((v) => v + 1);
    };
    source.onerror = () => setConnected(false);
    return () => source.close();
  }, []);

  // Selected incident.
  useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    const load = async () => {
      try {
        const data = await api.incident(selected);
        if (!cancelled) setDetail(data);
      } catch (e) {
        if (!cancelled) setError((e as Error).message);
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [selected, version]);

  const refreshNow = useCallback(() => setVersion((v) => v + 1), []);

  const withBusy = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      refreshNow();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const sendDemo = () =>
    withBusy(async () => {
      setFilter("active");
      await api.demoOutage();
    });

  const activeIncident = detail?.incident ?? null;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <span className="brand-glyph" />
          </span>
          <div className="brand-text">
            <h1>AlertMind</h1>
            <p>Incident intelligence</p>
          </div>
          <span className="env-tag">production</span>
        </div>
        <div className="topbar-actions">
          <span className="clock" aria-label="Local time">
            {now.toLocaleTimeString([], { hour12: false })}
          </span>
          <span className={`conn ${connected ? "on" : ""}`}>
            <span className="live-dot" />
            {connected ? "live" : "polling"}
          </span>
          <button className="primary" onClick={sendDemo} disabled={busy}>
            {busy ? "Sending…" : "Simulate a database outage"}
          </button>
        </div>
      </header>

      {error && (
        <div className="error-banner" role="alert">
          <span>{error}</span>
          <button className="ghost" onClick={refreshNow}>
            Retry
          </button>
        </div>
      )}

      <StatsBar stats={stats} connected={connected} />

      <div className="workspace">
        <IncidentList
          incidents={incidents}
          selected={selected}
          filter={filter}
          onFilter={setFilter}
          onSelect={setSelected}
        />
        {activeIncident ? (
          <IncidentDetail
            incident={activeIncident}
            events={detail?.events ?? []}
            busy={busy}
            onStatus={(status, note) =>
              withBusy(() =>
                api.update(activeIncident.id, {
                  status,
                  ...(note ? { resolution_note: note } : {}),
                }),
              )
            }
            onAnalyze={() => withBusy(() => api.analyze(activeIncident.id))}
            onVerify={(verified) =>
              withBusy(() => api.update(activeIncident.id, { hypothesis_verified: verified }))
            }
          />
        ) : (
          <main className="detail empty">
            <div className="empty-state">
              <h2>No incident selected</h2>
              <p>
                Send a burst of related errors and AlertMind will group them, detect the spike and
                draft a hypothesis for you to verify.
              </p>
              <button className="primary" onClick={sendDemo} disabled={busy}>
                Simulate a database outage
              </button>
            </div>
          </main>
        )}
      </div>

      <footer className="foot">
        <div className="foot-stack">
          <span className="foot-label">Pipeline</span>
          <span>Go · NATS · ClickHouse · OpenTelemetry · OpenAI</span>
        </div>
        <div className="foot-stack">
          <span className="foot-label">Note</span>
          <span>Hypotheses are proposals. Always verify them first.</span>
        </div>
      </footer>
    </div>
  );
}
