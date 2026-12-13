import { useState } from "react";
import type { EventRecord, Incident } from "../types";
import { clock, compact, dateTime, statusLabel, timeAgo } from "../format";

interface Props {
  incident: Incident;
  events: EventRecord[];
  busy: boolean;
  onStatus: (status: string, note?: string) => void;
  onAnalyze: () => void;
  onVerify: (verified: boolean) => void;
}

export function IncidentDetail({ incident, events, busy, onStatus, onAnalyze, onVerify }: Props) {
  const [note, setNote] = useState("");
  const hyp = incident.hypothesis;

  return (
    <main className="detail">
      <header className={`detail-head sev-${incident.severity}`}>
        <div className="detail-title">
          <div className="detail-tags">
            <span className={`badge badge-${incident.severity}`}>{incident.severity}</span>
            <span className={`status status-${incident.status}`}>{statusLabel(incident.status)}</span>
            <span className="incident-id">{incident.id}</span>
          </div>
          <h1>{incident.title}</h1>
          <div className="detail-sub">
            <span>{incident.services.join(", ")}</span>
            <span>first seen {dateTime(incident.created_at)}</span>
            <span>last event {timeAgo(incident.last_seen)}</span>
          </div>
        </div>
        <div className="detail-actions">
          {incident.status !== "investigating" && incident.status !== "resolved" && (
            <button onClick={() => onStatus("investigating")} disabled={busy}>
              Start investigating
            </button>
          )}
          <button className="primary" onClick={onAnalyze} disabled={busy}>
            {busy ? "Analysing…" : hyp ? "Run AI analysis again" : "Run AI analysis"}
          </button>
        </div>
      </header>

      <div className="metric-row">
        <Metric label="Events" value={compact(incident.event_count)} />
        <Metric label="Current rate" value={`${Math.round(incident.per_minute)}/min`} />
        <Metric label="Peak anomaly (z)" value={incident.anomaly_score.toFixed(1)} tone="warn" />
        <Metric label="Related groups" value={String(incident.group_ids.length)} />
        <Metric label="Duration" value={duration(incident.created_at, incident.updated_at)} />
      </div>

      <div className="detail-grid">
        <section className="panel symptoms">
          <h2>Related symptoms</h2>
          <p className="panel-hint">
            These error groups were linked by service, failure family, error text and time.
          </p>
          <ul>
            {incident.symptoms.map((s) => (
              <li key={s.group_id}>
                <div className="symptom-main">
                  <span className={`dot dot-${s.severity}`} />
                  <span className="symptom-title">{s.title}</span>
                </div>
                <div className="symptom-meta">
                  <span className="chip">{s.service}</span>
                  <span>{s.count} events</span>
                  <span>{Math.round(s.per_minute)}/min</span>
                  {s.anomaly_score >= 1 && (
                    <span className="chip chip-warn">z {s.anomaly_score.toFixed(1)}</span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel hypothesis">
          <div className="panel-head">
            <h2>AI hypothesis</h2>
            {hyp && <span className="model-tag">{hyp.model}</span>}
          </div>

          {!hyp && (
            <p className="panel-hint">
              {incident.hypothesis_busy
                ? "The analyst is looking at the evidence now…"
                : "No hypothesis yet. Run the analysis to get a starting point."}
            </p>
          )}

          {hyp && (
            <>
              <div className="confidence-row">
                <div
                  className="confidence-track"
                  role="img"
                  aria-label={`Confidence ${Math.round(hyp.confidence * 100)} percent`}
                >
                  <div
                    className="confidence-fill"
                    style={{ width: `${Math.round(hyp.confidence * 100)}%` }}
                  />
                </div>
                <span>{Math.round(hyp.confidence * 100)}% confidence</span>
              </div>
              <p className="hypothesis-text">{hyp.summary}</p>

              <h3>Evidence used</h3>
              <ul className="evidence">
                {hyp.evidence.map((e, i) => (
                  <li key={i}>
                    <span className="evidence-source">{e.source}</span>
                    {e.detail}
                  </li>
                ))}
              </ul>

              <h3>Suggested investigation</h3>
              <ol className="steps">
                {hyp.steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>

              <div className="caveat">{hyp.caveat}</div>
              <div className="verify-row">
                <span className={`verify-state ${hyp.verified ? "verified" : ""}`}>
                  {hyp.verified ? "Marked verified by a developer" : "Unverified"}
                </span>
                <button className="ghost" onClick={() => onVerify(!hyp.verified)} disabled={busy}>
                  {hyp.verified ? "Remove verification" : "Mark as verified"}
                </button>
                <span className="generated">generated {timeAgo(hyp.generated_at)}</span>
              </div>
            </>
          )}
        </section>
      </div>

      <div className="detail-grid">
        <section className="panel">
          <h2>Tail of raw events</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>time</th>
                  <th>service</th>
                  <th>message</th>
                  <th>status</th>
                  <th>duration</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">
                      No stored events for this incident.
                    </td>
                  </tr>
                )}
                {events.slice(0, 25).map((e) => (
                  <tr key={e.id}>
                    <td className="mono">{clock(e.timestamp)}</td>
                    <td className="mono">{e.service}</td>
                    <td className="event-message" title={e.message}>
                      {e.exception_type ? `${e.exception_type}: ` : ""}
                      {e.message}
                    </td>
                    <td className="mono">{e.http_status || "-"}</td>
                    <td className="mono">
                      {e.duration_ms ? `${Math.round(e.duration_ms)}ms` : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h2>Timeline</h2>
          <ul className="timeline">
            {[...incident.timeline].reverse().map((t, i) => (
              <li key={i}>
                <span className={`timeline-dot kind-${t.kind}`} />
                <div>
                  <p>{t.message}</p>
                  <span className="muted">{dateTime(t.at)}</span>
                </div>
              </li>
            ))}
          </ul>

          {incident.status !== "resolved" ? (
            <div className="resolve-box">
              <label htmlFor="resolution">Resolution note</label>
              <input
                id="resolution"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="What fixed it? (for the incident history)"
              />
              <button onClick={() => onStatus("resolved", note)} disabled={busy}>
                Resolve incident
              </button>
            </div>
          ) : (
            <div className="resolved-box">
              <strong>Resolved</strong>
              <p>{incident.resolution_note || "No resolution note was added."}</p>
              <button className="ghost" onClick={() => onStatus("open")} disabled={busy}>
                Reopen
              </button>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

function Metric({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className={`metric ${tone ? `metric-${tone}` : ""}`}>
      <span className="metric-value">{value}</span>
      <span className="metric-label">{label}</span>
    </div>
  );
}

function duration(from: string, to: string): string {
  const ms = new Date(to).getTime() - new Date(from).getTime();
  if (Number.isNaN(ms) || ms < 0) return "-";
  const minutes = Math.round(ms / 60000);
  if (minutes < 1) return "<1 min";
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.round(minutes / 60);
  return `${hours} h`;
}
