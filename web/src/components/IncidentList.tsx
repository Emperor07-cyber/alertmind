import type { Incident } from "../types";
import { statusLabel, timeAgo } from "../format";

interface Props {
  incidents: Incident[];
  selected: string | null;
  filter: string;
  onFilter: (filter: string) => void;
  onSelect: (id: string) => void;
}

const FILTERS = [
  { key: "active", label: "Active" },
  { key: "resolved", label: "Resolved" },
  { key: "all", label: "All" },
];

export function IncidentList({ incidents, selected, filter, onFilter, onSelect }: Props) {
  return (
    <aside className="incident-list">
      <div className="list-head">
        <h2>Incident queue</h2>
        <span className="count">{incidents.length}</span>
      </div>
      <div className="filters" role="tablist" aria-label="Incident filter">
        {FILTERS.map((f) => (
          <button
            key={f.key}
            role="tab"
            aria-selected={filter === f.key}
            className={filter === f.key ? "active" : ""}
            onClick={() => onFilter(f.key)}
          >
            {f.label}
          </button>
        ))}
      </div>

      <div className="list-body">
        {incidents.length === 0 && (
          <p className="empty-small">
            No incidents here yet. Send test events to see the pipeline group them.
          </p>
        )}
        {incidents.map((inc) => (
          <button
            key={inc.id}
            className={`incident-card sev-${inc.severity} ${selected === inc.id ? "selected" : ""}`}
            onClick={() => onSelect(inc.id)}
            aria-current={selected === inc.id}
          >
            <div className="card-top">
              <span className={`sev-label sev-${inc.severity}`}>{inc.severity}</span>
              <span className="incident-id">{inc.id}</span>
              <span className="card-time">{timeAgo(inc.last_seen)}</span>
            </div>
            <p className="card-title">{inc.title}</p>
            <div className="card-meta">
              <span>{inc.services.join(" · ") || "no service"}</span>
              <span className="card-nums">
                {inc.event_count} events
                <span className="sep">/</span>
                {Math.round(inc.per_minute)} per min
              </span>
            </div>
            <div className="card-foot">
              <span className={`status status-${inc.status}`}>{statusLabel(inc.status)}</span>
              {inc.symptoms.length > 1 && (
                <span className="symptom-count">{inc.symptoms.length} symptoms</span>
              )}
              <span className="card-open" aria-hidden="true">
                →
              </span>
            </div>
          </button>
        ))}
      </div>
    </aside>
  );
}
