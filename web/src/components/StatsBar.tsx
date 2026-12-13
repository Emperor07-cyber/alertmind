import type { Stats } from "../types";
import { compact } from "../format";

interface Props {
  stats: Stats | null;
  connected: boolean;
}

export function StatsBar({ stats, connected }: Props) {
  const items = [
    { label: "Open incidents", value: stats ? stats.open_incidents : "-", tone: "plain" },
    { label: "Critical open", value: stats ? stats.critical_open : "-", tone: "critical" },
    { label: "Events / min", value: stats ? compact(stats.events_per_minute) : "-", tone: "plain" },
    { label: "Error groups", value: stats ? compact(stats.groups_total) : "-", tone: "plain" },
    { label: "Anomalous groups", value: stats ? stats.anomalous_groups : "-", tone: "warn" },
    { label: "Resolved today", value: stats ? stats.resolved_today : "-", tone: "ok" },
  ];

  return (
    <section className="stats" aria-label="System overview">
      <span className="stats-title">Signal</span>
      {items.map((item) => (
        <div className={`stat stat-${item.tone}`} key={item.label}>
          <span className="stat-value">{item.value}</span>
          <span className="stat-label">{item.label}</span>
        </div>
      ))}
      <div className={`stat stat-live ${connected ? "on" : ""}`}>
        <span className={`live-dot ${connected ? "on" : "off"}`} />
        <span className="stat-label">{connected ? "Live stream" : "Polling"}</span>
      </div>
    </section>
  );
}
