export type Severity = "info" | "warning" | "error" | "critical";
export type IncidentStatus = "open" | "investigating" | "resolved";

export interface Symptom {
  group_id: string;
  title: string;
  service: string;
  severity: Severity;
  count: number;
  first_seen: string;
  last_seen: string;
  anomaly_score: number;
  per_minute: number;
}

export interface Evidence {
  source: string;
  detail: string;
}

export interface Hypothesis {
  summary: string;
  confidence: number;
  evidence: Evidence[];
  steps: string[];
  model: string;
  generated_at: string;
  verified: boolean;
  caveat: string;
}

export interface TimelineEntry {
  at: string;
  kind: string;
  message: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  services: string[];
  group_ids: string[];
  event_count: number;
  per_minute: number;
  anomaly_score: number;
  symptoms: Symptom[];
  hypothesis?: Hypothesis;
  hypothesis_busy: boolean;
  timeline: TimelineEntry[];
  resolution_note?: string;
  created_at: string;
  updated_at: string;
  last_seen: string;
}

export interface Stats {
  events_total: number;
  events_per_minute: number;
  groups_total: number;
  open_incidents: number;
  critical_open: number;
  anomalous_groups: number;
  resolved_today: number;
  generated_at: string;
}

export interface EventRecord {
  id: string;
  timestamp: string;
  service: string;
  environment?: string;
  severity: Severity;
  kind?: string;
  message: string;
  exception_type?: string;
  trace_id?: string;
  endpoint?: string;
  http_status?: number;
  duration_ms?: number;
  fingerprint?: string;
  incident_id?: string;
}

export interface IncidentResponse {
  incident: Incident;
  events: EventRecord[];
}

export interface ListResponse {
  incidents: Incident[];
  count: number;
}
