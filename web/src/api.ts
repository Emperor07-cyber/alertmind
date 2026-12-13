import type { EventRecord, Incident, IncidentResponse, ListResponse, Stats } from "./types";

const base = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(base + path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) detail = body.error;
    } catch {
      /* response was not json */
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  stats: () => request<Stats>("/v1/stats"),
  incidents: (status: string) =>
    request<ListResponse>(`/v1/incidents?status=${encodeURIComponent(status)}&limit=60`),
  incident: (id: string) => request<IncidentResponse>(`/v1/incidents/${encodeURIComponent(id)}`),
  events: (limit = 40) => request<{ events: EventRecord[] }>(`/v1/events?limit=${limit}`),
  update: (id: string, patch: Record<string, unknown>) =>
    request<{ incident: Incident }>(`/v1/incidents/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  analyze: (id: string) =>
    request<{ hypothesis: Incident["hypothesis"] }>(
      `/v1/incidents/${encodeURIComponent(id)}/analyze`,
      { method: "POST" },
    ),
  demoOutage: () => request<{ queued: number; hint: string }>("/v1/demo/outage", { method: "POST" }),
};
