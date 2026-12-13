# AlertMind

AlertMind is an incident intelligence platform. It collects application error events, groups
similar failures, links symptoms that probably share one cause, detects rate anomalies and
proposes an AI hypothesis with the evidence it used.

The hypotheses are **proposals for a developer to verify**. AlertMind never reports a confirmed
root cause.

## The problem

A single broken dependency creates hundreds of alerts. A database that runs out of connections
produces API 500s, failed payments, dead background jobs and slow pages at the same time. A
developer needs one incident with five symptoms, not five unrelated pages.

AlertMind does that in one pipeline:

```
                       ┌──────────────────────────────────────────────────────┐
 events ──► ingest ───► │ NATS JetStream ──► processor                        │
 (HTTP)     validate    │  1. fingerprint and group                           │
            spool on    │  2. correlate into incidents                        │
            failure     │  3. score anomalies against a rolling baseline      │
                       │  4. ask the AI analyst for a hypothesis             │
                       │  5. persist and broadcast                           │
                       └───────────────┬──────────────────┬───────────────────┘
                                       │                  │
                                   ClickHouse        SSE stream ──► React dashboard
```

## Stack

| Part | Choice |
| --- | --- |
| API and processor | Go (standard library HTTP, no web framework) |
| Event broker | NATS JetStream (durable, at-least-once) |
| Storage | ClickHouse over its HTTP interface |
| AI | OpenAI API or any compatible `/chat/completions` endpoint |
| Telemetry | OpenTelemetry traces (OTLP/HTTP) |
| Frontend | React + TypeScript + Vite, no UI library |
| Deployment | Docker Compose |

## Run it locally

### Option A: no Docker, no external services

The API falls back to an in-memory store and an in-process queue, and the analyst falls back to
deterministic rules. This is the fastest way to see the product.

```bash
# terminal 1
cd backend
go run ./cmd/server          # :8080

# terminal 2
cd web
npm install
npm run dev                  # :5173
```

Open http://127.0.0.1:5173 and press **Simulate a database outage**. Sixty events from four
services arrive; the pipeline groups them into five error groups, links them into one incident
and writes a hypothesis.

### Option B: the full stack with Docker Compose

```bash
cp .env.example .env         # add OPENAI_API_KEY if you have one
docker compose up --build
```

* Dashboard: http://localhost:3000
* API: http://localhost:8080
* ClickHouse: http://localhost:8123
* NATS monitoring: http://localhost:8222

Without `OPENAI_API_KEY` the rule engine writes the hypothesis and the UI labels the model
`rule-engine`.

## Send events from your own application

One event:

```bash
curl -X POST http://127.0.0.1:8080/v1/events \
  -H 'Content-Type: application/json' \
  -d '{
    "service": "checkout-api",
    "severity": "error",
    "exception_type": "pq.Error",
    "message": "dial tcp 10.24.8.11:5432: connect: connection refused",
    "trace_id": "4f9c2c1b8a7e4d21",
    "endpoint": "POST /v1/checkout",
    "http_status": 500,
    "attributes": {"db": "postgres-primary"}
  }'
```

A batch (up to 1000 events per request):

```bash
curl -X POST http://127.0.0.1:8080/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"events": [ ... ]}'
```

Responses are `202 Accepted` with a count of accepted, buffered and rejected events.

### How the ingestion path stays lossless

1. The API validates the event and publishes it to NATS JetStream with the event id as the
   deduplication key.
2. If NATS is down, the event is appended to a local spool file (`SPOOL_PATH`). A background
   worker replays the spool every 10 seconds.
3. The processor acknowledges a message only after the event is stored. A failed store call
   leaves the message unacknowledged, so JetStream redelivers it.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/events` | ingest one event or a batch |
| `GET` | `/v1/events?incident_id=&fingerprint=&limit=` | recent raw events |
| `GET` | `/v1/groups?limit=` | error groups with rates and anomaly scores |
| `GET` | `/v1/incidents?status=active\|resolved\|all` | incident list |
| `GET` | `/v1/incidents/{id}` | incident plus its raw events |
| `PATCH` | `/v1/incidents/{id}` | change status, severity, resolution note, hypothesis verification |
| `POST` | `/v1/incidents/{id}/analyze` | run the analyst now |
| `GET` | `/v1/stats` | dashboard counters |
| `GET` | `/v1/stream` | server-sent events for live updates |
| `POST` | `/v1/demo/outage` | send a simulated outage (disable with `DEMO_ENABLED=false`) |
| `GET` | `/healthz`, `/readyz` | liveness and readiness |

## How the hard parts work

### Error grouping

`internal/grouping` normalizes a message (UUIDs, IPs, URLs, hex ids, quoted strings and numbers
become placeholders), extracts the top stack frame, and hashes service + exception type + frame +
template. The result is a stable fingerprint: the same defect groups together even when the
numbers in the message change.

### Correlation

`internal/correlation` scores a new group against each open incident in a time window. Signals:

* the group already belongs to the incident;
* same service;
* same failure family (database, timeout, memory, network, auth, messaging);
* similar error text (token overlap);
* the error text names a service that is already in the incident;
* the group is below the baseline while the incident is bursting;
* critical incident nearby.

A score of 45 or more joins the incident. Every link reason is written to the incident timeline,
so a developer can audit why two failures were treated as symptoms of one problem.

### Anomaly detection

`internal/anomaly` keeps 90 one-minute buckets per group. It compares the current minute with
the median of the previous minutes and computes a z-score with a square-root variance estimate.
A spike needs a z-score of 3 or more, twice the baseline rate and at least 8 events per minute.
A brand new group needs 10 events in one minute. Severity is escalated only when the group first
crosses the threshold, not on every event of the burst.

### AI reliability

`internal/ai` gives the model only evidence that AlertMind collected: group counts, rates,
baselines, anomaly scores, sample messages and recent events. The prompt asks for evidence
citations, forbids invented services, caps confidence at 0.85 and requires 3 to 5 concrete
investigation steps. The result carries a fixed caveat, starts unverified, and the UI shows the
confidence with a bar plus a "Mark as verified" action that a human must click.

If the model call fails or no key is configured, a rule engine produces a hypothesis from the
failure family. The UI labels which engine wrote the hypothesis.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ALERTMIND_PORT` | `8080` | HTTP port |
| `CLICKHOUSE_URL` | empty | ClickHouse HTTP endpoint; empty means in-memory |
| `CLICKHOUSE_DB` | `alertmind` | database name; tables are created on start |
| `NATS_URL` | empty | NATS URL; empty means in-process queue |
| `OPENAI_API_KEY` | empty | enables the model analyst |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | any compatible endpoint |
| `OPENAI_MODEL` | `gpt-4o-mini` | model name |
| `CORRELATION_WINDOW_SECONDS` | `300` | how far apart two symptoms may be |
| `SPOOL_PATH` | `data/spool.jsonl` | disk buffer for a broker outage |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | OTLP/HTTP collector address |
| `CORS_ORIGIN` | `*` | allowed browser origin |
| `ALERTMIND_API_KEY` | empty | when set, `/v1/*` needs `X-API-Key` |
| `DEMO_ENABLED` | `true` | enables the outage simulator |

## Tests

```bash
cd backend && go test ./...
```

The suite covers fingerprint stability, template normalization, stack frame extraction,
correlation scoring and windows, anomaly scoring, the analyst rules, and the AI client against
a local mock OpenAI server (`internal/ai/analyzer_mock_test.go`). Those tests check that the
model reply is parsed, that confidence is capped, that a model cannot verify its own hypothesis,
and that a server error, broken JSON or a timeout falls back to the rule engine.

The ClickHouse store has tests that run without a database by imitating the two HTTP behaviours
that are easy to get wrong: resolving the `database` query parameter before running a statement,
and line-delimited JSON when `FORMAT` is not requested
(`internal/store/clickhouse_test.go`). A full round trip runs when a real server is available:

```bash
CLICKHOUSE_TEST_URL=http://127.0.0.1:8123 go test ./internal/store -run TestClickHouseRoundTrip -v
```

It creates a temporary database, writes and reads events, groups and incidents, checks the
ReplacingMergeTree update path, and drops the database afterwards.

## Project layout

```
alertmind/
├── backend/
│   ├── cmd/server/          entrypoint and graceful shutdown
│   └── internal/
│       ├── ai/              OpenAI client, evidence builder, rule engine
│       ├── anomaly/         rolling baseline and z-score
│       ├── api/             HTTP handlers, SSE, demo generator
│       ├── bus/             NATS JetStream and in-process queue
│       ├── config/          environment configuration
│       ├── correlation/     incident linking signals
│       ├── domain/          shared types
│       ├── engine/          the processing pipeline
│       ├── grouping/        fingerprinting and templates
│       ├── spool/           disk buffer and replay
│       ├── store/           ClickHouse and in-memory stores
│       ├── stream/          SSE hub
│       └── telemetry/       OpenTelemetry setup
├── clickhouse/init.sql      schema (also created by the API on start)
├── web/                     React dashboard
├── docker-compose.yml
└── Makefile
```

## Limits and next steps

* The in-memory store keeps the last 5000 events; ClickHouse keeps 30 days.
* Correlation is heuristic. A production system should also use trace parents and a service
  dependency map.
* Anomaly baselines are per-process. With several API replicas, move the buckets to a shared
  store.
* The AI analyst is read-only. It has no tool access and cannot inspect your infrastructure.
