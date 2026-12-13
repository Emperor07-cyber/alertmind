CREATE DATABASE IF NOT EXISTS alertmind;

CREATE TABLE IF NOT EXISTS alertmind.events
(
    id String,
    ts Int64,
    service String,
    env String,
    severity String,
    kind String,
    message String,
    exception_type String,
    stack_trace String,
    trace_id String,
    span_id String,
    endpoint String,
    http_status Int32,
    duration_ms Float64,
    attributes String,
    fingerprint String,
    incident_id String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(toDateTime(intDiv(ts, 1000)))
ORDER BY (fingerprint, ts)
TTL toDateTime(intDiv(ts, 1000)) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS alertmind.error_groups
(
    id String,
    title String,
    service String,
    exception_type String,
    message_template String,
    sample_message String,
    severity String,
    count Int64,
    per_minute Float64,
    baseline Float64,
    anomaly_score Float64,
    anomalous UInt8,
    incident_id String,
    first_seen Int64,
    last_seen Int64
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY id;

CREATE TABLE IF NOT EXISTS alertmind.incidents
(
    id String,
    title String,
    severity String,
    status String,
    services Array(String),
    group_ids Array(String),
    event_count Int64,
    per_minute Float64,
    anomaly_score Float64,
    symptoms String,
    hypothesis String,
    timeline String,
    resolution_note String,
    created_at Int64,
    updated_at Int64,
    last_seen Int64
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY id;
