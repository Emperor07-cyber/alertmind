package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// ClickHouse stores everything in ClickHouse over its HTTP interface. No Go
// driver is needed, which keeps the image small and the schema explicit.
type ClickHouse struct {
	baseURL string
	db      string
	client  *http.Client
}

// NewClickHouse connects to a ClickHouse HTTP endpoint such as
// http://clickhouse:8123 and makes sure the schema exists.
func NewClickHouse(ctx context.Context, baseURL, db string) (*ClickHouse, error) {
	c := &ClickHouse{
		baseURL: strings.TrimRight(baseURL, "/"),
		db:      db,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
	if err := c.Ping(ctx); err != nil {
		return nil, err
	}
	// The database must be created before any request can select it.
	if err := c.execOn(ctx, "default", "CREATE DATABASE IF NOT EXISTS "+db); err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	for _, stmt := range schemaStatements(db) {
		if err := c.exec(ctx, stmt); err != nil {
			return nil, fmt.Errorf("apply schema: %w", err)
		}
	}
	return c, nil
}

func schemaStatements(db string) []string {
	// The database itself is created by NewClickHouse on the default database.
	return []string{
		`CREATE TABLE IF NOT EXISTS ` + db + `.events (
			id String, ts Int64, service String, env String, severity String, kind String,
			message String, exception_type String, stack_trace String, trace_id String,
			span_id String, endpoint String, http_status Int32, duration_ms Float64,
			attributes String, fingerprint String, incident_id String
		) ENGINE = MergeTree
		PARTITION BY toYYYYMM(toDateTime(intDiv(ts, 1000)))
		ORDER BY (fingerprint, ts)
		TTL toDateTime(intDiv(ts, 1000)) + INTERVAL 30 DAY`,
		`CREATE TABLE IF NOT EXISTS ` + db + `.error_groups (
			id String, title String, service String, exception_type String,
			message_template String, sample_message String, severity String,
			count Int64, per_minute Float64, baseline Float64, anomaly_score Float64,
			anomalous UInt8, incident_id String, first_seen Int64, last_seen Int64
		) ENGINE = ReplacingMergeTree(last_seen) ORDER BY id`,
		`CREATE TABLE IF NOT EXISTS ` + db + `.incidents (
			id String, title String, severity String, status String,
			services Array(String), group_ids Array(String), event_count Int64,
			per_minute Float64, anomaly_score Float64, symptoms String,
			hypothesis String, timeline String, resolution_note String,
			created_at Int64, updated_at Int64, last_seen Int64
		) ENGINE = ReplacingMergeTree(updated_at) ORDER BY id`,
	}
}

func (c *ClickHouse) table(name string) string { return c.db + "." + name }

func (c *ClickHouse) exec(ctx context.Context, sql string) error {
	return c.execOn(ctx, c.db, sql)
}

// execOn runs a statement against an explicit database. Used to create the
// application database before it can be selected.
func (c *ClickHouse) execOn(ctx context.Context, database, sql string) error {
	u := c.baseURL + "/?database=" + url.QueryEscape(database)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(sql))
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clickhouse %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// selectRows runs a query and decodes its rows. ClickHouse returns one JSON
// object per line for JSONEachRow, which is not valid for encoding/json slices,
// so the query asks for FORMAT JSON, which wraps the rows in a "data" field.
func (c *ClickHouse) selectRows(ctx context.Context, sql string, out any) error {
	if !strings.Contains(strings.ToUpper(sql), "FORMAT ") {
		sql += "\nFORMAT JSON"
	}
	// Newer ClickHouse versions quote 64-bit integers in JSON by default, older
	// ones do not. Ask for plain numbers so the same decoder works on both.
	u := c.baseURL + "/?database=" + url.QueryEscape(c.db) +
		"&output_format_json_quote_64bit_integers=0"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(sql))
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clickhouse %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var wrapper struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return fmt.Errorf("decode clickhouse response: %w", err)
	}
	if len(wrapper.Data) == 0 || string(wrapper.Data) == "[]" {
		return nil
	}
	if err := json.Unmarshal(wrapper.Data, out); err != nil {
		return fmt.Errorf("decode clickhouse rows: %w", err)
	}
	return nil
}

func (c *ClickHouse) insert(ctx context.Context, table string, rows []map[string]any) error {
	if len(rows) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	sql := "INSERT INTO " + c.table(table) + " FORMAT JSONEachRow\n" + buf.String()
	return c.exec(ctx, sql)
}

func (c *ClickHouse) SaveEvent(ctx context.Context, e domain.Event) error {
	attrs, _ := json.Marshal(e.Attributes)
	return c.insert(ctx, "events", []map[string]any{{
		"id": e.ID, "ts": e.Timestamp.UnixMilli(), "service": e.Service, "env": e.Environment,
		"severity": e.Severity, "kind": e.Kind, "message": e.Message,
		"exception_type": e.ExceptionType, "stack_trace": e.StackTrace, "trace_id": e.TraceID,
		"span_id": e.SpanID, "endpoint": e.Endpoint, "http_status": e.HTTPStatus,
		"duration_ms": e.DurationMS, "attributes": string(attrs),
		"fingerprint": e.Fingerprint, "incident_id": e.IncidentID,
	}})
}

type eventRow struct {
	ID            string  `json:"id"`
	Ts            int64   `json:"ts"`
	Service       string  `json:"service"`
	Env           string  `json:"env"`
	Severity      string  `json:"severity"`
	Kind          string  `json:"kind"`
	Message       string  `json:"message"`
	ExceptionType string  `json:"exception_type"`
	StackTrace    string  `json:"stack_trace"`
	TraceID       string  `json:"trace_id"`
	SpanID        string  `json:"span_id"`
	Endpoint      string  `json:"endpoint"`
	HTTPStatus    int32   `json:"http_status"`
	DurationMS    float64 `json:"duration_ms"`
	Attributes    string  `json:"attributes"`
	Fingerprint   string  `json:"fingerprint"`
	IncidentID    string  `json:"incident_id"`
}

func (c *ClickHouse) ListEvents(ctx context.Context, q EventQuery) ([]domain.Event, error) {
	limit := normalizeLimit(q.Limit, 100)
	where := []string{"1 = 1"}
	if q.IncidentID != "" {
		where = append(where, "incident_id = "+quote(q.IncidentID))
	}
	if q.GroupID != "" {
		where = append(where, "fingerprint = "+quote(q.GroupID))
	}
	if q.Fingerprint != "" {
		where = append(where, "fingerprint = "+quote(q.Fingerprint))
	}
	sql := fmt.Sprintf("SELECT * FROM %s WHERE %s ORDER BY ts DESC LIMIT %d",
		c.table("events"), strings.Join(where, " AND "), limit)
	var rows []eventRow
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return nil, err
	}
	out := make([]domain.Event, 0, len(rows))
	for _, r := range rows {
		ev := domain.Event{
			ID: r.ID, Timestamp: time.UnixMilli(r.Ts).UTC(), Service: r.Service,
			Environment: r.Env, Severity: r.Severity, Kind: r.Kind, Message: r.Message,
			ExceptionType: r.ExceptionType, StackTrace: r.StackTrace, TraceID: r.TraceID,
			SpanID: r.SpanID, Endpoint: r.Endpoint, HTTPStatus: int(r.HTTPStatus),
			DurationMS: r.DurationMS, Fingerprint: r.Fingerprint, IncidentID: r.IncidentID,
		}
		if r.Attributes != "" && r.Attributes != "null" {
			_ = json.Unmarshal([]byte(r.Attributes), &ev.Attributes)
		}
		out = append(out, ev)
	}
	return out, nil
}

type groupRow struct {
	ID              string  `json:"id"`
	Title           string  `json:"title"`
	Service         string  `json:"service"`
	ExceptionType   string  `json:"exception_type"`
	MessageTemplate string  `json:"message_template"`
	SampleMessage   string  `json:"sample_message"`
	Severity        string  `json:"severity"`
	Count           int64   `json:"count"`
	PerMinute       float64 `json:"per_minute"`
	Baseline        float64 `json:"baseline"`
	AnomalyScore    float64 `json:"anomaly_score"`
	Anomalous       uint8   `json:"anomalous"`
	IncidentID      string  `json:"incident_id"`
	FirstSeen       int64   `json:"first_seen"`
	LastSeen        int64   `json:"last_seen"`
}

func (g groupRow) toDomain() domain.Group {
	return domain.Group{
		ID: g.ID, Title: g.Title, Service: g.Service, ExceptionType: g.ExceptionType,
		MessageTemplate: g.MessageTemplate, SampleMessage: g.SampleMessage, Severity: g.Severity,
		Count: g.Count, PerMinute: g.PerMinute, Baseline: g.Baseline, AnomalyScore: g.AnomalyScore,
		Anomalous: g.Anomalous == 1, IncidentID: g.IncidentID,
		FirstSeen: time.UnixMilli(g.FirstSeen).UTC(), LastSeen: time.UnixMilli(g.LastSeen).UTC(),
	}
}

func (c *ClickHouse) GetGroup(ctx context.Context, fingerprint string) (*domain.Group, error) {
	sql := fmt.Sprintf("SELECT * FROM %s FINAL WHERE id = %s LIMIT 1", c.table("error_groups"), quote(fingerprint))
	var rows []groupRow
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	g := rows[0].toDomain()
	return &g, nil
}

func (c *ClickHouse) SaveGroup(ctx context.Context, g domain.Group) error {
	return c.insert(ctx, "error_groups", []map[string]any{{
		"id": g.ID, "title": g.Title, "service": g.Service, "exception_type": g.ExceptionType,
		"message_template": g.MessageTemplate, "sample_message": g.SampleMessage,
		"severity": g.Severity, "count": g.Count, "per_minute": g.PerMinute,
		"baseline": g.Baseline, "anomaly_score": g.AnomalyScore, "anomalous": boolToUint8(g.Anomalous),
		"incident_id": g.IncidentID, "first_seen": g.FirstSeen.UnixMilli(), "last_seen": g.LastSeen.UnixMilli(),
	}})
}

func (c *ClickHouse) ListGroups(ctx context.Context, limit int) ([]domain.Group, error) {
	sql := fmt.Sprintf("SELECT * FROM %s FINAL ORDER BY count DESC, last_seen DESC LIMIT %d",
		c.table("error_groups"), normalizeLimit(limit, 100))
	var rows []groupRow
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return nil, err
	}
	out := make([]domain.Group, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toDomain())
	}
	return out, nil
}

type incidentRow struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Status         string   `json:"status"`
	Services       []string `json:"services"`
	GroupIDs       []string `json:"group_ids"`
	EventCount     int64    `json:"event_count"`
	PerMinute      float64  `json:"per_minute"`
	AnomalyScore   float64  `json:"anomaly_score"`
	Symptoms       string   `json:"symptoms"`
	Hypothesis     string   `json:"hypothesis"`
	Timeline       string   `json:"timeline"`
	ResolutionNote string   `json:"resolution_note"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
	LastSeen       int64    `json:"last_seen"`
}

func (r incidentRow) toDomain() domain.Incident {
	inc := domain.Incident{
		ID: r.ID, Title: r.Title, Severity: r.Severity, Status: r.Status,
		Services: r.Services, GroupIDs: r.GroupIDs, EventCount: r.EventCount,
		PerMinute: r.PerMinute, AnomalyScore: r.AnomalyScore, ResolutionNote: r.ResolutionNote,
		CreatedAt: time.UnixMilli(r.CreatedAt).UTC(), UpdatedAt: time.UnixMilli(r.UpdatedAt).UTC(),
		LastSeen: time.UnixMilli(r.LastSeen).UTC(),
	}
	if r.Symptoms != "" && r.Symptoms != "null" {
		_ = json.Unmarshal([]byte(r.Symptoms), &inc.Symptoms)
	}
	if r.Timeline != "" && r.Timeline != "null" {
		_ = json.Unmarshal([]byte(r.Timeline), &inc.Timeline)
	}
	if r.Hypothesis != "" && r.Hypothesis != "null" {
		var h domain.Hypothesis
		if err := json.Unmarshal([]byte(r.Hypothesis), &h); err == nil && h.Summary != "" {
			inc.Hypothesis = &h
		}
	}
	return inc
}

func (c *ClickHouse) GetIncident(ctx context.Context, id string) (*domain.Incident, error) {
	sql := fmt.Sprintf("SELECT * FROM %s FINAL WHERE id = %s LIMIT 1", c.table("incidents"), quote(id))
	var rows []incidentRow
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	inc := rows[0].toDomain()
	return &inc, nil
}

func (c *ClickHouse) SaveIncident(ctx context.Context, inc domain.Incident) error {
	symptoms, _ := json.Marshal(inc.Symptoms)
	timeline, _ := json.Marshal(inc.Timeline)
	hypothesis := "null"
	if inc.Hypothesis != nil {
		b, err := json.Marshal(inc.Hypothesis)
		if err == nil {
			hypothesis = string(b)
		}
	}
	if inc.Services == nil {
		inc.Services = []string{}
	}
	if inc.GroupIDs == nil {
		inc.GroupIDs = []string{}
	}
	return c.insert(ctx, "incidents", []map[string]any{{
		"id": inc.ID, "title": inc.Title, "severity": inc.Severity, "status": inc.Status,
		"services": inc.Services, "group_ids": inc.GroupIDs, "event_count": inc.EventCount,
		"per_minute": inc.PerMinute, "anomaly_score": inc.AnomalyScore,
		"symptoms": string(symptoms), "hypothesis": hypothesis, "timeline": string(timeline),
		"resolution_note": inc.ResolutionNote,
		"created_at":      inc.CreatedAt.UnixMilli(), "updated_at": inc.UpdatedAt.UnixMilli(),
		"last_seen": inc.LastSeen.UnixMilli(),
	}})
}

func (c *ClickHouse) ListIncidents(ctx context.Context, status string, limit int) ([]domain.Incident, error) {
	where := "1 = 1"
	switch status {
	case "", "all":
	case "active":
		where = "status != 'resolved'"
	default:
		where = "status = " + quote(status)
	}
	sql := fmt.Sprintf("SELECT * FROM %s FINAL WHERE %s ORDER BY updated_at DESC LIMIT %d",
		c.table("incidents"), where, normalizeLimit(limit, 100))
	var rows []incidentRow
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return nil, err
	}
	out := make([]domain.Incident, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toDomain())
	}
	sortIncidents(out)
	return out, nil
}

func (c *ClickHouse) NextIncidentNumber(ctx context.Context) (int, error) {
	sql := "SELECT max(toInt32OrZero(substring(id, 5))) AS n FROM " + c.table("incidents")
	var rows []struct {
		N int `json:"n"`
	}
	if err := c.selectRows(ctx, sql, &rows); err != nil {
		return 0, err
	}
	next := 1042
	if len(rows) > 0 && rows[0].N >= next {
		next = rows[0].N + 1
	}
	return next, nil
}

func (c *ClickHouse) Stats(ctx context.Context) (domain.Stats, error) {
	out := domain.Stats{GeneratedAt: time.Now().UTC()}
	var counts []struct {
		Events    int64 `json:"events"`
		Groups    int64 `json:"groups"`
		Anomalous int64 `json:"anomalous"`
	}
	sql := fmt.Sprintf(`SELECT
		(SELECT count() FROM %s) AS events,
		(SELECT count() FROM %s FINAL) AS groups,
		(SELECT count() FROM %s FINAL WHERE anomalous = 1) AS anomalous`,
		c.table("events"), c.table("error_groups"), c.table("error_groups"))
	if err := c.selectRows(ctx, sql, &counts); err != nil {
		return out, err
	}
	if len(counts) > 0 {
		out.EventsTotal = counts[0].Events
		out.GroupsTotal = int(counts[0].Groups)
		out.AnomalousGroups = int(counts[0].Anomalous)
	}
	var rate []struct {
		N int64 `json:"n"`
	}
	since := time.Now().Add(-5 * time.Minute).UnixMilli()
	sql = fmt.Sprintf("SELECT count() AS n FROM %s WHERE ts >= %d", c.table("events"), since)
	if err := c.selectRows(ctx, sql, &rate); err == nil && len(rate) > 0 {
		out.EventsPerMinute = float64(rate[0].N) / 5
	}
	active, err := c.ListIncidents(ctx, "active", 500)
	if err != nil {
		return out, err
	}
	today := time.Now().UTC().Truncate(24 * time.Hour).UnixMilli()
	for _, inc := range active {
		out.OpenIncidents++
		if inc.Severity == domain.SeverityCritical {
			out.CriticalOpen++
		}
	}
	resolved, err := c.ListIncidents(ctx, domain.StatusResolved, 500)
	if err == nil {
		for _, inc := range resolved {
			if inc.UpdatedAt.UnixMilli() >= today {
				out.ResolvedToday++
			}
		}
	}
	return out, nil
}

func (c *ClickHouse) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/ping", nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clickhouse ping: status %d", resp.StatusCode)
	}
	return nil
}

func (c *ClickHouse) Close() error { return nil }

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

func boolToUint8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

var _ = strconv.Itoa
