package store

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// fakeClickHouse imitates the two HTTP behaviours that broke the real store:
//
//  1. It selects the database from the "database" query parameter and rejects
//     unknown ones before running the statement, exactly like ClickHouse.
//  2. Without an explicit FORMAT it answers with one JSON object per line
//     (ClickHouse's JSONEachRow), which a JSON array decoder cannot read.
type fakeClickHouse struct {
	mu              sync.Mutex
	databases       map[string]bool
	rows            map[string][]any
	statements      []string
	queries         []string
	alwaysJSONLines bool
}

// int64Columns are the columns ClickHouse quotes in JSON unless the caller
// turns output_format_json_quote_64bit_integers off.
var int64Columns = map[string]bool{
	"ts": true, "count": true, "first_seen": true, "last_seen": true,
	"event_count": true, "created_at": true, "updated_at": true,
}

// quoteInt64 turns the 64-bit integer columns into strings, which is what
// ClickHouse 24.x does by default. A decoder that expects numbers fails here.
func quoteInt64(rows []any) []any {
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		raw, err := json.Marshal(row)
		if err != nil {
			out = append(out, row)
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			out = append(out, row)
			continue
		}
		for key, value := range fields {
			if !int64Columns[key] {
				continue
			}
			if n, ok := value.(float64); ok {
				fields[key] = strconv.FormatInt(int64(n), 10)
			}
		}
		out = append(out, fields)
	}
	return out
}

func newFakeClickHouse() *fakeClickHouse {
	return &fakeClickHouse{
		databases: map[string]bool{"default": true},
		rows:      map[string][]any{},
	}
}

func (f *fakeClickHouse) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/ping" {
		_, _ = w.Write([]byte("Ok.\n"))
		return
	}
	body, _ := io.ReadAll(r.Body)
	sql := strings.TrimSpace(string(body))
	upper := strings.ToUpper(sql)
	param := r.URL.Query().Get("database")

	f.mu.Lock()
	f.statements = append(f.statements, "db="+param+" "+strings.ReplaceAll(sql, "\n", " "))
	f.queries = append(f.queries, r.URL.RawQuery)
	dbExists := f.databases[param]
	f.mu.Unlock()

	// ClickHouse resolves the database parameter before it parses the query.
	if param != "" && !dbExists {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "Code: 81. DB::Exception: Database %s does not exist. (UNKNOWN_DATABASE)", param)
		return
	}

	if strings.HasPrefix(upper, "CREATE DATABASE") {
		name := strings.TrimSpace(strings.TrimPrefix(upper, "CREATE DATABASE IF NOT EXISTS"))
		name = strings.ToLower(name)
		f.mu.Lock()
		f.databases[name] = true
		f.mu.Unlock()
		return
	}

	if strings.HasPrefix(upper, "CREATE TABLE") {
		return
	}

	if strings.HasPrefix(upper, "INSERT INTO") {
		return
	}

	table := "events"
	switch {
	case strings.Contains(upper, "ERROR_GROUPS"):
		table = "error_groups"
	case strings.Contains(upper, "INCIDENTS"):
		table = "incidents"
	}
	f.mu.Lock()
	rows := f.rows[table]
	forceLines := f.alwaysJSONLines
	f.mu.Unlock()

	// ClickHouse 24.x quotes 64-bit integers unless the caller opts out. The
	// store must set output_format_json_quote_64bit_integers=0.
	if r.URL.Query().Get("output_format_json_quote_64bit_integers") != "0" {
		rows = quoteInt64(rows)
	}

	w.Header().Set("Content-Type", "application/json")
	// The store must ask for FORMAT JSON explicitly, because default_format in
	// the URL is not a reliable contract.
	if strings.Contains(upper, "FORMAT JSON") && !forceLines {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"meta": []any{},
			"data": rows,
			"rows": len(rows),
		})
		return
	}
	// ClickHouse style line-delimited output, not a JSON array.
	for _, row := range rows {
		line, err := json.Marshal(row)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(append(line, '\n'))
	}
}

func (f *fakeClickHouse) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.statements...)
}

func (f *fakeClickHouse) recordedQueries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func groupFixture() groupRow {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return groupRow{
		ID: "fp_db", Title: "pq.Error: connection refused", Service: "checkout-api",
		ExceptionType: "pq.Error", MessageTemplate: "dial tcp <ip>: connect: connection refused",
		SampleMessage: "dial tcp 10.24.8.11:5432: connect: connection refused",
		Severity:      "critical", Count: 380, PerMinute: 60, Baseline: 2, AnomalyScore: 9,
		Anomalous: 1, IncidentID: "INC-1042",
		FirstSeen: now.Add(-5 * time.Minute).UnixMilli(), LastSeen: now.UnixMilli(),
	}
}

func incidentFixture() incidentRow {
	now := time.Now().UTC().Truncate(time.Millisecond)
	symptoms, _ := json.Marshal([]domain.Symptom{{
		GroupID: "fp_db", Title: "pq.Error: connection refused", Service: "checkout-api",
		Severity: "critical", Count: 380, PerMinute: 60, AnomalyScore: 9,
		FirstSeen: now.Add(-5 * time.Minute), LastSeen: now,
	}})
	hypothesis, _ := json.Marshal(domain.Hypothesis{
		Summary: "Database connections are exhausted.", Confidence: 0.6, Model: "rule-engine",
		Evidence: []domain.Evidence{{Source: "anomaly detector", Detail: "rate 60/min"}},
		Steps:    []string{"inspect connections"}, Caveat: "verify first",
	})
	return incidentRow{
		ID: "INC-1042", Title: "pq.Error: connection refused", Severity: "critical", Status: "open",
		Services: []string{"checkout-api", "payment-worker"}, GroupIDs: []string{"fp_db"},
		EventCount: 512, PerMinute: 88, AnomalyScore: 9,
		Symptoms: string(symptoms), Hypothesis: string(hypothesis), Timeline: "[]",
		CreatedAt: now.Add(-4 * time.Minute).UnixMilli(), UpdatedAt: now.UnixMilli(), LastSeen: now.UnixMilli(),
	}
}

// TestNewClickHouseCreatesDatabaseWithoutSelectingIt catches the schema bug:
// the store must not send its own database name on the CREATE DATABASE request.
func TestNewClickHouseCreatesDatabaseWithoutSelectingIt(t *testing.T) {
	fake := newFakeClickHouse()
	server := httptest.NewServer(fake)
	defer server.Close()

	c, err := NewClickHouse(context.Background(), server.URL, "alertmind")
	if err != nil {
		t.Fatalf("NewClickHouse failed against a ClickHouse that resolves the database parameter: %v", err)
	}
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}

	var createLine string
	for _, stmt := range fake.recorded() {
		if strings.Contains(strings.ToUpper(stmt), "CREATE DATABASE") {
			createLine = stmt
		}
	}
	if createLine == "" {
		t.Fatal("no CREATE DATABASE statement was sent")
	}
	if !strings.HasPrefix(createLine, "db=default ") {
		t.Fatalf("CREATE DATABASE used %q; it must run on the default database", createLine)
	}

	// All three tables must be created afterwards.
	created := 0
	for _, stmt := range fake.recorded() {
		if strings.Contains(strings.ToUpper(stmt), "CREATE TABLE") {
			created++
		}
	}
	if created != 3 {
		t.Fatalf("created %d tables, want 3", created)
	}
	// Exactly one CREATE DATABASE, and it must not run on the new database.
	creates := 0
	for _, stmt := range fake.recorded() {
		if strings.Contains(strings.ToUpper(stmt), "CREATE DATABASE") {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("sent %d CREATE DATABASE statements, want 1", creates)
	}
}

// TestGetGroupReadsFormattedJSON catches the decoding bug: the store must ask
// for FORMAT JSON and turn the response into a Go value.
func TestGetGroupReadsFormattedJSON(t *testing.T) {
	fake := newFakeClickHouse()
	fake.rows["error_groups"] = []any{groupFixture()}
	server := httptest.NewServer(fake)
	defer server.Close()

	c, err := NewClickHouse(context.Background(), server.URL, "alertmind")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	group, err := c.GetGroup(context.Background(), "fp_db")
	if err != nil {
		t.Fatalf("GetGroup: %v", err)
	}
	if group.ID != "fp_db" || group.Service != "checkout-api" {
		t.Fatalf("unexpected group: %+v", group)
	}
	if group.Count != 380 || !group.Anomalous {
		t.Fatalf("count or anomaly flag was lost: %+v", group)
	}
	if group.FirstSeen.IsZero() || group.LastSeen.IsZero() {
		t.Fatal("timestamps were not decoded")
	}

	usedFormat := false
	for _, stmt := range fake.recorded() {
		if strings.Contains(strings.ToUpper(stmt), "FORMAT JSON") {
			usedFormat = true
		}
		if strings.HasPrefix(stmt, "db=alertmind SELECT") && !strings.Contains(strings.ToUpper(stmt), "FORMAT JSON") {
			t.Fatalf("a SELECT was sent without FORMAT JSON: %s", stmt)
		}
	}
	if !usedFormat {
		t.Fatal("no query asked for FORMAT JSON")
	}
	askedForPlainNumbers := false
	for _, q := range fake.recordedQueries() {
		if strings.Contains(q, "output_format_json_quote_64bit_integers=0") {
			askedForPlainNumbers = true
		}
	}
	if !askedForPlainNumbers {
		t.Fatal("SELECT did not disable quoted 64-bit integers; ClickHouse 24.x quotes them and the decode fails")
	}
}

// TestListIncidentsDecodesNestedJSON checks the JSON columns inside an incident.
func TestListIncidentsDecodesNestedJSON(t *testing.T) {
	fake := newFakeClickHouse()
	fake.rows["incidents"] = []any{incidentFixture()}
	server := httptest.NewServer(fake)
	defer server.Close()

	c, err := NewClickHouse(context.Background(), server.URL, "alertmind")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	list, err := c.ListIncidents(context.Background(), "active", 10)
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("got %d incidents, want 1", len(list))
	}
	inc := list[0]
	if len(inc.Symptoms) != 1 || inc.Symptoms[0].Service != "checkout-api" {
		t.Fatalf("symptoms were not decoded: %+v", inc.Symptoms)
	}
	if inc.Hypothesis == nil || inc.Hypothesis.Summary == "" {
		t.Fatalf("hypothesis was not decoded: %+v", inc.Hypothesis)
	}
	if len(inc.Services) != 2 || len(inc.GroupIDs) != 1 {
		t.Fatalf("array columns were not decoded: %+v", inc)
	}
}

// TestReadRejectsLineDelimitedJSON documents the failure mode: if the server
// answers with JSONEachRow anyway, the store must report an error, not bad data.
func TestReadRejectsLineDelimitedJSON(t *testing.T) {
	fake := newFakeClickHouse()
	fake.rows["error_groups"] = []any{groupFixture(), groupFixture()}
	fake.alwaysJSONLines = true
	server := httptest.NewServer(fake)
	defer server.Close()

	c, err := NewClickHouse(context.Background(), server.URL, "alertmind")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := c.GetGroup(context.Background(), "fp_db"); err == nil {
		t.Fatal("expected a decode error for line-delimited JSON, got none")
	}
}

// TestServerErrorSurfaces checks that a ClickHouse error becomes a Go error.
func TestServerErrorSurfaces(t *testing.T) {
	fake := newFakeClickHouse()
	server := httptest.NewServer(fake)
	defer server.Close()

	c, err := NewClickHouse(context.Background(), server.URL, "alertmind")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// Ask for rows from a database that the fake does not know.
	if err := c.exec(context.Background(), "SELECT 1"); err != nil {
		t.Fatalf("exec on a known database failed: %v", err)
	}
	c.db = "missing_database"
	if _, err := c.ListGroups(context.Background(), 5); err == nil {
		t.Fatal("expected an UNKNOWN_DATABASE error")
	} else if !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestClickHouseRoundTrip needs a real server. Set CLICKHOUSE_TEST_URL, for
// example http://127.0.0.1:8123, to run it.
func TestClickHouseRoundTrip(t *testing.T) {
	url := os.Getenv("CLICKHOUSE_TEST_URL")
	if url == "" {
		t.Skip("set CLICKHOUSE_TEST_URL to run against a real ClickHouse")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	db := fmt.Sprintf("alertmind_test_%d", time.Now().UnixNano())
	c, err := NewClickHouse(ctx, url, db)
	if err != nil {
		t.Fatalf("create schema: %v", err)
	}
	defer func() {
		if err := c.exec(context.Background(), "DROP DATABASE IF EXISTS "+db); err != nil {
			t.Logf("cleanup failed: %v", err)
		}
	}()

	now := time.Now().UTC().Truncate(time.Millisecond)
	ev := domain.Event{
		ID: "evt_test_1", Timestamp: now, Service: "checkout-api", Severity: domain.SeverityCritical,
		Kind: "error", Message: "dial tcp 10.24.8.11:5432: connect: connection refused",
		ExceptionType: "pq.Error", Endpoint: "POST /v1/checkout", HTTPStatus: 500, DurationMS: 3200,
		Attributes: map[string]string{"db": "postgres-primary"}, Fingerprint: "fp_db", IncidentID: "INC-1042",
	}
	if err := c.SaveEvent(ctx, ev); err != nil {
		t.Fatalf("SaveEvent: %v", err)
	}
	events, err := c.ListEvents(ctx, EventQuery{IncidentID: "INC-1042", Limit: 10})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) != 1 || events[0].ID != ev.ID {
		t.Fatalf("events round trip failed: %+v", events)
	}
	if events[0].Attributes["db"] != "postgres-primary" {
		t.Fatalf("attributes were not stored: %+v", events[0].Attributes)
	}
	if !events[0].Timestamp.Equal(now) {
		t.Fatalf("timestamp changed: %v != %v", events[0].Timestamp, now)
	}

	grp := domain.Group{
		ID: "fp_db", Title: "pq.Error: connection refused", Service: "checkout-api",
		ExceptionType: "pq.Error", MessageTemplate: "dial tcp <ip>: connect: connection refused",
		SampleMessage: "dial tcp 10.24.8.11:5432: connect: connection refused",
		Severity:      "critical", Count: 380, PerMinute: 60, Baseline: 2, AnomalyScore: 9,
		Anomalous: true, IncidentID: "INC-1042",
		FirstSeen: now.Add(-5 * time.Minute), LastSeen: now,
	}
	if err := c.SaveGroup(ctx, grp); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}
	gotGroup, err := c.GetGroup(ctx, "fp_db")
	if err != nil {
		t.Fatalf("GetGroup: %v", err)
	}
	if gotGroup.Service != grp.Service || gotGroup.Count != grp.Count || !gotGroup.Anomalous {
		t.Fatalf("group round trip failed: %+v", gotGroup)
	}
	if !gotGroup.FirstSeen.Equal(grp.FirstSeen) {
		t.Fatalf("first_seen changed: %v != %v", gotGroup.FirstSeen, grp.FirstSeen)
	}

	inc := domain.Incident{
		ID: "INC-1042", Title: "pq.Error: connection refused", Severity: "critical", Status: "open",
		Services: []string{"checkout-api", "payment-worker"}, GroupIDs: []string{"fp_db"},
		EventCount: 512, PerMinute: 88, AnomalyScore: 9,
		Symptoms: []domain.Symptom{{
			GroupID: "fp_db", Title: "pq.Error: connection refused", Service: "checkout-api",
			Severity: "critical", Count: 380, PerMinute: 60, AnomalyScore: 9,
			FirstSeen: now.Add(-5 * time.Minute), LastSeen: now,
		}},
		Hypothesis: &domain.Hypothesis{
			Summary: "Database connections are exhausted.", Confidence: 0.6, Model: "rule-engine",
			Evidence: []domain.Evidence{{Source: "anomaly detector", Detail: "rate 60/min"}},
			Steps:    []string{"inspect active connections"}, Caveat: "verify first",
			GeneratedAt: now, Verified: false,
		},
		Timeline:  []domain.TimelineEntry{{At: now, Kind: "opened", Message: "first error"}},
		CreatedAt: now, UpdatedAt: now, LastSeen: now,
	}
	if err := c.SaveIncident(ctx, inc); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}
	// A second save must win, because incidents use ReplacingMergeTree.
	inc.Status = "resolved"
	inc.ResolutionNote = "pool limit raised"
	inc.UpdatedAt = now.Add(time.Second)
	if err := c.SaveIncident(ctx, inc); err != nil {
		t.Fatalf("SaveIncident update: %v", err)
	}

	gotInc, err := c.GetIncident(ctx, "INC-1042")
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if gotInc.Status != "resolved" || gotInc.ResolutionNote != "pool limit raised" {
		t.Fatalf("incident update was not applied: %+v", gotInc)
	}
	if len(gotInc.Symptoms) != 1 || gotInc.Symptoms[0].Service != "checkout-api" {
		t.Fatalf("symptoms were not stored: %+v", gotInc.Symptoms)
	}
	if gotInc.Hypothesis == nil || gotInc.Hypothesis.Summary == "" {
		t.Fatalf("hypothesis was not stored: %+v", gotInc.Hypothesis)
	}
	if len(gotInc.Timeline) != 1 {
		t.Fatalf("timeline was not stored: %+v", gotInc.Timeline)
	}

	active, err := c.ListIncidents(ctx, "active", 10)
	if err != nil {
		t.Fatalf("ListIncidents active: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("resolved incident appeared in the active list: %+v", active)
	}

	next, err := c.NextIncidentNumber(ctx)
	if err != nil {
		t.Fatalf("NextIncidentNumber: %v", err)
	}
	if next != 1043 {
		t.Fatalf("next incident number = %d, want 1043", next)
	}

	stats, err := c.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.EventsTotal != 1 || stats.GroupsTotal != 1 {
		t.Fatalf("stats look wrong: %+v", stats)
	}
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}
