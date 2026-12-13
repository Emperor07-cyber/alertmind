package ai

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// mockOpenAI records the request and answers with a fixed chat completion.
type mockOpenAI struct {
	mu       sync.Mutex
	status   int
	content  string
	rawBody  string
	requests int
	auth     string
	model    string
}

func (m *mockOpenAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.requests++
	m.rawBody = string(body)
	m.auth = r.Header.Get("Authorization")
	if r.URL.Path != "/v1/chat/completions" {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if m.status != 0 && m.status != http.StatusOK {
		m.mu.Unlock()
		w.WriteHeader(m.status)
		_, _ = w.Write([]byte(`{"error":{"message":"mock upstream failure"}}`))
		return
	}
	content := m.content
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"message": map[string]string{"content": content}}},
	})
}

func testIncident() (domain.Incident, []domain.Group, []domain.Event) {
	now := time.Now().UTC()
	inc := domain.Incident{
		ID: "INC-1042", Title: "pq.Error: database connection refused", Severity: domain.SeverityCritical,
		Status: domain.StatusOpen, Services: []string{"checkout-api", "payment-worker"},
		EventCount: 512, PerMinute: 88, AnomalyScore: 9.2, CreatedAt: now.Add(-4 * time.Minute), LastSeen: now,
	}
	groups := []domain.Group{{
		ID: "fp_db", Service: "checkout-api", ExceptionType: "pq.Error", Count: 380,
		PerMinute: 60, Baseline: 2, AnomalyScore: 9, Anomalous: true,
		MessageTemplate: "dial tcp <ip>: connect: connection refused",
		SampleMessage:   "dial tcp 10.24.8.11:5432: connect: connection refused",
	}}
	events := []domain.Event{{
		ID: "evt_1", Timestamp: now, Service: "checkout-api", Severity: domain.SeverityCritical,
		ExceptionType: "pq.Error", Message: "dial tcp 10.24.8.11:5432: connect: connection refused",
		HTTPStatus: 500, DurationMS: 3200,
	}}
	return inc, groups, events
}

func modelReply() string {
	return "```json\n" + `{
		"summary": "The primary database is refusing connections, which points to connection exhaustion or a stopped database.",
		"confidence": 0.99,
		"evidence": [
			{"source": "anomaly detector", "detail": "checkout-api rate is 60/min against a baseline of 2/min"},
			{"source": "error text", "detail": "connection refused on port 5432"}
		],
		"steps": [
			"Inspect active database connections.",
			"Compare the pool limit with the number of instances.",
			"Review recent database configuration changes."
		],
		"verified": true
	}` + "\n```"
}

func TestAnalyzeUsesMockModel(t *testing.T) {
	mock := &mockOpenAI{content: modelReply()}
	server := httptest.NewServer(mock)
	defer server.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	analyzer := New(server.URL+"/v1", "test-key", "mock-gpt", log)

	inc, groups, events := testIncident()
	hyp := analyzer.Analyze(context.Background(), inc, groups, events)

	if hyp.Model != "mock-gpt" {
		t.Fatalf("model = %q, want mock-gpt", hyp.Model)
	}
	if !strings.Contains(strings.ToLower(hyp.Summary), "database") {
		t.Fatalf("summary was not taken from the model: %q", hyp.Summary)
	}
	if len(hyp.Evidence) != 2 {
		t.Fatalf("evidence = %d, want 2", len(hyp.Evidence))
	}
	if len(hyp.Steps) != 3 {
		t.Fatalf("steps = %d, want 3", len(hyp.Steps))
	}
	// The model asked for 0.99 and claimed verification. Both must be refused.
	if hyp.Confidence != MaxConfidence {
		t.Fatalf("confidence = %v, want the cap %v", hyp.Confidence, MaxConfidence)
	}
	if hyp.Verified {
		t.Fatal("a model reply must not mark its own hypothesis verified")
	}
	if hyp.Caveat != Caveat {
		t.Fatalf("caveat = %q", hyp.Caveat)
	}
	if hyp.GeneratedAt.IsZero() {
		t.Fatal("generated_at must be set")
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.auth != "Bearer test-key" {
		t.Fatalf("authorization = %q", mock.auth)
	}
	if !strings.Contains(mock.rawBody, `"model":"mock-gpt"`) {
		t.Fatalf("request did not send the configured model: %s", mock.rawBody)
	}
	if !strings.Contains(mock.rawBody, `"response_format":{"type":"json_object"}`) {
		t.Fatalf("request did not ask for json_object: %s", mock.rawBody)
	}
	if !strings.Contains(mock.rawBody, "INC-1042") {
		t.Fatal("request did not carry the incident id as evidence")
	}
	if !strings.Contains(mock.rawBody, "dial tcp") {
		t.Fatal("request did not carry the error sample as evidence")
	}
}

func TestAnalyzeFallsBackOnServerError(t *testing.T) {
	mock := &mockOpenAI{status: http.StatusInternalServerError}
	server := httptest.NewServer(mock)
	defer server.Close()

	analyzer := New(server.URL+"/v1", "test-key", "mock-gpt", slog.New(slog.NewTextHandler(io.Discard, nil)))
	inc, groups, _ := testIncident()
	hyp := analyzer.Analyze(context.Background(), inc, groups, nil)

	if hyp.Model != "rule-engine" {
		t.Fatalf("model = %q, want the rule-engine fallback", hyp.Model)
	}
	if len(hyp.Steps) < 3 || len(hyp.Evidence) == 0 {
		t.Fatal("fallback hypothesis is incomplete")
	}
	if hyp.Verified {
		t.Fatal("fallback must be unverified")
	}
}

func TestAnalyzeFallsBackOnBrokenJSON(t *testing.T) {
	mock := &mockOpenAI{content: "I am not sure, please investigate manually."}
	server := httptest.NewServer(mock)
	defer server.Close()

	analyzer := New(server.URL+"/v1", "test-key", "mock-gpt", slog.New(slog.NewTextHandler(io.Discard, nil)))
	inc, groups, _ := testIncident()
	hyp := analyzer.Analyze(context.Background(), inc, groups, nil)

	if hyp.Model != "rule-engine" {
		t.Fatalf("model = %q, want the rule-engine fallback", hyp.Model)
	}
	if strings.TrimSpace(hyp.Summary) == "" {
		t.Fatal("fallback returned an empty summary")
	}
}

func TestAnalyzeFallsBackWhenModelReturnsNoSummary(t *testing.T) {
	mock := &mockOpenAI{content: `{"confidence": 0.5}`}
	server := httptest.NewServer(mock)
	defer server.Close()

	analyzer := New(server.URL+"/v1", "test-key", "mock-gpt", slog.New(slog.NewTextHandler(io.Discard, nil)))
	inc, groups, _ := testIncident()
	if hyp := analyzer.Analyze(context.Background(), inc, groups, nil); hyp.Model != "rule-engine" {
		t.Fatalf("model = %q, want the rule-engine fallback", hyp.Model)
	}
}

func TestAnalyzeFallsBackOnTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": modelReply()}}},
		})
	}))
	defer slow.Close()

	analyzer := New(slow.URL+"/v1", "test-key", "mock-gpt", slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	inc, groups, _ := testIncident()
	hyp := analyzer.Analyze(ctx, inc, groups, nil)
	if hyp.Model != "rule-engine" {
		t.Fatalf("model = %q, want the rule-engine fallback after a timeout", hyp.Model)
	}
}

func TestBuildEvidenceShape(t *testing.T) {
	inc, groups, events := testIncident()
	text := BuildEvidence(inc, groups, events)
	for _, want := range []string{"INC-1042", "checkout-api", "dial tcp <ip>", "anomaly_z=9.00", "heuristic, not proof"} {
		if !strings.Contains(text, want) {
			t.Errorf("evidence is missing %q:\n%s", want, text)
		}
	}
}

func TestExtractJSONVariants(t *testing.T) {
	cases := map[string]string{
		"```json\n{\"a\":1}\n```":   `{"a":1}`,
		"```\n{\"a\":1}\n```":       `{"a":1}`,
		"here you go: {\"a\":1} ok": `{"a":1}`,
	}
	for in, want := range cases {
		if got := extractJSON(in); got != want {
			t.Errorf("extractJSON(%q) = %q, want %q", in, got, want)
		}
	}
}
