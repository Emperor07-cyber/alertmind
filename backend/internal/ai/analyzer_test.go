package ai

import (
	"strings"
	"testing"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

func sample() (domain.Incident, []domain.Group) {
	now := time.Now().UTC()
	inc := domain.Incident{
		ID: "INC-1042", Title: "pq.Error: database connection refused: pool exhausted",
		Severity: domain.SeverityCritical, Status: domain.StatusOpen,
		Services: []string{"api", "worker"}, EventCount: 900, PerMinute: 120,
		CreatedAt: now.Add(-3 * time.Minute), LastSeen: now,
	}
	groups := []domain.Group{
		{ID: "a", Service: "api", ExceptionType: "pq.Error", MessageTemplate: "database connection refused: pool exhausted", Count: 600, PerMinute: 80, Baseline: 2, AnomalyScore: 12, Anomalous: true},
		{ID: "b", Service: "worker", ExceptionType: "timeout", MessageTemplate: "job failed: database connection timed out", Count: 300, PerMinute: 40, Baseline: 1, AnomalyScore: 9, Anomalous: true},
	}
	return inc, groups
}

func TestHeuristicNamesDatabaseCause(t *testing.T) {
	inc, groups := sample()
	hyp := Heuristic(inc, groups)
	if !strings.Contains(strings.ToLower(hyp.Summary), "database") {
		t.Fatalf("summary should mention the database: %q", hyp.Summary)
	}
	if len(hyp.Steps) < 3 {
		t.Fatalf("expected investigation steps, got %d", len(hyp.Steps))
	}
	if len(hyp.Evidence) == 0 {
		t.Fatal("expected evidence")
	}
	if hyp.Confidence > MaxConfidence {
		t.Fatalf("confidence %v above cap %v", hyp.Confidence, MaxConfidence)
	}
	if hyp.Verified {
		t.Fatal("a hypothesis must never start verified")
	}
	if hyp.Caveat == "" {
		t.Fatal("expected a caveat")
	}
}

func TestHeuristicUnclearIncident(t *testing.T) {
	inc := domain.Incident{ID: "INC-9", Title: "Something odd happened", Services: []string{"web"}}
	hyp := Heuristic(inc, nil)
	if hyp.Confidence > 0.3 {
		t.Fatalf("weak evidence must give low confidence, got %v", hyp.Confidence)
	}
	if len(hyp.Steps) < 3 {
		t.Fatal("expected generic investigation steps")
	}
}

func TestSanitizeCapsConfidence(t *testing.T) {
	hyp := sanitize(domain.Hypothesis{Summary: "x", Confidence: 0.99})
	if hyp.Confidence != MaxConfidence {
		t.Fatalf("confidence = %v, want %v", hyp.Confidence, MaxConfidence)
	}
	if hyp.Verified {
		t.Fatal("sanitize must clear verification")
	}
}

func TestExtractJSONFromFence(t *testing.T) {
	got := extractJSON("```json\n{\"summary\":\"x\"}\n```")
	if got != `{"summary":"x"}` {
		t.Fatalf("got %q", got)
	}
}
