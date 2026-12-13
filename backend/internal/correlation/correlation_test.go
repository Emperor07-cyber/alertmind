package correlation

import (
	"testing"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

func incident() domain.Incident {
	now := time.Now().UTC()
	return domain.Incident{
		ID:        "INC-1042",
		Severity:  domain.SeverityCritical,
		Services:  []string{"api"},
		GroupIDs:  []string{"fp_db"},
		CreatedAt: now,
		LastSeen:  now,
		Symptoms: []domain.Symptom{{
			GroupID: "fp_db", Title: "database connection refused: pool exhausted", Service: "api",
		}},
	}
}

func TestRelatedDatabaseErrorJoins(t *testing.T) {
	inc := incident()
	grp := domain.Group{
		ID: "fp_worker", Service: "worker", FirstSeen: time.Now(),
		ExceptionType:   "sql.DBQueryError",
		MessageTemplate: "database connection refused: pool exhausted in worker",
	}
	score, reasons := Score(inc, grp, nil, 300)
	if score < Threshold {
		t.Fatalf("score %v below threshold %v (reasons %v)", score, Threshold, reasons)
	}
	if len(reasons) == 0 {
		t.Fatal("expected reasons")
	}
}

func TestUnrelatedErrorStaysSeparate(t *testing.T) {
	inc := incident()
	grp := domain.Group{
		ID: "fp_ui", Service: "web", FirstSeen: time.Now(),
		ExceptionType: "RenderError", MessageTemplate: "react hook order changed in cart widget",
	}
	if score, _ := Score(inc, grp, nil, 300); score >= Threshold {
		t.Fatalf("unrelated group scored %v, want below %v", score, Threshold)
	}
}

func TestMentionedServiceJoinsAcrossServices(t *testing.T) {
	inc := incident()
	grp := domain.Group{
		ID: "fp_web", Service: "web", FirstSeen: time.Now(), Anomalous: true,
		ExceptionType:   "RenderError",
		MessageTemplate: "checkout page request failed: upstream checkout-api returned 500",
	}
	score, reasons := Score(inc, grp, nil, 300)
	if score < Threshold {
		t.Fatalf("score %v below threshold %v (reasons %v)", score, Threshold, reasons)
	}
}

func TestWindow(t *testing.T) {
	inc := incident()
	near := domain.Group{FirstSeen: inc.LastSeen.Add(2 * time.Minute)}
	far := domain.Group{FirstSeen: inc.LastSeen.Add(30 * time.Minute)}
	if !InWindow(inc, near, 300) {
		t.Fatal("2 minutes apart should be inside a 5 minute window")
	}
	if InWindow(inc, far, 300) {
		t.Fatal("30 minutes apart should be outside a 5 minute window")
	}
}
