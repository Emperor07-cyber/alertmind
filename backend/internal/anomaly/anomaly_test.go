package anomaly

import (
	"testing"
	"time"
)

func TestScoreQuietWindow(t *testing.T) {
	w := NewWindow(30)
	base := time.Unix(1_700_000_000, 0).UTC()
	for i := 1; i <= 20; i++ {
		w.Add(base.Add(time.Duration(i)*time.Minute), 1)
	}
	cur, bl, score, spike := w.Add(base.Add(21*time.Minute), 1)
	if cur != 1 {
		t.Fatalf("current = %v, want 1", cur)
	}
	if bl < 0.5 || bl > 1.5 {
		t.Fatalf("baseline = %v, want about 1", bl)
	}
	if score > 3 || spike {
		t.Fatalf("unexpected spike: score=%v spike=%v", score, spike)
	}
}

func TestDetectsBurst(t *testing.T) {
	w := NewWindow(30)
	base := time.Unix(1_700_000_000, 0).UTC()
	for i := 1; i <= 20; i++ {
		w.Add(base.Add(time.Duration(i)*time.Minute), 2)
	}
	var spike bool
	for i := 0; i < 40; i++ {
		_, _, _, spike = w.Add(base.Add(21*time.Minute), 1)
	}
	if !spike {
		t.Fatal("expected a spike on a 40x burst")
	}
}

func TestNewGroupBurstIsAnomalous(t *testing.T) {
	w := NewWindow(30)
	now := time.Now()
	spike := false
	for i := 0; i < 30; i++ {
		_, _, _, spike = w.Add(now, 1)
	}
	if !spike {
		t.Fatal("a brand new group with 30 events in one minute is an anomaly")
	}
}
