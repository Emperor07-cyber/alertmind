package grouping

import (
	"testing"
	"time"
)

func TestTemplateRemovesVolatileParts(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Dial tcp 10.0.0.5:5432: connect: connection refused", "dial tcp <ip>: connect: connection refused"},
		{"Order 88213 payment failed after 2500ms", "order <n> payment failed after <n>"},
		{"user_7f3a9b2c-1111-2222-3333-444455556666 not found", "user_<uuid> not found"},
	}
	for _, c := range cases {
		if got := Template(c.in); got != c.want {
			t.Errorf("Template(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFingerprintIsStableAcrossValues(t *testing.T) {
	a, ta := Fingerprint("checkout", "timeout", "Payment request 1234 timed out after 300ms", "")
	b, tb := Fingerprint("checkout", "timeout", "Payment request 9988 timed out after 120ms", "")
	if a != b {
		t.Fatalf("fingerprints differ: %s vs %s (%s / %s)", a, b, ta, tb)
	}
	if ta != tb {
		t.Fatalf("templates differ: %q vs %q", ta, tb)
	}
}

func TestFingerprintSeparatesServices(t *testing.T) {
	a, _ := Fingerprint("checkout", "timeout", "db timeout", "")
	b, _ := Fingerprint("billing", "timeout", "db timeout", "")
	if a == b {
		t.Fatal("different services must not share a fingerprint")
	}
}

func TestTopFrame(t *testing.T) {
	js := "Error: boom\n    at checkout (/app/src/pay.ts:42:11)\n    at next"
	if got := TopFrame(js); got != "/app/src/pay.ts" && got != "checkout" {
		t.Fatalf("unexpected frame %q", got)
	}
	goStack := "goroutine 1 [running]:\nmain.(*Server).handle(0xc000)\n\t/app/internal/server.go:88 +0x1d"
	if got := TopFrame(goStack); got == "" {
		t.Fatal("empty frame for Go stack")
	}
}

func TestSimilarity(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	_ = now
	if Similarity("database connection refused pool exhausted", "database connection refused") < 0.5 {
		t.Fatal("expected a high overlap")
	}
	if Similarity("disk full", "oauth token expired") > 0.2 {
		t.Fatal("expected no overlap")
	}
}
