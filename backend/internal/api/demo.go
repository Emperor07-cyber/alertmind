package api

import (
	"math/rand"
	"net/http"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// demoFamily describes one kind of failure used by the demo outage.
type demoFamily struct {
	service   string
	exception string
	message   string
	endpoint  string
	severity  string
	status    int
	duration  float64
	attrs     map[string]string
}

// handleDemoOutage sends a realistic burst of related errors: a database
// connection pool exhausts and the failure shows up in four services. The
// pipeline should group them into one incident.
func (s *Server) handleDemoOutage(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DemoEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "demo is disabled"})
		return
	}

	families := []demoFamily{
		{
			service: "checkout-api", exception: "pq.Error",
			message:  "dial tcp 10.24.8.11:5432: connect: connection refused",
			endpoint: "POST /v1/checkout", severity: domain.SeverityCritical, status: 500, duration: 3200,
			attrs: map[string]string{"db": "postgres-primary", "pool": "checkout-api"},
		},
		{
			service: "checkout-api", exception: "HTTPError",
			message:  "GET /v1/cart returned 500 Internal Server Error",
			endpoint: "GET /v1/cart", severity: domain.SeverityError, status: 500, duration: 2900,
			attrs: map[string]string{"upstream": "cart-service"},
		},
		{
			service: "payment-worker", exception: "sql.DBQueryError",
			message:  "job process_payment failed on payment-worker: database connection refused: pool exhausted after 30s",
			endpoint: "worker/process_payment", severity: domain.SeverityError, status: 0, duration: 30000,
			attrs: map[string]string{"queue": "payments", "attempt": "3"},
		},
		{
			service: "payments-api", exception: "UpstreamTimeout",
			message:  "payment authorization request timed out after 25000ms calling payment-worker",
			endpoint: "POST /v1/payments/authorize", severity: domain.SeverityError, status: 504, duration: 25000,
			attrs: map[string]string{"upstream": "payment-worker"},
		},
		{
			service: "web-frontend", exception: "FetchError",
			message:  "checkout page request failed: upstream checkout-api returned 500",
			endpoint: "GET /checkout", severity: domain.SeverityWarning, status: 502, duration: 1800,
			attrs: map[string]string{"upstream": "checkout-api"},
		},
	}

	// 60 events spread over the last 90 seconds, weighted towards the database.
	weights := []int{18, 14, 12, 9, 7}
	now := time.Now().UTC()
	queued := 0
	for i, fam := range families {
		for n := 0; n < weights[i]; n++ {
			ev := domain.Event{
				ID:            "evt_demo_" + randomHex(8),
				Timestamp:     now.Add(-time.Duration(90-n*3) * time.Second).Add(time.Duration(rand.Intn(900)) * time.Millisecond),
				Service:       fam.service,
				Environment:   "production",
				Severity:      fam.severity,
				Kind:          "error",
				Message:       fam.message,
				ExceptionType: fam.exception,
				Endpoint:      fam.endpoint,
				HTTPStatus:    fam.status,
				DurationMS:    fam.duration,
				TraceID:       randomHex(16),
				Attributes:    fam.attrs,
			}
			if err := s.bus.Publish(r.Context(), ev); err != nil {
				if spoolErr := s.spool.Append(ev); spoolErr != nil {
					continue
				}
			}
			queued++
		}
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"queued": queued,
		"hint":   "Open the dashboard. The events should form one incident with five related symptoms.",
	})
}
