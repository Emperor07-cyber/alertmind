// Package domain holds the core data types shared by every AlertMind service.
package domain

import "time"

// Severity levels, from least to most urgent.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityError    = "error"
	SeverityCritical = "critical"
)

// Incident states.
const (
	StatusOpen          = "open"
	StatusInvestigating = "investigating"
	StatusResolved      = "resolved"
)

// Event is one monitoring signal sent by a customer application.
type Event struct {
	ID            string            `json:"id"`
	Timestamp     time.Time         `json:"timestamp"`
	Service       string            `json:"service"`
	Environment   string            `json:"environment,omitempty"`
	Severity      string            `json:"severity"`
	Kind          string            `json:"kind,omitempty"`
	Message       string            `json:"message"`
	ExceptionType string            `json:"exception_type,omitempty"`
	StackTrace    string            `json:"stack_trace,omitempty"`
	TraceID       string            `json:"trace_id,omitempty"`
	SpanID        string            `json:"span_id,omitempty"`
	Endpoint      string            `json:"endpoint,omitempty"`
	HTTPStatus    int               `json:"http_status,omitempty"`
	DurationMS    float64           `json:"duration_ms,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`

	// Derived by the processing pipeline.
	Fingerprint string `json:"fingerprint,omitempty"`
	GroupID     string `json:"group_id,omitempty"`
	IncidentID  string `json:"incident_id,omitempty"`
}

// Group is a cluster of similar errors (one fingerprint).
type Group struct {
	ID              string    `json:"id"`
	Title           string    `json:"title"`
	Service         string    `json:"service"`
	ExceptionType   string    `json:"exception_type,omitempty"`
	MessageTemplate string    `json:"message_template"`
	SampleMessage   string    `json:"sample_message"`
	Severity        string    `json:"severity"`
	Count           int64     `json:"count"`
	PerMinute       float64   `json:"per_minute"`
	Baseline        float64   `json:"baseline_per_minute"`
	AnomalyScore    float64   `json:"anomaly_score"`
	Anomalous       bool      `json:"anomalous"`
	IncidentID      string    `json:"incident_id,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
}

// Symptom is a group attached to an incident.
type Symptom struct {
	GroupID      string    `json:"group_id"`
	Title        string    `json:"title"`
	Service      string    `json:"service"`
	Severity     string    `json:"severity"`
	Count        int64     `json:"count"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	AnomalyScore float64   `json:"anomaly_score"`
	PerMinute    float64   `json:"per_minute"`
}

// Evidence is one fact that supports or contradicts a hypothesis.
type Evidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
}

// Hypothesis is an AI proposal. It is never a confirmed root cause.
type Hypothesis struct {
	Summary     string     `json:"summary"`
	Confidence  float64    `json:"confidence"`
	Evidence    []Evidence `json:"evidence"`
	Steps       []string   `json:"steps"`
	Model       string     `json:"model"`
	GeneratedAt time.Time  `json:"generated_at"`
	Verified    bool       `json:"verified"`
	Caveat      string     `json:"caveat"`
}

// TimelineEntry records a state change on an incident.
type TimelineEntry struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

// Incident collects related symptoms that probably share a cause.
type Incident struct {
	ID             string          `json:"id"`
	Title          string          `json:"title"`
	Severity       string          `json:"severity"`
	Status         string          `json:"status"`
	Services       []string        `json:"services"`
	GroupIDs       []string        `json:"group_ids"`
	EventCount     int64           `json:"event_count"`
	PerMinute      float64         `json:"per_minute"`
	AnomalyScore   float64         `json:"anomaly_score"`
	Symptoms       []Symptom       `json:"symptoms"`
	Hypothesis     *Hypothesis     `json:"hypothesis,omitempty"`
	HypothesisBusy bool            `json:"hypothesis_busy"`
	Timeline       []TimelineEntry `json:"timeline"`
	ResolutionNote string          `json:"resolution_note,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	LastSeen       time.Time       `json:"last_seen"`
}

// Stats are aggregate numbers for the dashboard header.
type Stats struct {
	EventsTotal     int64     `json:"events_total"`
	EventsPerMinute float64   `json:"events_per_minute"`
	GroupsTotal     int       `json:"groups_total"`
	OpenIncidents   int       `json:"open_incidents"`
	CriticalOpen    int       `json:"critical_open"`
	AnomalousGroups int       `json:"anomalous_groups"`
	ResolvedToday   int       `json:"resolved_today"`
	GeneratedAt     time.Time `json:"generated_at"`
}

// SeverityRank maps a severity name to a number for comparisons.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityError:
		return 2
	case SeverityWarning:
		return 1
	default:
		return 0
	}
}

// MaxSeverity returns the more urgent of two severities.
func MaxSeverity(a, b string) string {
	if SeverityRank(b) > SeverityRank(a) {
		return b
	}
	if a == "" {
		return b
	}
	return a
}

// EscalateSeverity moves one step up the severity ladder.
func EscalateSeverity(s string) string {
	switch s {
	case SeverityCritical:
		return SeverityCritical
	case SeverityError:
		return SeverityCritical
	case SeverityWarning:
		return SeverityError
	default:
		return SeverityWarning
	}
}

// NormalizeSeverity returns a known severity name for any input.
func NormalizeSeverity(s string) string {
	switch s {
	case SeverityInfo, SeverityWarning, SeverityError, SeverityCritical:
		return s
	case "fatal", "panic", "emerg":
		return SeverityCritical
	case "err", "high":
		return SeverityError
	case "warn", "medium":
		return SeverityWarning
	default:
		return SeverityError
	}
}
