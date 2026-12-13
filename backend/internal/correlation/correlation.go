// Package correlation decides whether a new error group is a symptom of an
// incident that is already open, or the start of a separate incident.
package correlation

import (
	"strings"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
	"github.com/Emperor07-cyber/alertmind/backend/internal/grouping"
)

// Threshold is the score above which a group joins an open incident.
const Threshold = 45.0

type signal struct {
	name   string
	weight float64
	why    string
}

// Score returns how strongly a group belongs to an incident (0..100+) and the
// reasons for the decision. The reasons are shown in the UI, so a developer can
// audit why two failures were linked.
func Score(inc domain.Incident, grp domain.Group, now interface{ Unix() int64 }, _ int) (float64, []string) {
	_ = now
	score := 0.0
	var reasons []string

	// Already part of this incident: strongest possible signal.
	for _, id := range inc.GroupIDs {
		if id == grp.ID {
			return 100, []string{"group already belongs to this incident"}
		}
	}

	sameService := false
	for _, s := range inc.Services {
		if s == grp.Service {
			sameService = true
			break
		}
	}
	if sameService {
		score += 30
		reasons = append(reasons, "same service as the incident")
	}

	// Same failure family (database, timeout, network, auth ...).
	if family(grp) != "" && family(grp) == incidentFamily(inc) {
		score += 25
		reasons = append(reasons, "same failure family: "+family(grp))
	}

	// Similar error text to any symptom already linked.
	title := grp.Title
	if title == "" {
		title = grouping.Title(grp.ExceptionType, grp.MessageTemplate)
	}
	best := 0.0
	for _, sym := range inc.Symptoms {
		if s := grouping.Similarity(sym.Title, title); s > best {
			best = s
		}
	}
	if best >= 0.5 {
		score += 30
		reasons = append(reasons, "similar error text to a linked symptom")
	} else if best >= 0.3 {
		score += 15
		reasons = append(reasons, "partly similar error text")
	}

	// Same endpoint, for request level errors.
	for _, sym := range inc.Symptoms {
		if sym.Service == grp.Service && sym.Title == title {
			score += 10
			break
		}
	}

	// The error text names a service that is already in the incident. This is
	// a strong signal: callers usually put the failing dependency in the message.
	if svc := mentionedService(inc.Services, grp.MessageTemplate, title); svc != "" {
		score += 30
		reasons = append(reasons, "error text names "+svc+", which is already in this incident")
	}

	// Two groups that are both above their baseline in the same window are
	// more likely to share a cause than two quiet groups.
	if grp.Anomalous {
		score += 15
		reasons = append(reasons, "group is above its own baseline")
	}

	// The incident is already bursting and this error appeared at the same time.
	// Errors that arrive together during a spike are usually connected.
	if isBursting(inc, grp) {
		score += 15
		reasons = append(reasons, "incident is bursting and this error appeared in the same window")
	}

	// Critical incidents attract related errors in a wider window. This is
	// deliberate: during an outage it is better to show one incident with many
	// symptoms than many disconnected alerts.
	if inc.Severity == domain.SeverityCritical {
		score += 10
		reasons = append(reasons, "active critical incident near the same time")
	}

	return score, reasons
}

// isBursting reports whether the incident has a symptom above its baseline and
// the new group started within two minutes of the last symptom.
func isBursting(inc domain.Incident, grp domain.Group) bool {
	delta := grp.FirstSeen.Sub(inc.LastSeen).Seconds()
	if delta < 0 {
		delta = -delta
	}
	if delta > 120 {
		return false
	}
	for _, sym := range inc.Symptoms {
		if sym.AnomalyScore >= 1 {
			return true
		}
	}
	return false
}

// mentionedService returns the first incident service named in the error text.
func mentionedService(services []string, texts ...string) string {
	lowered := make([]string, len(texts))
	for i, t := range texts {
		lowered[i] = strings.ToLower(t)
	}
	for _, svc := range services {
		s := strings.ToLower(strings.TrimSpace(svc))
		if len(s) < 3 {
			continue
		}
		for _, t := range lowered {
			if strings.Contains(t, s) {
				return svc
			}
		}
	}
	return ""
}

// InWindow reports whether the group's last error is close enough in time to
// an incident to be considered related.
func InWindow(inc domain.Incident, grp domain.Group, windowSeconds int64) bool {
	if windowSeconds <= 0 {
		windowSeconds = 300
	}
	ref := inc.LastSeen
	if ref.IsZero() {
		ref = inc.CreatedAt
	}
	delta := grp.FirstSeen.Sub(ref).Seconds()
	if delta < 0 {
		delta = -delta
	}
	return delta <= float64(windowSeconds)
}

func family(g domain.Group) string {
	text := strings.ToLower(g.ExceptionType + " " + g.MessageTemplate)
	switch {
	case containsAny(text, "database", "sql", "postgres", "mysql", "clickhouse", "connection pool", "conn"):
		return "database"
	case containsAny(text, "timeout", "deadline exceeded", "timed out"):
		return "timeout"
	case containsAny(text, "oom", "out of memory", "memory", "heap"):
		return "memory"
	case containsAny(text, "dns", "network", "unreachable", "connection refused", "reset by peer", "socket"):
		return "network"
	case containsAny(text, "auth", "unauthorized", "forbidden", "token", "401", "403"):
		return "auth"
	case containsAny(text, "queue", "nats", "kafka", "backlog", "consumer"):
		return "messaging"
	}
	return ""
}

func incidentFamily(inc domain.Incident) string {
	for _, s := range inc.Symptoms {
		if f := family(domain.Group{ExceptionType: s.Title, MessageTemplate: s.Title}); f != "" {
			return f
		}
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
