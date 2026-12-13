package ai

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// Heuristic is the offline fallback analyst. It maps well known failure
// families to plausible causes and standard investigation steps, and it always
// reports low confidence because it cannot see the wider system.
func Heuristic(inc domain.Incident, groups []domain.Group) domain.Hypothesis {
	text := strings.ToLower(inc.Title)
	for _, g := range groups {
		text += " " + strings.ToLower(g.ExceptionType+" "+g.MessageTemplate)
	}

	hyp := domain.Hypothesis{
		Model:       "rule-engine",
		GeneratedAt: time.Now().UTC(),
		Verified:    false,
		Caveat:      Caveat,
	}
	confidence := 0.25
	var evidence []domain.Evidence

	switch {
	case containsAny(text, "database", "postgres", "mysql", "clickhouse", "connection pool", "pool exhausted", "sql"):
		hyp.Summary = "A shared database dependency is probably unhealthy. Connection exhaustion, pool limits or a slow database can produce API, worker and payment failures at the same time."
		hyp.Steps = []string{
			"Inspect active and idle database connections (pg_stat_activity or the managed equivalent).",
			"Compare the connection pool limit with the number of application instances.",
			"Review database configuration and deploy events from the last two hours.",
			"Look for long-running transactions or locks that hold connections open.",
		}
		confidence = 0.45
	case containsAny(text, "timeout", "timed out", "deadline exceeded"):
		hyp.Summary = "A downstream dependency is too slow. Timeouts in callers are probably symptoms of one saturated or unreachable dependency."
		hyp.Steps = []string{
			"Compare p50, p95 and p99 latency for the affected endpoint with the previous hour.",
			"Identify the slowest downstream call in a failing trace.",
			"Check CPU, memory and event-loop saturation on the dependency.",
			"Confirm whether timeouts started after a deploy or a traffic change.",
		}
		confidence = 0.4
	case containsAny(text, "out of memory", "oom", "memory", "heap"):
		hyp.Summary = "Memory pressure is likely. One process near its memory limit can cause restarts, dropped work and upstream 5xx errors."
		hyp.Steps = []string{
			"Check memory use per instance and container limits.",
			"Look for restart or exit-code 137 events in the incident window.",
			"Capture a heap profile from the affected service.",
			"Compare request volume with memory growth.",
		}
		confidence = 0.4
	case containsAny(text, "connection refused", "unreachable", "reset by peer", "dns", "network"):
		hyp.Summary = "A network path or service endpoint is failing. Callers report connection errors that are probably symptoms of one unreachable dependency."
		hyp.Steps = []string{
			"Resolve the dependency host name and check DNS answers from inside the cluster.",
			"Test TCP connectivity to the dependency port from the affected pods.",
			"Review recent network policy, security group or service discovery changes.",
			"Confirm the dependency reports healthy on its own health endpoint.",
		}
		confidence = 0.4
	case containsAny(text, "auth", "unauthorized", "forbidden", "token", "401", "403"):
		hyp.Summary = "An authentication or authorization step is failing, probably because of an expired or rotated credential."
		hyp.Steps = []string{
			"Check expiry timestamps of the credentials used by the affected service.",
			"Review secret rotation events in the incident window.",
			"Call the failing endpoint with a known good credential.",
			"Compare scopes and permissions with the last known working configuration.",
		}
		confidence = 0.35
	case containsAny(text, "queue", "backlog", "consumer", "nats", "kafka", "job"):
		hyp.Summary = "The messaging layer is probably stalled. A growing backlog or a stopped consumer group produces delayed jobs and worker errors."
		hyp.Steps = []string{
			"Check consumer lag and the number of unacknowledged messages.",
			"Confirm the consumer group has live members.",
			"Look for poison messages that are redelivered repeatedly.",
			"Compare producer and consumer rates during the incident.",
		}
		confidence = 0.35
	default:
		hyp.Summary = "The evidence is not enough to name a cause. Several services report failures in the same window, which suggests a shared dependency, but no specific dependency can be inferred yet."
		hyp.Steps = []string{
			"Open a failing trace and follow it to the first failing span.",
			"Compare the incident start time with deploys, config changes and infrastructure events.",
			"Check whether the failures share a host, a zone or a dependency.",
			"Collect more events for the affected services to strengthen the signal.",
		}
		confidence = 0.2
	}

	// Evidence from the data itself.
	if len(groups) > 0 {
		total := int64(0)
		services := map[string]bool{}
		for _, g := range groups {
			total += g.Count
			services[g.Service] = true
			if g.Anomalous {
				evidence = append(evidence, domain.Evidence{
					Source: "anomaly detector",
					Detail: fmt.Sprintf("%s rate is %.0f/min against a baseline of %.1f/min (z=%.1f).",
						g.Service, g.PerMinute, g.Baseline, g.AnomalyScore),
				})
			}
		}
		evidence = append(evidence, domain.Evidence{
			Source: "grouping",
			Detail: fmt.Sprintf("%d related error groups, %d events, %d services in one incident.", len(groups), total, len(services)),
		})
		if len(services) > 1 {
			confidence = math.Min(MaxConfidence, confidence+0.15)
			evidence = append(evidence, domain.Evidence{
				Source: "correlation",
				Detail: fmt.Sprintf("Failures appear in %d services at the same time, which points to a shared dependency.", len(services)),
			})
		}
	}
	if len(evidence) == 0 {
		evidence = append(evidence, domain.Evidence{
			Source: "pipeline",
			Detail: "Only one error group is attached and no anomaly was detected yet.",
		})
	}
	hyp.Evidence = evidence
	hyp.Confidence = math.Round(math.Min(confidence, MaxConfidence)*100) / 100
	return hyp
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
