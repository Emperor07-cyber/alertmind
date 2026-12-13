// Package engine is the processing pipeline: it groups events, correlates
// them into incidents, scores anomalies and asks the AI for a hypothesis.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/ai"
	"github.com/Emperor07-cyber/alertmind/backend/internal/anomaly"
	"github.com/Emperor07-cyber/alertmind/backend/internal/bus"
	"github.com/Emperor07-cyber/alertmind/backend/internal/correlation"
	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
	"github.com/Emperor07-cyber/alertmind/backend/internal/grouping"
	"github.com/Emperor07-cyber/alertmind/backend/internal/store"
	"github.com/Emperor07-cyber/alertmind/backend/internal/stream"
	"github.com/Emperor07-cyber/alertmind/backend/internal/telemetry"
)

const maxTimeline = 60

// Engine owns the write path of an incident.
type Engine struct {
	store    store.Store
	analyzer *ai.Analyzer
	hub      *stream.Hub
	log      *slog.Logger

	mu           sync.Mutex
	windows      map[string]*anomaly.Window
	lastUsed     map[string]time.Time
	anomalyFired map[string]bool
	aiQueue      chan string

	correlationWindow int64
}

// New builds an engine.
func New(st store.Store, analyzer *ai.Analyzer, hub *stream.Hub, correlationWindow int64, log *slog.Logger) *Engine {
	if correlationWindow <= 0 {
		correlationWindow = 300
	}
	return &Engine{
		store:             st,
		analyzer:          analyzer,
		hub:               hub,
		log:               log,
		windows:           map[string]*anomaly.Window{},
		lastUsed:          map[string]time.Time{},
		anomalyFired:      map[string]bool{},
		aiQueue:           make(chan string, 256),
		correlationWindow: correlationWindow,
	}
}

// Run consumes events until the context is cancelled.
func (e *Engine) Run(ctx context.Context, b bus.Bus) error {
	return b.Consume(ctx, func(ev domain.Event) error {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := e.Handle(c, ev); err != nil {
			e.log.Error("event handling failed", "event", ev.ID, "service", ev.Service, "error", err)
			return err
		}
		return nil
	})
}

// StartAIAnalysis starts background workers for hypothesis generation.
func (e *Engine) StartAIAnalysis(ctx context.Context, workers int) {
	if workers < 1 {
		workers = 1
	}
	for i := 0; i < workers; i++ {
		go e.aiWorker(ctx)
	}
	go e.pruneWindows(ctx)
}

// Handle processes one raw event end to end.
func (e *Engine) Handle(ctx context.Context, ev domain.Event) error {
	ctx, span := telemetry.Start(ctx, "engine.handle",
		telemetryAttr("event.service", ev.Service))
	defer span.End()

	now := time.Now().UTC()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	if ev.Service == "" {
		ev.Service = "unknown"
	}
	ev.Severity = domain.NormalizeSeverity(ev.Severity)

	fp, template := grouping.Fingerprint(ev.Service, ev.ExceptionType, ev.Message, ev.StackTrace)
	ev.Fingerprint = fp
	ev.GroupID = fp

	current, baseline, score, spike := e.window(fp).Add(ev.Timestamp, 1)

	e.mu.Lock()

	// Escalate and write a timeline entry only when the group first crosses the
	// anomaly threshold, not on every event of the burst.
	spikeEvent := spike && !e.anomalyFired[fp]
	if spike {
		e.anomalyFired[fp] = true
	} else {
		delete(e.anomalyFired, fp)
	}

	grp, err := e.store.GetGroup(ctx, fp)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		e.mu.Unlock()
		return fmt.Errorf("load group: %w", err)
	}
	if grp == nil {
		grp = &domain.Group{
			ID:              fp,
			Service:         ev.Service,
			ExceptionType:   ev.ExceptionType,
			MessageTemplate: template,
			SampleMessage:   ev.Message,
			Severity:        ev.Severity,
			FirstSeen:       ev.Timestamp,
		}
	}
	grp.Count++
	grp.Title = grouping.Title(grp.ExceptionType, grp.MessageTemplate)
	grp.LastSeen = laterOf(grp.LastSeen, ev.Timestamp)
	grp.Severity = domain.MaxSeverity(grp.Severity, ev.Severity)
	grp.PerMinute = current
	grp.Baseline = baseline
	grp.AnomalyScore = score
	grp.Anomalous = spike
	if grp.SampleMessage == "" {
		grp.SampleMessage = ev.Message
	}

	var inc *domain.Incident
	var linkReasons []string

	if grp.IncidentID != "" {
		if existing, err := e.store.GetIncident(ctx, grp.IncidentID); err == nil && existing.Status != domain.StatusResolved {
			inc = existing
		}
	}
	if inc == nil {
		inc, linkReasons = e.findIncident(ctx, *grp)
	}
	created := false
	newSymptom := false
	if inc == nil {
		inc, err = e.newIncident(ctx, *grp, ev, now)
		if err != nil {
			e.mu.Unlock()
			return err
		}
		created = true
	} else {
		newSymptom = e.attach(inc, *grp, ev, linkReasons, spikeEvent, now)
	}

	grp.IncidentID = inc.ID
	ev.IncidentID = inc.ID
	ev.GroupID = fp

	if err := e.store.SaveGroup(ctx, *grp); err != nil {
		e.mu.Unlock()
		return fmt.Errorf("save group: %w", err)
	}
	if err := e.store.SaveIncident(ctx, *inc); err != nil {
		e.mu.Unlock()
		return fmt.Errorf("save incident: %w", err)
	}
	if err := e.store.SaveEvent(ctx, ev); err != nil {
		e.mu.Unlock()
		return fmt.Errorf("save event: %w", err)
	}

	// Refresh the analysis when new evidence appears: a new symptom, or a
	// hypothesis that was written before the incident grew.
	thinEvidence := inc.Hypothesis != nil && len(inc.Hypothesis.Evidence) < len(inc.Symptoms)
	needsAnalysis := !inc.HypothesisBusy && (inc.Hypothesis == nil ||
		(newSymptom && (thinEvidence || time.Since(inc.Hypothesis.GeneratedAt) > time.Minute)) ||
		(spikeEvent && thinEvidence) ||
		(spikeEvent && time.Since(inc.Hypothesis.GeneratedAt) > 10*time.Minute))
	if needsAnalysis {
		inc.HypothesisBusy = true
		_ = e.store.SaveIncident(ctx, *inc)
	}

	payload := *inc
	e.mu.Unlock()

	e.hub.Broadcast("incident.updated", &payload)
	if created {
		e.log.Info("incident opened", "id", payload.ID, "service", ev.Service, "title", payload.Title)
	}
	if needsAnalysis {
		select {
		case e.aiQueue <- payload.ID:
		default:
			e.log.Warn("ai queue is full, skipping analysis", "incident", payload.ID)
		}
	}
	return nil
}

// findIncident picks the open incident that best matches the group.
// It returns the correlation reasons so the UI can explain the link.
func (e *Engine) findIncident(ctx context.Context, grp domain.Group) (*domain.Incident, []string) {
	active, err := e.store.ListIncidents(ctx, "active", 100)
	if err != nil {
		e.log.Warn("list incidents for correlation failed", "error", err)
		return nil, nil
	}
	bestScore := 0.0
	var best *domain.Incident
	var bestReasons []string
	for i := range active {
		inc := active[i]
		if !correlation.InWindow(inc, grp, e.correlationWindow) {
			continue
		}
		score, reasons := correlation.Score(inc, grp, nil, int(e.correlationWindow))
		if score > bestScore {
			bestScore = score
			best = &active[i]
			bestReasons = reasons
		}
	}
	if best == nil || bestScore < correlation.Threshold {
		return nil, nil
	}
	return best, bestReasons
}

func (e *Engine) newIncident(ctx context.Context, grp domain.Group, ev domain.Event, now time.Time) (*domain.Incident, error) {
	number, err := e.store.NextIncidentNumber(ctx)
	if err != nil {
		number = 1042
	}
	severity := grp.Severity
	if grp.Anomalous {
		severity = domain.EscalateSeverity(severity)
	}
	inc := &domain.Incident{
		ID:           fmt.Sprintf("INC-%d", number),
		Title:        grouping.Title(grp.ExceptionType, grp.MessageTemplate),
		Severity:     severity,
		Status:       domain.StatusOpen,
		Services:     []string{grp.Service},
		GroupIDs:     []string{grp.ID},
		EventCount:   1,
		PerMinute:    grp.PerMinute,
		AnomalyScore: grp.AnomalyScore,
		Symptoms: []domain.Symptom{{
			GroupID: grp.ID, Title: grp.Title, Service: grp.Service, Severity: grp.Severity,
			Count: grp.Count, FirstSeen: grp.FirstSeen, LastSeen: grp.LastSeen,
			AnomalyScore: grp.AnomalyScore, PerMinute: grp.PerMinute,
		}},
		CreatedAt: now,
		UpdatedAt: now,
		LastSeen:  ev.Timestamp,
		Timeline: []domain.TimelineEntry{{
			At: now, Kind: "opened",
			Message: fmt.Sprintf("First error seen in %s: %s", grp.Service, grp.Title),
		}},
	}
	if grp.Anomalous {
		inc.Timeline = appendTimeline(inc.Timeline, domain.TimelineEntry{
			At: now, Kind: "anomaly",
			Message: fmt.Sprintf("Error rate is %.0f/min against a baseline of %.1f/min (z=%.1f).", grp.PerMinute, grp.Baseline, grp.AnomalyScore),
		})
	}
	return inc, nil
}

// attach adds or updates the group as a symptom. It reports whether the group
// is new to the incident.
func (e *Engine) attach(inc *domain.Incident, grp domain.Group, ev domain.Event, reasons []string, spike bool, now time.Time) bool {
	inc.EventCount++
	inc.LastSeen = laterOf(inc.LastSeen, ev.Timestamp)
	inc.UpdatedAt = now
	inc.AnomalyScore = maxFloat(inc.AnomalyScore, grp.AnomalyScore)
	inc.Severity = domain.MaxSeverity(inc.Severity, grp.Severity)
	if spike {
		inc.Severity = domain.EscalateSeverity(inc.Severity)
	}

	known := false
	for i := range inc.Symptoms {
		if inc.Symptoms[i].GroupID == grp.ID {
			known = true
			inc.Symptoms[i].Count = grp.Count
			inc.Symptoms[i].LastSeen = grp.LastSeen
			inc.Symptoms[i].Severity = grp.Severity
			inc.Symptoms[i].AnomalyScore = grp.AnomalyScore
			inc.Symptoms[i].PerMinute = grp.PerMinute
		}
	}
	if !known {
		inc.Symptoms = append(inc.Symptoms, domain.Symptom{
			GroupID: grp.ID, Title: grp.Title, Service: grp.Service, Severity: grp.Severity,
			Count: grp.Count, FirstSeen: grp.FirstSeen, LastSeen: grp.LastSeen,
			AnomalyScore: grp.AnomalyScore, PerMinute: grp.PerMinute,
		})
		inc.GroupIDs = append(inc.GroupIDs, grp.ID)
		msg := fmt.Sprintf("New related symptom in %s: %s", grp.Service, grp.Title)
		if len(reasons) > 0 {
			msg += " (linked because " + joinReasons(reasons) + ")"
		}
		inc.Timeline = appendTimeline(inc.Timeline, domain.TimelineEntry{At: now, Kind: "symptom", Message: msg})
	}
	if !contains(inc.Services, grp.Service) {
		inc.Services = append(inc.Services, grp.Service)
	}
	if spike {
		inc.Timeline = appendTimeline(inc.Timeline, domain.TimelineEntry{
			At: now, Kind: "anomaly",
			Message: fmt.Sprintf("%s rate is %.0f/min against a baseline of %.1f/min (z=%.1f).", grp.Service, grp.PerMinute, grp.Baseline, grp.AnomalyScore),
		})
	}

	// The incident rate is the sum of the rates of its symptoms.
	rate := 0.0
	for i := range inc.Symptoms {
		if inc.Symptoms[i].GroupID == grp.ID {
			inc.Symptoms[i].PerMinute = grp.PerMinute
		}
		rate += inc.Symptoms[i].PerMinute
	}
	inc.PerMinute = rate

	sort.Strings(inc.Services)
	return !known
}

// Patch is a partial incident update.
type Patch struct {
	Status             *string
	Severity           *string
	ResolutionNote     *string
	HypothesisVerified *bool
}

// Update applies a partial change and returns the saved incident.
func (e *Engine) Update(ctx context.Context, id string, patch Patch) (*domain.Incident, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if patch.Status != nil {
		status := *patch.Status
		switch status {
		case domain.StatusOpen, domain.StatusInvestigating, domain.StatusResolved:
		default:
			return nil, fmt.Errorf("invalid status %q", status)
		}
		if inc.Status != status {
			inc.Status = status
			inc.Timeline = appendTimeline(inc.Timeline, domain.TimelineEntry{
				At: now, Kind: "status", Message: "Status changed to " + status,
			})
		}
	}
	if patch.Severity != nil {
		inc.Severity = domain.NormalizeSeverity(*patch.Severity)
	}
	if patch.ResolutionNote != nil {
		inc.ResolutionNote = *patch.ResolutionNote
	}
	if patch.HypothesisVerified != nil {
		if inc.Hypothesis == nil {
			return nil, fmt.Errorf("incident has no hypothesis to verify")
		}
		inc.Hypothesis.Verified = *patch.HypothesisVerified
		inc.Timeline = appendTimeline(inc.Timeline, domain.TimelineEntry{
			At: now, Kind: "analysis",
			Message: fmt.Sprintf("Hypothesis marked verified=%t by a developer", *patch.HypothesisVerified),
		})
	}
	inc.UpdatedAt = now
	if err := e.store.SaveIncident(ctx, *inc); err != nil {
		return nil, err
	}
	saved := *inc
	e.hub.Broadcast("incident.updated", &saved)
	return inc, nil
}

// AnalyzeNow runs the analyst synchronously and saves the result.
func (e *Engine) AnalyzeNow(ctx context.Context, id string) (*domain.Hypothesis, error) {
	return e.runAnalysis(ctx, id, true)
}

func (e *Engine) runAnalysis(ctx context.Context, id string, force bool) (*domain.Hypothesis, error) {
	inc, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	groups := make([]domain.Group, 0, len(inc.GroupIDs))
	for _, gid := range inc.GroupIDs {
		if g, err := e.store.GetGroup(ctx, gid); err == nil {
			groups = append(groups, *g)
		}
	}
	events, err := e.store.ListEvents(ctx, store.EventQuery{IncidentID: id, Limit: 20})
	if err != nil {
		e.log.Warn("load events for analysis failed", "incident", id, "error", err)
	}

	hyp := e.analyzer.Analyze(ctx, *inc, groups, events)

	e.mu.Lock()
	defer e.mu.Unlock()
	fresh, err := e.store.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	fresh.HypothesisBusy = false
	replace := force || fresh.Hypothesis == nil || hyp.GeneratedAt.After(fresh.Hypothesis.GeneratedAt)
	if replace {
		fresh.Hypothesis = &hyp
		fresh.Timeline = appendTimeline(fresh.Timeline, domain.TimelineEntry{
			At: now, Kind: "analysis", Message: "Hypothesis generated by " + hyp.Model + " (unverified)",
		})
		fresh.UpdatedAt = now
	}
	if err := e.store.SaveIncident(ctx, *fresh); err != nil {
		return nil, err
	}
	saved := *fresh
	e.hub.Broadcast("incident.updated", &saved)
	return &hyp, nil
}

func (e *Engine) aiWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-e.aiQueue:
			c, cancel := context.WithTimeout(ctx, 40*time.Second)
			if _, err := e.runAnalysis(c, id, false); err != nil {
				e.log.Warn("incident analysis failed", "incident", id, "error", err)
			}
			cancel()
		}
	}
}

func (e *Engine) window(fp string) *anomaly.Window {
	e.mu.Lock()
	defer e.mu.Unlock()
	w, ok := e.windows[fp]
	if !ok {
		w = anomaly.NewWindow(90)
		e.windows[fp] = w
	}
	e.lastUsed[fp] = time.Now()
	return w
}

func (e *Engine) pruneWindows(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-2 * time.Hour)
			e.mu.Lock()
			for fp, used := range e.lastUsed {
				if used.Before(cutoff) {
					delete(e.lastUsed, fp)
					delete(e.windows, fp)
				}
			}
			e.mu.Unlock()
		}
	}
}

func appendTimeline(list []domain.TimelineEntry, entry domain.TimelineEntry) []domain.TimelineEntry {
	list = append(list, entry)
	if len(list) > maxTimeline {
		list = list[len(list)-maxTimeline:]
	}
	return list
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func maxFloat(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func joinReasons(reasons []string) string {
	out := ""
	for i, r := range reasons {
		if i > 0 {
			out += ", "
		}
		out += r
	}
	return out
}
