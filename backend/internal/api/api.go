// Package api exposes the HTTP interface used by the dashboard and by
// customer applications that send events.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/bus"
	"github.com/Emperor07-cyber/alertmind/backend/internal/config"
	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
	"github.com/Emperor07-cyber/alertmind/backend/internal/engine"
	"github.com/Emperor07-cyber/alertmind/backend/internal/spool"
	"github.com/Emperor07-cyber/alertmind/backend/internal/store"
	"github.com/Emperor07-cyber/alertmind/backend/internal/stream"
	"github.com/Emperor07-cyber/alertmind/backend/internal/telemetry"
)

// Server holds the HTTP dependencies.
type Server struct {
	cfg    config.Config
	store  store.Store
	engine *engine.Engine
	hub    *stream.Hub
	bus    bus.Bus
	spool  *spool.Spool
	log    *slog.Logger
}

// New builds a Server.
func New(cfg config.Config, st store.Store, eng *engine.Engine, hub *stream.Hub, b bus.Bus, sp *spool.Spool, log *slog.Logger) *Server {
	return &Server{cfg: cfg, store: st, engine: eng, hub: hub, bus: b, spool: sp, log: log}
}

// Handler returns the complete HTTP handler with middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /v1/stats", s.handleStats)
	mux.HandleFunc("POST /v1/events", s.handleIngest)
	mux.HandleFunc("GET /v1/events", s.handleListEvents)
	mux.HandleFunc("GET /v1/groups", s.handleListGroups)
	mux.HandleFunc("GET /v1/incidents", s.handleListIncidents)
	mux.HandleFunc("GET /v1/incidents/{id}", s.handleGetIncident)
	mux.HandleFunc("PATCH /v1/incidents/{id}", s.handlePatchIncident)
	mux.HandleFunc("POST /v1/incidents/{id}/analyze", s.handleAnalyze)
	mux.HandleFunc("GET /v1/stream", s.handleStream)
	mux.HandleFunc("POST /v1/demo/outage", s.handleDemoOutage)

	var h http.Handler = mux
	h = s.cors(h)
	h = s.requestLog(h)
	h = s.recoverPanic(h)
	return h
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := s.cfg.CORSOrigin
		if origin == "" {
			origin = "*"
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx, span := telemetry.Start(r.Context(), r.Method+" "+r.URL.Path)
		defer span.End()

		if s.cfg.APIKey != "" && strings.HasPrefix(r.URL.Path, "/v1/") && r.URL.Path != "/v1/stream" {
			key := r.Header.Get("X-API-Key")
			if key == "" {
				key = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			}
			if key != s.cfg.APIKey {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid api key"})
				return
			}
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))
		if !strings.HasPrefix(r.URL.Path, "/v1/stream") {
			s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rec.status,
				"duration_ms", time.Since(start).Milliseconds())
		}
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", rec)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	body := map[string]any{
		"store":     "down",
		"bus":       s.bus.Name(),
		"ai":        "fallback",
		"spooled":   s.spool.Len(),
		"listeners": s.hub.Count(),
	}
	status := http.StatusOK
	if err := s.store.Ping(ctx); err != nil {
		status = http.StatusServiceUnavailable
	} else {
		body["store"] = "up"
	}
	writeJSON(w, status, body)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stats, err := s.store.Stats(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

type ingestRequest struct {
	Events []domain.Event `json:"events"`
	domain.Event
}

type ingestResult struct {
	Accepted int      `json:"accepted"`
	Buffered int      `json:"buffered"`
	Rejected int      `json:"rejected"`
	Errors   []string `json:"errors,omitempty"`
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	var req ingestRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	events := req.Events
	if len(events) == 0 && (req.Service != "" || req.Message != "") {
		events = []domain.Event{req.Event}
	}
	if len(events) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no events in payload"})
		return
	}
	if len(events) > 1000 {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "at most 1000 events per request"})
		return
	}

	result := ingestResult{}
	for i := range events {
		ev := &events[i]
		if err := validateEvent(ev); err != nil {
			result.Rejected++
			if len(result.Errors) < 5 {
				result.Errors = append(result.Errors, fmt.Sprintf("event %d: %v", i, err))
			}
			continue
		}
		s.normalizeEvent(ev)
		if err := s.bus.Publish(r.Context(), *ev); err != nil {
			// Broker unavailable: keep the event on disk and replay later.
			if spoolErr := s.spool.Append(*ev); spoolErr != nil {
				result.Rejected++
				if len(result.Errors) < 5 {
					result.Errors = append(result.Errors, "broker unavailable and spool disabled")
				}
				continue
			}
			result.Buffered++
			continue
		}
		result.Accepted++
	}

	status := http.StatusAccepted
	if result.Accepted == 0 && result.Buffered == 0 {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, result)
}

func validateEvent(ev *domain.Event) error {
	if strings.TrimSpace(ev.Service) == "" {
		return errors.New("service is required")
	}
	if strings.TrimSpace(ev.Message) == "" && strings.TrimSpace(ev.ExceptionType) == "" {
		return errors.New("message or exception_type is required")
	}
	if len(ev.Service) > 200 {
		return errors.New("service name is too long")
	}
	if len(ev.Message) > 10000 {
		ev.Message = ev.Message[:10000]
	}
	return nil
}

func (s *Server) normalizeEvent(ev *domain.Event) {
	if ev.ID == "" {
		ev.ID = "evt_" + randomHex(12)
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.Timestamp.After(time.Now().Add(10 * time.Minute)) {
		ev.Timestamp = time.Now().UTC()
	}
	ev.Severity = domain.NormalizeSeverity(ev.Severity)
	if ev.Kind == "" {
		ev.Kind = "error"
	}
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	events, err := s.store.ListEvents(ctx, store.EventQuery{
		IncidentID:  r.URL.Query().Get("incident_id"),
		GroupID:     r.URL.Query().Get("group_id"),
		Fingerprint: r.URL.Query().Get("fingerprint"),
		Limit:       limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "count": len(events)})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	groups, err := s.store.ListGroups(ctx, atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups, "count": len(groups)})
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	status := r.URL.Query().Get("status")
	incidents, err := s.store.ListIncidents(ctx, status, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": incidents, "count": len(incidents)})
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	inc, err := s.store.GetIncident(ctx, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	events, err := s.store.ListEvents(ctx, store.EventQuery{IncidentID: inc.ID, Limit: 50})
	if err != nil {
		s.log.Warn("load incident events failed", "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"incident": inc, "events": events})
}

type patchRequest struct {
	Status             *string `json:"status"`
	Severity           *string `json:"severity"`
	ResolutionNote     *string `json:"resolution_note"`
	HypothesisVerified *bool   `json:"hypothesis_verified"`
}

func (s *Server) handlePatchIncident(w http.ResponseWriter, r *http.Request) {
	var req patchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	inc, err := s.engine.Update(r.Context(), r.PathValue("id"), engine.Patch{
		Status:             req.Status,
		Severity:           req.Severity,
		ResolutionNote:     req.ResolutionNote,
		HypothesisVerified: req.HypothesisVerified,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "no hypothesis") {
			status = http.StatusBadRequest
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incident": inc})
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	hyp, err := s.engine.AnalyzeNow(ctx, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hypothesis": hyp})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch := s.hub.Subscribe()
	defer s.hub.Unsubscribe(ch)

	fmt.Fprintf(w, "event: ready\ndata: {\"connected\":true}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	msg := err.Error()
	if errors.Is(err, store.ErrNotFound) {
		msg = "not found"
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}
