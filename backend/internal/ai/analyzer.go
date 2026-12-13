// Package ai turns incident evidence into a verified-or-not hypothesis.
//
// Two rules shape this package:
//  1. The model only sees evidence that AlertMind collected. It must cite it.
//  2. The output is a hypothesis, never a confirmed root cause. Confidence is
//     capped and every result carries a caveat.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// MaxConfidence is the hard ceiling on model confidence.
const MaxConfidence = 0.85

// Caveat is attached to every hypothesis.
const Caveat = "This is a hypothesis, not a confirmed root cause. Verify it against live telemetry before you act."

// Analyzer calls an OpenAI-compatible chat completions API, with a rule based
// fallback so the product is useful without an API key.
type Analyzer struct {
	client  *http.Client
	baseURL string
	apiKey  string
	model   string
	log     *slog.Logger
}

// New builds an analyzer. An empty apiKey enables the fallback engine.
func New(baseURL, apiKey, model string, log *slog.Logger) *Analyzer {
	return &Analyzer{
		client:  &http.Client{Timeout: 25 * time.Second},
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		model:   model,
		log:     log,
	}
}

// Enabled reports whether a model is configured.
func (a *Analyzer) Enabled() bool { return a.apiKey != "" }

// Analyze returns a hypothesis for the incident. It never returns an empty
// hypothesis: on model failure it degrades to the rule engine.
func (a *Analyzer) Analyze(ctx context.Context, inc domain.Incident, groups []domain.Group, events []domain.Event) domain.Hypothesis {
	if a.Enabled() {
		hyp, err := a.callModel(ctx, inc, groups, events)
		if err == nil {
			return sanitize(hyp)
		}
		a.log.Warn("ai analysis failed, using rule engine", "incident", inc.ID, "error", err)
	}
	return Heuristic(inc, groups)
}

type chatRequest struct {
	Model          string        `json:"model"`
	Temperature    float64       `json:"temperature"`
	ResponseFormat *responseMode `json:"response_format,omitempty"`
	Messages       []chatMessage `json:"messages"`
}

type responseMode struct {
	Type string `json:"type"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

const systemPrompt = `You are an incident analyst for a software monitoring platform.
You receive evidence about a production incident: error groups, counts, anomaly scores and sample messages.

Rules:
- Use ONLY the supplied evidence. Do not invent services, hosts or metrics.
- List the evidence you relied on. Each item needs a source and a concrete detail.
- Give a confidence between 0.05 and 0.85. Low evidence must mean low confidence.
- Give 3 to 5 concrete investigation steps a developer can run now.
- Never claim a confirmed root cause. If data is missing, say which data is missing.
- Reply with JSON only:
{"summary": string, "confidence": number, "evidence": [{"source": string, "detail": string}], "steps": [string]}`

func (a *Analyzer) callModel(ctx context.Context, inc domain.Incident, groups []domain.Group, events []domain.Event) (domain.Hypothesis, error) {
	body := chatRequest{
		Model:          a.model,
		Temperature:    0.2,
		ResponseFormat: &responseMode{Type: "json_object"},
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: BuildEvidence(inc, groups, events)},
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return domain.Hypothesis{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return domain.Hypothesis{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.apiKey)

	resp, err := a.client.Do(req)
	if err != nil {
		return domain.Hypothesis{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return domain.Hypothesis{}, err
	}
	if resp.StatusCode >= 300 {
		return domain.Hypothesis{}, fmt.Errorf("model status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var parsed chatResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return domain.Hypothesis{}, err
	}
	if parsed.Error != nil {
		return domain.Hypothesis{}, errors.New(parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return domain.Hypothesis{}, errors.New("empty model response")
	}
	content := extractJSON(parsed.Choices[0].Message.Content)
	var hyp domain.Hypothesis
	if err := json.Unmarshal([]byte(content), &hyp); err != nil {
		return domain.Hypothesis{}, fmt.Errorf("decode model json: %w", err)
	}
	if strings.TrimSpace(hyp.Summary) == "" {
		return domain.Hypothesis{}, errors.New("model returned no summary")
	}
	hyp.Model = a.model
	hyp.GeneratedAt = time.Now().UTC()
	return hyp, nil
}

func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```json")
		s = strings.TrimPrefix(s, "```")
		s = strings.TrimSuffix(s, "```")
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}

// BuildEvidence renders the incident as compact facts for the model.
func BuildEvidence(inc domain.Incident, groups []domain.Group, events []domain.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Incident %s: %s\n", inc.ID, inc.Title)
	fmt.Fprintf(&b, "Status: %s, severity: %s, services: %s\n", inc.Status, inc.Severity, strings.Join(inc.Services, ", "))
	fmt.Fprintf(&b, "Opened: %s, last event: %s, total events: %d, current rate: %.1f/min, anomaly score: %.2f\n",
		inc.CreatedAt.Format(time.RFC3339), inc.LastSeen.Format(time.RFC3339), inc.EventCount, inc.PerMinute, inc.AnomalyScore)
	if inc.Hypothesis != nil {
		fmt.Fprintf(&b, "Previous hypothesis (may be outdated): %s\n", inc.Hypothesis.Summary)
	}
	b.WriteString("\nError groups:\n")
	for _, g := range groups {
		fmt.Fprintf(&b, "- service=%s type=%s count=%d rate=%.1f/min baseline=%.1f/min anomaly_z=%.2f anomaly=%t\n  template=%q\n  sample=%q\n",
			g.Service, g.ExceptionType, g.Count, g.PerMinute, g.Baseline, g.AnomalyScore, g.Anomalous, g.MessageTemplate, g.SampleMessage)
	}
	b.WriteString("\nMost recent raw events:\n")
	max := 12
	if len(events) < max {
		max = len(events)
	}
	for _, e := range events[:max] {
		fmt.Fprintf(&b, "- %s [%s/%s] %s %s http=%d duration=%.0fms attrs=%v\n",
			e.Timestamp.Format(time.RFC3339), e.Service, e.Severity, e.ExceptionType, firstLine(e.Message), e.HTTPStatus, e.DurationMS, e.Attributes)
	}
	b.WriteString("\nNote: correlation between these groups is a heuristic, not proof of a shared cause.\n")
	return b.String()
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func sanitize(h domain.Hypothesis) domain.Hypothesis {
	if h.Confidence < 0.05 {
		h.Confidence = 0.05
	}
	if h.Confidence > MaxConfidence {
		h.Confidence = MaxConfidence
	}
	h.Confidence = math.Round(h.Confidence*100) / 100
	if h.Evidence == nil {
		h.Evidence = []domain.Evidence{}
	}
	if h.Steps == nil {
		h.Steps = []string{}
	}
	h.Verified = false
	h.Caveat = Caveat
	if h.GeneratedAt.IsZero() {
		h.GeneratedAt = time.Now().UTC()
	}
	return h
}
