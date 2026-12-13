package store

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// Memory is an in-memory store. It is used when no ClickHouse URL is set and
// in tests. Data is lost when the process stops.
type Memory struct {
	mu        sync.RWMutex
	events    []domain.Event
	groups    map[string]domain.Group
	incidents map[string]domain.Incident
	perMinute map[int64]int
	total     int64
}

// NewMemory creates an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		groups:    map[string]domain.Group{},
		incidents: map[string]domain.Incident{},
		perMinute: map[int64]int{},
	}
}

func (m *Memory) SaveEvent(_ context.Context, e domain.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	if len(m.events) > 5000 {
		m.events = m.events[len(m.events)-5000:]
	}
	m.total++
	m.perMinute[e.Timestamp.Unix()/60]++
	return nil
}

func (m *Memory) ListEvents(_ context.Context, q EventQuery) ([]domain.Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := normalizeLimit(q.Limit, 100)
	out := make([]domain.Event, 0, limit)
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.events[i]
		if q.IncidentID != "" && e.IncidentID != q.IncidentID {
			continue
		}
		if q.GroupID != "" && e.GroupID != q.GroupID {
			continue
		}
		if q.Fingerprint != "" && e.Fingerprint != q.Fingerprint {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (m *Memory) GetGroup(_ context.Context, fingerprint string) (*domain.Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.groups[fingerprint]
	if !ok {
		return nil, ErrNotFound
	}
	return &g, nil
}

func (m *Memory) SaveGroup(_ context.Context, g domain.Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups[g.ID] = g
	return nil
}

func (m *Memory) ListGroups(_ context.Context, limit int) ([]domain.Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.Group, 0, len(m.groups))
	for _, g := range m.groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	limit = normalizeLimit(limit, 100)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) GetIncident(_ context.Context, id string) (*domain.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inc, ok := m.incidents[id]
	if !ok {
		return nil, ErrNotFound
	}
	return &inc, nil
}

func (m *Memory) SaveIncident(_ context.Context, inc domain.Incident) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incidents[inc.ID] = inc
	return nil
}

func (m *Memory) ListIncidents(_ context.Context, status string, limit int) ([]domain.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.Incident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		if !matchesStatus(inc, status) {
			continue
		}
		out = append(out, inc)
	}
	sortIncidents(out)
	limit = normalizeLimit(limit, 100)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) NextIncidentNumber(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	max := 1041 // Incidents are numbered from INC-1042, like a running system.
	for id := range m.incidents {
		var n int
		if _, err := fmtSscanID(id, &n); err == nil && n > max {
			max = n
		}
	}
	return max + 1, nil
}

func (m *Memory) Stats(_ context.Context) (domain.Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	out := domain.Stats{
		EventsTotal: m.total,
		GroupsTotal: len(m.groups),
		GeneratedAt: now,
	}
	recent := 0
	for mnt := now.Unix()/60 - 4; mnt <= now.Unix()/60; mnt++ {
		recent += m.perMinute[mnt]
	}
	out.EventsPerMinute = float64(recent) / 5
	today := now.Truncate(24 * time.Hour)
	for _, g := range m.groups {
		if g.Anomalous {
			out.AnomalousGroups++
		}
	}
	for _, inc := range m.incidents {
		switch inc.Status {
		case domain.StatusResolved:
			if inc.UpdatedAt.After(today) {
				out.ResolvedToday++
			}
		default:
			out.OpenIncidents++
			if inc.Severity == domain.SeverityCritical {
				out.CriticalOpen++
			}
		}
	}
	return out, nil
}

func (m *Memory) Ping(context.Context) error { return nil }

func (m *Memory) Close() error { return nil }

func matchesStatus(inc domain.Incident, status string) bool {
	switch status {
	case "", "all":
		return true
	case "active":
		return inc.Status != domain.StatusResolved
	default:
		return inc.Status == status
	}
}

func sortIncidents(list []domain.Incident) {
	sort.Slice(list, func(i, j int) bool {
		ri, rj := domain.SeverityRank(list[i].Severity), domain.SeverityRank(list[j].Severity)
		if list[i].Status == domain.StatusResolved && list[j].Status != domain.StatusResolved {
			return false
		}
		if list[j].Status == domain.StatusResolved && list[i].Status != domain.StatusResolved {
			return true
		}
		if ri != rj {
			return ri > rj
		}
		return list[i].LastSeen.After(list[j].LastSeen)
	})
}

func fmtSscanID(id string, n *int) (int, error) {
	trimmed := strings.TrimPrefix(id, "INC-")
	v := 0
	if trimmed == "" {
		return 0, ErrNotFound
	}
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			return 0, ErrNotFound
		}
		v = v*10 + int(r-'0')
	}
	*n = v
	return 1, nil
}
