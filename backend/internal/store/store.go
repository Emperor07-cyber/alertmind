// Package store persists events, groups and incidents.
package store

import (
	"context"
	"errors"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// EventQuery filters stored events.
type EventQuery struct {
	IncidentID  string
	GroupID     string
	Fingerprint string
	Limit       int
}

// Store is the persistence contract. Two implementations exist: an in-memory
// store for local runs and a ClickHouse store for production.
type Store interface {
	SaveEvent(ctx context.Context, e domain.Event) error
	ListEvents(ctx context.Context, q EventQuery) ([]domain.Event, error)

	GetGroup(ctx context.Context, fingerprint string) (*domain.Group, error)
	SaveGroup(ctx context.Context, g domain.Group) error
	ListGroups(ctx context.Context, limit int) ([]domain.Group, error)

	GetIncident(ctx context.Context, id string) (*domain.Incident, error)
	SaveIncident(ctx context.Context, i domain.Incident) error
	ListIncidents(ctx context.Context, status string, limit int) ([]domain.Incident, error)
	NextIncidentNumber(ctx context.Context) (int, error)

	Stats(ctx context.Context) (domain.Stats, error)
	Ping(ctx context.Context) error
	Close() error
}

func normalizeLimit(limit int, def int) int {
	if limit <= 0 {
		return def
	}
	if limit > 500 {
		return 500
	}
	return limit
}
