// Package spool writes events to a local file when the broker is unreachable,
// then replays them later. This is the last line of defence against data loss.
package spool

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// Spool is a JSON-lines buffer on disk.
type Spool struct {
	path string
	mu   sync.Mutex
}

// Open prepares a spool at the given path. An empty path disables disk
// buffering (events are then reported as rejected).
func Open(path string) (*Spool, error) {
	if path == "" {
		return &Spool{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return &Spool{path: path}, nil
}

// Enabled reports whether the spool writes to disk.
func (s *Spool) Enabled() bool { return s != nil && s.path != "" }

// Append adds one event to the spool file.
func (s *Spool) Append(ev domain.Event) error {
	if !s.Enabled() {
		return os.ErrPermission
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Replay sends every buffered event through fn and keeps the events that fail.
// It returns the number of events replayed.
func (s *Spool) Replay(ctx context.Context, fn func(domain.Event) error) (int, error) {
	if !s.Enabled() {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var pending []domain.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev domain.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		pending = append(pending, ev)
	}
	f.Close()
	if err := scanner.Err(); err != nil {
		return 0, err
	}

	var remaining []domain.Event
	replayed := 0
	for i, ev := range pending {
		if ctx.Err() != nil {
			remaining = append(remaining, pending[i:]...)
			break
		}
		if err := fn(ev); err != nil {
			remaining = append(remaining, pending[i:]...)
			break
		}
		replayed++
	}

	tmp := s.path + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return replayed, err
	}
	w := bufio.NewWriter(out)
	for _, ev := range remaining {
		data, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		w.Write(data)
		w.WriteByte('\n')
	}
	w.Flush()
	out.Close()
	if err := os.Rename(tmp, s.path); err != nil {
		return replayed, err
	}
	return replayed, nil
}

// Len returns the number of buffered events.
func (s *Spool) Len() int {
	if !s.Enabled() {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if len(scanner.Bytes()) > 0 {
			n++
		}
	}
	return n
}
