// Package anomaly detects unusual increases in error frequency against a
// rolling per-minute baseline.
package anomaly

import (
	"math"
	"sort"
	"sync"
	"time"
)

// Window keeps one minute bucket per slot for a single error group.
type Window struct {
	mu        sync.Mutex
	buckets   []int
	slotStart []int64 // unix minute per slot
	minutes   int
}

// NewWindow returns a window that remembers the last n minutes.
func NewWindow(minutes int) *Window {
	if minutes < 10 {
		minutes = 10
	}
	return &Window{buckets: make([]int, minutes), slotStart: make([]int64, minutes), minutes: minutes}
}

// Add records one event at time t and returns the current rate, baseline and
// anomaly score.
func (w *Window) Add(t time.Time, weight int) (current, baseline, score float64, spike bool) {
	if weight <= 0 {
		weight = 1
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	minute := t.Unix() / 60
	idx := int(minute % int64(w.minutes))
	if w.slotStart[idx] != minute {
		w.slotStart[idx] = minute
		w.buckets[idx] = 0
	}
	w.buckets[idx] += weight

	history := make([]int, 0, w.minutes)
	for i, start := range w.slotStart {
		if start == 0 || start == minute {
			continue
		}
		history = append(history, w.buckets[i])
	}
	current = float64(w.buckets[idx])
	baseline = median(history)
	score = ZScore(current, baseline, len(history))
	spike = IsSpike(current, baseline, score, len(history))
	return current, baseline, score, spike
}

// Snapshot returns the last finished minute's count and the baseline, without
// recording an event. Used when building the dashboard.
func (w *Window) Snapshot(now time.Time) (current, baseline float64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	minute := now.Unix() / 60
	idx := int(minute % int64(w.minutes))
	current = 0
	if w.slotStart[idx] == minute {
		current = float64(w.buckets[idx])
	}
	history := make([]int, 0, w.minutes)
	for i, start := range w.slotStart {
		if start == 0 || start == minute {
			continue
		}
		history = append(history, w.buckets[i])
	}
	return current, median(history)
}

// ZScore compares a count with a baseline using a square-root variance
// estimate, which is a reasonable model for count data.
func ZScore(current, baseline float64, samples int) float64 {
	if samples < 3 {
		// A brand new error group has no baseline. Its count is still a signal,
		// so use a square-root estimate instead of returning zero.
		if current <= 0 {
			return 0
		}
		return math.Round(math.Min(50, math.Sqrt(current))*100) / 100
	}
	denom := math.Sqrt(baseline + 1)
	z := (current - baseline) / denom
	if z < 0 {
		return 0
	}
	if z > 50 {
		return 50
	}
	return math.Round(z*100) / 100
}

// IsSpike applies both a statistical and a practical rule: a spike must be
// unusual for the baseline and large enough to matter.
func IsSpike(current, baseline, z float64, samples int) bool {
	if samples < 5 {
		// Not enough history yet. A new error at 10 or more events per minute is
		// already worth attention; very large bursts count even sooner.
		return current >= 10
	}
	return z >= 3 && current >= baseline*2.5 && current >= 8
}

func median(values []int) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := make([]int, len(values))
	copy(cp, values)
	sort.Ints(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 0 {
		return float64(cp[mid-1]+cp[mid]) / 2
	}
	return float64(cp[mid])
}
