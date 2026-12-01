package daemon

import (
	"sync"
	"time"
)

type failureLimiter struct {
	mu       sync.Mutex
	max      int
	failures map[string][]time.Time
}

func newFailureLimiter(max int) *failureLimiter {
	return &failureLimiter{max: max, failures: make(map[string][]time.Time)}
}

func (l *failureLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	failures := pruneFailures(l.failures[key], time.Now())
	l.failures[key] = failures
	return len(failures) < l.max
}

func (l *failureLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.failures[key] = append(pruneFailures(l.failures[key], now), now)
}

func (l *failureLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.failures, key)
	l.mu.Unlock()
}

func pruneFailures(failures []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-time.Minute)
	first := 0
	for first < len(failures) && failures[first].Before(cutoff) {
		first++
	}
	return failures[first:]
}
