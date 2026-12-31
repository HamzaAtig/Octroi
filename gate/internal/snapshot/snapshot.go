// Package snapshot keeps a value read from the database and reuses it for a short time.
//
// Settings are read on every request. Without a copy, each request would cost one query. With it,
// a change made on another instance is seen here after the delay at most; the instance that makes
// the change drops its own copy at once. When the database does not answer, the last copy keeps
// being served: an expired copy is better than a failed request, and safer than the defaults,
// since what was decided stays decided.
package snapshot

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Snapshot is one such value.
type Snapshot[T any] struct {
	load func(ctx context.Context) (T, error)
	keep time.Duration
	now  func() time.Time
	what string

	mu       sync.Mutex
	value    T
	loaded   bool
	loadedAt time.Time
	failures atomic.Int64
}

// New builds a snapshot. keep is how long a copy is reused; zero reads the database every time.
// now nil means time.Now. what names the value in the log line of an outage.
func New[T any](load func(ctx context.Context) (T, error), keep time.Duration, now func() time.Time, what string) *Snapshot[T] {
	if keep < 0 {
		keep = 0
	}
	if now == nil {
		now = time.Now
	}
	return &Snapshot[T]{load: load, keep: keep, now: now, what: what}
}

// Get returns the value. It fails only when the database does not answer and no copy was ever
// read.
func (s *Snapshot[T]) Get(ctx context.Context) (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.loaded && now.Before(s.loadedAt.Add(s.keep)) {
		return s.value, nil
	}
	fresh, err := s.load(ctx)
	if err == nil {
		s.value, s.loaded, s.loadedAt = fresh, true, now
		return fresh, nil
	}
	if !s.loaded {
		var none T
		return none, err
	}
	// The next read waits for the delay again: during an outage, requests do not queue behind a
	// database that does not answer.
	s.loadedAt = now
	// The first failure is reported, then one in a hundred: an outage must not flood the log.
	if n := s.failures.Add(1); n == 1 || n%100 == 0 {
		slog.Error("runtime state: "+s.what+" served from an expired copy, the database did not answer",
			"times", n, "error", err.Error())
	}
	return s.value, nil
}

// Drop forgets the copy: the next Get reads the database. Called after a change made here.
func (s *Snapshot[T]) Drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var none T
	s.value, s.loaded = none, false
}

// Failures counts the reads the database refused while a copy was served.
func (s *Snapshot[T]) Failures() int64 { return s.failures.Load() }
