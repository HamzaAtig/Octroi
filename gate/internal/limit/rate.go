package limit

import (
	"sync"
	"time"
)

// MaxTracked is how many callers, or tenants, a counter remembers at once.
const MaxTracked = 10_000

// Rate allows each key a number of requests a minute. A key starts with its whole allowance. The
// allowance comes back all at once, one minute after the key was first seen, then every minute:
// it is not spread over the minute.
type Rate struct {
	capacity int64
	now      func() time.Time

	mu      sync.Mutex
	buckets *lru[*bucket]
}

type bucket struct {
	left     int64
	refilled time.Time
}

// NewRate builds a limiter. A capacity under one is raised to one. now nil means time.Now.
func NewRate(capacityPerMinute int64, maxKeys int, now func() time.Time) *Rate {
	if capacityPerMinute < 1 {
		capacityPerMinute = 1
	}
	if now == nil {
		now = time.Now
	}
	return &Rate{capacity: capacityPerMinute, now: now, buckets: newLRU[*bucket](maxKeys)}
}

// Allow counts one request for the key and reports whether it fits.
func (r *Rate) Allow(key string) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.buckets.get(key, func() *bucket { return &bucket{left: r.capacity, refilled: now} })
	if minutes := now.Sub(b.refilled) / time.Minute; minutes > 0 {
		b.left = r.capacity
		b.refilled = b.refilled.Add(minutes * time.Minute)
	}
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// Tracked is the number of keys remembered now.
func (r *Rate) Tracked() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buckets.len()
}
