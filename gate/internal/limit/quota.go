package limit

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Outcome is what a quota check says.
type Outcome int

const (
	// OK: the request fits and was counted.
	OK Outcome = iota
	// RateExceeded: the tenant used its requests for this minute.
	RateExceeded
	// BudgetExceeded: the tenant used its tokens for this minute.
	BudgetExceeded
)

// TenantQuota is what a tenant may use in one minute.
type TenantQuota struct {
	RequestsPerMinute int
	TokensPerMinute   int64
}

// Usage counts what a tenant used in a minute, and says whether one more request fits. Check and
// count are one step: two callers can never both take the last slot.
//
// Counted in memory, each instance gives the tenant its whole quota again, so the real ceiling is
// the quota times the number of instances. Counted in the database, the quota is one budget for
// the whole deployment.
type Usage interface {
	TryConsume(ctx context.Context, tenant string, minute, tokens int64, maxRequests int, maxTokens int64) (Outcome, error)
}

// Memory counts in this instance only. The counters are lost at restart.
type Memory struct {
	mu      sync.Mutex
	windows *lru[*window]
}

type window struct {
	minute, requests, tokens int64
}

// NewMemory builds an in-memory counter for at most maxTenants tenants.
func NewMemory(maxTenants int) *Memory {
	return &Memory{windows: newLRU[*window](maxTenants)}
}

func (m *Memory) TryConsume(_ context.Context, tenant string, minute, tokens int64, maxRequests int, maxTokens int64) (Outcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.windows.get(tenant, func() *window { return &window{minute: minute} })
	if w.minute != minute {
		*w = window{minute: minute}
	}
	if w.requests+1 > int64(maxRequests) {
		return RateExceeded, nil
	}
	if w.tokens+tokens > maxTokens {
		return BudgetExceeded, nil
	}
	w.requests++
	w.tokens += tokens
	return OK, nil
}

// Fallback keeps the quota in force when the database does not answer: the instance counts alone,
// in memory. The ceiling is then the quota for each instance, not open.
type Fallback struct {
	shared   Usage
	local    *Memory
	failures atomic.Int64
}

// NewFallback wraps the shared counter.
func NewFallback(shared Usage, maxTenants int) *Fallback {
	return &Fallback{shared: shared, local: NewMemory(maxTenants)}
}

// Failures counts the calls the shared counter refused since the start. Zero in normal operation.
func (f *Fallback) Failures() int64 { return f.failures.Load() }

func (f *Fallback) TryConsume(ctx context.Context, tenant string, minute, tokens int64, maxRequests int, maxTokens int64) (Outcome, error) {
	outcome, err := f.shared.TryConsume(ctx, tenant, minute, tokens, maxRequests, maxTokens)
	if err == nil {
		return outcome, nil
	}
	// The first failure is reported, then one in a hundred: an outage must not flood the log.
	if n := f.failures.Add(1); n == 1 || n%100 == 0 {
		slog.Error("runtime state: the tenant quota is counted by this instance alone, the database did not answer",
			"times", n, "error", err.Error())
	}
	return f.local.TryConsume(ctx, tenant, minute, tokens, maxRequests, maxTokens)
}

// Quotas gives the quota a tenant runs on: its override, or the defaults.
//
// The quota is read on every request. Without a copy, each request would cost one query. With it,
// a change made on another instance is seen here after the delay at most; the instance that makes
// the change drops its own copy at once. When the database does not answer, the last copy keeps
// being served: an expired copy is better than a failed request, and safer than the defaults,
// since a tenant that was cut off stays cut off.
type Quotas struct {
	defaults TenantQuota
	load     func(ctx context.Context) (map[string]TenantQuota, error)
	keep     time.Duration
	now      func() time.Time

	mu       sync.Mutex
	copy     map[string]TenantQuota
	loadedAt time.Time
	failures atomic.Int64
}

// NewQuotas builds the reader. load returns every override. keep is how long a copy is reused;
// zero reads the database on every request. now nil means time.Now.
func NewQuotas(defaults TenantQuota, load func(ctx context.Context) (map[string]TenantQuota, error), keep time.Duration,
	now func() time.Time) *Quotas {
	if keep < 0 {
		keep = 0
	}
	if now == nil {
		now = time.Now
	}
	return &Quotas{defaults: defaults, load: load, keep: keep, now: now}
}

// Effective returns the quota of the tenant. It fails only when the database does not answer and
// no copy was ever read.
func (q *Quotas) Effective(ctx context.Context, tenant string) (TenantQuota, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	if q.copy == nil || !now.Before(q.loadedAt.Add(q.keep)) {
		fresh, err := q.load(ctx)
		switch {
		case err == nil:
			if fresh == nil {
				fresh = map[string]TenantQuota{}
			}
			q.copy, q.loadedAt = fresh, now
		case q.copy == nil:
			return TenantQuota{}, err
		default:
			// The next read waits for the delay again: during an outage, requests do not queue
			// behind a database that does not answer.
			q.loadedAt = now
			if n := q.failures.Add(1); n == 1 || n%100 == 0 {
				slog.Error("runtime state: the tenant quota is served from an expired copy, the database did not answer",
					"times", n, "error", err.Error())
			}
		}
	}
	if override, ok := q.copy[tenant]; ok {
		return override, nil
	}
	return q.defaults, nil
}

// Drop forgets the copy: the next request reads the database. Called after a change made here.
func (q *Quotas) Drop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.copy = nil
}

// Failures counts the reads the database refused while a copy was served.
func (q *Quotas) Failures() int64 { return q.failures.Load() }

// Limiter applies the quota of a tenant over a fixed one-minute window: a number of requests and
// an approximate number of tokens. It reads the limits on every check, so a quota changed while
// the service runs applies to the next request.
type Limiter struct {
	Quotas *Quotas
	Usage  Usage
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Check counts one request of the tenant with its estimated tokens, unless it passes a limit.
func (l *Limiter) Check(ctx context.Context, tenant string, estimatedTokens int64) (Outcome, error) {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	quota, err := l.Quotas.Effective(ctx, tenant)
	if err != nil {
		return OK, err
	}
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}
	return l.Usage.TryConsume(ctx, tenant, now().UnixMilli()/60_000, estimatedTokens, quota.RequestsPerMinute, quota.TokensPerMinute)
}
