package limit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ at time.Time }

func (c *clock) now() time.Time          { return c.at }
func (c *clock) forward(d time.Duration) { c.at = c.at.Add(d) }

func TestRateGivesEachKeyItsAllowance(t *testing.T) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	r := NewRate(3, 100, c.now)
	for i := 1; i <= 3; i++ {
		if !r.Allow("alice") {
			t.Fatalf("request %d of 3 refused", i)
		}
	}
	if r.Allow("alice") {
		t.Fatal("the fourth request of the minute passed")
	}
	if !r.Allow("bob") {
		t.Fatal("another key paid for alice")
	}
}

// The allowance comes back all at once, one minute after the key was first seen. Not before, and
// not a part of it after a part of the minute.
func TestRateRefillsByWholeMinutesFromTheFirstRequest(t *testing.T) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	r := NewRate(2, 100, c.now)
	r.Allow("k")
	c.forward(40 * time.Second)
	r.Allow("k")
	c.forward(19 * time.Second) // 59 s after the first request
	if r.Allow("k") {
		t.Fatal("refilled before the minute ended")
	}
	c.forward(time.Second)
	if !r.Allow("k") || !r.Allow("k") {
		t.Fatal("not refilled one minute after the first request")
	}
	if r.Allow("k") {
		t.Fatal("refilled above the capacity")
	}
	// A long silence does not add up: the allowance is the capacity, never more.
	c.forward(10 * time.Minute)
	if !r.Allow("k") || !r.Allow("k") || r.Allow("k") {
		t.Fatal("ten idle minutes gave more, or less, than one allowance")
	}
}

func TestRateForgetsTheKeyIdleForTheLongestTime(t *testing.T) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	r := NewRate(1, 2, c.now)
	r.Allow("a")
	r.Allow("b")
	r.Allow("a") // refused, and a use: b is now the oldest
	r.Allow("c") // pushes b out
	if r.Tracked() != 2 {
		t.Fatalf("tracked %d keys, the bound is 2", r.Tracked())
	}
	if r.Allow("a") {
		t.Fatal("a was forgotten while it was the most recent")
	}
	if !r.Allow("b") {
		t.Fatal("b was kept: its empty bucket should have been forgotten")
	}
}

func TestRateRaisesACapacityUnderOne(t *testing.T) {
	r := NewRate(0, 10, nil)
	if !r.Allow("k") || r.Allow("k") {
		t.Fatal("a capacity of zero must behave as one a minute")
	}
}

func TestRateHoldsUnderConcurrentCallers(t *testing.T) {
	r := NewRate(50, 10, nil)
	var passed sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 200; i++ {
		passed.Add(1)
		go func() {
			defer passed.Done()
			if r.Allow("k") {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	passed.Wait()
	if allowed != 50 {
		t.Fatalf("%d requests passed, the capacity is 50", allowed)
	}
}

func consume(t *testing.T, u Usage, tenant string, minute, tokens int64, maxRequests int, maxTokens int64) Outcome {
	t.Helper()
	o, err := u.TryConsume(context.Background(), tenant, minute, tokens, maxRequests, maxTokens)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	return o
}

func TestMemoryCountsRequestsAndTokensByMinute(t *testing.T) {
	m := NewMemory(10)
	if consume(t, m, "t", 1, 600, 2, 1000) != OK {
		t.Fatal("the first request was refused")
	}
	if got := consume(t, m, "t", 1, 600, 2, 1000); got != BudgetExceeded {
		t.Fatalf("600 + 600 tokens on a budget of 1000: got %v", got)
	}
	// A refused request is not counted: a smaller one still fits.
	if consume(t, m, "t", 1, 400, 2, 1000) != OK {
		t.Fatal("a refused request used up the budget")
	}
	if got := consume(t, m, "t", 1, 0, 2, 1000); got != RateExceeded {
		t.Fatalf("third request on a limit of 2: got %v", got)
	}
	if consume(t, m, "other", 1, 600, 2, 1000) != OK {
		t.Fatal("another tenant paid for this one")
	}
	if consume(t, m, "t", 2, 600, 2, 1000) != OK {
		t.Fatal("the next minute did not start from zero")
	}
}

type broken struct{ calls int }

func (b *broken) TryConsume(context.Context, string, int64, int64, int, int64) (Outcome, error) {
	b.calls++
	return OK, errors.New("connection refused")
}

// During a database outage the quota still holds: the instance counts alone.
func TestFallbackCountsAloneWhenTheDatabaseDoesNotAnswer(t *testing.T) {
	shared := &broken{}
	f := NewFallback(shared, 10)
	if consume(t, f, "t", 1, 1, 2, 1000) != OK || consume(t, f, "t", 1, 1, 2, 1000) != OK {
		t.Fatal("requests under the quota were refused during the outage")
	}
	if got := consume(t, f, "t", 1, 1, 2, 1000); got != RateExceeded {
		t.Fatalf("the quota was open during the outage: got %v", got)
	}
	if shared.calls != 3 || f.Failures() != 3 {
		t.Fatalf("shared calls %d, failures %d: the database must be tried each time", shared.calls, f.Failures())
	}
}

func TestQuotasServeTheOverrideOrTheDefaults(t *testing.T) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	stored := map[string]TenantQuota{"big": {RequestsPerMinute: 500, TokensPerMinute: 9000}}
	loads, down := 0, false
	q := NewQuotas(TenantQuota{RequestsPerMinute: 120, TokensPerMinute: 1000}, func(context.Context) (map[string]TenantQuota, error) {
		loads++
		if down {
			return nil, errors.New("connection refused")
		}
		copied := map[string]TenantQuota{}
		for k, v := range stored {
			copied[k] = v
		}
		return copied, nil
	}, 5*time.Second, c.now)
	effective := func(tenant string) TenantQuota {
		t.Helper()
		got, err := q.Effective(context.Background(), tenant)
		if err != nil {
			t.Fatalf("effective: %v", err)
		}
		return got
	}

	if effective("big").RequestsPerMinute != 500 || effective("small").RequestsPerMinute != 120 {
		t.Fatal("override or defaults not served")
	}
	if loads != 1 {
		t.Fatalf("%d reads for two requests inside the delay", loads)
	}
	// A change made elsewhere is seen after the delay at most.
	stored["small"] = TenantQuota{RequestsPerMinute: 1, TokensPerMinute: 1}
	if effective("small").RequestsPerMinute != 120 {
		t.Fatal("the copy was not reused inside the delay")
	}
	c.forward(5 * time.Second)
	if effective("small").RequestsPerMinute != 1 {
		t.Fatal("the change was not seen after the delay")
	}
	// A change made here is seen at once.
	stored["small"] = TenantQuota{RequestsPerMinute: 7, TokensPerMinute: 1}
	q.Drop()
	if effective("small").RequestsPerMinute != 7 {
		t.Fatal("the change was not seen after the copy was dropped")
	}
	// The database stops answering: the last copy keeps being served. A tenant cut off stays cut off.
	down = true
	c.forward(time.Minute)
	if effective("small").RequestsPerMinute != 7 || q.Failures() != 1 {
		t.Fatalf("expired copy not served during the outage (failures %d)", q.Failures())
	}
	before := loads
	effective("small")
	if loads != before {
		t.Fatal("every request tried the database again during the outage")
	}
	// With no copy at all there is nothing safe to serve.
	q.Drop()
	if _, err := q.Effective(context.Background(), "small"); err == nil {
		t.Fatal("a quota was invented while the database was down and nothing had been read")
	}
}

// told records the refusals the middlewares report.
type refusals struct{ names []string }

func (r *refusals) tell(name string) { r.names = append(r.names, name) }

var told = &refusals{}

func limited(next http.Handler, l *Limiter, tenant string) http.Handler {
	return PerTenant(l, func(*http.Request) (string, bool) { return tenant, tenant != "" },
		func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(500) }, told.tell, next)
}

func get(h http.Handler, method, path string, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

var passes = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })

func TestOnlyTheAPIIsLimited(t *testing.T) {
	seen := &refusals{}
	h := PerKey(NewRate(1, 10, nil), ByAccount, func(*http.Request) (string, bool) { return "k", true }, seen.tell, passes)
	if get(h, "GET", "/api/v1/chat", "").Code != 204 {
		t.Fatal("the first call was refused")
	}
	rec := get(h, "GET", "/api/v1/chat", "")
	if rec.Code != 429 || rec.Body.String() != `{"error":"rate_limit_exceeded"}` || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("over the limit: %d %s %s", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	// The same path written another way is the same path.
	for _, path := range []string{"/api/v1/../v1/chat", "//api/v1/chat", "/api/v1/"} {
		if get(h, "GET", path, "").Code != 429 {
			t.Errorf("%s escaped the limit", path)
		}
	}
	// Health and the management endpoints stay reachable for a caller over its limit.
	for _, path := range []string{"/actuator/health", "/actuator/audit", "/api/v10/x", "/api/v1", "/"} {
		if get(h, "GET", path, "").Code != 204 {
			t.Errorf("%s was limited", path)
		}
	}
	// Each refusal is reported under the name of its limit, and nothing else is.
	if len(seen.names) != 4 || seen.names[0] != ByAccount {
		t.Fatalf("refusals reported: %v", seen.names)
	}
	// A request the key function does not name passes. No observer is fine too.
	anonymous := PerKey(NewRate(1, 10, nil), ByAddress, func(*http.Request) (string, bool) { return "", false }, nil, passes)
	for i := 0; i < 3; i++ {
		if get(anonymous, "GET", "/api/v1/chat", "").Code != 204 {
			t.Fatal("a request with no key was limited")
		}
	}
}

func TestTenantQuotaOnTheCalls(t *testing.T) {
	c := &clock{at: time.Unix(1_800_000_000, 0)}
	quotas := NewQuotas(TenantQuota{RequestsPerMinute: 3, TokensPerMinute: 1000},
		func(context.Context) (map[string]TenantQuota, error) { return nil, nil }, 0, c.now)
	l := &Limiter{Quotas: quotas, Usage: NewMemory(10), Now: c.now}
	told.names = nil
	h := limited(passes, l, "tenant-a")

	// 2400 bytes count for 600 tokens: the second such request passes the budget of 1000.
	big := strings.Repeat("x", 2400)
	if get(h, "POST", "/api/v1/chat", big).Code != 204 {
		t.Fatal("the first request was refused")
	}
	rec := get(h, "POST", "/api/v1/chat", big)
	if rec.Code != 429 || rec.Body.String() != `{"error":"tenant_token_budget_exceeded"}` {
		t.Fatalf("over the token budget: %d %s", rec.Code, rec.Body.String())
	}
	get(h, "GET", "/api/v1/chat", "")
	get(h, "GET", "/api/v1/chat", "")
	rec = get(h, "GET", "/api/v1/chat", "")
	if rec.Code != 429 || rec.Body.String() != `{"error":"tenant_rate_limit_exceeded"}` {
		t.Fatalf("over the request limit: %d %s", rec.Code, rec.Body.String())
	}
	// Another tenant, a path outside the API and a caller with no tenant are not touched.
	if get(limited(passes, l, "tenant-b"), "GET", "/api/v1/chat", "").Code != 204 {
		t.Fatal("another tenant paid for this one")
	}
	if get(h, "GET", "/actuator/tenantquota", "").Code != 204 || get(limited(passes, l, ""), "GET", "/api/v1/chat", "").Code != 204 {
		t.Fatal("a request the quota does not cover was refused")
	}
	c.forward(time.Minute)
	if get(h, "GET", "/api/v1/chat", "").Code != 204 {
		t.Fatal("the next minute did not start from zero")
	}
	if got := strings.Join(told.names, " "); got != TenantTokens+" "+TenantRequests {
		t.Fatalf("refusals reported: %q", got)
	}
}

func TestEstimatedTokens(t *testing.T) {
	for size, want := range map[int64]int64{-1: 1, 0: 1, 3: 1, 4: 1, 8: 2, 4000: 1000} {
		if got := EstimatedTokens(size); got != want {
			t.Errorf("%s bytes: %d tokens, want %d", strconv.FormatInt(size, 10), got, want)
		}
	}
}

func TestAQuotaThatCannotBeReadIsAnErrorNotAnOpenDoor(t *testing.T) {
	quotas := NewQuotas(TenantQuota{RequestsPerMinute: 3, TokensPerMinute: 1000},
		func(context.Context) (map[string]TenantQuota, error) { return nil, errors.New("connection refused") }, 0, nil)
	h := limited(passes, &Limiter{Quotas: quotas, Usage: NewMemory(10)}, "tenant-a")
	if code := get(h, "GET", "/api/v1/chat", "").Code; code != 500 {
		t.Fatalf("status %d: the call must not pass when the quota was never read", code)
	}
}
