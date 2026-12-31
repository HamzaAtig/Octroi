package store

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/limit"
)

// Needs a real Postgres (TEST_DATABASE_URL). The quota counter is one statement: these tests
// check what it counts, what it refuses, and that two instances never both take the last slot.
func TestUsageAgainstPostgres(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	requireDisposable(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	if err := InstallSchema(ctx, pool); err != nil {
		t.Fatalf("schema: %v", err)
	}
	for _, s := range []string{"TRUNCATE gs_quota_window", "TRUNCATE gs_tenant_quota"} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	usage := NewUsage(pool)
	consume := func(tenant string, minute, tokens int64, maxRequests int, maxTokens int64) limit.Outcome {
		t.Helper()
		o, err := usage.TryConsume(ctx, tenant, minute, tokens, maxRequests, maxTokens)
		if err != nil {
			t.Fatalf("consume: %v", err)
		}
		return o
	}

	if consume("t", 1, 600, 2, 1000) != limit.OK {
		t.Fatal("the first request of the minute was refused")
	}
	if got := consume("t", 1, 600, 2, 1000); got != limit.BudgetExceeded {
		t.Fatalf("600 + 600 tokens on a budget of 1000: got %v", got)
	}
	// A refused request is not counted.
	if consume("t", 1, 400, 2, 1000) != limit.OK {
		t.Fatal("a refused request used up the budget")
	}
	if got := consume("t", 1, 0, 2, 1000); got != limit.RateExceeded {
		t.Fatalf("third request on a limit of 2: got %v", got)
	}
	var requests, tokens int64
	if err := pool.QueryRow(ctx, "SELECT requests, tokens FROM gs_quota_window WHERE tenant_id = 't' AND minute = 1").
		Scan(&requests, &tokens); err != nil || requests != 2 || tokens != 1000 {
		t.Fatalf("counted %d requests and %d tokens (%v), want 2 and 1000", requests, tokens, err)
	}
	if consume("other", 1, 600, 2, 1000) != limit.OK || consume("t", 2, 600, 2, 1000) != limit.OK {
		t.Fatal("another tenant or the next minute did not start from zero")
	}
	// Limits that let nothing through refuse the first request too, and write no row.
	if consume("closed", 1, 1, 0, 1000) != limit.RateExceeded || consume("closed", 1, 5, 2, 4) != limit.BudgetExceeded {
		t.Fatal("a quota of zero requests, or a request larger than the budget, was not refused")
	}
	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM gs_quota_window WHERE tenant_id = 'closed'").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a refused first request wrote %d rows (%v)", rows, err)
	}

	// Forty callers at once on a limit of ten: exactly ten pass, whatever the interleaving.
	var passed atomic.Int64
	var wait sync.WaitGroup
	for i := 0; i < 40; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if o, err := usage.TryConsume(ctx, "busy", 7, 1, 10, 1000); err == nil && o == limit.OK {
				passed.Add(1)
			}
		}()
	}
	wait.Wait()
	if passed.Load() != 10 {
		t.Fatalf("%d requests passed a limit of 10", passed.Load())
	}

	// Every override is read at once, for the copy the limiter keeps.
	if _, err := pool.Exec(ctx, "INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute) VALUES ('big', 500, 9000)"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	overrides, err := NewTenant(pool).QuotaOverrides(ctx)
	if err != nil || len(overrides) != 1 || overrides["big"] != (TenantQuota{RequestsPerMinute: 500, TokensPerMinute: 9000}) {
		t.Fatalf("overrides: %v %v", overrides, err)
	}
}
