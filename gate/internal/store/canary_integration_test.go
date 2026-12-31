package store

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/canary"
)

// Needs a real Postgres (TEST_DATABASE_URL). The registry runs on the database store: one canary
// by tenant, the first insert wins, and what is registered is still there for a new instance.
func TestCanariesAgainstPostgres(t *testing.T) {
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
	if _, err := pool.Exec(ctx, "TRUNCATE gs_canary"); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	// Eight instances start together and register the same tenant.
	got := make([]canary.Canary, 8)
	var wait sync.WaitGroup
	for i := range got {
		wait.Add(1)
		go func() {
			defer wait.Done()
			c, err := canary.NewRegistry(NewCanaries(pool), 0, nil).Register(ctx, "tenant-a")
			if err != nil {
				t.Errorf("register: %v", err)
			}
			got[i] = c
		}()
	}
	wait.Wait()
	for _, c := range got {
		if c != got[0] || c.Marker == "" {
			t.Fatalf("instances disagree: %v", got)
		}
	}
	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM gs_canary").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d rows for one tenant (%v)", rows, err)
	}

	// After a restart the marker is still known.
	restarted := canary.NewRegistry(NewCanaries(pool), 0, nil)
	if c, ok, err := restarted.ForTenant(ctx, "tenant-a"); err != nil || !ok || c != got[0] {
		t.Fatalf("after a restart: %v %v %v", c, ok, err)
	}
	if _, err := restarted.Register(ctx, "tenant-b"); err != nil {
		t.Fatalf("second tenant: %v", err)
	}
	if markers, err := restarted.Markers(ctx); err != nil || len(markers) != 2 {
		t.Fatalf("markers: %v %v", markers, err)
	}
	if removed, err := restarted.Forget(ctx, "tenant-a"); err != nil || !removed {
		t.Fatalf("forget: %v %v", removed, err)
	}
	if removed, err := restarted.Forget(ctx, "tenant-a"); err != nil || removed {
		t.Fatalf("forget twice: %v %v", removed, err)
	}
	if n, err := restarted.Count(ctx); err != nil || n != 1 {
		t.Fatalf("count after forget: %d %v", n, err)
	}
}
