// Command octroid runs the gate. It loads the settings, opens the database, installs the schema
// and serves the HTTP API behind the reverse proxy.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/audit"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/canary"
	"github.com/HamzaAtig/Octroi/gate/internal/config"
	"github.com/HamzaAtig/Octroi/gate/internal/httpapi"
	"github.com/HamzaAtig/Octroi/gate/internal/limit"
	"github.com/HamzaAtig/Octroi/gate/internal/metrics"
	"github.com/HamzaAtig/Octroi/gate/internal/sentinel"
	"github.com/HamzaAtig/Octroi/gate/internal/server"
	"github.com/HamzaAtig/Octroi/gate/internal/store"
	"github.com/HamzaAtig/Octroi/gate/internal/threat"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("octroid stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	start := time.Now()
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.Guard(); err != nil {
		return err
	}
	if len(cfg.AllowedTenants) == 0 {
		slog.Warn("no tenant allowlist: every tenant the issuer signs is accepted, set OCTROI_ALLOWED_TENANTS outside a development machine")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := store.InstallSchema(ctx, pool); err != nil {
		return errors.New("runtime state schema: " + err.Error())
	}
	go maintain(ctx, pool, cfg.AuditRetention)

	verify, err := auth.OIDC(auth.Options{Issuer: cfg.Issuer, Audiences: cfg.Audiences, AllowedTenants: cfg.AllowedTenants})
	if err != nil {
		return err
	}
	proxies, err := sentinel.ParseProxies(cfg.TrustedProxies)
	if err != nil {
		return errors.New("OCTROI_TRUSTED_PROXIES: " + err.Error())
	}
	mode, _ := sentinel.ParseMode(cfg.SentinelMode)

	audits := store.New(pool)
	tenants := store.NewTenant(pool)
	settings := threat.Defaults()
	scores := threat.NewFallback(store.NewThreat(pool), settings.MaxCallers)
	monitor := threat.NewMonitor(settings, scores, cfg.StateCache, nil)
	filter := &sentinel.Filter{
		Mode:        mode,
		Monitor:     monitor,
		Honeytokens: sentinel.NewHoneytokens(cfg.SentinelSecret),
		Audit:       audit.NewRecorder(os.Stdout, audits, nil),
		Proxies:     proxies,
		Headers:     server.SecurityHeaders,
	}

	policyDefaults := httpapi.PolicyDefaults{
		ModerationWarn: cfg.PolicyModerationWarn, ModerationBlock: cfg.PolicyModerationBlock, RejectPoisoned: cfg.PolicyRejectPoisoned}
	quotaDefaults := httpapi.QuotaDefaults{
		RequestsPerMinute: cfg.QuotaRequestsPerMinute, TokensPerMinute: cfg.QuotaTokensPerMinute}

	quotas := limit.NewQuotas(limit.TenantQuota{RequestsPerMinute: cfg.QuotaRequestsPerMinute, TokensPerMinute: cfg.QuotaTokensPerMinute},
		func(ctx context.Context) (map[string]limit.TenantQuota, error) {
			found, err := tenants.QuotaOverrides(ctx)
			if err != nil {
				return nil, err
			}
			overrides := make(map[string]limit.TenantQuota, len(found))
			for tenant, q := range found {
				overrides[tenant] = limit.TenantQuota{RequestsPerMinute: q.RequestsPerMinute, TokensPerMinute: q.TokensPerMinute}
			}
			return overrides, nil
		}, cfg.StateCache, nil)
	quotaUpdate := httpapi.NewTenantQuotaUpdate(tenants, quotaDefaults)
	usage := limit.NewFallback(store.NewUsage(pool), limit.MaxTracked)
	// The decoy documents are written with the corpus, which this service does not hold yet. The
	// registry is read already, so the count of decoys in place is published.
	canaries := canary.NewRegistry(store.NewCanaries(pool), cfg.StateCache, nil)

	deps := server.Deps{
		Verify: verify,
		Filter: filter,
		Ready:  pool.Ping,
		Routes: server.Routes{
			Audit:           httpapi.NewAudit(audits),
			TenantPolicy:    httpapi.NewTenantPolicy(tenants, policyDefaults),
			TenantPolicySet: httpapi.NewTenantPolicyUpdate(tenants, policyDefaults),
			TenantQuota:     httpapi.NewTenantQuota(tenants, quotaDefaults),
			// A quota changed here applies to the next request here: the copy is dropped.
			TenantQuotaSet: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				quotaUpdate.ServeHTTP(w, r)
				quotas.Drop()
			}),
			Sentinel:        httpapi.NewSentinel(monitor),
			SentinelRelease: httpapi.NewSentinelRelease(monitor),
		},
		Limits: server.Limits{
			PerAddress: limit.NewRate(cfg.RateLimitAddressPerMinute, limit.MaxTracked, nil),
			PerAccount: limit.NewRate(cfg.RateLimitPerMinute, limit.MaxTracked, nil),
			Quota:      &limit.Limiter{Quotas: quotas, Usage: usage},
		},
	}
	registry := metrics.New()
	server.Instrument(registry, &deps)
	publish(registry, canaries, pool, map[string]func() int64{
		"scores": scores.Failures, "usage": usage.Failures, "quota": quotas.Failures, "canaries": canaries.Failures})
	handler := server.New(deps)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	failed := make(chan error, 1)
	go func() {
		slog.Info("octroid started", "after", time.Since(start).String(), "addr", cfg.Addr, "sentinel", cfg.SentinelMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Requests in flight get time to finish before the database pool closes.
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// publish registers what the process knows outside the request chain: the decoys in place, the
// database outages it went through, its pool and its memory.
func publish(registry *metrics.Registry, canaries *canary.Registry, pool *pgxpool.Pool, outages map[string]func() int64) {
	registry.Gauge("octroi_canaries", "Decoy documents registered, across tenants", func(ctx context.Context) (float64, error) {
		n, err := canaries.Count(ctx)
		return float64(n), err
	})
	// Zero in normal operation. Each part goes on without the database, in a weaker way: scores
	// and usage counted by this instance alone, quota and canaries served from an expired copy.
	registry.Counts("octroi_state_outages_total", "Calls the database refused while the service went on, by part", "part",
		func() map[string]int64 {
			counts := make(map[string]int64, len(outages))
			for part, failures := range outages {
				counts[part] = failures()
			}
			return counts
		})
	registry.Gauge("octroi_database_connections_in_use", "Database connections held by a request", func(context.Context) (float64, error) {
		return float64(pool.Stat().AcquiredConns()), nil
	})
	registry.Gauge("octroi_database_connections_max", "Size of the database connection pool", func(context.Context) (float64, error) {
		return float64(pool.Stat().MaxConns()), nil
	})
	registry.Gauge("octroi_goroutines", "Goroutines running", func(context.Context) (float64, error) {
		return float64(runtime.NumGoroutine()), nil
	})
	registry.Gauge("octroi_memory_heap_bytes", "Bytes of heap in use", func(context.Context) (float64, error) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc), nil
	})
}

// maintain removes expired rows once at start, then once an hour.
func maintain(ctx context.Context, pool *pgxpool.Pool, auditRetention time.Duration) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		removed, err := store.Purge(ctx, pool, time.Now(), auditRetention)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("runtime state: maintenance failed, it will run again", "error", err.Error())
		case removed > 0:
			slog.Info("runtime state: expired rows removed", "rows", removed)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
