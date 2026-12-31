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
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/audit"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/config"
	"github.com/HamzaAtig/Octroi/gate/internal/httpapi"
	"github.com/HamzaAtig/Octroi/gate/internal/limit"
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
	monitor := threat.NewMonitor(settings, threat.NewFallback(store.NewThreat(pool), settings.MaxCallers), cfg.StateCache, nil)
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

	handler := server.New(server.Deps{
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
			Quota:      &limit.Limiter{Quotas: quotas, Usage: limit.NewFallback(store.NewUsage(pool), limit.MaxTracked)},
		},
	})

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
