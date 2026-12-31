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

	"github.com/HamzaAtig/Octroi/gate/internal/antivirus"
	"github.com/HamzaAtig/Octroi/gate/internal/audit"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/canary"
	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/config"
	"github.com/HamzaAtig/Octroi/gate/internal/embed"
	"github.com/HamzaAtig/Octroi/gate/internal/generate"
	"github.com/HamzaAtig/Octroi/gate/internal/httpapi"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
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
	recorder := audit.NewRecorder(os.Stdout, audits, nil)
	settings := threat.Defaults()
	scores := threat.NewFallback(store.NewThreat(pool), settings.MaxCallers)
	monitor := threat.NewMonitor(settings, scores, cfg.StateCache, nil)
	filter := &sentinel.Filter{
		Mode:        mode,
		Monitor:     monitor,
		Honeytokens: sentinel.NewHoneytokens(cfg.SentinelSecret),
		Audit:       recorder,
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
	documents, err := corpus(ctx, cfg, pool, tenants, recorder, canaries)
	if err != nil {
		return err
	}
	deps.Routes.Ingest, deps.Routes.Chat, deps.Routes.ChatStream = documents.ingest, documents.chat, documents.chatStream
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

// corpusRoutes are the endpoints that read or write the corpus. A nil one is not served.
type corpusRoutes struct {
	ingest, chat, chatStream http.Handler
}

// corpus sets up what takes documents in: the providers that compute the vectors, the vector
// table with its tenant boundary, the antivirus, and the models that answer from it. It returns
// the endpoints of the corpus, or none when no provider is set up: the service then runs
// without a corpus.
func corpus(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, tenants *store.Tenant, recorder *audit.Recorder,
	canaries *canary.Registry) (corpusRoutes, error) {
	providers := map[ingest.Provider]ingest.Embedder{}
	models := map[ingest.Provider]chat.Generator{}
	if cfg.MistralKey != "" {
		providers[ingest.Mistral] = embed.Mistral(cfg.MistralURL, cfg.MistralModel, cfg.MistralKey, cfg.EmbeddingTimeout)
		models[ingest.Mistral] = generate.Mistral(cfg.MistralURL, cfg.MistralChatModel, cfg.MistralKey, cfg.GenerationTimeout)
	}
	if cfg.OllamaURL != "" {
		providers[ingest.Ollama] = embed.Ollama(cfg.OllamaURL, cfg.OllamaModel, cfg.EmbeddingTimeout)
		models[ingest.Ollama] = generate.Ollama(cfg.OllamaURL, cfg.OllamaChatModel, cfg.GenerationTimeout)
	}
	if len(providers) == 0 {
		slog.Warn("no provider (MISTRAL_API_KEY or OLLAMA_BASE_URL): the service runs without a corpus, ingestion and chat are not served")
		return corpusRoutes{}, nil
	}
	router := embed.Router{Providers: providers, Primary: ingest.Provider(cfg.EmbeddingPrimary)}

	vectors, isolation, err := store.OpenVectors(ctx, pool, cfg.EmbeddingDimensions)
	if err != nil {
		return corpusRoutes{}, errors.New("vector table: " + err.Error() + " (set OCTROI_EMBEDDING_DIMENSIONS to the size of the vectors of the model)")
	}
	switch {
	case isolation.Enforced:
		slog.Info("tenant isolation: row-level security is enforced on the vector table")
	case cfg.RequireRLS:
		return corpusRoutes{}, errors.New("OCTROI_REQUIRE_RLS is set and the database does not hold the tenant boundary: " + isolation.Why)
	default:
		slog.Warn("tenant isolation: only the application holds the tenant boundary on the vector table", "why", isolation.Why)
	}

	var scanner antivirus.Scanner = antivirus.None{}
	if cfg.Antivirus == "CLAMAV" {
		scanner = antivirus.Clamd{Address: cfg.AntivirusAddress, Timeout: cfg.AntivirusTimeout, MaxBytes: cfg.IngestMaxBytes}
		slog.Info("antivirus: clamd", "address", cfg.AntivirusAddress)
	} else {
		slog.Warn("antivirus: none, uploads are not scanned (set OCTROI_ANTIVIRUS=clamav)")
	}

	service := &ingest.Service{
		Embedder: router.For,
		Store:    vectors,
		Scanner:  scanner,
		Audit:    auditor{recorder},
		RejectPoisoned: func(ctx context.Context, tenant string) (bool, error) {
			override, err := tenants.PolicyOverride(ctx, tenant)
			if err != nil || override == nil {
				return cfg.PolicyRejectPoisoned, err
			}
			return override.RejectPoisoned, nil
		},
		Signal:       sentinel.Report,
		MaxBytes:     cfg.IngestMaxBytes,
		ContentTypes: map[string]bool{"text/plain": true, "text/markdown": true, "application/json": true},
		ChunkSize:    800,
		Overlap:      100,
		AutoClassify: cfg.IngestAutoClassify,
	}

	// The decoys are written in the background: a provider that is slow or down at the start
	// does not hold the service.
	if len(cfg.CanaryTenants) > 0 {
		go func() {
			seeding, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			embedder, err := router.For(ingest.Provider(cfg.EmbeddingPrimary))
			if err != nil {
				return
			}
			if n := canary.Seed(seeding, canaries, cfg.CanaryTenants, embedder, vectors); n > 0 {
				slog.Info("canary: decoy documents written", "count", n)
			}
		}()
	}

	// The question is turned into a vector by the provider the corpus was written with: vectors
	// of two models cannot be compared.
	questions, err := router.For(ingest.Provider(cfg.EmbeddingPrimary))
	if err != nil {
		return corpusRoutes{}, err
	}
	asker := &chat.Service{
		Embedder:  questions,
		Corpus:    vectors,
		Generator: generate.Router{Providers: models}.For,
		Audit:     auditor{recorder},
		Thresholds: func(ctx context.Context, tenant string) (float64, float64, error) {
			override, err := tenants.PolicyOverride(ctx, tenant)
			if err != nil || override == nil {
				return cfg.PolicyModerationWarn, cfg.PolicyModerationBlock, err
			}
			return override.ModerationWarn, override.ModerationBlock, nil
		},
		Signal:         sentinel.Report,
		Markers:        canaries.Markers,
		CanaryMinScore: cfg.CanaryMinScore,
		Grounding:      cfg.GroundingMode,
		MinCoverage:    cfg.GroundingMinCoverage,
	}
	return corpusRoutes{
		ingest:     httpapi.Ingest{Service: service, MaxFile: cfg.IngestMaxBytes, Signal: sentinel.Report},
		chat:       httpapi.Chat{Service: asker, Signal: sentinel.Report},
		chatStream: httpapi.Chat{Service: asker, Stream: true, Signal: sentinel.Report},
	}, nil
}

// auditor records what the ingestion reports, under the caller's identity.
type auditor struct{ recorder *audit.Recorder }

func (a auditor) LogEvent(ctx context.Context, actor auth.Actor, eventType string, data map[string]any) {
	a.recorder.LogEvent(ctx, audit.Actor{UserID: actor.Subject, TenantID: actor.Tenant, Roles: actor.Roles}, eventType, data)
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
