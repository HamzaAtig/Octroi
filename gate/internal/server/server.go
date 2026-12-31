// Package server assembles the request chain and the routes. A request meets the checks in this
// order:
//
//	correlation id, response headers, sentinel, rate by address, token, account gate, rate by
//	account, tenant quota, authorization, route.
//
// The rate by address comes before the token is read: verifying a token costs, and a caller who
// sends many bad ones is stopped first. The rate by account and the tenant quota need the token.
//
// Authorization is decided on the path before the route is looked up: without a token every path
// answers 401, known or not, so the answers do not map what exists.
package server

import (
	"context"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/correlation"
	"github.com/HamzaAtig/Octroi/gate/internal/httpapi"
	"github.com/HamzaAtig/Octroi/gate/internal/limit"
	"github.com/HamzaAtig/Octroi/gate/internal/sentinel"
)

// HealthPath is the one open route.
const HealthPath = "/actuator/health"

// Routes are the endpoint handlers.
type Routes struct {
	Audit           http.Handler
	TenantPolicy    http.Handler
	TenantPolicySet http.Handler
	TenantQuota     http.Handler
	TenantQuotaSet  http.Handler
	Sentinel        http.Handler
	SentinelRelease http.Handler
}

// Deps is what the chain needs.
type Deps struct {
	Verify auth.Verify
	Filter *sentinel.Filter
	// Ready reports whether the service can serve: the database answers.
	Ready  func(ctx context.Context) error
	Routes Routes
	Limits Limits
}

// Limits caps the calls to the API. A part left nil is not applied.
type Limits struct {
	PerAddress *limit.Rate
	PerAccount *limit.Rate
	Quota      *limit.Limiter
}

// New builds the handler of the service.
func New(d Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HealthPath, health(d.Ready))
	mux.Handle("GET /actuator/audit", d.Routes.Audit)
	mux.Handle("GET /actuator/tenantpolicy", d.Routes.TenantPolicy)
	mux.Handle("POST /actuator/tenantpolicy/{tenantId}", d.Routes.TenantPolicySet)
	mux.Handle("GET /actuator/tenantquota", d.Routes.TenantQuota)
	mux.Handle("POST /actuator/tenantquota/{tenantId}", d.Routes.TenantQuotaSet)
	mux.Handle("GET /actuator/sentinel", d.Routes.Sentinel)
	mux.Handle("POST /actuator/sentinel/{caller}", d.Routes.SentinelRelease)

	hooks := auth.Hooks{
		Forged: func(r *http.Request) {
			sentinel.Report(r.Context(), "FORGED_TOKEN", "signature or algorithm refused")
		},
		Authenticated: func(r *http.Request, a auth.Actor) {
			sentinel.SetAccount(r.Context(), a.Account())
		},
		Unavailable: func(r *http.Request, err error) {
			slog.Error("token not verified, the issuer did not answer",
				"error", err.Error(), "correlationId", correlation.ID(r.Context()))
		},
	}
	account := func(r *http.Request) (string, bool) {
		a, ok := auth.ActorFrom(r.Context())
		return a.Account(), ok
	}

	address := func(r *http.Request) (string, bool) {
		return sentinel.CallerKey(d.Filter.Proxies.ClientAddress(r)), true
	}
	tenant := func(r *http.Request) (string, bool) {
		a, ok := auth.ActorFrom(r.Context())
		return a.Tenant, ok && a.Tenant != ""
	}
	quotaFailed := func(w http.ResponseWriter, r *http.Request, err error) {
		httpapi.InternalError(w, r, "quota read failed", err)
	}

	var h http.Handler = route(mux)
	h = authorize(h)
	h = limit.PerTenant(d.Limits.Quota, tenant, quotaFailed, h)
	h = limit.PerKey(d.Limits.PerAccount, account, h)
	h = d.Filter.AccountGate(account, h)
	h = auth.Authenticate(d.Verify, hooks, h)
	h = limit.PerKey(d.Limits.PerAddress, address, h)
	h = d.Filter.Wrap(h)
	h = headers(h)
	h = correlation.Middleware(h)
	return recovered(h)
}

// SecurityHeaders sets the headers every answer carries.
// An answer is never cached, never framed, and its type is never guessed.
func SecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-XSS-Protection", "0")
	h.Set("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	h.Set("X-Frame-Options", "DENY")
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SecurityHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}

// authorize applies the access rules: health is open, every /actuator path needs OPS, ingestion
// needs INGEST, anything else needs a valid token.
func authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		if p == HealthPath {
			next.ServeHTTP(w, r)
			return
		}
		role := ""
		switch {
		case p == "/actuator" || strings.HasPrefix(p, "/actuator/"):
			role = "OPS"
		case r.Method == http.MethodPost && p == "/api/v1/ingest":
			role = "INGEST"
		}
		auth.Require(role, next).ServeHTTP(w, r)
	})
}

// route serves a known route, and answers the rest in JSON like every other failure.
func route(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		// The mux knows whether the path exists under another method: ask it, without its body.
		probe := &probeWriter{header: http.Header{}}
		mux.ServeHTTP(probe, r)
		if probe.code == http.StatusMethodNotAllowed {
			if allow := probe.header.Get("Allow"); allow != "" {
				w.Header().Set("Allow", allow)
			}
			httpapi.MethodNotAllowed(w)
			return
		}
		httpapi.NotFound(w)
	})
}

type probeWriter struct {
	header http.Header
	code   int
}

func (p *probeWriter) Header() http.Header         { return p.header }
func (p *probeWriter) Write(b []byte) (int, error) { return len(b), nil }
func (p *probeWriter) WriteHeader(code int) {
	if p.code == 0 {
		p.code = code
	}
}

// health answers UP when the service can serve. It names nothing else: it is open to everyone.
func health(ready func(ctx context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if ready != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := ready(ctx); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"DOWN"}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	}
}

// recovered turns a panic in a handler into the usual 500, and keeps the process up.
func recovered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				slog.Error("panic in a request", "panic", v, "path", r.URL.Path)
				httpapi.Answer(w, http.StatusInternalServerError, "internal_error", "Unexpected server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
