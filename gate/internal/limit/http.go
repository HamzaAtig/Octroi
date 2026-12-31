package limit

import (
	"net/http"
	"path"
	"strings"
)

// bytesPerToken is the rough size of a token. The real number of tokens is known only after the
// model answered: the quota uses the declared size of the request, which stops an oversized
// prompt without reading the body. It is a cost guard, not an exact meter.
const bytesPerToken = 4

// OnAPI reports whether the request is for the API. The path is the one the routes see, cleaned:
// the raw path can be written in many ways.
func OnAPI(r *http.Request) bool {
	p := path.Clean("/" + r.URL.Path)
	return strings.HasPrefix(p, "/api/v1/") || (p == "/api/v1" && strings.HasSuffix(r.URL.Path, "/"))
}

// The names a refusal is reported under.
const (
	ByAddress      = "address"
	ByAccount      = "account"
	TenantRequests = "tenant_requests"
	TenantTokens   = "tenant_tokens"
)

// Refused is told each refusal, by the name of the limit that was met, for a metric. May be nil.
type Refused func(limit string)

func (f Refused) tell(limit string) {
	if f != nil {
		f(limit)
	}
}

// PerKey refuses with 429 a caller that used its requests for the minute. key names the caller;
// a request it does not name passes. It is used twice: by address before the token is read, then
// by account once the token is verified. name is the one the refusals are reported under.
func PerKey(rate *Rate, name string, key func(*http.Request) (string, bool), refused Refused, next http.Handler) http.Handler {
	if rate == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if OnAPI(r) {
			if k, ok := key(r); ok && !rate.Allow(k) {
				refused.tell(name)
				refuse(w, "rate_limit_exceeded")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// PerTenant applies the quota of the caller's tenant. It runs after the token is read, so the
// tenant is known. A request with no verified tenant passes: the access rules decide, not the
// quota. failed answers when the quota could not be read at all.
func PerTenant(limiter *Limiter, tenant func(*http.Request) (string, bool), failed func(http.ResponseWriter, *http.Request, error),
	refused Refused, next http.Handler) http.Handler {
	if limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := tenant(r)
		if !OnAPI(r) || !ok {
			next.ServeHTTP(w, r)
			return
		}
		outcome, err := limiter.Check(r.Context(), name, EstimatedTokens(r.ContentLength))
		switch {
		case err != nil:
			failed(w, r, err)
		case outcome == RateExceeded:
			refused.tell(TenantRequests)
			refuse(w, "tenant_rate_limit_exceeded")
		case outcome == BudgetExceeded:
			refused.tell(TenantTokens)
			refuse(w, "tenant_token_budget_exceeded")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// EstimatedTokens is what a request of this declared size is counted for. An unknown size counts
// for one token.
func EstimatedTokens(contentLength int64) int64 {
	if contentLength < 0 {
		contentLength = 0
	}
	return max(1, contentLength/bytesPerToken)
}

// refuse writes the short answer of a limit. Status and body are fixed: clients depend on them.
func refuse(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"` + code + `"}`))
}
