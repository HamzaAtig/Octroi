package server

import (
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/antivirus"
	"github.com/HamzaAtig/Octroi/gate/internal/audit"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/httpapi"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/limit"
	"github.com/HamzaAtig/Octroi/gate/internal/metrics"
	"github.com/HamzaAtig/Octroi/gate/internal/sentinel"
	"github.com/HamzaAtig/Octroi/gate/internal/store"
	"github.com/HamzaAtig/Octroi/gate/internal/testissuer"
	"github.com/HamzaAtig/Octroi/gate/internal/threat"
)

// These tests run the whole chain as it runs in production: a real token issuer (throwaway), the
// real verification, the sentinel, the routes. Only the database is replaced, by the in-memory
// stores. Each test is one story: who the caller is, what it does, what the service must answer.

// world is one running service and the people around it.
type world struct {
	t       *testing.T
	handler http.Handler
	issuer  *testissuer.Issuer
	monitor *threat.Monitor
	tokens  *sentinel.Honeytokens
	events  *recorded
	tenants *fakeTenants
	clock   *time.Time
	corpus  *corpus
}

// corpus stands for the provider of vectors and for the vector table.
type corpus struct {
	mu     sync.Mutex
	chunks []ingest.Chunk
	sent   []string
}

func (c *corpus) Embed(_ context.Context, texts []string) ([][]float32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, texts...)
	vectors := make([][]float32, len(texts))
	for i := range texts {
		vectors[i] = []float32{1, 0}
	}
	return vectors, nil
}

func (c *corpus) Upsert(_ context.Context, _ string, chunks []ingest.Chunk) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.chunks = append(c.chunks, chunks...)
	return nil
}

type auditAs struct{ events *recorded }

func (a auditAs) LogEvent(ctx context.Context, actor auth.Actor, eventType string, data map[string]any) {
	a.events.LogEvent(ctx, audit.Actor{UserID: actor.Subject, TenantID: actor.Tenant, Roles: actor.Roles}, eventType, data)
}

type recorded struct {
	mu     sync.Mutex
	events []map[string]any
}

func (r *recorded) LogEvent(_ context.Context, actor audit.Actor, eventType string, data map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := map[string]any{"eventType": eventType, "userId": actor.UserID, "tenantId": actor.TenantID}
	for k, v := range data {
		e[k] = v
	}
	r.events = append(r.events, e)
}

// signals returns the signals scored for a caller, in order.
func (r *recorded) signals(caller string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		if e["caller"] == caller {
			out = append(out, e["signal"].(string))
		}
	}
	return out
}

func (r *recorded) last() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return nil
	}
	return r.events[len(r.events)-1]
}

type fakeTenants struct {
	mu     sync.Mutex
	quotas map[string]store.TenantQuota
}

func (f *fakeTenants) PolicyOverride(context.Context, string) (*store.TenantPolicy, error) {
	return nil, nil
}
func (f *fakeTenants) QuotaOverride(_ context.Context, tenant string) (*store.TenantQuota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q, ok := f.quotas[tenant]; ok {
		return &q, nil
	}
	return nil, nil
}
func (f *fakeTenants) UpdatePolicy(_ context.Context, _ string, d store.TenantPolicy, _ store.PolicyPatch) (store.TenantPolicy, error) {
	return d, nil
}
func (f *fakeTenants) UpdateQuota(_ context.Context, tenant string, d store.TenantQuota, p store.QuotaPatch) (store.TenantQuota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.RequestsPerMinute != nil {
		if *p.RequestsPerMinute < 0 {
			return d, store.ErrQuotaNegative
		}
		d.RequestsPerMinute = *p.RequestsPerMinute
	}
	f.quotas[tenant] = d
	return d, nil
}

type noAudit struct{}

func (noAudit) Recent(context.Context, store.Query) ([]store.Record, error) { return nil, nil }

func newWorld(t *testing.T, mode sentinel.Mode, proxies ...string) *world {
	t.Helper()
	return newLimitedWorld(t, mode, caps{}, proxies...)
}

// caps are the limits of a world. Zero leaves a limit out.
type caps struct {
	perAddress, perAccount int64
	quota                  limit.TenantQuota
}

func newLimitedWorld(t *testing.T, mode sentinel.Mode, c caps, proxies ...string) *world {
	t.Helper()
	iss := testissuer.New(t)
	verify, err := auth.OIDC(auth.Options{Issuer: iss.URL, Audiences: []string{"octroi-api"}})
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	now := time.Now()
	clock := &now
	settings := threat.Defaults()
	monitor := threat.NewMonitor(settings, threat.NewMemory(settings.MaxCallers), 0, func() time.Time { return *clock })
	trusted, err := sentinel.ParseProxies(proxies)
	if err != nil {
		t.Fatalf("proxies: %v", err)
	}
	w := &world{t: t, issuer: iss, monitor: monitor, tokens: sentinel.NewHoneytokens("scenario-secret"),
		events: &recorded{}, tenants: &fakeTenants{quotas: map[string]store.TenantQuota{}}, clock: clock}
	filter := &sentinel.Filter{Mode: mode, Monitor: monitor, Honeytokens: w.tokens, Audit: w.events,
		Proxies: trusted, Headers: SecurityHeaders, Now: func() time.Time { return *clock }}
	quotaDefaults := httpapi.QuotaDefaults{RequestsPerMinute: 120, TokensPerMinute: 100000}
	tick := func() time.Time { return *clock }
	var limits Limits
	if c.perAddress > 0 {
		limits.PerAddress = limit.NewRate(c.perAddress, 100, tick)
	}
	if c.perAccount > 0 {
		limits.PerAccount = limit.NewRate(c.perAccount, 100, tick)
	}
	quotas := limit.NewQuotas(c.quota, func(context.Context) (map[string]limit.TenantQuota, error) {
		w.tenants.mu.Lock()
		defer w.tenants.mu.Unlock()
		found := map[string]limit.TenantQuota{}
		for tenant, q := range w.tenants.quotas {
			found[tenant] = limit.TenantQuota{RequestsPerMinute: q.RequestsPerMinute, TokensPerMinute: q.TokensPerMinute}
		}
		return found, nil
	}, time.Hour, tick)
	if c.quota != (limit.TenantQuota{}) {
		limits.Quota = &limit.Limiter{Quotas: quotas, Usage: limit.NewMemory(100), Now: tick}
		quotaDefaults = httpapi.QuotaDefaults{RequestsPerMinute: c.quota.RequestsPerMinute, TokensPerMinute: c.quota.TokensPerMinute}
	}
	quotaUpdate := httpapi.NewTenantQuotaUpdate(w.tenants, quotaDefaults)
	deps := Deps{Verify: verify, Filter: filter, Limits: limits, Routes: Routes{
		Audit:           httpapi.NewAudit(noAudit{}),
		TenantPolicy:    httpapi.NewTenantPolicy(w.tenants, httpapi.PolicyDefaults{ModerationWarn: 2, ModerationBlock: 4, RejectPoisoned: true}),
		TenantPolicySet: httpapi.NewTenantPolicyUpdate(w.tenants, httpapi.PolicyDefaults{ModerationWarn: 2, ModerationBlock: 4, RejectPoisoned: true}),
		TenantQuota:     httpapi.NewTenantQuota(w.tenants, quotaDefaults),
		TenantQuotaSet: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			quotaUpdate.ServeHTTP(rw, r)
			quotas.Drop()
		}),
		Sentinel:        httpapi.NewSentinel(monitor),
		SentinelRelease: httpapi.NewSentinelRelease(monitor),
	}}
	w.corpus = &corpus{}
	deps.Routes.Ingest = httpapi.Ingest{MaxFile: 4000, Signal: sentinel.Report, Service: &ingest.Service{
		Embedder: func(ingest.Provider) (ingest.Embedder, error) { return w.corpus, nil },
		Store:    w.corpus,
		Scanner:  antivirus.None{},
		Audit:    auditAs{w.events},
		RejectPoisoned: func(context.Context, string) (bool, error) {
			return true, nil
		},
		Signal:       sentinel.Report,
		MaxBytes:     4000,
		ContentTypes: map[string]bool{"text/plain": true},
		ChunkSize:    800,
		Overlap:      100,
		AutoClassify: true,
	}}
	Instrument(metrics.New(), &deps)
	w.handler = New(deps)
	return w
}

// metric reads one line of the metrics, as an operator's dashboard would. Missing reads as -1.
func (w *world) metric(token, line string) float64 {
	w.t.Helper()
	a := w.do(call{from: office, path: "/actuator/prometheus", token: token})
	w.expect(a, 200, "reading the metrics")
	for _, l := range strings.Split(a.body, "\n") {
		if value, found := strings.CutPrefix(l, line+" "); found {
			v, err := strconv.ParseFloat(value, 64)
			if err != nil {
				w.t.Fatalf("metric %s is not a number: %q", line, value)
			}
			return v
		}
	}
	return -1
}

// token signs a token for a person of a tenant.
func (w *world) token(subject, tenant string, roles ...string) string {
	return w.issuer.Token(w.t, w.issuer.Claims(subject, tenant, roles...))
}

// call is one request. from is the network address it comes from.
type call struct {
	from, method, path, token, body string
	headers                         map[string]string
}

type answer struct {
	status int
	header http.Header
	body   string
}

func (w *world) do(c call) answer {
	w.t.Helper()
	if c.method == "" {
		c.method = http.MethodGet
	}
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	req := httptest.NewRequest(c.method, c.path, body)
	req.RemoteAddr = c.from + ":50000"
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return answer{status: rec.Code, header: rec.Header(), body: strings.TrimSpace(rec.Body.String())}
}

func (w *world) expect(a answer, status int, what string) {
	w.t.Helper()
	if a.status != status {
		w.t.Fatalf("%s: got %d %s, want %d", what, a.status, a.body, status)
	}
}

const (
	office   = "198.51.100.10" // where the honest operator works
	attacker = "203.0.113.66"
	other    = "192.0.2.44"
)

// An operator does its job. Nothing is scored, every answer carries the application headers.
func TestHonestOperator(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")

	a := w.do(call{from: office, path: "/actuator/health"})
	w.expect(a, 200, "health is open")
	if a.body != `{"status":"UP"}` {
		t.Fatalf("health body: %s", a.body)
	}

	a = w.do(call{from: office, path: "/actuator/audit", token: oscar, headers: map[string]string{"X-Correlation-Id": "req-42"}})
	w.expect(a, 200, "audit read")
	if a.header.Get("X-Correlation-Id") != "req-42" {
		t.Error("the correlation id of the client was not kept")
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Pragma": "no-cache",
		"Cache-Control":   "no-cache, no-store, max-age=0, must-revalidate",
		"Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
	} {
		if a.header.Get(name) != want {
			t.Errorf("header %s = %q, want %q", name, a.header.Get(name), want)
		}
	}

	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":30}`})
	w.expect(a, 200, "own quota change")
	a = w.do(call{from: office, path: "/actuator/tenantquota", token: oscar})
	if !strings.Contains(a.body, `"tenant-a":{"requestsPerMinute":30`) {
		t.Fatalf("the change is not read back: %s", a.body)
	}
	if a := w.do(call{from: office, path: "/actuator/audit"}); a.header.Get("X-Correlation-Id") == "" {
		t.Error("no correlation id was generated")
	}
	// One request above had no token: one refused path is not a signal.
	if got, _ := w.monitor.Suspects(context.Background()); len(got) != 0 {
		t.Fatalf("an honest operator was scored: %+v", got)
	}
}

// Without a token every path answers the same 401, known or not: the answers do not map what
// exists. With a token and the wrong role, every /actuator path answers the same 403.
func TestAnswersDoNotMapTheService(t *testing.T) {
	w := newWorld(t, sentinel.Observe)
	alice := w.token("alice", "tenant-a", "USER")
	oscar := w.token("oscar", "tenant-a", "OPS")
	paths := []string{"/actuator/audit", "/actuator/sentinel", "/actuator/nothing", "/api/v1/chat", "/nothing", "/"}

	for _, p := range paths {
		a := w.do(call{from: other, path: p})
		if a.status != 401 || a.body != `{"error":"unauthorized"}` || a.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s without a token: %d %s", p, a.status, a.body)
		}
	}
	for _, p := range []string{"/actuator/audit", "/actuator/sentinel", "/actuator/nothing", "/actuator"} {
		a := w.do(call{from: other, path: p, token: alice})
		if a.status != 403 || a.body != `{"error":"forbidden"}` {
			t.Errorf("%s as a plain user: %d %s", p, a.status, a.body)
		}
	}
	// Only an operator learns that a path does not exist, or takes another method.
	a := w.do(call{from: office, path: "/actuator/nothing", token: oscar})
	if a.status != 404 || a.body != `{"error":"not_found","message":"Resource not found"}` {
		t.Errorf("unknown path as OPS: %d %s", a.status, a.body)
	}
	a = w.do(call{from: office, method: "DELETE", path: "/actuator/audit", token: oscar})
	if a.status != 405 || a.body != `{"error":"method_not_allowed","message":"Method not allowed"}` {
		t.Errorf("wrong method as OPS: %d %s", a.status, a.body)
	}
	// A path outside /actuator needs a token and no role.
	if a := w.do(call{from: office, path: "/api/v1/nothing", token: alice}); a.status != 404 {
		t.Errorf("unknown api path as a user: %d", a.status)
	}
	// Ingestion is a privileged act.
	if a := w.do(call{from: office, method: "POST", path: "/api/v1/ingest", token: alice}); a.status != 403 {
		t.Errorf("ingest without the role: %d", a.status)
	}
}

// An operator of one tenant tries to act on another tenant.
func TestOperatorCannotCrossTenants(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	a := w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-b", token: oscar, body: `{"requestsPerMinute":0}`})
	if a.status != 403 || a.body != `{"error":"an OPS may only change its own tenant"}` {
		t.Fatalf("cross-tenant write: %d %s", a.status, a.body)
	}
	if _, cut := w.tenants.quotas["tenant-b"]; cut {
		t.Fatal("tenant-b was cut off by an operator of tenant-a")
	}
	// Naming the other tenant in the body or the query, behind its own path, changes nothing: the
	// check is made on the tenant that would be written.
	for _, c := range []call{
		{path: "/actuator/tenantquota/tenant-a", body: `{"tenantId":"tenant-b","requestsPerMinute":0}`},
		{path: "/actuator/tenantquota/tenant-a?tenantId=tenant-b", body: `{"requestsPerMinute":0}`},
		{path: "/actuator/tenantquota/tenant-a?tenantId=tenant-b", body: `{"tenantId":"tenant-a","requestsPerMinute":0}`},
	} {
		c.from, c.method, c.token = office, "POST", oscar
		if a := w.do(c); a.status != 403 {
			t.Fatalf("%s %s: got %d %s", c.path, c.body, a.status, a.body)
		}
	}
	if len(w.tenants.quotas) != 0 {
		t.Fatalf("a quota was written: %+v", w.tenants.quotas)
	}
	// A refused value is reported, never replaced.
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":-1}`})
	if a.status != 400 || !strings.Contains(a.body, "cannot be negative") {
		t.Fatalf("negative quota: %d %s", a.status, a.body)
	}
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":"many"}`})
	if a.status != 400 || a.body != `{"error":"bad_request","message":"Invalid request"}` {
		t.Fatalf("unreadable body: %d %s", a.status, a.body)
	}
	big := `{"requestsPerMinute":1,"pad":"` + strings.Repeat("x", httpapi.MaxJSONBody) + `"}`
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: big})
	if a.status != 413 || a.body != `{"error":"payload_too_large","message":"Request too large"}` {
		t.Fatalf("oversized body: %d %s", a.status, a.body)
	}
}

// An attacker signs its own operator tokens. Each one is refused and scored. The second one
// quarantines its address: from then on it is refused on every route, with the body of an
// ordinary rate limit. Others are not touched, and the operator can lift the quarantine.
func TestTokenForgerIsQuarantined(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	forged := w.issuer.ForgedToken(t, w.issuer.Claims("oscar", "tenant-a", "OPS"))

	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: forged}), 401, "first forgery")
	w.expect(w.do(call{from: attacker, path: "/actuator/sentinel", token: forged}), 401, "second forgery")
	if got := w.events.signals(attacker); len(got) != 2 || got[0] != "FORGED_TOKEN" || got[1] != "FORGED_TOKEN" {
		t.Fatalf("forgeries not scored: %v", got)
	}
	if e := w.events.last(); e["threatLevel"] != "QUARANTINE" || e["userId"] != "sentinel" || e["mode"] != "ENFORCE" {
		t.Fatalf("audit event wrong: %v", e)
	}

	// Refused everywhere now, even with nothing wrong in the request.
	for _, p := range []string{"/actuator/audit", "/nothing", "/.env"} {
		a := w.do(call{from: attacker, path: p})
		if a.status != 429 || a.body != `{"error":"rate_limit_exceeded"}` {
			t.Fatalf("%s while quarantined: %d %s", p, a.status, a.body)
		}
		if seconds, err := strconv.Atoi(a.header.Get("Retry-After")); err != nil || seconds < 890 || seconds > 900 {
			t.Fatalf("Retry-After should be about fifteen minutes: %q", a.header.Get("Retry-After"))
		}
		if a.header.Get("X-Frame-Options") != "DENY" {
			t.Fatal("the refusal lost the application headers")
		}
	}
	// A stolen valid token does not help from that address.
	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: oscar}), 429, "valid token from the quarantined address")
	// The health probe keeps working, whoever shares the address.
	w.expect(w.do(call{from: attacker, path: "/actuator/health"}), 200, "health from the quarantined address")
	// Nobody else is touched.
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: oscar}), 200, "operator elsewhere")

	// The operator sees the suspect and lifts the quarantine.
	a := w.do(call{from: office, path: "/actuator/sentinel", token: oscar})
	var listed struct {
		Suspects []struct {
			Caller, Level string
			Signals       map[string]int
		}
	}
	if err := json.Unmarshal([]byte(a.body), &listed); err != nil || len(listed.Suspects) != 1 ||
		listed.Suspects[0].Caller != attacker || listed.Suspects[0].Level != "QUARANTINE" || listed.Suspects[0].Signals["FORGED_TOKEN"] != 2 {
		t.Fatalf("suspect list wrong: %s", a.body)
	}
	a = w.do(call{from: office, method: "POST", path: "/actuator/sentinel/" + attacker, token: oscar})
	if a.status != 200 || !strings.Contains(a.body, `"released":true`) {
		t.Fatalf("release: %d %s", a.status, a.body)
	}
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 401, "released address")
}

// The quarantine ends by itself, and the next one lasts twice as long.
func TestQuarantineEndsAndDoubles(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	stolen := w.tokens.IssueFor("someone-else")
	w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Api-Key": stolen}})
	a := w.do(call{from: attacker, path: "/actuator/audit"})
	w.expect(a, 429, "quarantined")
	*w.clock = w.clock.Add(16 * time.Minute)
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 401, "after fifteen minutes")

	w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Api-Key": stolen}})
	a = w.do(call{from: attacker, path: "/actuator/audit"})
	w.expect(a, 429, "quarantined again")
	if seconds, _ := strconv.Atoi(a.header.Get("Retry-After")); seconds < 1790 || seconds > 1800 {
		t.Fatalf("the second quarantine should last thirty minutes: %s", a.header.Get("Retry-After"))
	}
}

// A scanner opens a decoy and finds an admin key. The key is its own: when it comes back, in a
// header, a query or a body, from any address, it names the thief and quarantines the user.
func TestDecoyKeyNamesTheThief(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)

	a := w.do(call{from: attacker, path: "/.env"})
	w.expect(a, 200, "decoy")
	if a.header.Get("Content-Type") != "text/plain;charset=UTF-8" || a.header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("the decoy does not look like a page of the application: %v", a.header)
	}
	key := ""
	for _, line := range strings.Split(a.body, "\n") {
		if strings.HasPrefix(line, "GENAISHIELD_ADMIN_KEY=") {
			key = strings.TrimPrefix(line, "GENAISHIELD_ADMIN_KEY=")
		}
	}
	if key != w.tokens.IssueFor(attacker) {
		t.Fatalf("the decoy does not carry the caller's own key: %q", key)
	}
	// Read twice, the decoy does not change. Another caller gets another key.
	if again := w.do(call{from: attacker, path: "/.env"}); again.body != a.body {
		t.Fatal("the decoy changed between two reads")
	}
	if elsewhere := w.do(call{from: other, path: "/.env"}); elsewhere.body == a.body {
		t.Fatal("two callers share one key")
	}
	// Two decoys opened: 80, so the scanner is already quarantined.
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 429, "scanner after two decoys")

	// The key is used from a new address.
	cases := map[string]call{
		"192.0.2.101": {path: "/actuator/audit", headers: map[string]string{"X-Admin-Key": key}},
		"192.0.2.102": {path: "/actuator/audit?key=" + key},
		"192.0.2.103": {path: "/actuator/audit?key=" + strings.ReplaceAll(key, "_", "%5F")},
	}
	for from, c := range cases {
		c.from = from
		w.do(c)
		got := w.events.signals(from)
		if len(got) != 1 || got[0] != "HONEYTOKEN_USED" {
			t.Fatalf("%s: the stolen key was not recognized: %v", from, got)
		}
		w.expect(w.do(call{from: from, path: "/actuator/health/x"}), 429, "user of a stolen key")
	}
	// The audit event links the use to the theft.
	if e := w.events.last(); !strings.Contains(e["detail"].(string), "token="+w.tokens.IDOf(attacker)) {
		t.Fatalf("the event does not name the thief: %v", e)
	}
}

// An operator account is taken over and sends a stolen key in a body. The account is refused
// from then on wherever it connects from, and the people at its address are not.
func TestCompromisedAccountIsRefusedEverywhere(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	olga := w.token("olga", "tenant-a", "OPS")
	key := w.tokens.IssueFor(attacker)

	a := w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar,
		body: `{"requestsPerMinute":5,"note":"` + key + `"}`})
	w.expect(a, 200, "the request itself is served")
	if got := w.events.signals("account:tenant-a/oscar"); len(got) != 1 || got[0] != "HONEYTOKEN_USED" {
		t.Fatalf("the account was not scored: %v", got)
	}
	if got := w.events.signals(office); len(got) != 0 {
		t.Fatalf("the address was scored for what an account did: %v", got)
	}
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: oscar}), 429, "the account at the office")
	w.expect(w.do(call{from: other, path: "/actuator/audit", token: oscar}), 429, "the account from elsewhere")
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: olga}), 200, "a colleague at the same address")
}

// A scanner walks a word list. Twenty distinct refused paths in a window is a sweep. Two sweeps
// and the known scanner paths quarantine it.
func TestPathSweep(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	for i := 0; i < 19; i++ {
		w.expect(w.do(call{from: attacker, path: "/guess/" + strconv.Itoa(i)}), 401, "guess")
	}
	if got := w.events.signals(attacker); len(got) != 0 {
		t.Fatalf("scored too early: %v", got)
	}
	w.expect(w.do(call{from: attacker, path: "/guess/19"}), 401, "twentieth guess")
	if got := w.events.signals(attacker); len(got) != 1 || got[0] != "PATH_SWEEP" {
		t.Fatalf("sweep not scored: %v", got)
	}
	// A scanner path is scored on sight, and still answers like any other path.
	w.expect(w.do(call{from: attacker, path: "/.git/config"}), 401, "scanner path")
	if got := w.events.signals(attacker); got[len(got)-1] != "SCANNER_PATH" {
		t.Fatalf("scanner path not scored: %v", got)
	}
	// 30 + 25 = 55: quarantined.
	w.expect(w.do(call{from: attacker, path: "/guess/again"}), 429, "after the sweep")
}

// A scanner announces itself in its User-Agent. It is noted once per window, not once per request.
func TestScannerAgentIsNotedOnce(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	for i := 0; i < 30; i++ {
		w.do(call{from: attacker, path: "/actuator/health/" + strconv.Itoa(i%3), headers: map[string]string{"User-Agent": "sqlmap/1.8#stable"}})
	}
	count := 0
	for _, s := range w.events.signals(attacker) {
		if s == "SCANNER_AGENT" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("scanner agent noted %d times", count)
	}
}

// In observe mode everything is scored and logged, and nobody is refused.
func TestObserveNeverRefuses(t *testing.T) {
	w := newWorld(t, sentinel.Observe)
	key := w.tokens.IssueFor("x")
	for i := 0; i < 5; i++ {
		a := w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Key": key}})
		w.expect(a, 401, "observed request")
	}
	if got := w.events.signals(attacker); len(got) != 5 {
		t.Fatalf("signals not scored in observe mode: %v", got)
	}
	if e := w.events.last(); e["mode"] != "OBSERVE" || e["threatLevel"] != "QUARANTINE" {
		t.Fatalf("the event should say what enforce would do: %v", e)
	}
}

// With the sentinel off, no decoy is served and nothing is scored.
func TestOff(t *testing.T) {
	w := newWorld(t, sentinel.Off)
	w.expect(w.do(call{from: attacker, path: "/.env"}), 401, "no decoy when off")
	if len(w.events.events) != 0 {
		t.Fatalf("scored while off: %v", w.events.events)
	}
}

// Behind our proxy every connection comes from the proxy. Its forwarded address is believed, a
// client's own is not: one scanner does not quarantine everyone, and it cannot blame someone else.
func TestBehindTheProxy(t *testing.T) {
	const proxy = "10.0.0.1"
	w := newWorld(t, sentinel.Enforce, proxy)
	key := w.tokens.IssueFor("x")
	oscar := w.token("oscar", "tenant-a", "OPS")

	// The attacker writes its own X-Forwarded-For to blame the office. The proxy appends the truth.
	w.do(call{from: proxy, path: "/actuator/audit", headers: map[string]string{"X-Key": key, "X-Forwarded-For": office + ", " + attacker}})
	if got := w.events.signals(attacker); len(got) != 1 {
		t.Fatalf("the attacker was not the one scored: %v", w.events.events)
	}
	w.expect(w.do(call{from: proxy, path: "/actuator/audit", headers: map[string]string{"X-Forwarded-For": attacker}}), 429, "attacker through the proxy")
	w.expect(w.do(call{from: proxy, path: "/actuator/audit", token: oscar, headers: map[string]string{"X-Forwarded-For": office}}), 200, "office through the proxy")

	// Without the proxy listed, the header is ignored: the direct peer is scored.
	direct := newWorld(t, sentinel.Enforce)
	direct.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Key": direct.tokens.IssueFor("x"), "X-Forwarded-For": office}})
	if got := direct.events.signals(office); len(got) != 0 {
		t.Fatalf("a forwarded header chosen by the caller was believed: %v", got)
	}
	direct.expect(direct.do(call{from: attacker, path: "/actuator/audit"}), 429, "direct attacker")
}

// The database goes away: the open health route says so.
func TestHealthReportsTheDatabase(t *testing.T) {
	rec := httptest.NewRecorder()
	health(func(context.Context) error { return context.DeadlineExceeded })(rec, httptest.NewRequest("GET", HealthPath, nil))
	if rec.Code != 503 || rec.Body.String() != `{"status":"DOWN"}` {
		t.Fatalf("health with the database down: %d %s", rec.Code, rec.Body.String())
	}
}

// A handler that panics answers the usual 500 and the service keeps serving.
func TestPanicIsContained(t *testing.T) {
	h := recovered(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || strings.TrimSpace(rec.Body.String()) != `{"error":"internal_error","message":"Unexpected server error"}` {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

const (
	rateRefused   = `{"error":"rate_limit_exceeded"}`
	quotaRefused  = `{"error":"tenant_rate_limit_exceeded"}`
	budgetRefused = `{"error":"tenant_token_budget_exceeded"}`
)

// One account asks too much. It is slowed wherever it connects from. Its neighbour at the same
// address is not, and the management endpoints stay reachable for it.
func TestBusyAccountIsSlowedNotItsNeighbours(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Off, caps{perAccount: 3})
	alice := w.token("alice", "tenant-a", "OPS")
	bob := w.token("bob", "tenant-a")

	for i := 1; i <= 3; i++ {
		// No route answers under the API yet: a call that passes every check ends in 404.
		w.expect(w.do(call{from: office, path: "/api/v1/chat", token: alice}), 404, "a call inside the allowance")
	}
	a := w.do(call{from: office, path: "/api/v1/chat", token: alice})
	w.expect(a, 429, "the fourth call of the minute")
	if a.body != rateRefused || a.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("refusal: %s %v", a.body, a.header)
	}
	w.expect(w.do(call{from: other, path: "/api/v1/chat", token: alice}), 429, "the same account from another address")
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: bob}), 404, "another account at the same address")
	w.expect(w.do(call{from: office, path: "/actuator/tenantquota", token: alice}), 200, "a management endpoint while slowed")

	*w.clock = w.clock.Add(time.Minute)
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: alice}), 404, "one minute later")
}

// An address is counted before the token is read: a caller who sends bad tokens is stopped
// without the cost of verifying each one, and learns nothing more from the answers.
func TestAddressIsCountedBeforeTheToken(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Off, caps{perAddress: 3})
	for i := 1; i <= 3; i++ {
		w.expect(w.do(call{from: attacker, path: "/api/v1/chat", token: "not-a-token"}), 401, "a bad token inside the allowance")
	}
	a := w.do(call{from: attacker, path: "/api/v1/chat", token: "not-a-token"})
	w.expect(a, 429, "the fourth call from the address")
	if a.body != rateRefused {
		t.Fatalf("refusal: %s", a.body)
	}
	// A valid caller at that address is stopped too: the address is what is counted.
	w.expect(w.do(call{from: attacker, path: "/api/v1/chat", token: w.token("alice", "tenant-a")}), 429, "a valid token from the same address")
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: w.token("alice", "tenant-a")}), 404, "the same account from another address")
	w.expect(w.do(call{from: attacker, path: "/actuator/health"}), 200, "health from the limited address")
}

// A tenant has one budget for all its people. An operator raises it while the service runs.
func TestTenantQuotaIsSharedAndChangedLive(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Off, caps{quota: limit.TenantQuota{RequestsPerMinute: 2, TokensPerMinute: 1000}})
	alice, bob := w.token("alice", "tenant-a"), w.token("bob", "tenant-a")
	oscar := w.token("oscar", "tenant-a", "OPS")
	carol := w.token("carol", "tenant-b")

	// A call with no token is refused by the access rules and costs the tenant nothing.
	w.expect(w.do(call{from: attacker, path: "/api/v1/chat"}), 401, "no token")
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: alice}), 404, "first call of the tenant")
	w.expect(w.do(call{from: other, path: "/api/v1/chat", token: bob}), 404, "second call of the tenant")
	a := w.do(call{from: office, path: "/api/v1/chat", token: alice})
	w.expect(a, 429, "third call of the tenant")
	if a.body != quotaRefused {
		t.Fatalf("refusal: %s", a.body)
	}
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: carol}), 404, "another tenant")

	// Reading and changing the quota is not counted against it.
	a = w.do(call{from: office, method: http.MethodPost, path: "/actuator/tenantquota/tenant-a", token: oscar,
		body: `{"requestsPerMinute":4}`, headers: map[string]string{"Content-Type": "application/json"}})
	w.expect(a, 200, "the operator raises the quota")
	w.expect(w.do(call{from: office, path: "/api/v1/chat", token: alice}), 404, "the call after the change")

	// The size of a request counts against the token budget: 3200 bytes are 800 tokens, on a
	// budget of 1000. A tenant that has made no call yet meets the budget before the request limit.
	dave := w.token("dave", "tenant-c")
	big := strings.Repeat("x", 3200)
	w.expect(w.do(call{from: office, method: http.MethodPost, path: "/api/v1/chat", token: dave, body: big}), 404, "a large request")
	a = w.do(call{from: office, method: http.MethodPost, path: "/api/v1/chat", token: dave, body: big})
	w.expect(a, 429, "a second large request")
	if a.body != budgetRefused {
		t.Fatalf("refusal: %s", a.body)
	}
}

// The limits sit behind the sentinel. Both refuse with the same status and body, so the answer
// does not tell a caller which one stopped it. Only the sentinel names a delay.
func TestQuarantineComesBeforeTheLimits(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Enforce, caps{perAddress: 2})
	w.do(call{from: attacker, path: "/.env"})
	w.do(call{from: attacker, path: "/.env"})
	for i := 1; i <= 4; i++ {
		a := w.do(call{from: attacker, path: "/api/v1/chat"})
		w.expect(a, 429, "a quarantined address")
		if a.body != rateRefused || a.header.Get("Retry-After") == "" {
			t.Fatalf("call %d was not answered by the sentinel: %s %v", i, a.body, a.header)
		}
	}
	// An address that is only over its rate gets the same body, and no delay.
	for i := 1; i <= 2; i++ {
		w.do(call{from: other, path: "/api/v1/chat"})
	}
	a := w.do(call{from: other, path: "/api/v1/chat"})
	w.expect(a, 429, "an address over its rate")
	if a.body != rateRefused || a.header.Get("Retry-After") != "" {
		t.Fatalf("the rate refusal differs from what is expected: %s %v", a.body, a.header)
	}
}

// An operator reads on the metrics what happened to the service: a forger was quarantined, an
// account was slowed. The counts are the ones of the story, and nothing names a caller.
func TestMetricsTellWhatHappened(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Enforce, caps{perAccount: 2})
	oscar := w.token("oscar", "tenant-a", "OPS")
	alice := w.token("alice", "tenant-a")
	forged := w.issuer.ForgedToken(t, w.issuer.Claims("oscar", "tenant-a", "OPS"))

	if got := w.metric(oscar, "octroi_sentinel_quarantined"); got != 0 {
		t.Fatalf("quarantined before anything happened: %v", got)
	}
	// The label of a counter appears with its first count: nothing has been scored yet.
	if got := w.metric(oscar, `octroi_sentinel_signals_total{signal="FORGED_TOKEN"}`); got != -1 {
		t.Fatalf("a signal counted before anything happened: %v", got)
	}

	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: forged}), 401, "first forgery")
	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: forged}), 401, "second forgery")
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 429, "the forger, quarantined")
	for i, want := range []int{404, 404, 429} {
		w.expect(w.do(call{from: other, path: "/api/v1/chat", token: alice}), want, "call "+strconv.Itoa(i+1)+" of the busy account")
	}

	for line, want := range map[string]float64{
		`octroi_sentinel_signals_total{signal="FORGED_TOKEN"}`: 2,
		"octroi_sentinel_suspects":                             1,
		"octroi_sentinel_quarantined":                          1,
		`octroi_limit_refusals_total{limit="account"}`:         1,
		`octroi_limit_refusals_total{limit="address"}`:         -1,
		`octroi_http_responses_total{status="401"}`:            2,
		// One from the quarantine, one from the limit.
		`octroi_http_responses_total{status="429"}`: 2,
		`octroi_http_responses_total{status="404"}`: 2,
	} {
		if got := w.metric(oscar, line); got != want {
			t.Errorf("%s: got %v, want %v", line, got, want)
		}
	}

	a := w.do(call{from: office, path: "/actuator/prometheus", token: oscar})
	if got := a.header.Get("Content-Type"); got != metrics.ContentType {
		t.Fatalf("content type: %q", got)
	}
	if a.header.Get("X-Content-Type-Options") != "nosniff" || a.header.Get("Cache-Control") == "" {
		t.Fatalf("the metrics are served without the application headers: %v", a.header)
	}
	// Reading the metrics counts as answers too: ten reads before this one, which is counted
	// once it is sent.
	if !strings.Contains(a.body, `octroi_http_responses_total{status="200"} 10`+"\n") {
		t.Fatalf("the reads of the metrics are not counted:\n%s", a.body)
	}
	for _, private := range []string{attacker, other, office, "oscar", "alice", "tenant-a"} {
		if strings.Contains(a.body, private) {
			t.Fatalf("the metrics name %q:\n%s", private, a.body)
		}
	}

	// The quarantine ends: the gauge follows the state, it is not a count of what happened.
	*w.clock = w.clock.Add(16 * time.Minute)
	if got := w.metric(oscar, "octroi_sentinel_quarantined"); got != 0 {
		t.Fatalf("still quarantined after the delay: %v", got)
	}
}

// The metrics say how the service is attacked and how it holds. They are for operators.
func TestMetricsAreForOperators(t *testing.T) {
	w := newLimitedWorld(t, sentinel.Enforce, caps{perAddress: 1, perAccount: 1})
	oscar := w.token("oscar", "tenant-a", "OPS")
	uma := w.token("uma", "tenant-a")

	a := w.do(call{from: other, path: "/actuator/prometheus"})
	w.expect(a, 401, "no token")
	if strings.Contains(a.body, "octroi_") {
		t.Fatalf("metrics served without a token: %s", a.body)
	}
	a = w.do(call{from: other, path: "/actuator/prometheus", token: uma})
	w.expect(a, 403, "a token without the operator role")
	if strings.Contains(a.body, "octroi_") {
		t.Fatalf("metrics served to a plain user: %s", a.body)
	}
	w.expect(w.do(call{from: office, method: "POST", path: "/actuator/prometheus", token: oscar}), 405, "a write on the metrics")
	// A scraper reads every few seconds: the limits of the API do not apply to it.
	for i := 0; i < 5; i++ {
		w.expect(w.do(call{from: office, path: "/actuator/prometheus", token: oscar}), 200, "a scrape")
	}
}

// A panic in a route is answered with 500, and counted like any other answer.
func TestAPanicIsCounted(t *testing.T) {
	var seen []int
	h := counted(func(status int) { seen = append(seen, status) },
		recovered(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	silent := counted(func(status int) { seen = append(seen, status) }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	silent.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	if len(seen) != 2 || seen[0] != 500 || seen[1] != 200 {
		t.Fatalf("statuses counted: %v", seen)
	}
}

// upload sends one document as a multipart form.
func (w *world) upload(from, token, text string, fields map[string]string) answer {
	w.t.Helper()
	var body strings.Builder
	form := multipart.NewWriter(&body)
	for name, value := range fields {
		_ = form.WriteField(name, value)
	}
	file, _ := form.CreatePart(map[string][]string{
		"Content-Disposition": {`form-data; name="file"; filename="notes.txt"`}, "Content-Type": {"text/plain"}})
	_, _ = io.WriteString(file, text)
	_ = form.Close()
	return w.do(call{from: from, method: "POST", path: "/api/v1/ingest", token: token, body: body.String(),
		headers: map[string]string{"Content-Type": form.FormDataContentType()}})
}

func (r *recorded) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var types []string
	for _, e := range r.events {
		types = append(types, e["eventType"].(string))
	}
	return types
}

// Ingrid feeds the corpus of her tenant. Her document is stored under the tenant of her token,
// masked, and the trail says so. People without the ingestion role cannot write to the corpus.
func TestIngestionIsAPrivilegedAct(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	ingrid := w.token("ingrid", "tenant-a", "INGEST", "HR")
	oscar := w.token("oscar", "tenant-a", "OPS")
	uma := w.token("uma", "tenant-a")

	text := "Salaries are reviewed in March. Questions to jane@example.org."
	w.expect(w.upload(other, "", text, nil), 401, "no token")
	w.expect(w.upload(other, uma, text, nil), 403, "a plain user")
	w.expect(w.upload(office, oscar, text, nil), 403, "an operator without the ingestion role")
	if len(w.corpus.chunks) != 0 || len(w.corpus.sent) != 0 {
		t.Fatal("a refused caller wrote to the corpus")
	}

	a := w.upload(office, ingrid, text, map[string]string{"allowedRoles": "HR", "tenantId": "tenant-b", "attributes": `{"source":"handbook"}`})
	w.expect(a, 200, "the ingester")
	var reply struct{ DocumentID string }
	if err := json.Unmarshal([]byte(a.body), &reply); err != nil || len(reply.DocumentID) != 36 {
		t.Fatalf("answer: %s", a.body)
	}
	if len(w.corpus.chunks) != 1 {
		t.Fatalf("%d chunks stored", len(w.corpus.chunks))
	}
	chunk := w.corpus.chunks[0]
	if chunk.Tenant != "tenant-a" || chunk.DocumentID != reply.DocumentID || len(chunk.Readers) != 1 || chunk.Readers[0] != "HR" ||
		chunk.Attributes["source"] != "handbook" {
		t.Fatalf("stored: %+v", chunk)
	}
	// The address left the service nowhere: not to the provider, not to the store.
	if strings.Contains(strings.Join(w.corpus.sent, " ")+chunk.Text, "jane@example.org") || !strings.Contains(chunk.Text, "[EMAIL]") {
		t.Fatalf("not masked: %q sent, %q stored", w.corpus.sent, chunk.Text)
	}
	if got := strings.Join(w.events.types(), " "); got != "ingest.classified ingest.completed" {
		t.Fatalf("trail: %s", got)
	}
	if e := w.events.last(); e["userId"] != "ingrid" || e["tenantId"] != "tenant-a" || e["documentId"] != reply.DocumentID {
		t.Fatalf("trail entry: %v", e)
	}
	if len(w.events.signals(office)) != 0 {
		t.Fatalf("an honest upload was scored: %v", w.events.signals(office))
	}
}

// Mallory holds the ingestion role and tries to plant documents: one that claims another tenant,
// one aimed at readers she is not, one that hides characters. Each is refused with an ordinary
// answer, nothing reaches the corpus, and the forged ones are scored against her.
func TestPlantedDocumentsAreRefusedAndScored(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	mallory := w.token("mallory", "tenant-a", "INGEST")

	a := w.upload(attacker, mallory, "text", map[string]string{"attributes": `{"tenantId":"tenant-b"}`})
	w.expect(a, 400, "an attribute that names a tenant")
	if a.body != `{"error":"bad_request","message":"Reserved attribute: tenantId"}` {
		t.Fatalf("answer: %s", a.body)
	}
	a = w.upload(attacker, mallory, "text", map[string]string{"allowedRoles": "OPS"})
	w.expect(a, 400, "readers she is not")
	if a.body != `{"error":"bad_request","message":"Cannot target a role you do not hold: OPS"}` {
		t.Fatalf("answer: %s", a.body)
	}
	a = w.upload(attacker, mallory, "Minutes of the board.\u200b\u200b\u200b", nil)
	w.expect(a, 400, "hidden characters")
	if a.body != `{"error":"bad_request","message":"Document rejected: poisoning detected (hidden-characters)"}` {
		t.Fatalf("answer: %s", a.body)
	}
	if len(w.corpus.chunks) != 0 || len(w.corpus.sent) != 0 {
		t.Fatalf("something reached the corpus: %d chunks, %d texts sent", len(w.corpus.chunks), len(w.corpus.sent))
	}
	// Scored against her account: it follows her to another address.
	got := strings.Join(w.events.signals("account:tenant-a/mallory"), " ")
	if got != "FORGED_INPUT POISONED_DOCUMENT" {
		t.Fatalf("signals against the account: %q, against the address: %v", got, w.events.signals(attacker))
	}
	// A document over the limit is cut off, and is not a signal: people do send large files.
	w.expect(w.upload(attacker, mallory, strings.Repeat("a", 4001), nil), 413, "a document over the limit")
}
