// Package config reads the service settings from the environment. A value that cannot be read
// stops the start: a typo must never silently become a default.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// DevDBPassword is the database password shipped for local tests. It is public, so it is never
// acceptable once the service is reachable from another machine.
const DevDBPassword = "octroi"

// Config holds what the service needs to run.
type Config struct {
	// Addr is the listen address. Loopback by default.
	Addr        string
	Issuer      string
	Audiences   []string
	DatabaseURL string
	// AllowedTenants: empty accepts every tenant the issuer signs.
	AllowedTenants []string
	// AllowInsecureIssuer accepts a plain http issuer off loopback, for an isolated lab network.
	AllowInsecureIssuer bool

	// SentinelMode is OFF, OBSERVE or ENFORCE.
	SentinelMode string
	// SentinelSecret signs the decoy keys. Set it to recognize stolen keys after a restart.
	SentinelSecret string
	// TrustedProxies are the reverse proxies whose X-Forwarded-For is believed. Empty: none.
	TrustedProxies []string
	// StateCache is how long a score read for a request is reused.
	StateCache time.Duration
	// AuditRetention: audit events older than this leave the database. Zero keeps them all.
	AuditRetention time.Duration

	// The baseline a tenant runs on without an override. The tenant endpoints report these
	// values as the defaults.
	PolicyModerationWarn   float64
	PolicyModerationBlock  float64
	PolicyRejectPoisoned   bool
	QuotaRequestsPerMinute int
	QuotaTokensPerMinute   int64

	// RateLimitPerMinute is what one account may ask of the API in a minute.
	RateLimitPerMinute int64
	// RateLimitAddressPerMinute is the same for one network address, counted before the token is
	// read. Higher, since many people can share an address.
	RateLimitAddressPerMinute int64

	// IngestMaxBytes is the largest document accepted.
	IngestMaxBytes int64
	// IngestAutoClassify reads the level of a document from its content, and raises the level
	// the caller declared when the content says more.
	IngestAutoClassify bool
	// Antivirus is NOOP (no scan) or CLAMAV.
	Antivirus        string
	AntivirusAddress string
	AntivirusTimeout time.Duration

	// The providers that compute the vectors. One with no key (Mistral) or no address (Ollama)
	// is off. With none, there is no corpus: ingestion is not served.
	EmbeddingPrimary string
	MistralKey       string
	MistralURL       string
	MistralModel     string
	OllamaURL        string
	OllamaModel      string
	EmbeddingTimeout time.Duration
	// The models that answer. A provider is used for chat when it is set up for the vectors.
	MistralChatModel  string
	OllamaChatModel   string
	GenerationTimeout time.Duration
	// GroundingMode says what is done with an answer the documents do not support: OFF, FLAG
	// (written to the audit trail) or ENFORCE (withheld under GroundingMinCoverage).
	GroundingMode        string
	GroundingMinCoverage float64
	// CanaryMinScore is how close a question must be to a decoy to count as a search for it.
	CanaryMinScore float64
	// EmbeddingDimensions is the size of the vectors. Needed once, to create the vector table.
	EmbeddingDimensions int
	// RequireRLS refuses to start when the database does not hold the tenant boundary itself.
	RequireRLS bool
	// CanaryTenants get one decoy document each. Empty: none.
	CanaryTenants []string
}

// Load reads the environment.
func Load() (Config, error) {
	r := reader{}
	c := Config{
		Addr:                r.str("OCTROI_ADDR", "127.0.0.1:8090"),
		Issuer:              r.str("AUTH_ISSUER_URI", "http://localhost:8081/realms/octroi"),
		Audiences:           list(r.str("AUTH_AUDIENCE", "octroi-api")),
		DatabaseURL:         r.str("DATABASE_URL", "postgres://octroi:octroi@localhost:5432/octroi"),
		AllowedTenants:      list(r.str("OCTROI_ALLOWED_TENANTS", "")),
		AllowInsecureIssuer: r.boolean("OCTROI_ALLOW_INSECURE_ISSUER", false),

		SentinelMode:   strings.ToUpper(r.str("SENTINEL_MODE", "observe")),
		SentinelSecret: r.str("SENTINEL_SECRET", ""),
		TrustedProxies: list(r.str("OCTROI_TRUSTED_PROXIES", "")),
		StateCache:     time.Duration(r.integer("OCTROI_STATE_CACHE_SECONDS", 5)) * time.Second,
		AuditRetention: time.Duration(r.integer("OCTROI_AUDIT_RETENTION_DAYS", 90)) * 24 * time.Hour,

		PolicyModerationWarn:   r.float("OCTROI_POLICY_MODERATION_WARN", 2.0),
		PolicyModerationBlock:  r.float("OCTROI_POLICY_MODERATION_BLOCK", 4.0),
		PolicyRejectPoisoned:   r.boolean("OCTROI_INGEST_REJECT_POISONED", true),
		QuotaRequestsPerMinute: int(r.integer("OCTROI_QUOTA_REQUESTS_PER_MINUTE", 120)),
		QuotaTokensPerMinute:   r.integer("OCTROI_QUOTA_TOKENS_PER_MINUTE", 100000),

		RateLimitPerMinute:        r.integer("OCTROI_RATE_LIMIT_PER_MINUTE", 60),
		RateLimitAddressPerMinute: r.integer("OCTROI_RATE_LIMIT_ADDRESS_PER_MINUTE", 600),

		IngestMaxBytes:      r.integer("OCTROI_INGEST_MAX_BYTES", 10<<20),
		IngestAutoClassify:  r.boolean("OCTROI_INGEST_AUTO_CLASSIFY", true),
		Antivirus:           strings.ToUpper(r.str("OCTROI_ANTIVIRUS", "noop")),
		AntivirusAddress:    r.str("OCTROI_ANTIVIRUS_ADDRESS", "127.0.0.1:3310"),
		AntivirusTimeout:    time.Duration(r.integer("OCTROI_ANTIVIRUS_TIMEOUT_MS", 5000)) * time.Millisecond,
		EmbeddingPrimary:    strings.ToUpper(r.str("OCTROI_EMBEDDING_PRIMARY", "MISTRAL")),
		MistralKey:          r.str("MISTRAL_API_KEY", ""),
		MistralURL:          r.str("MISTRAL_BASE_URL", "https://api.mistral.ai"),
		MistralModel:        r.str("MISTRAL_EMBED_MODEL", "mistral-embed"),
		OllamaURL:           r.str("OLLAMA_BASE_URL", ""),
		OllamaModel:         r.str("OLLAMA_EMBED_MODEL", "nomic-embed-text:latest"),
		EmbeddingTimeout:    time.Duration(r.integer("OCTROI_EMBEDDING_TIMEOUT_SECONDS", 30)) * time.Second,
		EmbeddingDimensions: int(r.integer("OCTROI_EMBEDDING_DIMENSIONS", 0)),
		RequireRLS:          r.boolean("OCTROI_REQUIRE_RLS", false),
		CanaryTenants:       list(r.str("OCTROI_CANARY_TENANTS", "")),

		MistralChatModel:     r.str("MISTRAL_CHAT_MODEL", "mistral-large-latest"),
		OllamaChatModel:      r.str("OLLAMA_CHAT_MODEL", "llama3.1:8b"),
		GenerationTimeout:    time.Duration(r.integer("OCTROI_GENERATION_TIMEOUT_SECONDS", 60)) * time.Second,
		GroundingMode:        strings.ToUpper(r.str("OCTROI_GROUNDING_MODE", "FLAG")),
		GroundingMinCoverage: r.float("OCTROI_GROUNDING_MIN_COVERAGE", 0.3),
		CanaryMinScore:       r.float("OCTROI_CANARY_MIN_SCORE", 0.5),
	}
	// A typo must not turn a check off in silence.
	if c.GroundingMode != "OFF" && c.GroundingMode != "FLAG" && c.GroundingMode != "ENFORCE" {
		r.fail("OCTROI_GROUNDING_MODE must be OFF, FLAG or ENFORCE")
	}
	if c.GroundingMinCoverage < 0 || c.GroundingMinCoverage > 1 || c.CanaryMinScore < 0 || c.CanaryMinScore > 1 {
		r.fail("OCTROI_GROUNDING_MIN_COVERAGE and OCTROI_CANARY_MIN_SCORE are shares, from 0 to 1")
	}
	if c.GenerationTimeout <= 0 {
		r.fail("OCTROI_GENERATION_TIMEOUT_SECONDS must be positive")
	}
	if c.IngestMaxBytes < 1 {
		r.fail("OCTROI_INGEST_MAX_BYTES must be positive")
	}
	// A typo must not turn the scan off in silence.
	if c.Antivirus != "NOOP" && c.Antivirus != "CLAMAV" {
		r.fail("OCTROI_ANTIVIRUS must be noop or clamav")
	}
	if c.EmbeddingPrimary != "MISTRAL" && c.EmbeddingPrimary != "OLLAMA" {
		r.fail("OCTROI_EMBEDDING_PRIMARY must be MISTRAL or OLLAMA")
	}
	if c.AntivirusTimeout <= 0 || c.EmbeddingTimeout <= 0 {
		r.fail("OCTROI_ANTIVIRUS_TIMEOUT_MS and OCTROI_EMBEDDING_TIMEOUT_SECONDS must be positive")
	}
	if c.EmbeddingDimensions < 0 || c.EmbeddingDimensions > 16000 {
		r.fail("OCTROI_EMBEDDING_DIMENSIONS cannot be negative, nor over 16000")
	}
	// The key of the provider travels with each request: never in clear outside this machine.
	if c.MistralKey != "" && !sealed(c.MistralURL) {
		r.fail("MISTRAL_BASE_URL must be https, or a loopback address: the key travels with each request")
	}
	if c.StateCache < 0 {
		r.fail("OCTROI_STATE_CACHE_SECONDS cannot be negative")
	}
	if c.AuditRetention < 0 {
		r.fail("OCTROI_AUDIT_RETENTION_DAYS cannot be negative")
	}
	switch c.SentinelMode {
	case "OFF", "OBSERVE", "ENFORCE":
	default:
		r.fail("SENTINEL_MODE must be off, observe or enforce")
	}
	if len(r.problems) > 0 {
		return Config{}, errors.New("invalid settings: " + strings.Join(r.problems, "; "))
	}
	return c, nil
}

// sealed reports whether an address is https, or plain http on this machine.
func sealed(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && IsLoopback(u.Hostname()))
}

// Guard refuses a configuration that is unsafe to expose. The defaults are made for a loopback
// address: an issuer over plain http and a database password written in this repository. They
// are harmless while nothing listens outside the machine. Once the address is not loopback they
// are not, so the start stops and says why.
func (c Config) Guard() error {
	problems := c.Problems()
	if len(problems) == 0 {
		return nil
	}
	host := listenHost(c.Addr)
	if host == "" {
		host = "every interface"
	}
	return fmt.Errorf("refusing to start on %s with development settings: %s", host, strings.Join(problems, "; "))
}

// Problems lists what makes this configuration unsafe to expose. Empty on a loopback address.
func (c Config) Problems() []string {
	var problems []string
	if IsLoopback(listenHost(c.Addr)) {
		return problems
	}
	issuer := strings.ToLower(strings.TrimSpace(c.Issuer))
	if !strings.HasPrefix(issuer, "https://") && !c.AllowInsecureIssuer {
		problems = append(problems, "the token issuer is not https (set AUTH_ISSUER_URI, or "+
			"OCTROI_ALLOW_INSECURE_ISSUER=true on an isolated network)")
	}
	if password := dbPassword(c.DatabaseURL); strings.TrimSpace(password) == "" || password == DevDBPassword {
		problems = append(problems, "the database password is the development default (set DATABASE_URL)")
	}
	return problems
}

// IsLoopback reports a loopback listen host. An empty host means every interface, so it is not.
func IsLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "::1" || h == "[::1]" || strings.HasPrefix(h, "127.")
}

func listenHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func dbPassword(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		return ""
	}
	password, _ := u.User.Password()
	return password
}

// reader reads typed values and gathers every problem, so one start reports them all.
type reader struct {
	problems []string
}

func (r *reader) fail(problem string) { r.problems = append(r.problems, problem) }

func (r *reader) str(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func (r *reader) float(key string, def float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		r.fail(key + " is not a number")
		return def
	}
	return f
}

func (r *reader) integer(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		r.fail(key + " is not an integer")
		return def
	}
	return n
}

func (r *reader) boolean(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail(key + " is not true or false")
		return def
	}
	return b
}

// list splits a comma-separated value, dropping blanks.
func list(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
