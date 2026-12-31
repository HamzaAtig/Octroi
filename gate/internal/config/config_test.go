package config

import (
	"strings"
	"testing"
)

func TestDefaultsAreLoopbackAndPassTheGuard(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Addr != "127.0.0.1:8090" || c.SentinelMode != "OBSERVE" || len(c.Audiences) != 1 {
		t.Fatalf("defaults wrong: %+v", c)
	}
	if err := c.Guard(); err != nil {
		t.Fatalf("loopback defaults refused: %v", err)
	}
}

// Off loopback, the development settings stop the start.
func TestGuard(t *testing.T) {
	secure := "postgres://app:S3cret-long@db:5432/octroi"
	dev := "postgres://octroi:octroi@db:5432/octroi"
	cases := []struct {
		name          string
		c             Config
		wantProblems  int
		wantInMessage string
	}{
		{"loopback with dev settings", Config{Addr: "127.0.0.1:8090", Issuer: "http://kc", DatabaseURL: dev}, 0, ""},
		{"localhost", Config{Addr: "localhost:8090", Issuer: "http://kc", DatabaseURL: dev}, 0, ""},
		{"every interface, all dev", Config{Addr: ":8090", Issuer: "http://kc", DatabaseURL: dev}, 2, "every interface"},
		{"exposed, https and real password", Config{Addr: "0.0.0.0:8090", Issuer: "https://kc", DatabaseURL: secure}, 0, ""},
		{"exposed, http issuer", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: secure}, 1, "issuer is not https"},
		{"exposed, http issuer allowed", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: secure, AllowInsecureIssuer: true}, 0, ""},
		{"the allowance never excuses the password", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: dev, AllowInsecureIssuer: true}, 1, "database password"},
		{"no password at all", Config{Addr: "10.0.0.5:8090", Issuer: "https://kc", DatabaseURL: "postgres://app@db/x"}, 1, "database password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(tc.c.Problems()); got != tc.wantProblems {
				t.Fatalf("problems: got %d, want %d: %v", got, tc.wantProblems, tc.c.Problems())
			}
			err := tc.c.Guard()
			if (err != nil) != (tc.wantProblems > 0) {
				t.Fatalf("guard: %v", err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.wantInMessage) {
				t.Fatalf("message %q lacks %q", err.Error(), tc.wantInMessage)
			}
		})
	}
}

func TestRateLimitsHaveDefaultsAndAreRead(t *testing.T) {
	c, err := Load()
	if err != nil || c.RateLimitPerMinute != 60 || c.RateLimitAddressPerMinute != 600 {
		t.Fatalf("defaults: %d by account, %d by address (%v)", c.RateLimitPerMinute, c.RateLimitAddressPerMinute, err)
	}
	t.Setenv("OCTROI_RATE_LIMIT_PER_MINUTE", "5")
	t.Setenv("OCTROI_RATE_LIMIT_ADDRESS_PER_MINUTE", "50")
	c, err = Load()
	if err != nil || c.RateLimitPerMinute != 5 || c.RateLimitAddressPerMinute != 50 {
		t.Fatalf("read: %d by account, %d by address (%v)", c.RateLimitPerMinute, c.RateLimitAddressPerMinute, err)
	}
}

func TestATypoStopsTheStart(t *testing.T) {
	t.Setenv("OCTROI_QUOTA_REQUESTS_PER_MINUTE", "12O")
	t.Setenv("SENTINEL_MODE", "enforced")
	_, err := Load()
	if err == nil {
		t.Fatal("a bad value became a default")
	}
	for _, want := range []string{"OCTROI_QUOTA_REQUESTS_PER_MINUTE", "SENTINEL_MODE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %v", want, err)
		}
	}
}

func TestRejectPoisonedIsOnUnlessTurnedOff(t *testing.T) {
	c, _ := Load()
	if !c.PolicyRejectPoisoned {
		t.Error("poisoned documents accepted by default")
	}
	t.Setenv("OCTROI_INGEST_REJECT_POISONED", "false")
	c, _ = Load()
	if c.PolicyRejectPoisoned {
		t.Error("OCTROI_INGEST_REJECT_POISONED ignored")
	}
}

// With nothing set there is no provider of vectors: the service runs without a corpus, and what
// protects an upload is on.
func TestCorpusDefaults(t *testing.T) {
	t.Setenv("MISTRAL_API_KEY", "")
	t.Setenv("OLLAMA_BASE_URL", "")
	c, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.MistralKey != "" || c.OllamaURL != "" || len(c.CanaryTenants) != 0 {
		t.Fatalf("a provider or a decoy is on by default: %+v", c)
	}
	if c.IngestMaxBytes != 10<<20 || !c.IngestAutoClassify || c.Antivirus != "NOOP" || c.EmbeddingPrimary != "MISTRAL" ||
		c.MistralURL != "https://api.mistral.ai" || c.EmbeddingDimensions != 0 || c.RequireRLS {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestCorpusSettingsAreRead(t *testing.T) {
	t.Setenv("OCTROI_ANTIVIRUS", "clamav")
	t.Setenv("OCTROI_ANTIVIRUS_ADDRESS", "clamd:3310")
	t.Setenv("OCTROI_EMBEDDING_PRIMARY", "ollama")
	t.Setenv("OLLAMA_BASE_URL", "http://ollama:11434")
	t.Setenv("OCTROI_EMBEDDING_DIMENSIONS", "768")
	t.Setenv("OCTROI_REQUIRE_RLS", "true")
	t.Setenv("OCTROI_CANARY_TENANTS", "tenant-a, tenant-b")
	c, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Antivirus != "CLAMAV" || c.AntivirusAddress != "clamd:3310" || c.EmbeddingPrimary != "OLLAMA" || c.OllamaURL != "http://ollama:11434" ||
		c.EmbeddingDimensions != 768 || !c.RequireRLS || strings.Join(c.CanaryTenants, "|") != "tenant-a|tenant-b" {
		t.Fatalf("read: %+v", c)
	}
}

// A typo must not turn a protection off in silence, and the key of a provider never travels in
// clear outside this machine.
func TestCorpusSettingsThatStopTheStart(t *testing.T) {
	cases := map[string][2]string{
		"an antivirus that does not exist": {"OCTROI_ANTIVIRUS", "clamv"},
		"a provider that does not exist":   {"OCTROI_EMBEDDING_PRIMARY", "openai"},
		"a document limit of zero":         {"OCTROI_INGEST_MAX_BYTES", "0"},
		"a negative vector size":           {"OCTROI_EMBEDDING_DIMENSIONS", "-1"},
		"a timeout of zero":                {"OCTROI_EMBEDDING_TIMEOUT_SECONDS", "0"},
	}
	for name, setting := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(setting[0], setting[1])
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), setting[0]) {
				t.Fatalf("%s=%s: %v", setting[0], setting[1], err)
			}
		})
	}
	t.Setenv("MISTRAL_API_KEY", "key-123")
	t.Setenv("MISTRAL_BASE_URL", "http://proxy.example.org")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "MISTRAL_BASE_URL") || strings.Contains(err.Error(), "key-123") {
		t.Fatalf("a key sent in clear: %v", err)
	}
	t.Setenv("MISTRAL_BASE_URL", "http://127.0.0.1:9000")
	if _, err := Load(); err != nil {
		t.Fatalf("a provider on this machine was refused: %v", err)
	}
}
