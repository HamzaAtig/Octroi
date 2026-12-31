package embed

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// provider is a fake API. It records what it was sent and answers with reply.
type provider struct {
	*httptest.Server
	paths, keys []string
	inputs      [][]string
	models      []string
}

func newProvider(t *testing.T, reply func(inputs []string) (int, string)) *provider {
	p := &provider{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("request body: %v", err)
		}
		p.paths, p.keys = append(p.paths, r.Method+" "+r.URL.Path), append(p.keys, r.Header.Get("Authorization"))
		p.inputs, p.models = append(p.inputs, body.Input), append(p.models, body.Model)
		status, text := reply(body.Input)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	t.Cleanup(p.Close)
	return p
}

var ctx = context.Background()

func TestMistral(t *testing.T) {
	// The reply gives the vectors out of order: the index puts them back.
	p := newProvider(t, func([]string) (int, string) {
		return 200, `{"id":"x","object":"list","model":"m","data":[{"object":"embedding","index":1,"embedding":[0.5,0.25]},{"object":"embedding","index":0,"embedding":[1,2]}],"usage":{}}`
	})
	got, err := Mistral(p.URL+"/", "mistral-embed", "key-123", time.Second).Embed(ctx, []string{"first", "second"})
	if err != nil {
		t.Fatalf("embed: %v", err)
	}
	if len(got) != 2 || got[0][0] != 1 || got[0][1] != 2 || got[1][0] != 0.5 {
		t.Fatalf("vectors: %v", got)
	}
	if p.paths[0] != "POST /v1/embeddings" || p.keys[0] != "Bearer key-123" || p.models[0] != "mistral-embed" ||
		strings.Join(p.inputs[0], "|") != "first|second" {
		t.Fatalf("request: %v %v %v %v", p.paths, p.keys, p.models, p.inputs)
	}
}

func TestOllama(t *testing.T) {
	p := newProvider(t, func([]string) (int, string) {
		return 200, `{"model":"nomic","embeddings":[[1,2,3],[4,5,6]],"total_duration":1}`
	})
	got, err := Ollama(p.URL, "nomic-embed-text", time.Second).Embed(ctx, []string{"a", "b"})
	if err != nil || len(got) != 2 || got[1][2] != 6 {
		t.Fatalf("vectors: %v %v", got, err)
	}
	if p.paths[0] != "POST /api/embed" || p.keys[0] != "" {
		t.Fatalf("request: %v %v", p.paths, p.keys)
	}
}

// Many texts go in several requests, and come back in the order they were given.
func TestBatches(t *testing.T) {
	p := newProvider(t, func(inputs []string) (int, string) {
		vectors := make([][]float32, len(inputs))
		for i, in := range inputs {
			vectors[i] = []float32{float32(len(in))}
		}
		out, _ := json.Marshal(map[string]any{"embeddings": vectors})
		return 200, string(out)
	})
	texts := make([]string, 70)
	for i := range texts {
		texts[i] = strings.Repeat("x", i+1)
	}
	got, err := Ollama(p.URL, "m", time.Second).Embed(ctx, texts)
	if err != nil || len(got) != 70 || len(p.inputs) != 3 || len(p.inputs[0]) != Batch || len(p.inputs[2]) != 6 {
		t.Fatalf("%d vectors in %d requests: %v", len(got), len(p.inputs), err)
	}
	for i, v := range got {
		if v[0] != float32(i+1) {
			t.Fatalf("vector %d belongs to another text: %v", i, v)
		}
	}
}

// A reply that is wrong in any way is an error, and never a wrong vector. The error says
// nothing of the key or of what the provider wrote.
func TestBadReplies(t *testing.T) {
	cases := map[string]func([]string) (int, string){
		"an error status":          func([]string) (int, string) { return 401, `{"message":"Unauthorized: key-123 is not valid"}` },
		"not JSON":                 func([]string) (int, string) { return 200, `<html>gateway</html>` },
		"fewer vectors than texts": func([]string) (int, string) { return 200, `{"data":[{"index":0,"embedding":[1]}]}` },
		"the same index twice": func([]string) (int, string) {
			return 200, `{"data":[{"index":0,"embedding":[1]},{"index":0,"embedding":[2]}]}`
		},
		"vectors of two sizes": func([]string) (int, string) {
			return 200, `{"data":[{"index":0,"embedding":[1]},{"index":1,"embedding":[1,2]}]}`
		},
		"an empty vector": func([]string) (int, string) {
			return 200, `{"data":[{"index":0,"embedding":[]},{"index":1,"embedding":[]}]}`
		},
	}
	for name, reply := range cases {
		p := newProvider(t, reply)
		got, err := Mistral(p.URL, "m", "key-123", time.Second).Embed(ctx, []string{"a", "b"})
		if err == nil || got != nil {
			t.Errorf("%s: got %v, %v", name, got, err)
			continue
		}
		if strings.Contains(err.Error(), "key-123") || strings.Contains(err.Error(), "Unauthorized") {
			t.Errorf("%s: the error carries what it should not: %v", name, err)
		}
	}
	// A provider that is not there.
	p := newProvider(t, func([]string) (int, string) { return 200, `{}` })
	url := p.URL
	p.Close()
	if _, err := Ollama(url, "m", time.Second).Embed(ctx, []string{"a"}); err == nil {
		t.Fatal("no error from a provider that is down")
	}
	// A provider that never answers.
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(time.Second) }))
	defer slow.Close()
	start := time.Now()
	if _, err := Ollama(slow.URL, "m", 100*time.Millisecond).Embed(ctx, []string{"a"}); err == nil || time.Since(start) > 800*time.Millisecond {
		t.Fatalf("slow provider: %v after %v", err, time.Since(start))
	}
}

type named string

func (named) Embed(context.Context, []string) ([][]float32, error) { return nil, nil }

func TestRouter(t *testing.T) {
	both := Router{Providers: map[ingest.Provider]ingest.Embedder{ingest.Mistral: named("m"), ingest.Ollama: named("o")}, Primary: ingest.Mistral}
	if e, _ := both.For(ingest.Ollama); e != named("o") {
		t.Fatalf("the provider asked for was not used: %v", e)
	}
	// Documents and questions must share their vectors: a provider that is not set up falls
	// back on the primary one.
	onlyOllama := Router{Providers: map[ingest.Provider]ingest.Embedder{ingest.Ollama: named("o")}, Primary: ingest.Mistral}
	if e, _ := onlyOllama.For(ingest.Mistral); e != named("o") {
		t.Fatalf("no fallback on the only provider: %v", e)
	}
	primary := Router{Providers: map[ingest.Provider]ingest.Embedder{ingest.Ollama: named("o")}, Primary: ingest.Ollama}
	if e, _ := primary.For(ingest.Mistral); e != named("o") {
		t.Fatalf("no fallback on the primary provider: %v", e)
	}
	if _, err := (Router{Primary: ingest.Mistral}).For(ingest.Mistral); !errors.Is(err, ingest.ErrNoEmbedder) {
		t.Fatalf("no provider: %v", err)
	}
}
