// Package embed asks a provider for the vectors of texts. It speaks two wire formats, Mistral
// and Ollama, with the standard HTTP client: a request, a reply, nothing kept between calls.
//
// What is sent is the masked text of a document or a question. The key of the provider goes in
// one header and is never logged.
package embed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// Batch is how many texts go in one request.
const Batch = 32

// maxReply caps what is read of a reply: thirty two vectors of a few thousand numbers fit many
// times over.
const maxReply = 32 << 20

// Client asks one provider. Build it with Mistral or Ollama.
type Client struct {
	url    string
	model  string
	key    string
	decode func(body []byte) ([][]float32, error)
	http   *http.Client
}

// Mistral asks the Mistral API (POST /v1/embeddings). base is the address of the API, with no
// path.
func Mistral(base, model, key string, timeout time.Duration) *Client {
	return &Client{url: strings.TrimRight(base, "/") + "/v1/embeddings", model: model, key: key, decode: decodeMistral,
		http: &http.Client{Timeout: timeout}}
}

// Ollama asks an Ollama server (POST /api/embed).
func Ollama(base, model string, timeout time.Duration) *Client {
	return &Client{url: strings.TrimRight(base, "/") + "/api/embed", model: model, decode: decodeOllama,
		http: &http.Client{Timeout: timeout}}
}

// Embed returns one vector for each text, in the same order. All vectors have the same size.
func (c *Client) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	vectors := make([][]float32, 0, len(texts))
	for start := 0; start < len(texts); start += Batch {
		batch := texts[start:min(len(texts), start+Batch)]
		got, err := c.ask(ctx, batch)
		if err != nil {
			return nil, err
		}
		vectors = append(vectors, got...)
	}
	for _, v := range vectors {
		if len(v) == 0 || len(v) != len(vectors[0]) {
			return nil, errors.New("embed: the provider returned vectors of different sizes, or an empty one")
		}
	}
	return vectors, nil
}

func (c *Client) ask(ctx context.Context, texts []string) ([][]float32, error) {
	body, err := json.Marshal(map[string]any{"model": c.model, "input": texts})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		// The error of the client names the address, never the key.
		return nil, fmt.Errorf("embed: the provider did not answer: %w", err)
	}
	defer res.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil {
		return nil, fmt.Errorf("embed: reading the reply: %w", err)
	}
	if len(reply) > maxReply {
		return nil, errors.New("embed: the reply is larger than any set of vectors")
	}
	if res.StatusCode != http.StatusOK {
		// The body of an error may quote the request: it is not carried further.
		return nil, fmt.Errorf("embed: the provider answered %d", res.StatusCode)
	}
	vectors, err := c.decode(reply)
	if err != nil {
		return nil, err
	}
	if len(vectors) != len(texts) {
		return nil, fmt.Errorf("embed: %d vectors for %d texts", len(vectors), len(texts))
	}
	return vectors, nil
}

// Mistral answers {"data":[{"index":0,"embedding":[...]}]}.
func decodeMistral(body []byte) ([][]float32, error) {
	var reply struct {
		Data []struct {
			Index     *int      `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, errors.New("embed: the reply is not the expected JSON")
	}
	// The index says which text a vector belongs to. Without it, the order of the reply is used.
	sort.SliceStable(reply.Data, func(i, j int) bool {
		a, b := reply.Data[i].Index, reply.Data[j].Index
		return a != nil && b != nil && *a < *b
	})
	vectors := make([][]float32, len(reply.Data))
	for i, item := range reply.Data {
		if item.Index != nil && *item.Index != i {
			return nil, errors.New("embed: the reply does not hold one vector for each text")
		}
		vectors[i] = item.Embedding
	}
	return vectors, nil
}

// Ollama answers {"embeddings":[[...],[...]]}.
func decodeOllama(body []byte) ([][]float32, error) {
	var reply struct {
		Embeddings [][]float32 `json:"embeddings"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, errors.New("embed: the reply is not the expected JSON")
	}
	return reply.Embeddings, nil
}

// Router gives the embedder of a provider. Documents and questions must use the same vectors,
// so a provider that is not set up falls back on the primary one, then on the only one.
type Router struct {
	Providers map[ingest.Provider]ingest.Embedder
	Primary   ingest.Provider
}

// For returns the embedder to use for a provider.
func (r Router) For(p ingest.Provider) (ingest.Embedder, error) {
	if e, ok := r.Providers[p]; ok {
		return e, nil
	}
	if e, ok := r.Providers[r.Primary]; ok {
		return e, nil
	}
	if len(r.Providers) == 1 {
		for _, e := range r.Providers {
			return e, nil
		}
	}
	return nil, ingest.ErrNoEmbedder
}
