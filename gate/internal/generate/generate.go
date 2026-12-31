// Package generate asks a model for an answer: Mistral or Ollama, over their chat endpoints.
// It sends two messages, the system prompt and the question with its context, and reads one
// answer. Nothing else of those interfaces is used.
package generate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// maxReply bounds what is read of an answer: far more than a model writes.
const maxReply = 4 << 20

// Client asks one provider.
type Client struct {
	url    string
	model  string
	key    string
	extra  map[string]any
	decode func([]byte) (string, error)
	http   *http.Client
}

// Mistral asks the chat completions endpoint of Mistral.
func Mistral(base, model, key string, timeout time.Duration) *Client {
	return &Client{url: strings.TrimRight(base, "/") + "/v1/chat/completions", model: model, key: key,
		decode: decodeMistral, http: &http.Client{Timeout: timeout, CheckRedirect: noRedirect}}
}

// Ollama asks the chat endpoint of an Ollama server, for one whole answer.
func Ollama(base, model string, timeout time.Duration) *Client {
	return &Client{url: strings.TrimRight(base, "/") + "/api/chat", model: model, extra: map[string]any{"stream": false},
		decode: decodeOllama, http: &http.Client{Timeout: timeout, CheckRedirect: noRedirect}}
}

// A provider that redirects is not followed: the prompt, and the key, would go where it says.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Generate sends the two prompts and returns the answer of the model.
func (c *Client) Generate(ctx context.Context, system, user string) (string, error) {
	request := map[string]any{"model": c.model, "messages": []message{{"system", system}, {"user", user}}}
	for key, value := range c.extra {
		request[key] = value
	}
	body, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("generate: the provider did not answer: %w", err)
	}
	defer res.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil {
		return "", fmt.Errorf("generate: reading the reply: %w", err)
	}
	if len(reply) > maxReply {
		return "", errors.New("generate: the reply is larger than any answer")
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("generate: the provider answered %d", res.StatusCode)
	}
	return c.decode(reply)
}

func decodeMistral(body []byte) (string, error) {
	var reply struct {
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return "", errors.New("generate: the reply is not the JSON expected")
	}
	if len(reply.Choices) == 0 || reply.Choices[0].Message.Content == nil {
		return "", errors.New("generate: the reply holds no answer")
	}
	return *reply.Choices[0].Message.Content, nil
}

func decodeOllama(body []byte) (string, error) {
	var reply struct {
		Message *struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return "", errors.New("generate: the reply is not the JSON expected")
	}
	if reply.Message == nil {
		return "", errors.New("generate: the reply holds no answer")
	}
	return reply.Message.Content, nil
}

// Router gives the client of a provider. A request names its provider, and gets that one or
// nothing: an answer is not asked from a model the caller did not choose.
type Router struct {
	Providers map[ingest.Provider]chat.Generator
}

// For returns the client of a provider.
func (r Router) For(p ingest.Provider) (chat.Generator, error) {
	if g, ok := r.Providers[p]; ok {
		return g, nil
	}
	return nil, chat.ErrNoGenerator
}
