package generate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

func TestTheTwoProviders(t *testing.T) {
	var path, key string
	var sent map[string]any
	reply, status := "", 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, key = r.URL.Path, r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &sent)
		if status == 302 {
			http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", status)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer server.Close()
	ctx := context.Background()

	reply = `{"choices":[{"message":{"role":"assistant","content":"Twenty five days."}}]}`
	answer, err := Mistral(server.URL+"/", "model-m", "k-test", time.Second).Generate(ctx, "the rules", "the question")
	if err != nil || answer != "Twenty five days." || path != "/v1/chat/completions" || key != "Bearer k-test" || sent["model"] != "model-m" {
		t.Fatalf("mistral: %q %v %s %s %v", answer, err, path, key, sent)
	}
	messages := sent["messages"].([]any)
	first, second := messages[0].(map[string]any), messages[1].(map[string]any)
	if len(messages) != 2 || first["role"] != "system" || first["content"] != "the rules" || second["role"] != "user" || second["content"] != "the question" {
		t.Fatalf("messages: %v", messages)
	}

	reply = `{"model":"model-o","message":{"role":"assistant","content":"Thirty."},"done":true}`
	answer, err = Ollama(server.URL, "model-o", time.Second).Generate(ctx, "the rules", "the question")
	if err != nil || answer != "Thirty." || path != "/api/chat" || key != "" || sent["stream"] != false {
		t.Fatalf("ollama: %q %v %s %q %v", answer, err, path, key, sent)
	}

	// What is not an answer is an error, and says nothing of what the provider wrote.
	for name, bad := range map[string]string{"not JSON": "<html>", "no choice": `{"choices":[]}`, "no content": `{"choices":[{"message":{}}]}`} {
		reply = bad
		if _, err := Mistral(server.URL, "m", "k", time.Second).Generate(ctx, "s", "u"); err == nil || strings.Contains(err.Error(), "html") {
			t.Errorf("%s: %v", name, err)
		}
	}
	reply = `{"done":true}`
	if _, err := Ollama(server.URL, "m", time.Second).Generate(ctx, "s", "u"); err == nil {
		t.Error("an Ollama reply with no message was read as an answer")
	}
	reply, status = `{"error":"quota"}`, 429
	if _, err := Mistral(server.URL, "m", "k", time.Second).Generate(ctx, "s", "u"); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("a refusal of the provider: %v", err)
	}
	// A redirect is not followed: the prompt and the key stay where they were sent.
	status = 302
	if _, err := Mistral(server.URL, "m", "k", time.Second).Generate(ctx, "s", "u"); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("a redirect: %v", err)
	}
	reply, status = strings.Repeat("a", maxReply+1), 200
	if _, err := Mistral(server.URL, "m", "k", time.Second).Generate(ctx, "s", "u"); err == nil {
		t.Error("a reply over the limit was read")
	}
}

func TestAModelIsTheOneAsked(t *testing.T) {
	router := Router{Providers: map[ingest.Provider]chat.Generator{ingest.Ollama: Ollama("http://127.0.0.1:1", "m", time.Second)}}
	if _, err := router.For(ingest.Ollama); err != nil {
		t.Fatal(err)
	}
	if _, err := router.For(ingest.Mistral); err != chat.ErrNoGenerator {
		t.Fatalf("a provider that is not set up: %v", err)
	}
}
