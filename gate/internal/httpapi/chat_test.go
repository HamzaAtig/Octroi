package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// asker answers what the test set, and keeps the command it was given.
type asker struct {
	command chat.Command
	actor   auth.Actor
	result  chat.Result
	err     error
	calls   int
}

func (a *asker) Ask(_ context.Context, actor auth.Actor, c chat.Command) (chat.Result, error) {
	a.command, a.actor, a.calls = c, actor, a.calls+1
	return a.result, a.err
}

func (a *asker) AskStream(_ context.Context, actor auth.Actor, c chat.Command, out chat.Stream) error {
	a.command, a.actor, a.calls = c, actor, a.calls+1
	if a.err != nil {
		return a.err
	}
	if a.result.Refused {
		out.Refusal(a.result.Answer)
		return nil
	}
	out.Delta(a.result.Answer)
	out.Complete(a.result.Citations)
	return nil
}

func postChat(h Chat, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/chat", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	r = r.WithContext(auth.WithActor(r.Context(), auth.Actor{Subject: "alice", Tenant: "tenant-a", Roles: []string{"USER"}}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestChatEndpoint(t *testing.T) {
	service := &asker{result: chat.Result{Answer: "Twenty five days.", Citations: []chat.Citation{{DocumentID: "leave", ChunkID: "c1", Score: 0.5}}}}
	w := postChat(Chat{Service: service}, "application/json; charset=utf-8",
		`{"sessionId":"s1","question":"How many days?","provider":"ollama","documentId":"leave","tenantId":"tenant-b"}`)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"answer":"Twenty five days.","citations":[{"documentId":"leave","chunkId":"c1","score":0.5}]}` {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	want := chat.Command{Session: "s1", Question: "How many days?", Provider: ingest.Ollama, Document: "leave"}
	if service.command != want || service.actor.Tenant != "tenant-a" {
		t.Fatalf("command: %+v, actor %+v", service.command, service.actor)
	}

	// What is absent has a default; a blank document is no document; no citation is an empty list.
	service = &asker{result: chat.Result{Answer: "No.", Refused: true}}
	w = postChat(Chat{Service: service}, "application/json", `{"question":"Q","documentId":"  "}`)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"answer":"No.","citations":[]}` ||
		service.command != (chat.Command{Session: "default", Question: "Q", Provider: ingest.Mistral}) {
		t.Fatalf("defaults: %d %s %+v", w.Code, w.Body, service.command)
	}

	// A number or a boolean is read as the text that writes it.
	service = &asker{result: chat.Result{Answer: "Yes."}}
	w = postChat(Chat{Service: service}, "application/json", `{"question":5,"sessionId":12,"documentId":true}`)
	if w.Code != 200 || service.command != (chat.Command{Session: "12", Question: "5", Provider: ingest.Mistral, Document: "true"}) {
		t.Fatalf("scalars: %d %s %+v", w.Code, w.Body, service.command)
	}

	var signals []string
	signal := func(_ context.Context, name, detail string) { signals = append(signals, name+" "+detail) }
	for _, c := range []struct {
		name, contentType, body string
		err                     error
		status                  int
		message                 string
		calls                   int
	}{
		{"not JSON by its type", "text/plain", `{"question":"Q"}`, nil, 415, "Invalid request", 0},
		{"no type", "", `{"question":"Q"}`, nil, 415, "Invalid request", 0},
		{"not JSON by its content", "application/json", `{"question":`, nil, 400, "Invalid request", 0},
		{"a question that is not a text", "application/json", `{"question":{"a":1}}`, nil, 400, "Invalid request", 0},
		{"an unknown provider", "application/json", `{"question":"Q","provider":"other"}`, nil, 400, "Unknown provider. Use MISTRAL or OLLAMA.", 0},
		{"an empty provider", "application/json", `{"question":"Q","provider":" "}`, nil, 400, "provider id is required", 0},
		{"refused by the service", "application/json", `{"question":""}`, &chat.Invalid{Message: "question must be non-blank"}, 400, "question must be non-blank", 1},
		{"a forged document", "application/json", `{"question":"Q","documentId":"../x"}`,
			&chat.Invalid{Message: "documentId contains unsupported characters", Forged: true}, 400, "documentId contains unsupported characters", 1},
		{"a failure", "application/json", `{"question":"Q"}`, errors.New("the provider answered 500 at http://10.0.0.1"), 500, "Unexpected server error", 1},
		{"too large", "application/json", `{"question":"` + strings.Repeat("a", maxQuestion) + `"}`, nil, 413, "Request too large", 0},
	} {
		for _, stream := range []bool{false, true} {
			service := &asker{err: c.err}
			w := postChat(Chat{Service: service, Stream: stream, Signal: signal}, c.contentType, c.body)
			if w.Code != c.status || !strings.Contains(w.Body.String(), `"message":"`+c.message+`"`) || service.calls != c.calls ||
				w.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s (stream %v): %d %s", c.name, stream, w.Code, w.Body)
			}
		}
	}
	if strings.Join(signals, "|") != "FORGED_INPUT documentId contains unsupported characters|FORGED_INPUT documentId contains unsupported characters" {
		t.Fatalf("signals: %v", signals)
	}
}

func TestChatAsEvents(t *testing.T) {
	service := &asker{result: chat.Result{Answer: "Line one.\nLine two.", Citations: []chat.Citation{{DocumentID: "leave", ChunkID: "c1", Score: 1}}}}
	w := postChat(Chat{Service: service, Stream: true}, "application/json", `{"question":"Q"}`)
	want := "event:delta\ndata:Line one.\ndata:Line two.\n\nevent:done\ndata:[{\"documentId\":\"leave\",\"chunkId\":\"c1\",\"score\":1}]\n\n"
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/event-stream" || w.Body.String() != want {
		t.Fatalf("events: %d %q", w.Code, w.Body.String())
	}
	service = &asker{result: chat.Result{Answer: "No.", Refused: true}}
	w = postChat(Chat{Service: service, Stream: true}, "application/json", `{"question":"Q"}`)
	if w.Body.String() != "event:refusal\ndata:No.\n\n" {
		t.Fatalf("refusal: %q", w.Body.String())
	}
}
