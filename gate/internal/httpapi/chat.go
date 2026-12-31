package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// Asker is the chat, as the endpoint needs it.
type Asker interface {
	Ask(ctx context.Context, actor auth.Actor, c chat.Command) (chat.Result, error)
	AskStream(ctx context.Context, actor auth.Actor, c chat.Command, out chat.Stream) error
}

// Chat serves POST /api/v1/chat, and POST /api/v1/chat/stream when Stream is set: one
// question, answered from the documents of the tenant of the token. The tenant, the roles and
// the levels the caller is cleared for come from the token; the body cannot name them.
type Chat struct {
	Service Asker
	Stream  bool
	// Signal reports a forged identifier to the sentinel. Nil: it is refused only.
	Signal func(ctx context.Context, signal, detail string)
}

// maxQuestion bounds the body of a question. The rules refuse a question long before that.
const maxQuestion = 1 << 20

type chatRequest struct {
	SessionID  *scalar `json:"sessionId"`
	Question   *scalar `json:"question"`
	Provider   *scalar `json:"provider"`
	DocumentID *scalar `json:"documentId"`
}

// scalar is a text field of a body. A number or a boolean is read as the text that writes it,
// as the first version does: a client that sends 5 for "5" is not refused. A list or an
// object is not a text.
type scalar string

func (s *scalar) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		*s = scalar(text)
		return nil
	}
	if len(raw) == 0 || raw[0] == '{' || raw[0] == '[' {
		return errors.New("not a text")
	}
	*s = scalar(raw)
	return nil
}

type chatAnswer struct {
	Answer    string          `json:"answer"`
	Citations []chat.Citation `json:"citations"`
}

func (h Chat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.ActorFrom(r.Context())
	if !ok {
		InternalError(w, r, "chat reached without an actor", errors.New("no actor in the request"))
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		Answer(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Invalid request")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxQuestion))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			TooLarge(w)
		} else {
			badRequest(w)
		}
		return
	}
	var body chatRequest
	if err := json.Unmarshal(raw, &body); err != nil {
		badRequest(w)
		return
	}

	// A field that is absent has a default. One that is there and empty is refused by name.
	command := chat.Command{Session: "default", Provider: ingest.Mistral}
	if body.Provider != nil {
		if command.Provider, err = ingest.ParseProvider(string(*body.Provider)); err != nil {
			h.refuse(w, r, err)
			return
		}
	}
	if body.DocumentID != nil && strings.TrimSpace(string(*body.DocumentID)) != "" {
		command.Document = string(*body.DocumentID)
	}
	if body.SessionID != nil {
		command.Session = string(*body.SessionID)
	}
	if body.Question != nil {
		command.Question = string(*body.Question)
	}

	if h.Stream {
		events := &eventStream{w: w}
		if err := h.Service.AskStream(r.Context(), actor, command, events); err != nil {
			h.refuse(w, r, err) // nothing was sent yet: an answer goes out whole or not at all
		}
		return
	}
	result, err := h.Service.Ask(r.Context(), actor, command)
	if err != nil {
		h.refuse(w, r, err)
		return
	}
	citations := result.Citations
	if citations == nil {
		citations = []chat.Citation{}
	}
	writeJSON(w, http.StatusOK, chatAnswer{Answer: result.Answer, Citations: citations})
}

func (h Chat) refuse(w http.ResponseWriter, r *http.Request, err error) {
	var invalid *chat.Invalid
	var refusal *ingest.Refusal
	switch {
	case errors.As(err, &invalid):
		if invalid.Forged && h.Signal != nil {
			h.Signal(r.Context(), "FORGED_INPUT", invalid.Message)
		}
		Answer(w, http.StatusBadRequest, "bad_request", safeMessage(invalid.Message))
	case errors.As(err, &refusal):
		Answer(w, http.StatusBadRequest, "bad_request", safeMessage(refusal.Message))
	default:
		InternalError(w, r, "chat failed", err)
	}
}

// eventStream writes an answer as server-sent events: delta, then done with the citations, or
// refusal alone.
type eventStream struct {
	w       http.ResponseWriter
	started bool
}

func (e *eventStream) send(event, data string) {
	if !e.started {
		e.started = true
		e.w.Header().Set("Content-Type", "text/event-stream")
		e.w.WriteHeader(http.StatusOK)
	}
	var b strings.Builder
	b.WriteString("event:" + event + "\n")
	// A line break inside the data would end the field: each line gets its own.
	for _, line := range strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(data), "\n") {
		b.WriteString("data:" + line + "\n")
	}
	b.WriteString("\n")
	_, _ = io.WriteString(e.w, b.String())
	if flusher, ok := e.w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (e *eventStream) Delta(text string) { e.send("delta", text) }

func (e *eventStream) Refusal(message string) { e.send("refusal", message) }

func (e *eventStream) Complete(citations []chat.Citation) {
	if citations == nil {
		citations = []chat.Citation{}
	}
	encoded, _ := json.Marshal(citations)
	e.send("done", string(encoded))
}
