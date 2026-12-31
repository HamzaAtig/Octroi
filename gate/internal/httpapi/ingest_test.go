package httpapi

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
)

// taken records the command the endpoint builds, and answers as told.
type taken struct {
	command ingest.Command
	content string
	actor   auth.Actor
	calls   int
	err     error
}

func (t *taken) Ingest(_ context.Context, actor auth.Actor, c ingest.Command) (string, error) {
	t.calls++
	body, _ := io.ReadAll(c.Body)
	t.command, t.content, t.actor = c, string(body), actor
	return "doc-1", t.err
}

type part struct{ name, filename, kind, content string }

func form(parts ...part) (io.Reader, string) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for _, p := range parts {
		header := textproto.MIMEHeader{}
		disposition := `form-data; name="` + p.name + `"`
		if p.filename != "-" {
			disposition += `; filename="` + p.filename + `"`
		}
		header.Set("Content-Disposition", disposition)
		if p.kind != "" {
			header.Set("Content-Type", p.kind)
		}
		pw, _ := w.CreatePart(header)
		_, _ = pw.Write([]byte(p.content))
	}
	_ = w.Close()
	return &body, w.FormDataContentType()
}

func field(name, value string) part { return part{name: name, filename: "-", content: value} }

func upload(h Ingest, query string, parts ...part) *httptest.ResponseRecorder {
	body, kind := form(parts...)
	req := httptest.NewRequest("POST", "/api/v1/ingest"+query, body)
	req.Header.Set("Content-Type", kind)
	req = req.WithContext(auth.WithActor(req.Context(), auth.Actor{Subject: "ingrid", Tenant: "tenant-a", Roles: []string{"INGEST"}}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var notes = part{name: "file", filename: "notes.txt", kind: "text/plain", content: "the leave policy"}

func TestIngestBuildsTheCommand(t *testing.T) {
	service := &taken{}
	h := Ingest{Service: service, MaxFile: 1000}
	rec := upload(h, "", field("provider", "ollama"), notes, field("classification", "confidential"),
		field("allowedRoles", " HR , ,FINANCE"), field("attributes", `{"source":"handbook","year":2026,"draft":true,"owner":"jane@example.org"}`))
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"documentId":"doc-1"}` {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	c := service.command
	if c.Filename != "notes.txt" || c.ContentType != "text/plain" || c.Size != 16 || service.content != "the leave policy" {
		t.Fatalf("file: %+v %q", c, service.content)
	}
	if c.Provider != ingest.Ollama || c.Level != privacy.Confidential || strings.Join(c.Readers, "|") != "HR|FINANCE" {
		t.Fatalf("fields: %+v", c)
	}
	// A value that comes from a caller is masked before it goes anywhere.
	if c.Attributes["source"] != "handbook" || c.Attributes["year"] != "2026" || c.Attributes["draft"] != "true" || c.Attributes["owner"] != "[EMAIL]" {
		t.Fatalf("attributes: %v", c.Attributes)
	}
	if service.actor.Tenant != "tenant-a" {
		t.Fatalf("actor: %+v", service.actor)
	}
}

func TestIngestDefaults(t *testing.T) {
	service := &taken{}
	rec := upload(Ingest{Service: service, MaxFile: 1000}, "", part{name: "file", filename: "a.md", content: "text"})
	c := service.command
	if rec.Code != 200 || c.Provider != ingest.Mistral || c.Level != privacy.Internal || len(c.Readers) != 0 ||
		len(c.Attributes) != 0 || c.ContentType != "text/plain" {
		t.Fatalf("got %d %+v", rec.Code, c)
	}
}

// A field may come in the query. A field given twice is never a silent choice: the readers add
// up, and two levels, two providers or two sets of attributes are refused.
func TestIngestFieldGivenTwice(t *testing.T) {
	service := &taken{}
	rec := upload(Ingest{Service: service, MaxFile: 1000}, "?classification=public&allowedRoles=HR", notes,
		field("allowedRoles", "FINANCE"), field("allowedRoles", "LEGAL"))
	if rec.Code != 200 || service.command.Level != privacy.Public || strings.Join(service.command.Readers, "|") != "HR|FINANCE|LEGAL" {
		t.Fatalf("got %d %+v", rec.Code, service.command)
	}
	for name, parts := range map[string][]part{
		"a level in the query and another in the form": {notes, field("classification", "restricted")},
		"two providers":          {notes, field("provider", "ollama"), field("provider", "mistral")},
		"two sets of attributes": {notes, field("attributes", `{"a":"1"}`), field("attributes", `{"b":"2"}`)},
	} {
		service := &taken{}
		rec := upload(Ingest{Service: service, MaxFile: 1000}, "?classification=public", parts...)
		if name != "a level in the query and another in the form" {
			rec = upload(Ingest{Service: service, MaxFile: 1000}, "", parts...)
		}
		if rec.Code != 400 || service.calls != 0 {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

// No field can name the tenant: it is the one of the token.
func TestIngestTakesNoTenantFromTheForm(t *testing.T) {
	service := &taken{}
	upload(Ingest{Service: service, MaxFile: 1000}, "?tenantId=tenant-b", notes, field("tenantId", "tenant-b"), field("tenant", "tenant-b"))
	if service.actor.Tenant != "tenant-a" {
		t.Fatalf("tenant taken from the request: %+v", service.actor)
	}
}

func TestIngestRefusals(t *testing.T) {
	invalid := `{"error":"bad_request","message":"Invalid request"}`
	cases := []struct {
		name   string
		query  string
		parts  []part
		status int
		body   string
	}{
		{"no document", "", []part{field("provider", "mistral")}, 400, invalid},
		{"a document under another name", "", []part{{name: "upload", filename: "a.txt", content: "x"}}, 400, invalid},
		{"a field named file is not a document", "", []part{field("file", "x")}, 400, invalid},
		{"attributes that are not JSON", "", []part{notes, field("attributes", "{not json")}, 400, invalid},
		{"attributes that are a list", "", []part{notes, field("attributes", `["a"]`)}, 400, invalid},
		{"an attribute that is an object", "", []part{notes, field("attributes", `{"a":{"b":1}}`)}, 400, invalid},
		{"an attribute that is null", "", []part{notes, field("attributes", `{"a":null}`)}, 400, invalid},
		{"an unknown provider", "", []part{notes, field("provider", "openai")}, 400,
			`{"error":"bad_request","message":"Unknown provider. Use MISTRAL or OLLAMA."}`},
		{"an empty provider", "", []part{notes, field("provider", "")}, 400, `{"error":"bad_request","message":"provider id is required"}`},
		{"an unknown level", "?classification=top", []part{notes}, 400,
			`{"error":"bad_request","message":"Unknown classification. Use PUBLIC, INTERNAL, CONFIDENTIAL or RESTRICTED."}`},
		{"a document over the limit", "", []part{{name: "file", filename: "big.txt", content: strings.Repeat("a", 1001)}}, 413,
			`{"error":"payload_too_large","message":"Request too large"}`},
	}
	for _, c := range cases {
		service := &taken{}
		rec := upload(Ingest{Service: service, MaxFile: 1000}, c.query, c.parts...)
		if rec.Code != c.status || strings.TrimSpace(rec.Body.String()) != c.body {
			t.Errorf("%s: got %d %s", c.name, rec.Code, rec.Body.String())
		}
		if service.calls != 0 {
			t.Errorf("%s: the service was called", c.name)
		}
	}
}

func TestIngestNeedsAForm(t *testing.T) {
	for _, kind := range []string{"application/json", "text/plain", "", "multipart/mixed; boundary=x"} {
		service := &taken{}
		req := httptest.NewRequest("POST", "/api/v1/ingest", strings.NewReader(`{"file":"x"}`))
		if kind != "" {
			req.Header.Set("Content-Type", kind)
		}
		req = req.WithContext(auth.WithActor(req.Context(), auth.Actor{Subject: "ingrid", Tenant: "tenant-a"}))
		rec := httptest.NewRecorder()
		Ingest{Service: service, MaxFile: 1000}.ServeHTTP(rec, req)
		if rec.Code != 415 || strings.TrimSpace(rec.Body.String()) != `{"error":"unsupported_media_type","message":"Invalid request"}` || service.calls != 0 {
			t.Errorf("%q: got %d %s", kind, rec.Code, rec.Body.String())
		}
	}
	// A form that announces a boundary and holds none.
	req := httptest.NewRequest("POST", "/api/v1/ingest", strings.NewReader("no boundary here"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=xyz")
	req = req.WithContext(auth.WithActor(req.Context(), auth.Actor{Subject: "ingrid", Tenant: "tenant-a"}))
	rec := httptest.NewRecorder()
	Ingest{Service: &taken{}, MaxFile: 1000}.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("broken form: %d %s", rec.Code, rec.Body.String())
	}
}

// What the service refuses is a 400 with its message. A forged value is also told to the
// sentinel. A failure of the service is a 500 that says nothing.
func TestIngestAnswersOfTheService(t *testing.T) {
	var signals []string
	signal := func(_ context.Context, name, detail string) { signals = append(signals, name+" "+detail) }

	service := &taken{err: &ingest.Refusal{Message: "Unsupported content type: application/pdf"}}
	rec := upload(Ingest{Service: service, MaxFile: 1000, Signal: signal}, "", notes)
	if rec.Code != 400 || strings.TrimSpace(rec.Body.String()) != `{"error":"bad_request","message":"Unsupported content type: application/pdf"}` || len(signals) != 0 {
		t.Fatalf("refusal: %d %s %v", rec.Code, rec.Body.String(), signals)
	}

	service.err = &ingest.Refusal{Message: "Reserved attribute: tenantId", Forged: true}
	rec = upload(Ingest{Service: service, MaxFile: 1000, Signal: signal}, "", notes)
	if rec.Code != 400 || len(signals) != 1 || signals[0] != "FORGED_INPUT Reserved attribute: tenantId" {
		t.Fatalf("forged: %d %v", rec.Code, signals)
	}

	// A value of the caller that makes the message look like an internal detail is not echoed.
	service.err = &ingest.Refusal{Message: "Unsupported content type: org.example.internal.Loader"}
	rec = upload(Ingest{Service: service, MaxFile: 1000}, "", notes)
	if strings.Contains(rec.Body.String(), "Loader") || !strings.Contains(rec.Body.String(), "Invalid request") {
		t.Fatalf("message echoed: %s", rec.Body.String())
	}

	service.err = context.DeadlineExceeded
	rec = upload(Ingest{Service: service, MaxFile: 1000}, "", notes)
	if rec.Code != 500 || strings.TrimSpace(rec.Body.String()) != `{"error":"internal_error","message":"Unexpected server error"}` {
		t.Fatalf("failure: %d %s", rec.Code, rec.Body.String())
	}
}

// The request is cut at the limit: a caller cannot make the service read a body without end.
func TestIngestStopsReadingAtTheLimit(t *testing.T) {
	read := 0
	endless := readerFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 'a'
		}
		read += len(p)
		return len(p), nil
	})
	head := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n"
	req := httptest.NewRequest("POST", "/api/v1/ingest", io.MultiReader(strings.NewReader(head), endless))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	req = req.WithContext(auth.WithActor(req.Context(), auth.Actor{Subject: "ingrid", Tenant: "tenant-a"}))
	rec := httptest.NewRecorder()
	Ingest{Service: &taken{}, MaxFile: 1000}.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", rec.Code)
	}
	if read > 1000+maxFormOverhead+64<<10 {
		t.Fatalf("%d bytes read for a limit of 1000", read)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
