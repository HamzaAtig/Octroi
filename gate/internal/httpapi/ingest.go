package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
)

// Ingester takes one document in and returns its id.
type Ingester interface {
	Ingest(ctx context.Context, actor auth.Actor, c ingest.Command) (string, error)
}

// Ingest serves POST /api/v1/ingest: one document, sent as a multipart form.
//
// The part "file" is the document. The fields provider, classification, allowedRoles (comma
// separated) and attributes (a JSON object of texts) are optional; each may also come in the
// query. The tenant is the one of the token: no field names it.
type Ingest struct {
	Service Ingester
	// MaxFile is the largest document accepted, in bytes. A larger one is answered 413 without
	// being read to its end.
	MaxFile int64
	// Signal tells the sentinel about a value that could not come from a normal use. May be nil.
	Signal func(ctx context.Context, signal, detail string)
}

// The fields are a few words long. Together with the framing of the form they stay under this.
const maxFormOverhead = 64 << 10

func (h Ingest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.ActorFrom(r.Context())
	if !ok {
		InternalError(w, r, "ingest reached without an actor", errors.New("no actor in the request"))
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "multipart/form-data" {
		Answer(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Invalid request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.MaxFile+maxFormOverhead)
	form, status := readForm(r, h.MaxFile)
	switch status {
	case http.StatusOK:
	case http.StatusRequestEntityTooLarge:
		TooLarge(w)
		return
	default:
		badRequest(w)
		return
	}

	var readers []string
	for _, role := range strings.Split(form.field(r, "allowedRoles"), ",") {
		if role = strings.TrimSpace(role); role != "" {
			readers = append(readers, role)
		}
	}
	attributes, ok := parseAttributes(form.field(r, "attributes"))
	if !ok {
		badRequest(w)
		return
	}
	provider, level := ingest.Mistral, privacy.Internal
	var err error
	if raw, given := form.lookup(r, "provider"); given {
		provider, err = ingest.ParseProvider(raw)
	}
	if raw, given := form.lookup(r, "classification"); given && err == nil {
		level, err = ingest.ParseLevel(raw)
	}
	var id string
	if err == nil {
		id, err = h.Service.Ingest(r.Context(), actor, ingest.Command{
			Filename: form.filename, ContentType: form.contentType, Size: int64(len(form.file)),
			Provider: provider, Level: level, Readers: readers, Attributes: attributes, Body: bytes.NewReader(form.file)})
	}
	var refusal *ingest.Refusal
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"documentId": id})
	case errors.As(err, &refusal):
		// Same answer as any bad request, but the sentinel is told.
		if refusal.Forged && h.Signal != nil {
			h.Signal(r.Context(), "FORGED_INPUT", refusal.Message)
		}
		Answer(w, http.StatusBadRequest, "bad_request", safeMessage(refusal.Message))
	default:
		InternalError(w, r, "ingest failed", err)
	}
}

type ingestForm struct {
	fields      map[string][]string
	file        []byte
	filename    string
	contentType string
}

// lookup returns a field, from the query and from the form. A field given more than once is
// never a silent choice: its values are joined with commas, those of the query first. The
// readers add up. Two providers, two levels or two sets of attributes make a value that is
// refused.
func (f ingestForm) lookup(r *http.Request, name string) (string, bool) {
	values := append(append([]string{}, r.URL.Query()[name]...), f.fields[name]...)
	return strings.Join(values, ","), len(values) > 0
}

func (f ingestForm) field(r *http.Request, name string) string {
	v, _ := f.lookup(r, name)
	return v
}

// readForm reads the parts of the form as they come, without a temporary file. The document is
// kept in memory, never more than maxFile bytes of it. Of a name given twice, the first counts.
// It returns 200, 400 for a form that cannot be read or has no document, or 413.
func readForm(r *http.Request, maxFile int64) (ingestForm, int) {
	form := ingestForm{fields: map[string][]string{}}
	parts, err := r.MultipartReader()
	if err != nil {
		return form, http.StatusBadRequest
	}
	found := false
	for {
		part, err := parts.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return form, failure(err)
		}
		_, disposition, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		filename, isFile := disposition["filename"]
		name := part.FormName()
		switch {
		case name == "file" && isFile && !found:
			content, err := io.ReadAll(io.LimitReader(part, maxFile+1))
			if err != nil {
				return form, failure(err)
			}
			if int64(len(content)) > maxFile {
				return form, http.StatusRequestEntityTooLarge
			}
			found = true
			form.file, form.filename, form.contentType = content, filename, part.Header.Get("Content-Type")
			if form.contentType == "" {
				form.contentType = "text/plain"
			}
		case !isFile:
			value, err := io.ReadAll(io.LimitReader(part, maxFormOverhead+1))
			if err != nil {
				return form, failure(err)
			}
			if len(value) > maxFormOverhead {
				return form, http.StatusRequestEntityTooLarge
			}
			form.fields[name] = append(form.fields[name], string(value))
		default:
			// Another file: read past it, keep nothing.
			if _, err := io.Copy(io.Discard, part); err != nil {
				return form, failure(err)
			}
		}
	}
	if !found {
		return form, http.StatusBadRequest
	}
	return form, http.StatusOK
}

func failure(err error) int {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

// parseAttributes reads the attributes: a JSON object whose values are texts. A number or a
// boolean is taken as its text. Each value is masked like any text that comes from a caller.
func parseAttributes(raw string) (map[string]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return map[string]string{}, true
	}
	var values map[string]json.RawMessage
	decoder := json.NewDecoder(strings.NewReader(raw))
	if err := decoder.Decode(&values); err != nil || values == nil || decoder.More() {
		return nil, false
	}
	attributes := make(map[string]string, len(values))
	for key, value := range values {
		var s string
		switch {
		case len(value) == 0 || isNull(value) || value[0] == '{' || value[0] == '[':
			return nil, false
		case value[0] != '"':
			s = string(value)
		case json.Unmarshal(value, &s) != nil:
			return nil, false
		}
		if strings.TrimSpace(s) != "" {
			s = privacy.Text(s)
		}
		attributes[key] = s
	}
	return attributes, true
}

// What a message must not carry to a caller: a qualified name, the name of a failure type, the
// position a parser reports.
var internalDetail = regexp.MustCompile(
	`\b[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\.[A-Z]|\w+(Exception|Error)\b|\[Source:|\bline: \d|\bat \[`)

// safeMessage keeps a message written for the caller, unless a value the caller sent made it
// look like an internal detail.
func safeMessage(message string) string {
	if strings.TrimSpace(message) == "" || internalDetail.MatchString(message) {
		return "Invalid request"
	}
	return message
}
