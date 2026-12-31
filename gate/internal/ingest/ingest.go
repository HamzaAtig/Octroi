// Package ingest takes a document into the corpus of a tenant.
//
// A document goes through these steps, in this order, and stops at the first that refuses it:
//
//  1. the request is checked: no reserved attribute, readers that are safe names and that the
//     caller holds itself, readers named for a sensitive document, a known content type, a size
//     under the limit;
//  2. the file is read, never more than the limit, whatever size was declared;
//  3. the antivirus scans it, and no verdict means no;
//  4. the raw text is inspected for what a document should not carry;
//  5. its level is read from its content, and only ever raised;
//  6. invisible characters are taken out, secrets and personal data are masked: what follows,
//     the embedding provider included, only sees that version;
//  7. it is cut in chunks, each chunk gets its vector, and all of them are stored under the
//     tenant of the caller.
//
// Ingestion is a privileged act. The tenant comes from the token and from nothing else.
package ingest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/antivirus"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/ident"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// Provider names who computes the vectors.
type Provider string

const (
	Mistral Provider = "MISTRAL"
	Ollama  Provider = "OLLAMA"
)

// ParseProvider reads the provider a caller named, in any case.
func ParseProvider(raw string) (Provider, error) {
	if blank(raw) {
		return "", refuse("provider id is required")
	}
	switch p := Provider(strings.ToUpper(trim(raw))); p {
	case Mistral, Ollama:
		return p, nil
	}
	return "", refuse("Unknown provider. Use MISTRAL or OLLAMA.")
}

// ParseLevel reads the level a caller named, in any case.
func ParseLevel(raw string) (privacy.Level, error) {
	if blank(raw) {
		return 0, refuse("classification is required")
	}
	if level, ok := privacy.ParseLevel(trim(raw)); ok {
		return level, nil
	}
	return 0, refuse("Unknown classification. Use PUBLIC, INTERNAL, CONFIDENTIAL or RESTRICTED.")
}

// Refusal is a document or a request that is not accepted. Its message is written for the
// caller. Forged marks a value that could not come from a normal use of the API.
type Refusal struct {
	Message string
	Forged  bool
}

func (r *Refusal) Error() string { return r.Message }

func refuse(format string, args ...any) error {
	return &Refusal{Message: fmt.Sprintf(format, args...)}
}

// Command is one document to take in.
type Command struct {
	Filename    string
	ContentType string
	// Size is the size the caller declared, zero when unknown. It is never trusted to read.
	Size     int64
	Provider Provider
	Level    privacy.Level
	// Readers are the roles that may read the document. Empty opens it to the tenant.
	Readers    []string
	Attributes map[string]string
	Body       io.Reader
}

// Chunk is one piece of a document, with its vector and who may read it.
type Chunk struct {
	DocumentID string
	ChunkID    string
	Text       string
	Vector     []float32
	Tenant     string
	Level      privacy.Level
	Readers    []string
	Attributes map[string]string
}

// reserved are the keys the server owns. A caller must never set them through attributes.
var reserved = map[string]bool{
	"tenantid": true, "documentid": true, "chunkid": true, "allowedroles": true,
	"classification": true, "score": true, "distance": true,
}

// Reserved reports whether an attribute name belongs to the server.
func Reserved(attribute string) bool {
	return reserved[strings.ToLower(trim(attribute))]
}

// Embedder turns texts into vectors, one for each text, in the same order.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
}

// Store keeps the chunks of a document. The tenant is given apart from the chunks so that a
// store can bind it to its connection.
type Store interface {
	Upsert(ctx context.Context, tenant string, chunks []Chunk) error
}

// Auditor records what happened to a document.
type Auditor interface {
	LogEvent(ctx context.Context, actor auth.Actor, eventType string, data map[string]any)
}

// SensitiveRole reads a document whose content forces a sensitive level while the caller named
// no reader.
const SensitiveRole = "OPS"

// Service takes documents in. Every field but Inspect and Signal must be set.
type Service struct {
	// Embedder gives the embedder of a provider. It may fall back on another one, so that
	// documents and questions use the same vectors.
	Embedder func(Provider) (Embedder, error)
	Store    Store
	Scanner  antivirus.Scanner
	Audit    Auditor
	// RejectPoisoned says whether a tenant refuses a document the inspection flags, or keeps it
	// and reports it.
	RejectPoisoned func(ctx context.Context, tenant string) (bool, error)
	// Inspect names what a raw text carries that a document should not, in a fixed order.
	// Nil inspects for invisible characters only.
	Inspect func(text string) []string
	// Signal tells the sentinel about the caller. May be nil.
	Signal func(ctx context.Context, signal, detail string)

	MaxBytes     int64
	ContentTypes map[string]bool
	ChunkSize    int
	Overlap      int
	// AutoClassify reads the level from the content and raises the declared one when needed.
	AutoClassify bool
}

// Ingest takes one document in and returns its id. A *Refusal is for the caller; any other
// error is a failure of the service.
func (s *Service) Ingest(ctx context.Context, actor auth.Actor, c Command) (string, error) {
	if blank(c.Filename) {
		return "", refuse("filename must be non-blank")
	}
	if blank(c.ContentType) {
		return "", refuse("contentType must be non-blank")
	}
	// Sorted, so that the same request is refused for the same reason each time.
	for _, key := range sortedKeys(c.Attributes) {
		if Reserved(key) {
			return "", &Refusal{Message: "Reserved attribute: " + key, Forged: true}
		}
	}
	for _, role := range c.Readers {
		if blank(role) {
			return "", refuse("allowedRoles must be non-blank")
		}
		if !ident.Safe(role) {
			return "", &Refusal{Message: "allowedRoles contains unsupported characters", Forged: true}
		}
	}
	// A caller may only aim a document at roles it holds itself: it cannot plant one for
	// readers it is not. A wildcard is not a safe name, so the whole tenant cannot be aimed at
	// this way either.
	for _, role := range c.Readers {
		if !actor.Has(role) {
			return "", refuse("Cannot target a role you do not hold: %s", role)
		}
	}
	// A sensitive document names its readers: no silent opening to the whole tenant.
	if len(c.Readers) == 0 && c.Level.NeedsReaders() {
		return "", refuse("allowedRoles is required for %s documents", c.Level)
	}
	if !s.ContentTypes[c.ContentType] {
		return "", refuse("Unsupported content type: %s", c.ContentType)
	}
	if c.Size > s.MaxBytes {
		return "", refuse("File too large: %d", c.Size)
	}
	// Never more than the limit in memory, whatever size the caller declared.
	content, err := io.ReadAll(io.LimitReader(c.Body, s.MaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("ingest: reading the file: %w", err)
	}
	if int64(len(content)) > s.MaxBytes {
		return "", refuse("File too large: more than %d bytes", s.MaxBytes)
	}

	if verdict := s.Scanner.Scan(ctx, c.Filename, content); !verdict.Allowed() {
		s.Audit.LogEvent(ctx, actor, "ingest.rejected", map[string]any{
			"filename": c.Filename, "contentType": c.ContentType, "verdict": string(verdict.Kind)})
		return "", refuse("File rejected by antivirus: %s", verdict.Kind)
	}

	// Bytes that are not text become the replacement character.
	text := trim(string(bytes.ToValidUTF8(content, []byte("\uFFFD"))))
	if blank(text) {
		return "", refuse("Empty document content")
	}

	// On the raw text: what hides in a document is still visible here, before the masking and
	// before invisible characters are taken out. A flagged document need not wait to be read to
	// be noticed.
	flagged := s.inspect(text)
	if len(flagged) > 0 {
		reject, err := s.RejectPoisoned(ctx, actor.Tenant)
		if err != nil {
			return "", fmt.Errorf("ingest: reading the tenant policy: %w", err)
		}
		if reject {
			categories := strings.Join(flagged, ",")
			s.signal(ctx, "POISONED_DOCUMENT", "categories="+categories)
			s.Audit.LogEvent(ctx, actor, "ingest.rejected", map[string]any{
				"filename": c.Filename, "contentType": c.ContentType, "reason": "poisoned", "categories": categories})
			return "", refuse("Document rejected: poisoning detected (%s)", categories)
		}
	}

	// On the raw text too: the masking removes the very signs that set the level.
	level, readers := c.Level, c.Readers
	if s.AutoClassify {
		detected, categories := privacy.Classify(text)
		level = privacy.Raise(c.Level, detected)
		if level.NeedsReaders() && len(readers) == 0 {
			// The content forces a sensitive level and the caller named no reader: locked, not opened.
			readers = []string{SensitiveRole}
		}
		if categories == nil {
			categories = []string{}
		}
		s.Audit.LogEvent(ctx, actor, "ingest.classified", map[string]any{
			"declared": c.Level.String(), "effective": level.String(), "categories": categories})
	}

	// From here on, the embedding provider and the model only see this version.
	text = privacy.Text(textnorm.RemoveInvisible(text))
	if blank(text) {
		return "", refuse("Empty document content")
	}
	// The file name goes to the embedding provider with the text.
	filename := privacy.Text(c.Filename)

	texts := Split(text, s.ChunkSize, s.Overlap)
	if len(texts) == 0 {
		return "", refuse("No chunks extracted")
	}
	embedder, err := s.Embedder(c.Provider)
	if err != nil {
		return "", err
	}
	vectors, err := embedder.Embed(ctx, texts)
	if err != nil {
		return "", fmt.Errorf("ingest: embedding: %w", err)
	}
	if len(vectors) != len(texts) {
		return "", fmt.Errorf("ingest: %d vectors for %d chunks", len(vectors), len(texts))
	}

	documentID, err := newID()
	if err != nil {
		return "", err
	}
	chunks := make([]Chunk, len(texts))
	for i, chunk := range texts {
		attributes := make(map[string]string, len(c.Attributes)+2)
		for k, v := range c.Attributes {
			attributes[k] = v
		}
		if _, set := attributes["filename"]; !set {
			attributes["filename"] = filename
		}
		if _, set := attributes["contentType"]; !set {
			attributes["contentType"] = c.ContentType
		}
		chunks[i] = Chunk{DocumentID: documentID, ChunkID: fmt.Sprintf("c%d", i+1), Text: chunk, Vector: vectors[i],
			Tenant: actor.Tenant, Level: level, Readers: readers, Attributes: attributes}
	}
	if err := s.Store.Upsert(ctx, actor.Tenant, chunks); err != nil {
		return "", fmt.Errorf("ingest: storing: %w", err)
	}

	// Kept, since a text about security can look the same. The uploader is the one to watch,
	// not the readers.
	if len(flagged) > 0 {
		s.signal(ctx, "POISONED_DOCUMENT", "document="+documentID+" categories="+strings.Join(flagged, ","))
	}
	s.Audit.LogEvent(ctx, actor, "ingest.completed", map[string]any{
		"documentId": documentID, "chunks": len(chunks), "provider": string(c.Provider)})
	return documentID, nil
}

func (s *Service) inspect(text string) []string {
	if s.Inspect != nil {
		return s.Inspect(text)
	}
	return HiddenCharacters(text)
}

// HiddenCharacters is the inspection that looks for invisible characters, used to hide an
// instruction in a document.
func HiddenCharacters(text string) []string {
	if textnorm.HasInvisible(text) {
		return []string{"hidden-characters"}
	}
	return nil
}

func (s *Service) signal(ctx context.Context, signal, detail string) {
	if s.Signal != nil {
		s.Signal(ctx, signal, detail)
	}
}

// ErrNoEmbedder is returned when no provider can compute vectors.
var ErrNoEmbedder = errors.New("ingest: no embedding provider is set up")

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// newID returns a random identifier in the form of a version 4 UUID.
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
