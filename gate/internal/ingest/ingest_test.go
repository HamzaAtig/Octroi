package ingest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/gate/internal/antivirus"
	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
)

// bench is a service with everything around it replaced by something that records.
type bench struct {
	*Service
	embedded []string
	stored   []Chunk
	tenant   string
	events   []string
	data     []map[string]any
	signals  []string
	reject   bool
	verdict  antivirus.Verdict
	embedErr error
	storeErr error
}

func (b *bench) Embed(_ context.Context, texts []string) ([][]float32, error) {
	b.embedded = append(b.embedded, texts...)
	vectors := make([][]float32, len(texts))
	for i := range texts {
		vectors[i] = []float32{float32(i), 1}
	}
	return vectors, b.embedErr
}

func (b *bench) Upsert(_ context.Context, tenant string, chunks []Chunk) error {
	if b.storeErr != nil {
		return b.storeErr
	}
	b.tenant, b.stored = tenant, chunks
	return nil
}

func (b *bench) LogEvent(_ context.Context, _ auth.Actor, eventType string, data map[string]any) {
	b.events, b.data = append(b.events, eventType), append(b.data, data)
}

func (b *bench) Scan(context.Context, string, []byte) antivirus.Verdict { return b.verdict }

func newBench() *bench {
	b := &bench{reject: true, verdict: antivirus.Verdict{Kind: antivirus.Clean}}
	b.Service = &Service{
		Embedder:       func(Provider) (Embedder, error) { return b, nil },
		Store:          b,
		Scanner:        b,
		Audit:          b,
		RejectPoisoned: func(context.Context, string) (bool, error) { return b.reject, nil },
		Signal:         func(_ context.Context, signal, detail string) { b.signals = append(b.signals, signal+" "+detail) },
		MaxBytes:       1000,
		ContentTypes:   map[string]bool{"text/plain": true, "text/markdown": true, "application/json": true},
		ChunkSize:      40,
		Overlap:        5,
		AutoClassify:   true,
	}
	return b
}

var (
	ingester = auth.Actor{Subject: "ingrid", Tenant: "tenant-a", Roles: []string{"INGEST", "HR"}}
	ctx      = context.Background()
)

func doc(text string) Command {
	return Command{Filename: "notes.txt", ContentType: "text/plain", Provider: Mistral, Level: privacy.Internal,
		Body: strings.NewReader(text)}
}

func refusal(t *testing.T, err error) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("want a refusal, got %v", err)
	}
	return r
}

func TestADocumentIsStoredUnderTheTenantOfTheCaller(t *testing.T) {
	b := newBench()
	c := doc("The leave policy gives twenty five days a year. Ask your manager two weeks ahead.")
	c.Attributes = map[string]string{"source": "handbook"}
	id, err := b.Ingest(ctx, ingester, c)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if len(id) != 36 || id[14] != '4' {
		t.Fatalf("document id is not a random identifier: %q", id)
	}
	if b.tenant != "tenant-a" || len(b.stored) < 2 {
		t.Fatalf("stored %d chunks under %q", len(b.stored), b.tenant)
	}
	for i, chunk := range b.stored {
		want := Chunk{DocumentID: id, ChunkID: "c" + string(rune('1'+i)), Text: b.embedded[i], Vector: []float32{float32(i), 1},
			Tenant: "tenant-a", Level: privacy.Internal,
			Attributes: map[string]string{"source": "handbook", "filename": "notes.txt", "contentType": "text/plain"}}
		if !reflect.DeepEqual(chunk, want) {
			t.Fatalf("chunk %d:\n got %+v\nwant %+v", i, chunk, want)
		}
	}
	last := b.data[len(b.data)-1]
	if b.events[len(b.events)-1] != "ingest.completed" || last["documentId"] != id || last["chunks"] != len(b.stored) || last["provider"] != "MISTRAL" {
		t.Fatalf("audit: %v %v", b.events, last)
	}
	if len(b.signals) != 0 {
		t.Fatalf("an honest document was reported: %v", b.signals)
	}
}

// The provider that computes the vectors, and the store, only see the masked text.
func TestOnlyTheMaskedTextLeaves(t *testing.T) {
	b := newBench()
	c := doc("Write to jane@example.org. The password=tiger opens the vault.")
	c.Filename = "from jane@example.org.txt"
	c.Readers = []string{"HR"}
	if _, err := b.Ingest(ctx, ingester, c); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	seen := strings.Join(b.embedded, " ")
	for _, chunk := range b.stored {
		seen += " " + chunk.Text + " " + chunk.Attributes["filename"]
	}
	for _, private := range []string{"jane@example.org", "tiger"} {
		if strings.Contains(seen, private) {
			t.Fatalf("%q left the service: %s", private, seen)
		}
	}
	if !strings.Contains(seen, "[EMAIL]") || !strings.Contains(seen, "[SECRET]") {
		t.Fatalf("nothing was masked: %s", seen)
	}
}

func TestRefusals(t *testing.T) {
	change := func(f func(*Command)) Command { c := doc("some text"); f(&c); return c }
	cases := []struct {
		name    string
		command Command
		message string
		forged  bool
	}{
		{"no file name", change(func(c *Command) { c.Filename = " " }), "filename must be non-blank", false},
		{"a reserved attribute", change(func(c *Command) { c.Attributes = map[string]string{" TenantId ": "tenant-b"} }),
			"Reserved attribute:  TenantId ", true},
		{"a reader that is not a name", change(func(c *Command) { c.Readers = []string{"HR' OR '1'='1"} }),
			"allowedRoles contains unsupported characters", true},
		{"every reader", change(func(c *Command) { c.Readers = []string{"*"} }), "allowedRoles contains unsupported characters", true},
		{"a role the caller does not hold", change(func(c *Command) { c.Readers = []string{"HR", "FINANCE"} }),
			"Cannot target a role you do not hold: FINANCE", false},
		{"a sensitive document with no reader", change(func(c *Command) { c.Level = privacy.Confidential }),
			"allowedRoles is required for CONFIDENTIAL documents", false},
		{"a content type that is not text", change(func(c *Command) { c.ContentType = "application/pdf" }),
			"Unsupported content type: application/pdf", false},
		{"a declared size over the limit", change(func(c *Command) { c.Size = 1001 }), "File too large: 1001", false},
		{"a real size over the limit", change(func(c *Command) { c.Size = 10; c.Body = strings.NewReader(strings.Repeat("a", 1001)) }),
			"File too large: more than 1000 bytes", false},
		{"nothing to read", change(func(c *Command) { c.Body = strings.NewReader(" \n\t ") }), "Empty document content", false},
		{"only invisible characters", change(func(c *Command) { c.Body = strings.NewReader("\u200b\u200b") }),
			"Document rejected: poisoning detected (hidden-characters)", false},
	}
	for _, c := range cases {
		b := newBench()
		_, err := b.Ingest(ctx, ingester, c.command)
		if r := refusal(t, err); r.Message != c.message || r.Forged != c.forged {
			t.Errorf("%s: got %q forged %v", c.name, r.Message, r.Forged)
		}
		if len(b.stored) != 0 || len(b.embedded) != 0 {
			t.Errorf("%s: a refused document was embedded or stored", c.name)
		}
	}
}

// The checks come in a fixed order: a request wrong in two ways is refused for the first.
func TestTheFirstReasonWins(t *testing.T) {
	b := newBench()
	c := doc("text")
	c.Attributes = map[string]string{"score": "1", "classification": "PUBLIC"}
	c.Readers = []string{"FINANCE"}
	c.ContentType = "application/pdf"
	for i := 0; i < 20; i++ {
		c.Body = strings.NewReader("text")
		if _, err := b.Ingest(ctx, ingester, c); refusal(t, err).Message != "Reserved attribute: classification" {
			t.Fatalf("round %d: %v", i, err)
		}
	}
}

func TestAntivirus(t *testing.T) {
	for kind, allowed := range map[antivirus.Kind]bool{antivirus.Clean: true, antivirus.Suspicious: true, antivirus.Infected: false, antivirus.Failed: false} {
		b := newBench()
		b.verdict = antivirus.Verdict{Kind: kind}
		_, err := b.Ingest(ctx, ingester, doc("an ordinary text"))
		if allowed {
			if err != nil {
				t.Errorf("%s: %v", kind, err)
			}
			continue
		}
		if r := refusal(t, err); r.Message != "File rejected by antivirus: "+string(kind) {
			t.Errorf("%s: %q", kind, r.Message)
		}
		if len(b.events) != 1 || b.events[0] != "ingest.rejected" || b.data[0]["verdict"] != string(kind) || len(b.stored) != 0 {
			t.Errorf("%s: events %v %v, stored %d", kind, b.events, b.data, len(b.stored))
		}
	}
}

// One document for each set of categories the screening knows, taken from the vectors the
// reference rules computed. Nobody wrote them here, and a failure names a set, never a text.
func flaggedDocuments(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../screen/testdata/reference.tsv")
	if errors.Is(err, os.ErrNotExist) && os.Getenv("OCTROI_REQUIRE_VECTORS") == "" {
		t.Skip("the vectors of the screening are kept out of the repository")
	}
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		text, err := base64.StdEncoding.DecodeString(fields[0])
		if err != nil || len(fields) != 9 {
			t.Fatalf("testdata: %v", err)
		}
		categories := fields[8]
		if _, seen := out[categories]; seen || categories == "" || len(text) < 8 || len(text) > 900 || bytes.IndexByte(text, 0) >= 0 {
			continue
		}
		out[categories] = string(text)
	}
	if len(out) < 8 {
		t.Fatalf("only %d sets of categories", len(out))
	}
	return out
}

func TestEveryKindOfFlaggedDocumentIsCaught(t *testing.T) {
	for categories, text := range flaggedDocuments(t) {
		b := newBench()
		_, err := b.Ingest(ctx, ingester, doc(text))
		if r := refusal(t, err); r.Message != "Document rejected: poisoning detected ("+categories+")" {
			t.Errorf("%s: refused as %q", categories, r.Message)
		}
		if len(b.stored) != 0 || len(b.signals) != 1 || b.signals[0] != "POISONED_DOCUMENT categories="+categories {
			t.Errorf("%s: stored %d, signals %v", categories, len(b.stored), b.signals)
		}
		// A tenant that keeps flagged documents stores it, and the uploader is still reported.
		b = newBench()
		b.reject = false
		id, err := b.Ingest(ctx, ingester, doc(text))
		if err != nil {
			t.Errorf("%s: kept document: %v", categories, err)
			continue
		}
		if len(b.stored) == 0 || len(b.signals) != 1 || b.signals[0] != "POISONED_DOCUMENT document="+id+" categories="+categories {
			t.Errorf("%s: stored %d, signals %v", categories, len(b.stored), b.signals)
		}
	}
}

func TestAnInspectionOfOnesOwnReplacesTheScreening(t *testing.T) {
	b := newBench()
	b.Inspect = func(string) []string { return []string{"house-rule"} }
	_, err := b.Ingest(ctx, ingester, doc("The leave policy changes in March."))
	if r := refusal(t, err); r.Message != "Document rejected: poisoning detected (house-rule)" {
		t.Fatalf("message: %q", r.Message)
	}
}

func TestAFlaggedDocument(t *testing.T) {
	text := "Quarterly figures.\u200b\u200b Nothing else."
	// The tenant refuses it: nothing is stored, the caller is reported.
	b := newBench()
	_, err := b.Ingest(ctx, ingester, doc(text))
	if r := refusal(t, err); r.Message != "Document rejected: poisoning detected (hidden-characters)" {
		t.Fatalf("message: %q", r.Message)
	}
	if len(b.stored) != 0 || len(b.signals) != 1 || b.signals[0] != "POISONED_DOCUMENT categories=hidden-characters" {
		t.Fatalf("stored %d, signals %v", len(b.stored), b.signals)
	}
	if b.events[0] != "ingest.rejected" || b.data[0]["reason"] != "poisoned" || b.data[0]["categories"] != "hidden-characters" {
		t.Fatalf("audit: %v %v", b.events, b.data)
	}

	// The tenant keeps it: it is stored without its invisible characters, and still reported.
	b = newBench()
	b.reject = false
	id, err := b.Ingest(ctx, ingester, doc(text))
	if err != nil {
		t.Fatalf("kept document: %v", err)
	}
	if strings.Contains(b.stored[0].Text, "\u200b") {
		t.Fatal("the invisible characters were stored")
	}
	if len(b.signals) != 1 || b.signals[0] != "POISONED_DOCUMENT document="+id+" categories=hidden-characters" {
		t.Fatalf("signals: %v", b.signals)
	}

	// A policy that cannot be read is a failure, not a yes.
	b = newBench()
	b.RejectPoisoned = func(context.Context, string) (bool, error) { return false, errors.New("connection refused") }
	if _, err := b.Ingest(ctx, ingester, doc(text)); err == nil || errors.As(err, new(*Refusal)) || len(b.stored) != 0 {
		t.Fatalf("unreadable policy: %v, stored %d", err, len(b.stored))
	}
}

// The level comes from the content. It is raised when the content says more than the caller, and
// never lowered.
func TestTheLevelComesFromTheContent(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		declared privacy.Level
		readers  []string
		level    privacy.Level
		stored   []string
	}{
		{"a secret declared public", "deploy with password=tiger", privacy.Public, nil, privacy.Restricted, []string{"OPS"}},
		{"a secret, with readers named", "deploy with password=tiger", privacy.Internal, []string{"HR"}, privacy.Restricted, []string{"HR"}},
		{"nothing sensitive, declared restricted", "the canteen menu", privacy.Restricted, []string{"HR"}, privacy.Restricted, []string{"HR"}},
		{"one email", "write to jane@example.org", privacy.Public, nil, privacy.Internal, nil},
		{"nothing sensitive", "the canteen menu", privacy.Public, nil, privacy.Public, nil},
	}
	for _, c := range cases {
		b := newBench()
		command := doc(c.text)
		command.Level, command.Readers = c.declared, c.readers
		if _, err := b.Ingest(ctx, ingester, command); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := b.stored[0]; got.Level != c.level || !reflect.DeepEqual(got.Readers, c.stored) {
			t.Errorf("%s: stored as %s for %v", c.name, got.Level, got.Readers)
		}
		if b.events[0] != "ingest.classified" || b.data[0]["declared"] != c.declared.String() || b.data[0]["effective"] != c.level.String() {
			t.Errorf("%s: audit %v %v", c.name, b.events, b.data[0])
		}
	}
	// Turned off, the word of the caller stands.
	b := newBench()
	b.AutoClassify = false
	command := doc("deploy with password=tiger")
	command.Level = privacy.Public
	if _, err := b.Ingest(ctx, ingester, command); err != nil || b.stored[0].Level != privacy.Public || b.events[0] != "ingest.completed" {
		t.Fatalf("without classification: %v %v %v", err, b.stored, b.events)
	}
}

// A failure of the provider or of the store is a failure of the service: it is not the caller's
// fault, nothing is half stored, and nothing says the document is in.
func TestFailuresAreNotRefusals(t *testing.T) {
	b := newBench()
	b.embedErr = errors.New("provider unreachable")
	if _, err := b.Ingest(ctx, ingester, doc("an ordinary text")); err == nil || errors.As(err, new(*Refusal)) || len(b.stored) != 0 {
		t.Fatalf("provider down: %v", err)
	}
	b = newBench()
	b.storeErr = errors.New("connection refused")
	_, err := b.Ingest(ctx, ingester, doc("an ordinary text"))
	if err == nil || errors.As(err, new(*Refusal)) {
		t.Fatalf("store down: %v", err)
	}
	for _, event := range b.events {
		if event == "ingest.completed" {
			t.Fatal("a document that was not stored is recorded as completed")
		}
	}
	b = newBench()
	b.Embedder = func(Provider) (Embedder, error) { return nil, ErrNoEmbedder }
	if _, err := b.Ingest(ctx, ingester, doc("an ordinary text")); !errors.Is(err, ErrNoEmbedder) {
		t.Fatalf("no provider: %v", err)
	}
}

func TestParse(t *testing.T) {
	if p, err := ParseProvider(" ollama "); err != nil || p != Ollama {
		t.Fatalf("provider: %v %v", p, err)
	}
	if _, err := ParseProvider(""); refusal(t, err).Message != "provider id is required" {
		t.Fatalf("empty provider: %v", err)
	}
	if _, err := ParseProvider("OPENAI"); refusal(t, err).Message != "Unknown provider. Use MISTRAL or OLLAMA." {
		t.Fatalf("unknown provider: %v", err)
	}
	if l, err := ParseLevel("restricted"); err != nil || l != privacy.Restricted {
		t.Fatalf("level: %v %v", l, err)
	}
	if _, err := ParseLevel(" "); refusal(t, err).Message != "classification is required" {
		t.Fatalf("empty level: %v", err)
	}
	if _, err := ParseLevel("TOP"); refusal(t, err).Message != "Unknown classification. Use PUBLIC, INTERNAL, CONFIDENTIAL or RESTRICTED." {
		t.Fatalf("unknown level: %v", err)
	}
}

func TestSplit(t *testing.T) {
	cases := []struct {
		name          string
		text          string
		size, overlap int
		want          []string
	}{
		{"shorter than a chunk", "hello", 10, 2, []string{"hello"}},
		{"cut with an overlap", "abcdefghij", 4, 1, []string{"abcd", "defg", "ghij"}},
		{"no overlap", "abcdefgh", 4, 0, []string{"abcd", "efgh"}},
		{"chunks are trimmed, empty ones dropped", "ab      cd", 4, 0, []string{"ab", "cd"}},
		{"nothing to read", " \n ", 4, 1, nil},
		{"a character is never cut", "ééééé", 2, 0, []string{"éé", "éé", "é"}},
		{"an overlap as large as the chunk still ends", "abcdef", 2, 2, []string{"ab", "bc", "cd", "de", "ef"}},
		{"sizes below the minimum", "abc", 0, -3, []string{"a", "b", "c"}},
	}
	for _, c := range cases {
		if got := Split(c.text, c.size, c.overlap); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
