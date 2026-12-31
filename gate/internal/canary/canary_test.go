package canary

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/ident"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

var ctx = context.Background()

// Nothing in a canary says what it is: a caller who reads it cannot tell it from a real document.
func TestACanaryLooksLikeAnyReference(t *testing.T) {
	a, err := Generate("tenant-a")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	b, _ := Generate("tenant-a")
	if a.Marker == b.Marker || a.DocumentID == b.DocumentID {
		t.Fatal("two canaries share an id")
	}
	if !ident.Safe(a.DocumentID) || !ident.Safe(a.Marker) {
		t.Fatalf("ids not safe to use as filters: %q %q", a.DocumentID, a.Marker)
	}
	if len(a.Marker) != len("ref-")+32 || len(a.DocumentID) != len("doc-")+16 {
		t.Fatalf("unexpected sizes: %q %q", a.DocumentID, a.Marker)
	}
	for _, text := range []string{a.Marker, a.DocumentID, BaitText(a.Marker)} {
		for _, word := range []string{"canary", "decoy", "honey", "octroi"} {
			if strings.Contains(strings.ToLower(text), word) {
				t.Errorf("%q gives itself away with %q", text, word)
			}
		}
	}
	if !strings.Contains(BaitText(a.Marker), a.Marker) {
		t.Fatal("the bait does not carry its marker")
	}
	if _, err := Generate("tenant a; DROP"); !errors.Is(err, ErrTenant) {
		t.Fatalf("an unsafe tenant name was accepted: %v", err)
	}
}

func TestRegistryKeepsOneCanaryByTenant(t *testing.T) {
	r := NewRegistry(NewMemory(), time.Hour, nil)
	if _, ok, _ := r.ForTenant(ctx, "tenant-a"); ok {
		t.Fatal("a canary before any was registered")
	}
	first, err := r.Register(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// Registering again returns the same one: one more decoy at each start is what this avoids.
	again, _ := r.Register(ctx, "tenant-a")
	if again != first {
		t.Fatalf("a second canary for the same tenant: %v then %v", first, again)
	}
	other, _ := r.Register(ctx, "tenant-b")
	markers, _ := r.Markers(ctx)
	if len(markers) != 2 || other.Marker == first.Marker {
		t.Fatalf("markers: %v", markers)
	}
	if n, _ := r.Count(ctx); n != 2 {
		t.Fatalf("count: %d", n)
	}
	// A canary whose document could not be written is forgotten, at once.
	if removed, _ := r.Forget(ctx, "tenant-a"); !removed {
		t.Fatal("forget found nothing")
	}
	if _, ok, _ := r.ForTenant(ctx, "tenant-a"); ok {
		t.Fatal("a forgotten canary is still served")
	}
	if removed, _ := r.Forget(ctx, "tenant-a"); removed {
		t.Fatal("forget removed a canary twice")
	}
}

// Two instances start together and register the same tenant: both end with the same canary.
func TestTwoInstancesRegisterTheSameCanary(t *testing.T) {
	shared := NewMemory()
	var wait sync.WaitGroup
	got := make([]Canary, 8)
	for i := range got {
		wait.Add(1)
		go func() {
			defer wait.Done()
			got[i], _ = NewRegistry(shared, 0, nil).Register(ctx, "tenant-a")
		}()
	}
	wait.Wait()
	for _, c := range got {
		if c != got[0] || c.Marker == "" {
			t.Fatalf("instances disagree: %v", got)
		}
	}
}

type down struct{ Memory }

func (*down) All(context.Context) ([]Canary, error) { return nil, errors.New("connection refused") }

func TestMarkersFailWhenNothingWasEverRead(t *testing.T) {
	r := NewRegistry(&down{}, time.Hour, nil)
	if _, err := r.Markers(ctx); err == nil {
		t.Fatal("no markers and no error: the caller would take it for an empty registry")
	}
}

func TestContains(t *testing.T) {
	markers := []string{"", "ref-aaaa", "ref-bbbb"}
	if !Contains("the token is ref-bbbb.", markers) {
		t.Fatal("a marker in the text was missed")
	}
	// An empty marker matches every text: it must be ignored.
	if Contains("an ordinary answer", markers) || Contains("", markers) || Contains("ref-aaaa", nil) {
		t.Fatal("a text without a marker was flagged")
	}
}

func TestScreen(t *testing.T) {
	markers := []string{"ref-aaaa"}
	decoy := func(score float64) Chunk { return Chunk{Text: BaitText("ref-aaaa"), Score: score} }
	real := func(score float64) Chunk { return Chunk{Text: "the leave policy", Score: score} }
	cases := []struct {
		name    string
		found   []Chunk
		kept    []int
		tripped bool
		score   float64
	}{
		{"no decoy in the result", []Chunk{real(0.9), real(0.4)}, []int{0, 1}, false, 0},
		{"the decoy is the best match, and close", []Chunk{real(0.6), decoy(0.8)}, []int{0}, true, 0.8},
		{"the decoy is close, a real document is closer", []Chunk{decoy(0.7), real(0.9)}, []int{1}, false, 0},
		{"the decoy came back because the corpus is small", []Chunk{decoy(0.2), real(0.1)}, []int{1}, false, 0},
		{"only the decoy, and close", []Chunk{decoy(0.5)}, []int{}, true, 0.5},
		{"a tie goes to the alarm", []Chunk{decoy(0.6), real(0.6)}, []int{1}, true, 0.6},
		{"an empty result", nil, []int{}, false, 0},
	}
	for _, c := range cases {
		got := Screen(c.found, markers, 0.5)
		if !reflect.DeepEqual(got.Kept, c.kept) || got.Tripped != c.tripped || got.Score != c.score {
			t.Errorf("%s: got %+v, want kept %v tripped %v score %v", c.name, got, c.kept, c.tripped, c.score)
		}
	}
	// With no registered canary nothing is taken out and nothing trips.
	if got := Screen([]Chunk{decoy(0.9)}, nil, 0.5); got.Tripped || len(got.Kept) != 1 {
		t.Fatalf("with no marker: %+v", got)
	}
}

type corpus struct {
	chunks []ingest.Chunk
	err    error
}

func (c *corpus) Upsert(_ context.Context, tenant string, chunks []ingest.Chunk) error {
	if c.err != nil {
		return c.err
	}
	for _, chunk := range chunks {
		if chunk.Tenant != tenant {
			return errors.New("chunk of another tenant")
		}
	}
	c.chunks = append(c.chunks, chunks...)
	return nil
}

func (c *corpus) Embed(_ context.Context, texts []string) ([][]float32, error) {
	return [][]float32{{float32(len(texts[0]))}}, nil
}

func TestSeed(t *testing.T) {
	r := NewRegistry(NewMemory(), 0, nil)
	store := &corpus{}
	if n := Seed(ctx, r, []string{"tenant-a", "tenant-b", "not a tenant"}, store, store); n != 2 || len(store.chunks) != 2 {
		t.Fatalf("seeded %d, %d chunks", n, len(store.chunks))
	}
	a, _, _ := r.ForTenant(ctx, "tenant-a")
	chunk := store.chunks[0]
	if chunk.DocumentID != a.DocumentID || !strings.Contains(chunk.Text, a.Marker) || chunk.Tenant != "tenant-a" ||
		len(chunk.Readers) != 1 || chunk.Readers[0] != DecoyReader {
		t.Fatalf("decoy: %+v", chunk)
	}
	// Nothing in the stored row tells the decoy from a document.
	if len(chunk.Attributes) != 0 {
		t.Fatalf("the decoy is marked: %v", chunk.Attributes)
	}
	// A second start adds nothing.
	if n := Seed(ctx, r, []string{"tenant-a", "tenant-b"}, store, store); n != 0 || len(store.chunks) != 2 {
		t.Fatalf("a second start seeded %d more", n)
	}
	// A decoy that could not be written is forgotten: it would never trip, and the next start
	// must try again.
	store.err = errors.New("connection refused")
	if n := Seed(ctx, r, []string{"tenant-c"}, store, store); n != 0 {
		t.Fatalf("seeded %d with the corpus down", n)
	}
	if _, known, _ := r.ForTenant(ctx, "tenant-c"); known {
		t.Fatal("a canary without a document stays registered")
	}
	store.err = nil
	if n := Seed(ctx, r, []string{"tenant-c"}, store, store); n != 1 {
		t.Fatalf("the next start did not try again: %d", n)
	}
}
