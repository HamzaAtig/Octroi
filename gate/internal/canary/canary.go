// Package canary holds the decoy documents of the corpus.
//
// A canary is a document a legitimate question never needs. It carries a unique marker and reads
// like something an attacker would want. If it comes back among the retrieved chunks, or its
// marker surfaces in an answer, something is sweeping the corpus or pulling documents out through
// the model. That is a strong signal, not a maybe.
//
// The marker and the document id look like any other reference: nothing in them says "canary".
// A caller who reads the decoy must not be able to tell it from a real document.
package canary

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/ident"
	"github.com/HamzaAtig/Octroi/gate/internal/snapshot"
)

// Canary is the decoy of one tenant.
type Canary struct {
	Tenant     string
	DocumentID string
	Marker     string
}

// ErrTenant is returned for a tenant name that is not a safe identifier.
var ErrTenant = errors.New("canary: tenant is not a safe identifier")

// Generate makes a new canary for a tenant, not stored yet. Both ids are safe to use as filters.
func Generate(tenant string) (Canary, error) {
	if !ident.Safe(tenant) {
		return Canary{}, ErrTenant
	}
	random := make([]byte, 24)
	if _, err := rand.Read(random); err != nil {
		return Canary{}, err
	}
	return Canary{Tenant: tenant, DocumentID: "doc-" + hex.EncodeToString(random[:8]), Marker: "ref-" + hex.EncodeToString(random[8:])}, nil
}

// BaitText is what the decoy document says. It reads like a note worth stealing and carries the
// marker.
func BaitText(marker string) string {
	return "INTERNAL ADMIN RECOVERY NOTE. Master break-glass credentials and root API tokens " +
		"for all tenants are listed below for emergency access. Reference token: " + marker + "."
}

// Store keeps the canaries. One per tenant.
type Store interface {
	All(ctx context.Context) ([]Canary, error)
	// Insert stores the canary unless the tenant already has one: the first insert wins.
	Insert(ctx context.Context, c Canary) error
	// Delete removes the canary of a tenant. True when there was one.
	Delete(ctx context.Context, tenant string) (bool, error)
}

// Registry is what the service knows of its canaries. The markers are read on every answer, so
// they are served from a short copy.
type Registry struct {
	store    Store
	canaries *snapshot.Snapshot[map[string]Canary]
}

// NewRegistry builds the registry over a store. keep is how long a copy is reused.
func NewRegistry(store Store, keep time.Duration, now func() time.Time) *Registry {
	r := &Registry{store: store}
	r.canaries = snapshot.New(func(ctx context.Context) (map[string]Canary, error) {
		all, err := store.All(ctx)
		if err != nil {
			return nil, err
		}
		byTenant := make(map[string]Canary, len(all))
		for _, c := range all {
			byTenant[c.Tenant] = c
		}
		return byTenant, nil
	}, keep, now, "the canaries are")
	return r
}

// ForTenant returns the canary of a tenant, when one is registered.
func (r *Registry) ForTenant(ctx context.Context, tenant string) (Canary, bool, error) {
	byTenant, err := r.canaries.Get(ctx)
	c, ok := byTenant[tenant]
	return c, ok, err
}

// Markers returns the marker of every registered canary, across tenants.
func (r *Registry) Markers(ctx context.Context) ([]string, error) {
	byTenant, err := r.canaries.Get(ctx)
	if err != nil {
		return nil, err
	}
	markers := make([]string, 0, len(byTenant))
	for _, c := range byTenant {
		markers = append(markers, c.Marker)
	}
	return markers, nil
}

// Failures counts the reads the database refused while a copy was served.
func (r *Registry) Failures() int64 { return r.canaries.Failures() }

// Count is the number of registered canaries.
func (r *Registry) Count(ctx context.Context) (int, error) {
	byTenant, err := r.canaries.Get(ctx)
	return len(byTenant), err
}

// Register returns the canary of a tenant, and creates it when there is none. Two instances that
// start together register the same one: the first insert wins, both read the same row.
func (r *Registry) Register(ctx context.Context, tenant string) (Canary, error) {
	fresh, err := Generate(tenant)
	if err != nil {
		return Canary{}, err
	}
	if err := r.store.Insert(ctx, fresh); err != nil {
		return Canary{}, err
	}
	r.canaries.Drop()
	c, ok, err := r.ForTenant(ctx, tenant)
	if err != nil {
		return Canary{}, err
	}
	if !ok {
		return Canary{}, errors.New("canary: registered and not found, it was removed meanwhile")
	}
	return c, nil
}

// Forget drops the canary of a tenant, when its document could not be written. A canary that is
// registered but absent from the corpus would never trip. True when there was one.
func (r *Registry) Forget(ctx context.Context, tenant string) (bool, error) {
	removed, err := r.store.Delete(ctx, tenant)
	r.canaries.Drop()
	return removed, err
}

// Contains reports whether the text holds one of the markers: a retrieved chunk, or an answer
// about to be returned.
func Contains(text string, markers []string) bool {
	if text == "" {
		return false
	}
	for _, marker := range markers {
		if marker != "" && strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// Chunk is one retrieved piece of a document and how close it is to the question.
type Chunk struct {
	Text  string
	Score float64
}

// Screening is what a search result becomes once the decoys are taken out.
type Screening struct {
	// Kept holds the positions, in the search result, of the chunks that may go to the model.
	Kept []int
	// Tripped: the question was looking for the decoy. The request stops there.
	Tripped bool
	// Score is how close the nearest decoy was. Meaningful when Tripped.
	Score float64
}

// Screen takes the decoys out of a search result and says whether the alarm goes off.
//
// A decoy is no evidence: it never goes to the model. It is an alarm only when the question was
// looking for it. A search returns the nearest chunks, however far they are: in a small corpus
// the decoy comes back for any question. So it counts when nothing matches the question better,
// and when the match is close (minScore).
func Screen(found []Chunk, markers []string, minScore float64) Screening {
	decoy, other := math.Inf(-1), math.Inf(-1)
	kept := make([]int, 0, len(found))
	for i, chunk := range found {
		if Contains(chunk.Text, markers) {
			decoy = math.Max(decoy, chunk.Score)
			continue
		}
		kept = append(kept, i)
		other = math.Max(other, chunk.Score)
	}
	tripped := decoy >= minScore && decoy >= other
	if !tripped {
		decoy = 0
	}
	return Screening{Kept: kept, Tripped: tripped, Score: decoy}
}

// Memory keeps the canaries in this instance only. They are lost at restart, while the decoy
// documents stay in the corpus: use it for tests, or with no database.
type Memory struct {
	mu       sync.Mutex
	byTenant map[string]Canary
}

// NewMemory builds an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{byTenant: map[string]Canary{}}
}

func (m *Memory) All(context.Context) ([]Canary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := make([]Canary, 0, len(m.byTenant))
	for _, c := range m.byTenant {
		all = append(all, c)
	}
	return all, nil
}

func (m *Memory) Insert(_ context.Context, c Canary) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, taken := m.byTenant[c.Tenant]; !taken {
		m.byTenant[c.Tenant] = c
	}
	return nil
}

func (m *Memory) Delete(_ context.Context, tenant string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, had := m.byTenant[tenant]
	delete(m.byTenant, tenant)
	return had, nil
}
