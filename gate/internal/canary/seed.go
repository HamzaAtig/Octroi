package canary

import (
	"context"
	"log/slog"

	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
)

// DecoyReader is the role the decoy is open to: the one every person of a tenant holds, so that
// a search made by anyone can come across it.
const DecoyReader = "USER"

// Seed writes one decoy document into the corpus of each tenant that has none. It returns how
// many it wrote. A failure is logged and skipped: the service starts without the decoy.
//
// A canary that is registered has its document in the corpus, and both outlive a restart: such
// a tenant is left alone, or one more decoy would be added at each start. A canary whose
// document could not be written is forgotten, or it would never trip and never be seeded again.
//
// The stored row carries nothing that tells it from another document: only the registry knows
// which one it is.
func Seed(ctx context.Context, registry *Registry, tenants []string, embedder ingest.Embedder, corpus ingest.Store) int {
	seeded := 0
	for _, tenant := range tenants {
		if _, known, err := registry.ForTenant(ctx, tenant); err != nil {
			slog.Warn("canary: skipped, the registry could not be read", "tenant", tenant, "error", err.Error())
			continue
		} else if known {
			continue
		}
		c, err := registry.Register(ctx, tenant)
		if err != nil {
			slog.Warn("canary: skipped, it could not be registered", "tenant", tenant, "error", err.Error())
			continue
		}
		if err := write(ctx, c, embedder, corpus); err != nil {
			if _, forgetErr := registry.Forget(ctx, tenant); forgetErr != nil {
				slog.Error("canary: registered without its document, and it could not be removed: it will never trip",
					"tenant", tenant, "error", forgetErr.Error())
			}
			slog.Warn("canary: skipped, its document could not be written", "tenant", tenant, "error", err.Error())
			continue
		}
		seeded++
	}
	return seeded
}

func write(ctx context.Context, c Canary, embedder ingest.Embedder, corpus ingest.Store) error {
	text := BaitText(c.Marker)
	vectors, err := embedder.Embed(ctx, []string{text})
	if err != nil {
		return err
	}
	if len(vectors) != 1 {
		return ingest.ErrNoEmbedder
	}
	return corpus.Upsert(ctx, c.Tenant, []ingest.Chunk{{DocumentID: c.DocumentID, ChunkID: "c1", Text: text, Vector: vectors[0],
		Tenant: c.Tenant, Level: privacy.Internal, Readers: []string{DecoyReader}}})
}
