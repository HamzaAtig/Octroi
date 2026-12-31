package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/canary"
)

// Canaries keeps the canaries in the database, next to the documents they point to. The decoy
// document outlives a restart, in the corpus: its marker must outlive it too, or the old decoy
// could be read without any alarm, and a new one would be added at each start.
type Canaries struct {
	pool *pgxpool.Pool
}

// NewCanaries builds the store over the pool.
func NewCanaries(pool *pgxpool.Pool) *Canaries {
	return &Canaries{pool: pool}
}

func (c *Canaries) All(ctx context.Context) ([]canary.Canary, error) {
	rows, err := c.pool.Query(ctx, "SELECT tenant_id, document_id, marker FROM gs_canary")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []canary.Canary
	for rows.Next() {
		var one canary.Canary
		if err := rows.Scan(&one.Tenant, &one.DocumentID, &one.Marker); err != nil {
			return nil, err
		}
		all = append(all, one)
	}
	return all, rows.Err()
}

// Insert stores the canary unless the tenant already has one.
func (c *Canaries) Insert(ctx context.Context, one canary.Canary) error {
	_, err := c.pool.Exec(ctx,
		"INSERT INTO gs_canary (tenant_id, document_id, marker) VALUES ($1, $2, $3) ON CONFLICT (tenant_id) DO NOTHING",
		one.Tenant, one.DocumentID, one.Marker)
	return err
}

func (c *Canaries) Delete(ctx context.Context, tenant string) (bool, error) {
	tag, err := c.pool.Exec(ctx, "DELETE FROM gs_canary WHERE tenant_id = $1", tenant)
	return tag.RowsAffected() > 0, err
}
