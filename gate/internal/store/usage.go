package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/limit"
)

// Usage is the quota counter of each tenant, in the database: one budget for every instance.
type Usage struct {
	pool *pgxpool.Pool
}

// NewUsage builds the counter over the pool.
func NewUsage(pool *pgxpool.Pool) *Usage {
	return &Usage{pool: pool}
}

// TryConsume counts one request and its tokens for the tenant in the minute, unless that would
// pass a limit. Check and count are one statement, so two instances can never both take the last
// slot.
func (u *Usage) TryConsume(ctx context.Context, tenant string, minute, tokens int64, maxRequests int, maxTokens int64) (limit.Outcome, error) {
	// The first request of a minute inserts the row without meeting the WHERE below.
	if maxRequests < 1 {
		return limit.RateExceeded, nil
	}
	if tokens > maxTokens {
		return limit.BudgetExceeded, nil
	}
	var counted int64
	err := u.pool.QueryRow(ctx, `
		INSERT INTO gs_quota_window AS w (tenant_id, minute, requests, tokens) VALUES ($1, $2, 1, $3)
		ON CONFLICT (tenant_id, minute) DO UPDATE
			SET requests = w.requests + 1, tokens = w.tokens + excluded.tokens
			WHERE w.requests + 1 <= $4 AND w.tokens + excluded.tokens <= $5
		RETURNING requests`, tenant, minute, tokens, maxRequests, maxTokens).Scan(&counted)
	if err == nil {
		return limit.OK, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return limit.OK, err
	}
	// Refused: say which limit was met.
	var requests int64
	err = u.pool.QueryRow(ctx, "SELECT requests FROM gs_quota_window WHERE tenant_id = $1 AND minute = $2",
		tenant, minute).Scan(&requests)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return limit.OK, err
	}
	if err == nil && requests+1 > int64(maxRequests) {
		return limit.RateExceeded, nil
	}
	return limit.BudgetExceeded, nil
}

// QuotaOverrides returns the quota override of every tenant that has one.
func (t *Tenant) QuotaOverrides(ctx context.Context) (map[string]TenantQuota, error) {
	rows, err := t.pool.Query(ctx, "SELECT tenant_id, requests_per_minute, tokens_per_minute FROM gs_tenant_quota")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := map[string]TenantQuota{}
	for rows.Next() {
		var tenant string
		var q TenantQuota
		if err := rows.Scan(&tenant, &q.RequestsPerMinute, &q.TokensPerMinute); err != nil {
			return nil, err
		}
		found[tenant] = q
	}
	return found, rows.Err()
}
