package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ident"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
)

// VectorTable is where the chunks of the documents live, with their vectors. Same name and same
// columns as the first version, so that a corpus it wrote is read as it is.
const VectorTable = "vector_store"

// AnyRole is stored when a document is open to its whole tenant. A row with no role at all
// stays invisible. It is not a safe name, so no caller can send it as a role.
const AnyRole = "*"

// tenantPolicy is the row-level security policy on the vector table.
const tenantPolicy = "tenant_isolation"

// Vectors keeps the chunks in Postgres, with the pgvector extension.
//
// The tenant boundary is held twice. The application names the tenant on every statement. The
// database holds it too: a row-level security policy lets a statement see, insert, change or
// delete only the rows of the tenant named in the transaction setting app.tenant_id. With no
// tenant set, the policy matches no row: a statement that forgets its tenant gets nothing
// instead of every tenant's data.
type Vectors struct {
	pool       *pgxpool.Pool
	dimensions int
}

// Isolation says how the database holds the tenant boundary.
type Isolation struct {
	// Enforced: the policy is installed and binds the role the service connects with.
	Enforced bool
	// Why says what is wrong when it is not enforced.
	Why string
}

// OpenVectors makes the vector table ready and returns the store.
//
// dimensions is the size of the vectors. It is needed to create the table; when the table
// exists, its own size is used and a different dimensions is an error (zero asks nothing).
func OpenVectors(ctx context.Context, pool *pgxpool.Pool, dimensions int) (*Vectors, Isolation, error) {
	var installed bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')").Scan(&installed); err != nil {
		return nil, Isolation{}, err
	}
	if !installed {
		if _, err := pool.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS vector"); err != nil {
			return nil, Isolation{}, errors.New("the vector extension is not installed in this database, and this role cannot install it: " + err.Error())
		}
	}
	existing, err := vectorSize(ctx, pool)
	if err != nil {
		return nil, Isolation{}, err
	}
	switch {
	case existing == 0 && dimensions <= 0:
		return nil, Isolation{}, errors.New("the vector table does not exist yet: the size of the vectors is needed to create it")
	case existing == 0:
		// The size is a checked number, and a type modifier cannot be a parameter.
		if _, err := pool.Exec(ctx, "CREATE TABLE IF NOT EXISTS "+VectorTable+
			" (id uuid PRIMARY KEY, content text, metadata json, embedding vector("+strconv.Itoa(dimensions)+"))"); err != nil {
			return nil, Isolation{}, err
		}
	case dimensions > 0 && dimensions != existing:
		return nil, Isolation{}, fmt.Errorf("the vector table holds vectors of size %d, the settings say %d: "+
			"vectors of two sizes cannot be compared, so one corpus has one size", existing, dimensions)
	default:
		dimensions = existing
	}
	// One index on the vectors, whoever created it.
	var indexed bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE tablename = $1 AND indexdef LIKE '%(embedding %')",
		VectorTable).Scan(&indexed); err != nil {
		return nil, Isolation{}, err
	}
	if !indexed {
		if _, err := pool.Exec(ctx, "CREATE INDEX IF NOT EXISTS "+VectorTable+"_embedding_idx ON "+VectorTable+
			" USING hnsw (embedding vector_cosine_ops)"); err != nil {
			return nil, Isolation{}, err
		}
	}
	v := &Vectors{pool: pool, dimensions: dimensions}
	return v, v.isolate(ctx), nil
}

var sized = regexp.MustCompile(`^vector\((\d+)\)$`)

// vectorSize reads the size of the vectors from the table. Zero when the table does not exist.
func vectorSize(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	var kind string
	err := pool.QueryRow(ctx, `SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a
		WHERE a.attrelid = to_regclass($1) AND a.attname = 'embedding' AND NOT a.attisdropped`, VectorTable).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	m := sized.FindStringSubmatch(kind)
	if m == nil {
		return 0, fmt.Errorf("the embedding column of %s is %q, not a vector of a fixed size", VectorTable, kind)
	}
	return strconv.Atoi(m[1])
}

// isolate turns row-level security on and (re)creates the policy. Safe to run at every start.
// It never fails the start by itself: the caller decides what an unenforced boundary means.
func (v *Vectors) isolate(ctx context.Context) Isolation {
	const condition = "(metadata->>'tenantId') = current_setting('app.tenant_id', true)"
	err := pgx.BeginFunc(ctx, v.pool, func(tx pgx.Tx) error {
		for _, statement := range []string{
			"ALTER TABLE " + VectorTable + " ENABLE ROW LEVEL SECURITY",
			// FORCE: the policy also binds the role that owns the table, which is this service's.
			"ALTER TABLE " + VectorTable + " FORCE ROW LEVEL SECURITY",
			"DROP POLICY IF EXISTS " + tenantPolicy + " ON " + VectorTable,
			"CREATE POLICY " + tenantPolicy + " ON " + VectorTable + " USING (" + condition + ") WITH CHECK (" + condition + ")",
		} {
			if _, err := tx.Exec(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Isolation{Why: "row-level security could not be installed: " + err.Error()}
	}
	// Postgres never applies a policy to a superuser or to a role with BYPASSRLS.
	var bypass bool
	if err := v.pool.QueryRow(ctx, "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil {
		return Isolation{Why: "the role of the service could not be read: " + err.Error()}
	}
	if bypass {
		return Isolation{Why: "the database role is a superuser or has BYPASSRLS: connect with an ordinary role"}
	}
	return Isolation{Enforced: true}
}

// Dimensions is the size of the vectors of the corpus.
func (v *Vectors) Dimensions() int { return v.dimensions }

// Upsert stores the chunks of a document under a tenant, all of them or none.
func (v *Vectors) Upsert(ctx context.Context, tenant string, chunks []ingest.Chunk) error {
	if !ident.Safe(tenant) {
		return errors.New("vectors: the tenant is not a safe identifier")
	}
	rows := make([][3]string, len(chunks))
	for i, c := range chunks {
		if len(c.Vector) != v.dimensions {
			return fmt.Errorf("vectors: a vector of size %d for a corpus of size %d: the provider or its model changed", len(c.Vector), v.dimensions)
		}
		metadata := make(map[string]any, len(c.Attributes)+5)
		for key, value := range c.Attributes {
			if !ingest.Reserved(key) {
				metadata[key] = value
			}
		}
		// The keys of the server come last: nothing can overwrite them. The tenant is the one of
		// the call, whatever the chunk says.
		readers := c.Readers
		if len(readers) == 0 {
			readers = []string{AnyRole}
		}
		metadata["tenantId"] = tenant
		metadata["documentId"] = c.DocumentID
		metadata["chunkId"] = c.ChunkID
		metadata["allowedRoles"] = readers
		metadata["classification"] = c.Level.String()
		encoded, err := json.Marshal(metadata)
		if err != nil {
			return err
		}
		rows[i] = [3]string{c.Text, string(encoded), vectorLiteral(c.Vector)}
	}
	return v.inTenant(ctx, tenant, func(tx pgx.Tx) error {
		for _, row := range rows {
			if _, err := tx.Exec(ctx, "INSERT INTO "+VectorTable+
				" (id, content, metadata, embedding) VALUES (gen_random_uuid(), $1, $2::json, $3::vector)", row[0], row[1], row[2]); err != nil {
				return err
			}
		}
		return nil
	})
}

// inTenant runs work in one transaction where the database knows the tenant. The setting is
// local to the transaction: nothing is left on the pooled connection afterwards.
func (v *Vectors) inTenant(ctx context.Context, tenant string, work func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, v.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
			return err
		}
		return work(tx)
	})
}

// vectorLiteral writes a vector the way the extension reads it: [1,2.5,3].
func vectorLiteral(vector []float32) string {
	var b strings.Builder
	b.Grow(len(vector)*10 + 2)
	b.WriteByte('[')
	for i, x := range vector {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// Search returns the chunks nearest to a vector among those the query lets its caller read:
// the tenant, an audience the caller is in, a level the caller is cleared for, and one document
// when the query names it. The nearest first. A chunk that shares no direction with the
// question (a distance of 1 or more) is not returned, as in the first version.
//
// The tenant is held twice here too: by the statement, and by the policy of the table.
func (v *Vectors) Search(ctx context.Context, q chat.Query) ([]chat.Hit, error) {
	if !ident.Safe(q.Tenant) {
		return nil, errors.New("vectors: the tenant is not a safe identifier")
	}
	if len(q.Vector) != v.dimensions {
		return nil, fmt.Errorf("vectors: a vector of size %d for a corpus of size %d: the provider or its model changed", len(q.Vector), v.dimensions)
	}
	if q.TopK <= 0 || len(q.Roles) == 0 || len(q.Levels) == 0 {
		return nil, nil
	}
	statement := "SELECT id::text, content, metadata::text, embedding <=> $1::vector AS distance FROM " + VectorTable +
		" WHERE embedding <=> $1::vector < 1" +
		" AND metadata->>'tenantId' = $2" +
		" AND (metadata::jsonb -> 'allowedRoles') ?| $3::text[]" +
		" AND metadata->>'classification' = ANY($4::text[])"
	args := []any{vectorLiteral(q.Vector), q.Tenant, q.Roles, q.Levels}
	if q.Document != "" {
		statement += " AND metadata->>'documentId' = $5"
		args = append(args, q.Document)
	}
	statement += " ORDER BY distance LIMIT " + strconv.Itoa(q.TopK)

	var hits []chat.Hit
	err := v.inTenant(ctx, q.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, statement, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				hit      chat.Hit
				metadata string
				distance float32
			)
			if err := rows.Scan(&hit.Row, &hit.Text, &metadata, &distance); err != nil {
				return err
			}
			var fields struct {
				Tenant   any `json:"tenantId"`
				Document any `json:"documentId"`
				Chunk    any `json:"chunkId"`
				Readers  any `json:"allowedRoles"`
				Level    any `json:"classification"`
			}
			if err := json.Unmarshal([]byte(metadata), &fields); err != nil {
				return err
			}
			// A field of another kind than expected stays empty: the caller refuses the chunk.
			hit.Tenant, _ = fields.Tenant.(string)
			hit.DocumentID, _ = fields.Document.(string)
			hit.ChunkID, _ = fields.Chunk.(string)
			hit.Level, _ = fields.Level.(string)
			if list, ok := fields.Readers.([]any); ok {
				for _, reader := range list {
					if name, ok := reader.(string); ok {
						hit.Readers = append(hit.Readers, name)
					}
				}
			}
			hit.Score = 1 - float64(distance)
			hits = append(hits, hit)
		}
		return rows.Err()
	})
	return hits, err
}
