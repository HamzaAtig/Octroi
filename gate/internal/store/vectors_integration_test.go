package store

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/HamzaAtig/Octroi/gate/internal/chat"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
)

// Needs a real Postgres with the pgvector extension (TEST_DATABASE_URL), reached as a superuser.
// The test creates an ordinary role and runs the store as that role: row-level security binds
// nobody else.
func TestVectorsAgainstPostgres(t *testing.T) {
	admin := os.Getenv("TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	requireDisposable(t)
	ctx := context.Background()
	root, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer root.Close()
	if _, err := root.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS vector"); err != nil {
		t.Skipf("this Postgres has no pgvector extension: %v", err)
	}
	for _, statement := range []string{
		"DROP TABLE IF EXISTS " + VectorTable,
		// What an earlier run of this test left: a role cannot be dropped while it holds grants.
		`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'octroi_ordinary') THEN
			EXECUTE 'DROP OWNED BY octroi_ordinary'; END IF; END $$`,
		"DROP ROLE IF EXISTS octroi_ordinary",
		"CREATE ROLE octroi_ordinary LOGIN PASSWORD 'ordinary'",
		"GRANT CREATE, USAGE ON SCHEMA public TO octroi_ordinary",
	} {
		if _, err := root.Exec(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	asOrdinary, _ := url.Parse(admin)
	asOrdinary.User = url.UserPassword("octroi_ordinary", "ordinary")
	pool, err := pgxpool.New(ctx, asOrdinary.String())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	// No table yet, and no size given: nothing can be created.
	if _, _, err := OpenVectors(ctx, pool, 0); err == nil {
		t.Fatal("a table was created without the size of its vectors")
	}
	vectors, isolation, err := OpenVectors(ctx, pool, 3)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !isolation.Enforced {
		t.Fatalf("row-level security is not enforced for an ordinary role: %s", isolation.Why)
	}
	// Opened again: the size is read from the table, and another size is refused.
	if again, _, err := OpenVectors(ctx, pool, 0); err != nil || again.Dimensions() != 3 {
		t.Fatalf("reopen: %v %v", again, err)
	}
	if _, _, err := OpenVectors(ctx, pool, 5); err == nil || !strings.Contains(err.Error(), "size 3") {
		t.Fatalf("another size was accepted: %v", err)
	}
	// The superuser is told that the policy does not bind it.
	if _, asRoot, err := OpenVectors(ctx, root, 0); err == nil && asRoot.Enforced {
		t.Fatal("row-level security reported as enforced for a superuser")
	}

	chunk := func(id, text string, vector ...float32) ingest.Chunk {
		return ingest.Chunk{DocumentID: "doc-" + id, ChunkID: "c1", Text: text, Vector: vector, Level: privacy.Confidential,
			Tenant: "tenant-z", Readers: []string{"HR"}, Attributes: map[string]string{"filename": "a.txt", "TenantId": "tenant-b", "score": "9"}}
	}
	open := chunk("open", "for everyone", 0, 1, 0)
	open.Readers, open.Level = nil, privacy.Public
	if err := vectors.Upsert(ctx, "tenant-a", []ingest.Chunk{chunk("a", "of tenant a", 1, 0, 0), open}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := vectors.Upsert(ctx, "tenant-b", []ingest.Chunk{chunk("b", "of tenant b", 0, 0, 1)}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// What is stored, read by the superuser, who sees every row.
	rows, err := root.Query(ctx, "SELECT content, metadata::text, embedding::text FROM "+VectorTable+" ORDER BY content")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	type stored struct {
		content, vector string
		metadata        map[string]any
	}
	var all []stored
	for rows.Next() {
		var s stored
		var raw string
		if err := rows.Scan(&s.content, &raw, &s.vector); err != nil {
			t.Fatalf("scan: %v", err)
		}
		_ = json.Unmarshal([]byte(raw), &s.metadata)
		all = append(all, s)
	}
	if len(all) != 3 {
		t.Fatalf("%d rows", len(all))
	}
	everyone, a := all[0], all[1]
	// The tenant is the one of the call. An attribute cannot set a key of the server.
	if a.metadata["tenantId"] != "tenant-a" || a.metadata["documentId"] != "doc-a" || a.metadata["chunkId"] != "c1" ||
		a.metadata["classification"] != "CONFIDENTIAL" || a.metadata["filename"] != "a.txt" || a.vector != "[1,0,0]" {
		t.Fatalf("stored: %+v", a)
	}
	if _, kept := a.metadata["TenantId"]; kept || a.metadata["score"] != nil {
		t.Fatalf("a reserved attribute was stored: %v", a.metadata)
	}
	if roles := a.metadata["allowedRoles"].([]any); len(roles) != 1 || roles[0] != "HR" {
		t.Fatalf("readers: %v", roles)
	}
	if roles := everyone.metadata["allowedRoles"].([]any); len(roles) != 1 || roles[0] != AnyRole {
		t.Fatalf("a document open to its tenant must carry the open role: %v", roles)
	}

	// The search: the nearest first, and only what the caller may read.
	search := func(tenant string, roles, levels []string, document string, vector ...float32) []string {
		t.Helper()
		hits, err := vectors.Search(ctx, chat.Query{Tenant: tenant, Roles: roles, Levels: levels, Document: document, Vector: vector, TopK: 6})
		if err != nil {
			t.Fatalf("search: %v", err)
		}
		var found []string
		for _, hit := range hits {
			if hit.Tenant != tenant || hit.ChunkID != "c1" || hit.Row == "" || hit.Score <= 0 || hit.Score > 1.000001 {
				t.Fatalf("hit: %+v", hit)
			}
			found = append(found, hit.DocumentID)
		}
		return found
	}
	everyLevel := []string{"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"}
	for _, c := range []struct {
		name     string
		got      []string
		expected string
	}{
		{"in the audience and cleared", search("tenant-a", []string{"HR", AnyRole}, everyLevel, "", 1, 0.1, 0), "doc-a doc-open"},
		{"not in the audience", search("tenant-a", []string{"USER", AnyRole}, everyLevel, "", 1, 0.1, 0), "doc-open"},
		{"not cleared for the level", search("tenant-a", []string{"HR", AnyRole}, everyLevel[:2], "", 1, 0.1, 0), "doc-open"},
		{"one document only", search("tenant-a", []string{"HR", AnyRole}, everyLevel, "doc-open", 1, 0.1, 0), "doc-open"},
		{"nothing in common with the question", search("tenant-a", []string{"HR", AnyRole}, everyLevel, "", 0, 0, 1), ""},
		{"the other tenant", search("tenant-b", []string{"HR", AnyRole}, everyLevel, "", 1, 0.1, 1), "doc-b"},
		{"a tenant with no document", search("tenant-c", []string{"HR", AnyRole}, everyLevel, "", 1, 1, 1), ""},
	} {
		if strings.Join(c.got, " ") != c.expected {
			t.Errorf("%s: found %v, expected %q", c.name, c.got, c.expected)
		}
	}
	if hits, _ := vectors.Search(ctx, chat.Query{Tenant: "tenant-a", Roles: []string{AnyRole}, Levels: everyLevel, Vector: []float32{0, 1, 0}, TopK: 6}); len(hits) != 1 ||
		hits[0].Text != "for everyone" || hits[0].Level != "PUBLIC" || len(hits[0].Readers) != 1 || hits[0].Readers[0] != AnyRole || hits[0].Score < 0.999 {
		t.Fatalf("what a hit carries: %+v", hits)
	}
	if hits, _ := vectors.Search(ctx, chat.Query{Tenant: "tenant-a", Roles: []string{"HR", AnyRole}, Levels: everyLevel, Vector: []float32{1, 1, 0}, TopK: 1}); len(hits) != 1 {
		t.Fatalf("the limit: %+v", hits)
	}
	if _, err := vectors.Search(ctx, chat.Query{Tenant: "tenant-a", Roles: []string{AnyRole}, Levels: everyLevel, Vector: []float32{1, 0}, TopK: 6}); err == nil {
		t.Fatal("a vector of another size was searched")
	}
	if _, err := vectors.Search(ctx, chat.Query{Tenant: "a b", Roles: []string{AnyRole}, Levels: everyLevel, Vector: []float32{1, 0, 0}, TopK: 6}); err == nil {
		t.Fatal("a tenant that is not a safe identifier was searched")
	}

	count := func(tenant string) int {
		t.Helper()
		n := 0
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if tenant != "" {
				if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
					return err
				}
			}
			return tx.QueryRow(ctx, "SELECT count(*) FROM "+VectorTable).Scan(&n)
		})
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	// The database holds the boundary by itself: these statements name no tenant in their text.
	if count("") != 0 {
		t.Fatal("a statement with no tenant sees rows")
	}
	if count("tenant-a") != 2 || count("tenant-b") != 1 || count("tenant-c") != 0 {
		t.Fatalf("rows seen: a %d, b %d, c %d", count("tenant-a"), count("tenant-b"), count("tenant-c"))
	}
	// Nor can a row be written for another tenant, or taken from it.
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, "SELECT set_config('app.tenant_id', 'tenant-a', true)")
		_, err := tx.Exec(ctx, "INSERT INTO "+VectorTable+` (id, content, metadata, embedding)
			VALUES (gen_random_uuid(), 'planted', '{"tenantId":"tenant-b"}'::json, '[1,1,1]'::vector)`)
		return err
	})
	if err == nil {
		t.Fatal("a row was written for another tenant")
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, "SELECT set_config('app.tenant_id', 'tenant-a', true)")
		tag, err := tx.Exec(ctx, "DELETE FROM "+VectorTable)
		if err == nil && tag.RowsAffected() != 2 {
			t.Errorf("a delete with no condition removed %d rows, tenant-a has 2", tag.RowsAffected())
		}
		return pgx.ErrTxClosed // undone
	})
	_ = err
	// The setting does not outlive its transaction on the pooled connection.
	if count("") != 0 {
		t.Fatal("the tenant of a transaction leaked to the next one")
	}

	// All the chunks of a document, or none.
	bad := []ingest.Chunk{chunk("half", "first half", 1, 1, 1), chunk("half", "second half", 1, 1)}
	if err := vectors.Upsert(ctx, "tenant-a", bad); err == nil {
		t.Fatal("a vector of another size was stored")
	}
	bad[1].Vector = []float32{1, float32(nan()), 1}
	if err := vectors.Upsert(ctx, "tenant-a", bad); err == nil {
		t.Fatal("a vector that is not a number was stored")
	}
	if count("tenant-a") != 2 {
		t.Fatalf("half a document was stored: %d rows", count("tenant-a"))
	}
	if err := vectors.Upsert(ctx, "tenant a'; --", []ingest.Chunk{chunk("x", "x", 1, 1, 1)}); err == nil {
		t.Fatal("a tenant that is not a safe name was accepted")
	}
}

func nan() float64 {
	zero := 0.0
	return zero / zero
}
