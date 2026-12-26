package dbbackend_test

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	_ "github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	_ "github.com/Busnes-app/kypost-server/backend/internal/ingress"
	_ "github.com/Busnes-app/kypost-server/backend/internal/sso"
	_ "github.com/Busnes-app/kypost-server/backend/internal/state"
	_ "github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	_ "github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// Provisioning runs a changed DDL over the tables an earlier one made, and CREATE TABLE IF
// NOT EXISTS changes nothing there. So a release that changes an install-wide DDL adds its
// digest to fixed_ddl.txt and keeps the replaced text in testdata/fixed_ddl/<digest>.sql,
// and this test upgrades from each of those and compares with a new schema.
func TestFixedDDLUpgrades(t *testing.T) {
	ddl, known := dbbackend.FixedDDLForTest()
	for schema, text := range ddl {
		digests := known[schema]
		if d := dbbackend.DDLDigestForTest(text); len(digests) == 0 || digests[len(digests)-1] != d {
			t.Errorf("%s: its DDL changed; add the line %q to fixed_ddl.txt and save the replaced DDL as testdata/fixed_ddl/<its digest>.sql", schema, schema+" "+d)
		}
	}
	if extra := slices.DeleteFunc(slices.Collect(maps.Keys(known)), func(s string) bool { return ddl[s] != "" }); len(extra) > 0 {
		t.Errorf("fixed_ddl.txt names unknown schemas: %v", extra)
	}
	dbbackend.RequirePostgres(t)
	conn, err := pgx.Connect(t.Context(), dbbackend.FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(t.Context(), dbbackend.CatalogDDLForTest); err != nil {
		t.Fatal(err)
	}
	for schema, text := range ddl {
		want := schemaShape(t, conn, text)
		if len(want) == 0 {
			t.Fatalf("%s: no shape", schema)
		}
		for _, d := range known[schema][:max(0, len(known[schema])-1)] {
			old, err := os.ReadFile(filepath.Join("testdata", "fixed_ddl", d+".sql"))
			if err != nil {
				t.Error(err)
				continue
			}
			if got := schemaShape(t, conn, string(old), text); !slices.Equal(got, want) {
				t.Errorf("%s upgraded from %s differs from a new one:\n%s", schema, d, shapeDiff(got, want))
			}
		}
	}
	// The comparison notices what CREATE TABLE IF NOT EXISTS leaves as it was.
	const purged = "purged_at BIGINT NOT NULL"
	tenancy := ddl["kypost_tenancy"]
	if !strings.Contains(tenancy, purged) {
		t.Fatal("the tenancy DDL no longer has " + purged)
	}
	old := strings.Replace(tenancy, purged, "purged_at TEXT", 1)
	if got, want := schemaShape(t, conn, old, tenancy), schemaShape(t, conn, tenancy); slices.Equal(got, want) {
		t.Error("a column whose type changed passes for upgraded")
	}
}

// schemaShape runs each DDL in turn in a schema of its own and lists what came out: columns
// (without their order, which ALTER TABLE cannot keep), constraints, indexes, triggers and
// functions.
func schemaShape(t *testing.T, conn *pgx.Conn, ddl ...string) []string {
	t.Helper()
	ctx := t.Context()
	for _, q := range append([]string{`DROP SCHEMA IF EXISTS shape CASCADE; CREATE SCHEMA shape; SET search_path TO shape`}, ddl...) {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := conn.Query(ctx, `WITH rel AS (SELECT oid, relname FROM pg_class WHERE relnamespace = 'shape'::regnamespace AND relkind IN ('r', 'p'))
SELECT concat_ws(' ', 'column', relname, attname, format_type(atttypid, atttypmod), attnotnull, attidentity, pg_get_expr(adbin, adrelid))
  FROM rel JOIN pg_attribute ON attrelid = rel.oid AND attnum > 0 AND NOT attisdropped LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
UNION ALL SELECT concat_ws(' ', 'constraint', relname, conname, pg_get_constraintdef(c.oid)) FROM rel JOIN pg_constraint AS c ON conrelid = rel.oid
UNION ALL SELECT pg_get_indexdef(indexrelid) FROM rel JOIN pg_index ON indrelid = rel.oid
UNION ALL SELECT pg_get_triggerdef(g.oid) FROM rel JOIN pg_trigger AS g ON tgrelid = rel.oid AND NOT tgisinternal
UNION ALL SELECT pg_get_functiondef(oid) FROM pg_proc WHERE pronamespace = 'shape'::regnamespace ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func shapeDiff(got, want []string) string {
	var b strings.Builder
	for _, s := range got {
		if !slices.Contains(want, s) {
			b.WriteString("only upgraded: " + s + "\n")
		}
	}
	for _, s := range want {
		if !slices.Contains(got, s) {
			b.WriteString("only new: " + s + "\n")
		}
	}
	return b.String()
}
