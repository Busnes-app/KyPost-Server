package backup

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/jackc/pgx/v5"
)

// TestRestoredInventoryIsComplete fails when a store gets a table, or the server a document,
// that nobody has decided about for a restored database. Add it to restoredTables or
// restoredDocuments: fenced if it lets somebody in or sends something, kept otherwise.
func TestRestoredInventoryIsComplete(t *testing.T) {
	for name, target := range tenancy.Targets {
		if _, listed := restoredDocuments[name]; !listed && target == tenancy.TargetDocuments {
			t.Errorf("document %s is not in restoredDocuments", name)
		}
	}
	for kind, tables := range restoredTables {
		if both := slices.Concat(tables.fenced, tables.kept); len(slices.Compact(slices.Sorted(slices.Values(both)))) != len(both) {
			t.Errorf("%s: a table is listed twice", kind)
		}
	}
	dbbackend.RequirePostgres(t)
	compare := func(kind string, have []string) {
		if want := slices.Sorted(slices.Values(slices.Concat(restoredTables[kind].fenced, restoredTables[kind].kept))); !slices.Equal(slices.Sorted(slices.Values(have)), want) {
			t.Errorf("%s has the tables %q, restoredTables lists %q", kind, have, want)
		}
	}
	seen := append([]string{"catalog", "receipt"}, sharedSchemas...) // their schemas are not stores
	for _, kind := range dbbackend.KindsForTest() {
		seen = append(seen, kind.Name)
		db, err := dbbackend.Open(filepath.Join(t.TempDir(), fmt.Sprintf("%s.db", kind.Name)), dbbackend.Options{Kind: kind.Name, DDL: kind.DDL, Create: true})
		if err != nil {
			t.Fatal(kind.Name, err)
		}
		var have []string
		if err := column(t.Context(), db, `SELECT tablename FROM pg_tables WHERE schemaname=current_schema() ORDER BY 1`, func(name string) { have = append(have, name) }); err != nil {
			t.Fatal(kind.Name, err)
		}
		_ = db.Close()
		compare(kind.Name, have)
	}
	tx, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var catalog string // the opened stores made it
	if err := tx.QueryRow(`SELECT COALESCE(string_agg(tablename, ' '),'') FROM pg_tables WHERE schemaname='kypost_catalog'`).Scan(&catalog); err != nil {
		t.Fatal(err)
	}
	compare("catalog", append(strings.Fields(catalog), "releases")) // which only the shared_v2 layout has
	// Only the database administrator can run its set-up, so its statements are read instead.
	src, err := os.ReadFile("../receipt/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	var receipt []string
	for _, m := range regexp.MustCompile(`CREATE TABLE (?:IF NOT EXISTS )?kypost_receipt\.([a-z_]+)`).FindAllStringSubmatch(string(src), -1) {
		receipt = append(receipt, m[1])
	}
	compare("receipt", receipt)
	if slices.Sort(seen); !slices.Equal(seen, slices.Sorted(maps.Keys(restoredTables))) {
		t.Errorf("store kinds %q, restoredTables lists %q", seen, slices.Sorted(maps.Keys(restoredTables)))
	}
}

// TestKnownDocument: a name with an ID is known only where the server writes it.
func TestKnownDocument(t *testing.T) {
	for path, want := range map[string]bool{
		"users/u1/sealed-backlog-3b241101-e2bb-4255-8caf-4136c566a962.json": true,
		"users/u1/rules.json":                        true,
		"contact-photos/u1/p":                        true,
		"users/u1/sealed-backlog-.json":              false,
		"users/u1/sealed-backlog-a.b.json":           false,
		"users/u1/sealed-backlog-a.json/unknown.bin": false,
		"users/u1/unknown/sealed-backlog-a.json":     false,
		"sealed-backlog-a.json":                      false,
		"unknown/u1/sealed-backlog-a.json":           false,
		"users/u1/unknown.json":                      false,
		"native-recovery-part-10.json":               true,
		"native-recovery-part-.json":                 false,
		"users/u1/native-recovery-part-1.json":       false,
	} {
		if knownDocument(path) != want {
			t.Errorf("%s: known is not %v", path, want)
		}
	}
}

// The same for the shared_v2 layout: every table outside the stores, and what the catalog has.
func TestRestoredInventoryKnowsTheSharedLayout(t *testing.T) {
	e := sharedv2test.Setup(t)
	rows, err := e.Super.Query(t.Context(), `SELECT n.nspname, array_agg(c.relname::text ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE left(n.nspname, 7) = 'kypost_' AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND n.nspname NOT IN (SELECT schema FROM kypost_catalog.stores) GROUP BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	var schema string
	var have []string
	if _, err := pgx.ForEachRow(rows, []any{&schema, &have}, func() error {
		seen++
		list := restoredTables[schema]
		if kind := map[string]string{"kypost_catalog": "catalog", "kypost_receipt": "receipt"}[schema]; kind != "" {
			list = restoredTables[kind]
		}
		slices.Sort(have)
		if want := slices.Sorted(slices.Values(slices.Concat(list.fenced, list.kept))); !slices.Equal(have, want) {
			t.Errorf("%s has the tables %q, restoredTables lists %q", schema, have, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if seen < len(sharedSchemas)+1 {
		t.Errorf("%d schemas", seen)
	}
}
