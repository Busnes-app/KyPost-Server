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
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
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
	seen := []string{"catalog", "receipt"} // their schemas are not stores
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
	compare("catalog", strings.Fields(catalog))
	// Its installer needs a second role, so its statements are read instead.
	src, err := os.ReadFile("../receipt/keys.go")
	if err != nil {
		t.Fatal(err)
	}
	var receipt []string
	for _, m := range regexp.MustCompile(`CREATE TABLE IF NOT EXISTS kypost_receipt\.([a-z_]+)`).FindAllStringSubmatch(string(src), -1) {
		receipt = append(receipt, m[1])
	}
	compare("receipt", receipt)
	if slices.Sort(seen); !slices.Equal(seen, slices.Sorted(maps.Keys(restoredTables))) {
		t.Errorf("store kinds %q, restoredTables lists %q", seen, slices.Sorted(maps.Keys(restoredTables)))
	}
}
