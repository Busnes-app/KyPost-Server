package backup

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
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
		slices.Sort(have)
		if want := slices.Sorted(slices.Values(slices.Concat(restoredTables[kind.Name].fenced, restoredTables[kind.Name].kept))); !slices.Equal(have, want) {
			t.Errorf("%s has the tables %q, restoredTables lists %q", kind.Name, have, want)
		}
	}
	if slices.Sort(seen); !slices.Equal(seen, slices.Sorted(maps.Keys(restoredTables))) {
		t.Errorf("store kinds %q, restoredTables lists %q", seen, slices.Sorted(maps.Keys(restoredTables)))
	}
}
