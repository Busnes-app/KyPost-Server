package tenancy

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func TestHotPathIndexesPresent(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	q := "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?"
	if dbbackend.Postgres() {
		q = "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?"
	}
	for _, name := range []string{"user_orgs_org", "subject_orgs_org"} {
		var count int
		if err := db.QueryRow(q, name).Scan(&count); err != nil {
			t.Fatalf("query index %s: %v", name, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist, count=%d", name, count)
		}
	}
}
