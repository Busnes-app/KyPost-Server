package ingress

import (
	"path/filepath"
	"testing"
)

func TestHotPathIndexesPresentAndMigrated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receiving")
	s, err := Open(dir, ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	checkIndexes := func(st *Store) {
		t.Helper()
		want := []string{"bindings_mailbox", "deliveries_pending"}
		if st.postgres {
			want = []string{"bindings_mailbox", "deliveries_pending_rowid"}
		}
		q := pick(st.postgres,
			"SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?",
			"SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?",
		)
		for _, name := range want {
			var count int
			if err := st.db.QueryRow(q, name).Scan(&count); err != nil {
				t.Fatalf("query index %s: %v", name, err)
			}
			if count != 1 {
				t.Fatalf("expected index %s to exist, count=%d", name, count)
			}
		}
	}
	checkIndexes(s)

	// Simulate an older SQLite spool missing the hot-path indexes and verify OpenExisting adds them.
	if !s.postgres {
		if _, err := s.db.Exec("DROP INDEX bindings_mailbox; DROP INDEX deliveries_pending;"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenExisting(dir, ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	checkIndexes(reopened)
}
