package mailbox

import (
	"path/filepath"
	"testing"
)

func TestHotPathIndexesPresent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mailbox")
	s, err := Open(dir, Owner{Issuer: "https://id.test", Subject: "sub-1", Mailbox: "mb-1"}, NativeLimits(DefaultQuotaBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, name := range []string{"receipts_message_id", "changes_message_rev"} {
		var count int
		q := pick(s.postgres,
			"SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?",
			"SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?",
		)
		if err := s.db.QueryRow(q, name).Scan(&count); err != nil {
			t.Fatalf("query index %s: %v", name, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist, count=%d", name, count)
		}
	}
}
