package mailcache

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSyncNoOpSkipsPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	live := []Overview{
		{UID: 1, Sender: "a@example.test", Subject: "one", AtUTC: "2026-12-17T00:00:00Z", Status: "unread"},
		{UID: 2, Sender: "b@example.test", Subject: "two", AtUTC: "2026-12-17T00:01:00Z", Status: "read"},
	}
	first, err := s.Sync("INBOX", 50, live, 0)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(s.path(), past, past); err != nil {
		t.Fatal(err)
	}

	// Identical live snapshot must not rewrite mailcache.json.
	second, err := s.Sync("INBOX", 50, live, first.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	if second.Cursor != first.Cursor || len(second.New) != 0 || len(second.Updated) != 0 || len(second.Removed) != 0 {
		t.Fatalf("unexpected delta on no-op sync: %+v", second)
	}
	info, err := os.Stat(s.path())
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(past) {
		t.Fatalf("no-op Sync persisted mailcache.json: mtime=%v want %v", info.ModTime(), past)
	}

	// A real flag flip must persist and advance the cursor.
	live[0].Status = "read"
	third, err := s.Sync("INBOX", 50, live, second.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	if third.Cursor <= second.Cursor || len(third.Updated) != 1 {
		t.Fatalf("expected updated entry after flag flip: %+v", third)
	}
	info, err = os.Stat(s.path())
	if err != nil {
		t.Fatal(err)
	}
	if info.ModTime().Equal(past) {
		t.Fatal("mutating Sync did not persist mailcache.json")
	}
}

func TestBindSourceIdempotentAndPrefixRotation(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	source := "native:" + strings.Repeat("ab", 32)
	otherSource := "native:" + strings.Repeat("cd", 32)
	prefix1 := "n1:11111111-1111-4111-8111-111111111111:"
	prefix2 := "n1:22222222-2222-4222-8222-222222222222:"

	if err := s.BindSource(source, prefix1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sync("INBOX", 50, []Overview{{UID: 1, Sender: "a@example.test", Subject: "hi", AtUTC: "2026-12-17T00:00:00Z", Status: "unread"}}, 0); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(s.path(), past, past); err != nil {
		t.Fatal(err)
	}

	// Steady-state BindSource must skip persisting.
	if err := s.BindSource(source, prefix1); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(s.path())
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(past) {
		t.Fatal("steady-state BindSource rewrote mailcache.json")
	}

	// Wrong source or empty native prefix must fail closed.
	if err := s.BindSource(otherSource, prefix1); err != ErrMailSource {
		t.Fatalf("wrong source: got %v, want ErrMailSource", err)
	}
	if err := s.BindSource(source, ""); err != ErrMailSource {
		t.Fatalf("empty prefix: got %v, want ErrMailSource", err)
	}

	// Rotating reference prefix must discard cached windows and persist.
	if err := s.BindSource(source, prefix2); err != nil {
		t.Fatal(err)
	}
	entries, _, err := s.Snapshot("INBOX", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("prefix rotation retained %d stale entries", len(entries))
	}
}

func BenchmarkSyncNoOp(b *testing.B) {
	dir := b.TempDir()
	s, err := New(dir)
	if err != nil {
		b.Fatal(err)
	}
	live := make([]Overview, 50)
	for i := range live {
		live[i] = Overview{
			UID:     i + 1,
			Sender:  "sender@example.test",
			Subject: "subject",
			AtUTC:   "2026-12-17T00:00:00Z",
			Status:  "read",
		}
	}
	res, err := s.Sync("INBOX", 50, live, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := s.Sync("INBOX", 50, live, res.Cursor); err != nil {
			b.Fatal(err)
		}
	}
}
