package ingress

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// orgOfSubject maps a proofRoute owner to its org: owners "a…" are org-a, the rest org-b.
func orgOfSubject(_ context.Context, _, subject string) (string, error) {
	if strings.HasPrefix(subject, "a") {
		return "org-a", nil
	}
	return "org-b", nil
}

func fairStore(t *testing.T, limits Limits, multi bool) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "holding"), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if multi {
		s.SetTenancy(orgOfSubject)
	}
	ctx := context.Background()
	for _, r := range []Route{proofRoute("a1@example.test", "a1", 1), proofRoute("a2@example.test", "a2", 1), proofRoute("b1@example.test", "b1", 1)} {
		if err := s.SetRoute(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// A noisy org gets half the records and half the held bytes of a multi-mode buffer, and
// the other org still binds and accepts. Single mode keeps first come, first served.
func TestOrgShareOfTheBuffer(t *testing.T) {
	ctx := context.Background()
	limits := Limits{MessageBytes: 1 << 10, PayloadBytes: 4 << 10, Records: 8}
	s := fairStore(t, limits, true)
	// Records: org-a, over two of its mailboxes, fills its half (4) and is refused.
	for i := range 4 {
		if err := s.Bind(ctx, "g", fmt.Sprint("a", i), "", fmt.Sprintf("a%d@example.test", i%2+1)); err != nil {
			t.Fatalf("org-a bind %d: %v", i, err)
		}
	}
	if err := s.Bind(ctx, "g", "a-over", "", "a1@example.test"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("org-a past its record share: %v", err)
	}
	// A second RCPT of an existing delivery is not a new record.
	if err := s.Bind(ctx, "g", "a0", "", "a2@example.test"); err != nil {
		t.Fatalf("second recipient of a held delivery: %v", err)
	}
	if err := s.Bind(ctx, "g", "b0", "", "b1@example.test"); err != nil {
		t.Fatalf("org-b starved of records: %v", err)
	}
	// Bytes: org-a's half is 2 KiB.
	body := strings.Repeat("x", 1000)
	for i := range 2 {
		if err := s.Accept(ctx, "g", fmt.Sprint("a", i), "", strings.NewReader(body)); err != nil {
			t.Fatalf("org-a accept %d: %v", i, err)
		}
	}
	if err := s.Accept(ctx, "g", "a2", "", strings.NewReader(body)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("org-a past its byte share: %v", err)
	}
	if err := s.Accept(ctx, "g", "b0", "", strings.NewReader(body)); err != nil {
		t.Fatalf("org-b starved of bytes: %v", err)
	}

	single := fairStore(t, limits, false)
	for i := range 5 {
		if err := single.Bind(ctx, "g", fmt.Sprint("a", i), "", "a1@example.test"); err != nil {
			t.Fatalf("single mode bind %d: %v", i, err)
		}
	}
}

// Multi mode archives staged deliveries past StagedTTL and prunes tombstones past TombstoneTTL;
// pending mail and newer rows stay. Single mode deletes nothing.
func TestBufferExpiry(t *testing.T) {
	ctx := context.Background()
	for _, multi := range []bool{true, false} {
		s := fairStore(t, proofLimits, multi)
		for _, id := range []string{"old", "new", "held"} {
			if err := s.Bind(ctx, "g", id, "", "b1@example.test"); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Accept(ctx, "g", "held", "", strings.NewReader("pending")); err != nil {
			t.Fatal(err)
		}
		long := time.Now().Add(-StagedTTL - time.Minute).Unix()
		if _, err := s.db.Exec("UPDATE deliveries SET created=? WHERE id IN ('old','held')", long); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("INSERT INTO archived VALUES('g','gone','','d','[]',?,'imported'),('g','kept','','d','[]',?,'imported')", time.Now().Add(-TombstoneTTL-time.Hour).Unix(), time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		s.expiredAt.Store(0)
		// The pass runs even when the bind that triggers it fails: it commits on its own.
		if err := s.Bind(ctx, "g", "trigger", "", "nobody@example.test"); !errors.Is(err, ErrRoute) {
			t.Fatalf("bind to an unknown address: %v", err)
		}
		var ids []string
		rows, err := s.db.Query("SELECT id FROM deliveries UNION ALL SELECT id FROM archived ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		_ = rows.Close()
		want := "held,kept,new,old"
		if !multi {
			want = "gone,held,kept,new,old"
		}
		if got := strings.Join(ids, ","); got != want {
			t.Errorf("multi=%v left %s, want %s", multi, got, want)
		}
		if !multi {
			continue
		}
		// The expired transaction never reopens with fewer recipients: a new recipient and
		// its DATA are refused; its own RCPT replays harmlessly.
		if err := s.Bind(ctx, "g", "old", "", "a1@example.test"); !errors.Is(err, ErrConflict) {
			t.Errorf("expired transaction took a new recipient: %v", err)
		}
		if err := s.Bind(ctx, "g", "old", "", "b1@example.test"); err != nil {
			t.Errorf("replayed RCPT of an expired transaction: %v", err)
		}
		if err := s.Accept(ctx, "g", "old", "", strings.NewReader("late data")); !errors.Is(err, ErrConflict) {
			t.Errorf("expired transaction accepted DATA: %v", err)
		}
	}
}
