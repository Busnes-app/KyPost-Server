package ingress

import (
	"bytes"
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
	ctx := context.Background()
	if multi {
		if err := s.SetTenancy(ctx, orgOfSubject); err != nil {
			t.Fatal(err)
		}
	}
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

func TestSealedBufferFairnessAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := fairStore(t, Limits{MessageBytes: 1024, PayloadBytes: 4096, Records: 8}, true)
	bind := func(id string, recipients ...string) {
		t.Helper()
		for _, name := range recipients {
			if err := s.Bind(ctx, "g", id, "", name+"@example.test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	copyOf := func(size int) Copy { return Copy{Raw: []byte(strings.Repeat("c", size)), Kind: CopyOwner} }
	raw := []byte("received message")
	bind("shared", "a1", "b1")
	if err := s.AcceptSealed(ctx, "g", "shared", "", raw, map[string]Copy{"a1": copyOf(1500), "b1": copyOf(1000)}); err != nil {
		t.Fatalf("orgs should be charged only for their own copies: %v", err)
	}
	bind("late", "a1", "a2")
	copies := map[string]Copy{"a1": copyOf(300), "a2": copyOf(300)}
	if err := s.AcceptSealed(ctx, "g", "late", "", raw, copies); !errors.Is(err, ErrCapacity) {
		t.Fatalf("org-a exceeded its share of ciphertext bytes: %v", err)
	}
	if d, err := s.Get(ctx, "g", "late"); err != nil || d.State != "staged" || len(d.Copies) != 0 || d.Raw != nil {
		t.Fatalf("refusal left payload behind: state=%q copies=%d err=%v", d.State, len(d.Copies), err)
	}
	old := time.Now().Add(-StagedTTL - time.Minute).Unix()
	if _, err := s.db.Exec("UPDATE deliveries SET created=?", old); err != nil {
		t.Fatal(err)
	}
	s.expiredAt.Store(0)
	bind("other", "b1")
	if err := s.AcceptSealed(ctx, "g", "other", "", raw, map[string]Copy{"b1": copyOf(1000)}); err != nil {
		t.Fatalf("org-b starved of bytes: %v", err)
	}
	if err := s.Bind(ctx, "g", "late", "", "b1@example.test"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired delivery reopened: %v", err)
	}
	bind("late", "a1", "a2")
	if err := s.AcceptSealed(ctx, "g", "late", "", raw, copies); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired delivery accepted late DATA: %v", err)
	}
	if d, err := s.Get(ctx, "g", "shared"); err != nil || d.State != "pending" || d.Raw != nil || len(d.Copies) != 2 {
		t.Fatalf("expiry did not preserve the accepted sealed delivery: state=%q copies=%d err=%v", d.State, len(d.Copies), err)
	}
}

func TestBufferFairnessBackfillsFrozenBindings(t *testing.T) {
	ctx := context.Background()
	s := fairStore(t, Limits{MessageBytes: 1024, PayloadBytes: 4096, Records: 8}, false)
	bind := func(id, who string) error { return s.Bind(ctx, "g", id, "", who+"@example.test") }
	for _, id := range []string{"old-sealed", "old-raw", "old-staged"} {
		if err := bind(id, "a1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AcceptSealed(ctx, "g", "old-sealed", "", []byte("message"), map[string]Copy{"a1": {Raw: []byte(strings.Repeat("s", 1300)), Kind: CopyOwner}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, "g", "old-raw", "", strings.NewReader(strings.Repeat("r", 400))); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Complete(ctx, "g", "old-raw", map[string]Done{"a1": Retired}); err != nil || got != "quarantined" {
		t.Fatalf("legacy quarantine: state=%q err=%v", got, err)
	}
	if !s.postgres {
		if _, err := s.db.Exec("DROP TABLE delivery_orgs"); err != nil {
			t.Fatal(err)
		}
	}
	dir, limits := filepath.Dir(s.path), s.limits
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	s, err = OpenExisting(dir, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.SetTenancy(ctx, func(context.Context, string, string) (string, error) { return "", nil }); err == nil {
		t.Fatal("enabled fairness without being able to attribute a frozen binding")
	}
	if err := s.SetTenancy(ctx, orgOfSubject); err != nil {
		t.Fatal(err)
	}
	if err := bind("new-a", "a2"); err != nil {
		t.Fatal(err)
	}
	if err := bind("over-a", "a2"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("old deliveries did not count against the record share: %v", err)
	}
	if err := s.AcceptSealed(ctx, "g", "new-a", "", []byte("message"), map[string]Copy{"a2": {Raw: []byte(strings.Repeat("s", 400)), Kind: CopyOwner}}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("old deliveries did not count against the byte share: %v", err)
	}
	if err := bind("new-b", "b1"); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptSealed(ctx, "g", "new-b", "", []byte("message"), map[string]Copy{"b1": {Raw: []byte(strings.Repeat("s", 400)), Kind: CopyOwner}}); err != nil {
		t.Fatalf("backfill starved the other org: %v", err)
	}
}

func TestQuarantineUnresolvedDoesNotBlockReopen(t *testing.T) {
	ctx := context.Background()
	s := fairStore(t, proofLimits, false)
	orgOf := func(ctx context.Context, issuer, subject string) (string, error) {
		if subject == "" {
			return "", nil
		}
		return orgOfSubject(ctx, issuer, subject)
	}
	if err := s.SetTenancy(ctx, orgOf); err != nil {
		t.Fatal(err)
	}
	b := Binding{Address: "unknown@example.test", Generation: 1}
	if err := s.Quarantine(ctx, "g", "unknown", "", b, []byte("unassigned")); err != nil {
		t.Fatal(err)
	}
	dir, limits := filepath.Dir(s.path), s.limits
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenExisting(dir, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if err := reopened.SetTenancy(ctx, orgOf); err != nil {
		t.Fatalf("unresolved quarantine prevented reopen: %v", err)
	}
	if d, err := reopened.Get(ctx, "g", "unknown"); err != nil || d.State != "quarantined" || len(d.Bindings) != 1 || !d.Bindings[0].Unresolved() {
		t.Fatalf("reopen changed the held delivery: state=%q bindings=%d err=%v", d.State, len(d.Bindings), err)
	}
}

func TestQuarantineUsesOrgShare(t *testing.T) {
	ctx := context.Background()
	s := fairStore(t, Limits{MessageBytes: 1024, PayloadBytes: 2048, Records: 8}, true)
	const address = "a1@example.test"
	const issuer = "https://identity.example.test"
	resolved := Binding{Address: address, Issuer: issuer, Subject: "a1", Mailbox: "a1", Generation: 1}
	quarantine := func(id string, b Binding, n int) error {
		return s.Quarantine(ctx, "g", id, "", b, []byte(strings.Repeat("q", n)))
	}
	if err := quarantine("held", resolved, 800); err != nil {
		t.Fatal(err)
	}
	if err := quarantine("too-many-bytes", resolved, 300); !errors.Is(err, ErrCapacity) {
		t.Fatalf("resolved quarantine exceeded the org byte share: %v", err)
	}
	for _, id := range []string{"stage-a", "stage-b", "stage-c"} {
		if err := s.Bind(ctx, "g", id, "", address); err != nil {
			t.Fatal(err)
		}
	}
	if err := quarantine("stage-a", resolved, 300); !errors.Is(err, ErrCapacity) {
		t.Fatalf("staged quarantine exceeded the org byte share: %v", err)
	}
	if err := quarantine("too-many-records", resolved, 1); !errors.Is(err, ErrCapacity) {
		t.Fatalf("resolved quarantine exceeded the org record share: %v", err)
	}
	if err := quarantine("unknown", Binding{Address: address, Generation: 1}, 100); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveQuarantined(ctx, "g", "unknown", resolved); !errors.Is(err, ErrCapacity) {
		t.Fatalf("quarantine assignment exceeded the org record share: %v", err)
	}
	other := Binding{Address: address, Issuer: issuer, Subject: "b1", Mailbox: "b1", Generation: 2}
	if err := s.ResolveQuarantined(ctx, "g", "unknown", other); err != nil {
		t.Fatalf("org-b could not take the unresolved delivery: %v", err)
	}
	if err := quarantine("other-too-many-bytes", other, 950); !errors.Is(err, ErrCapacity) {
		t.Fatalf("assigned quarantine did not count against the org byte share: %v", err)
	}
}

// GetFor reads the bytes of one mailbox's copy and says who else has one; SizeFor is what it
// reads.
func TestDeliveryOfOneMailbox(t *testing.T) {
	ctx := context.Background()
	s := fairStore(t, Limits{MessageBytes: 1024, PayloadBytes: 8192, Records: 8}, false)
	raw := []byte("received message")
	for _, id := range []string{"sealed", "plain", "staged"} {
		for _, name := range []string{"a1", "b1"} {
			if err := s.Bind(ctx, "g", id, "", name+"@example.test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	a1, b1 := bytes.Repeat([]byte("a"), 500), bytes.Repeat([]byte("b"), 700)
	if err := s.AcceptSealed(ctx, "g", "sealed", "", raw, map[string]Copy{"a1": {Raw: a1, Kind: CopyOwner}, "b1": {Raw: b1, Kind: CopyOwner}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, "g", "plain", "", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, mailbox string
		size        int
	}{{"sealed", "a1", len(a1)}, {"sealed", "b1", len(b1)}, {"plain", "a1", len(raw)}, {"staged", "a1", 0}} {
		if size, err := s.SizeFor(ctx, "g", c.id, c.mailbox); err != nil || size != int64(c.size) {
			t.Errorf("%s for %s: %d bytes, %v", c.id, c.mailbox, size, err)
		}
	}
	d, err := s.GetFor(ctx, "g", "sealed", "b1")
	if err != nil || d.State != "pending" || len(d.Copies) != 2 || len(d.Copies["a1"].Raw) != 0 || !bytes.Equal(d.Copies["b1"].Raw, b1) || d.Copies["a1"].Kind != CopyOwner || d.Raw != nil {
		t.Fatalf("%s with %d copies, %v", d.State, len(d.Copies), err)
	}
	if d, err := s.GetFor(ctx, "g", "plain", "b1"); err != nil || !bytes.Equal(d.Raw, raw) || d.Copies != nil {
		t.Fatalf("%q with %d copies, %v", d.Raw, len(d.Copies), err)
	}
}
