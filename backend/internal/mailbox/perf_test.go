package mailbox

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

func TestSweepBodiesSkipsLiveObjectsAndSweepsExpired(t *testing.T) {
	ctx := context.Background()
	cell := objecttest.Cell()
	o, _ := objecttest.NewFake(t, true, cell)
	const org = "11111111-1111-4111-8111-111111111111"
	SetObjectBodies(func(Owner) (*vol.Object, BodyScope, error) {
		return o, BodyScope{Cell: cell, Org: org}, nil
	})
	t.Cleanup(func() { SetObjectBodies(nil) })

	dir := filepath.Join(t.TempDir(), "mailbox")
	owner := Owner{Issuer: "https://id.test", Subject: "sweep-sub", Mailbox: "sweep-mb"}
	s, err := Open(dir, owner, NativeLimits(DefaultQuotaBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Store 10 large messages that spill to object storage.
	large := strings.Repeat("A", ObjectThreshold+1024)
	var ids []int64
	for i := range 10 {
		raw := fmt.Sprintf("From: a@example.test\r\nTo: b@example.test\r\nSubject: msg-%d\r\n\r\n%s", i, large)
		id, err := s.Append(ctx, "INBOX", strings.NewReader(raw), false)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	// Delete message 0 -> creates a fresh tombstone (not due).
	if err := s.Delete(ctx, "INBOX", ids[0]); err != nil {
		t.Fatal(err)
	}
	// Delete message 1 and backdate its tombstone past BodyRetention -> due for sweep.
	if err := s.Delete(ctx, "INBOX", ids[1]); err != nil {
		t.Fatal(err)
	}
	var expiredObj string
	if err := s.db.QueryRow(`SELECT object FROM body_tombstones ORDER BY object DESC LIMIT 1`).Scan(&expiredObj); err != nil {
		t.Fatal(err)
	}
	oldAt := time.Now().Add(-BodyRetention - time.Hour).Unix()
	if _, err := s.db.Exec(`UPDATE body_tombstones SET at=? WHERE object=?`, oldAt, expiredObj); err != nil {
		t.Fatal(err)
	}

	// Write one unnamed orphan directly to object storage.
	orphanID, err := vol.NewObjectID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Write(ctx, s.bodyPrefix+orphanID, []byte("orphan"), 0); err != nil {
		t.Fatal(err)
	}

	// First sweep: deletes the 1 expired tombstone, sightings the 1 orphan, keeps 8 live + 1 fresh tombstone.
	deleted, err := s.SweepBodies(ctx, new(1000))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("first sweep deleted %d, want 1", deleted)
	}
	var orphanCount int
	if err := s.db.QueryRow(`SELECT count(*) FROM body_orphans WHERE object=?`, orphanID).Scan(&orphanCount); err != nil || orphanCount != 1 {
		t.Fatalf("expected orphan %s to be sighted, count=%d err=%v", orphanID, orphanCount, err)
	}

	// Second sweep: nothing is due; all live objects, fresh tombstone, and fresh orphan stay untouched.
	deleted, err = s.SweepBodies(ctx, new(1000))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 0 {
		t.Fatalf("second sweep deleted %d, want 0", deleted)
	}

	// Backdate the orphan past BodyRetention and confirm third sweep removes it.
	if _, err := s.db.Exec(`UPDATE body_orphans SET seen_at=? WHERE object=?`, oldAt, orphanID); err != nil {
		t.Fatal(err)
	}
	deleted, err = s.SweepBodies(ctx, new(1000))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("third sweep deleted %d, want 1", deleted)
	}
	// All 8 remaining live bodies must still be readable.
	for _, id := range ids[2:] {
		b, err := s.Raw(ctx, "INBOX", id)
		if err != nil || !bytes.Contains(b, []byte(large)) {
			t.Fatalf("live message %d damaged after sweep: err=%v len=%d", id, err, len(b))
		}
	}
}

func TestListSealedSubjectsResolvesOrgKeyOnce(t *testing.T) {
	ctx := context.Background()
	cell := objecttest.Cell()
	_, client := objecttest.NewFake(t, true, cell)
	const org = "22222222-2222-4222-8222-222222222222"
	var keyCalls atomic.Int64
	countingObj, err := vol.NewObject(client, vol.DefaultAppPrefix, []string{cell}, func(ctx context.Context, gotOrg string) ([]byte, error) {
		keyCalls.Add(1)
		return objecttest.Key(ctx, gotOrg)
	})
	if err != nil {
		t.Fatal(err)
	}
	SetObjectBodies(func(Owner) (*vol.Object, BodyScope, error) {
		return countingObj, BodyScope{Cell: cell, Org: org}, nil
	})
	t.Cleanup(func() { SetObjectBodies(nil) })

	dir := filepath.Join(t.TempDir(), "mailbox")
	owner := Owner{Issuer: "https://id.test", Subject: "list-sub", Mailbox: "list-mb"}
	s, err := Open(dir, owner, NativeLimits(DefaultQuotaBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const n = 25
	for i := range n {
		raw := fmt.Sprintf("From: a@example.test\r\nTo: b@example.test\r\nSubject: secret-%d\r\n\r\nbody", i)
		id, err := s.Append(ctx, "INBOX", strings.NewReader(raw), false)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := s.sealSubject(ctx, fmt.Sprintf("secret-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE messages SET subject=? WHERE id=?`, sealed, id); err != nil {
			t.Fatal(err)
		}
	}

	keyCalls.Store(0)
	msgs, err := s.List(ctx, "INBOX", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != n {
		t.Fatalf("got %d messages, want %d", len(msgs), n)
	}
	for _, m := range msgs {
		if !strings.HasPrefix(m.Subject, "secret-") {
			t.Fatalf("subject not decrypted: %q", m.Subject)
		}
	}
	if got := keyCalls.Load(); got != 1 {
		t.Fatalf("List resolved org key %d times for %d sealed subjects, want 1", got, n)
	}

	keyCalls.Store(0)
	unread, err := s.unreadAfter(ctx, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(unread) != n {
		t.Fatalf("got %d unread messages, want %d", len(unread), n)
	}
	if got := keyCalls.Load(); got != 1 {
		t.Fatalf("unreadAfter resolved org key %d times for %d sealed subjects, want 1", got, n)
	}
}

func BenchmarkSweepBodiesLiveObjects(b *testing.B) {
	ctx := context.Background()
	cell := objecttest.Cell()
	o, _ := objecttest.NewFake(b, true, cell)
	const org = "33333333-3333-4333-8333-333333333333"
	SetObjectBodies(func(Owner) (*vol.Object, BodyScope, error) {
		return o, BodyScope{Cell: cell, Org: org}, nil
	})
	b.Cleanup(func() { SetObjectBodies(nil) })

	dir := filepath.Join(b.TempDir(), "mailbox")
	s, err := Open(dir, Owner{Issuer: "https://id.test", Subject: "bench-sub", Mailbox: "bench-mb"}, NativeLimits(DefaultQuotaBytes))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()

	large := strings.Repeat("B", ObjectThreshold+64)
	for i := range 50 {
		raw := fmt.Sprintf("From: a@example.test\r\nTo: b@example.test\r\nSubject: m-%d\r\n\r\n%s", i, large)
		if _, err := s.Append(ctx, "INBOX", strings.NewReader(raw), false); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := s.SweepBodies(ctx, new(1000)); err != nil {
			b.Fatal(err)
		}
	}
}
