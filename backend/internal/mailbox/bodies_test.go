package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

const bodyOrg = "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"

// largeRaw is a message over ObjectThreshold carrying a marker the bucket must never hold.
func largeRaw(marker string) []byte {
	return fmt.Appendf(nil, "From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: %s\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n%s", marker, strings.Repeat(marker+" attachment\r\n", ObjectThreshold/len(marker)))
}

type bodyFixture struct {
	o     *vol.Object
	c     *s3.Client
	cell  string
	scope func(Owner) BodyScope
}

// objectBodiesForTest installs object storage for every store the test opens; scope places
// each owner (default: one org in the fixture's cell).
func objectBodiesForTest(t *testing.T) *bodyFixture {
	t.Helper()
	cell := objecttest.Cell()
	o, c := objecttest.New(t, cell)
	return objectBodiesOn(t, cell, o, c)
}

// objectBodiesOnHetzner is objectBodiesForTest over a versioned bucket that ignores
// If-None-Match, as Hetzner's does. It runs anywhere.
func objectBodiesOnHetzner(t *testing.T) *bodyFixture {
	t.Helper()
	cell := objecttest.Cell()
	o, c := objecttest.NewFake(t, true, cell)
	return objectBodiesOn(t, cell, o, c)
}

func objectBodiesOn(t *testing.T, cell string, o *vol.Object, c *s3.Client) *bodyFixture {
	t.Helper()
	f := &bodyFixture{cell: cell, o: o, c: c}
	f.scope = func(Owner) BodyScope { return BodyScope{Cell: f.cell, Org: bodyOrg} }
	objectBodies = func(o Owner) (*vol.Object, BodyScope, error) { return f.o, f.scope(o), nil }
	t.Cleanup(func() { objectBodies = nil })
	return f
}

func (f *bodyFixture) keys(t *testing.T, owner Owner) []string {
	t.Helper()
	sc := f.scope(owner)
	keys, err := f.o.List(context.Background(), vol.BodyPrefix(vol.DefaultAppPrefix, sc.Cell, sc.Org, owner.Mailbox))
	must(t, err)
	return keys
}

func (f *bodyFixture) raw(t *testing.T, key string) []byte {
	t.Helper()
	rc, _, err := f.c.Get(context.Background(), key, "")
	must(t, err)
	defer rc.Close()
	b, err := io.ReadAll(rc)
	must(t, err)
	return b
}

func usage(t *testing.T, s *Store) (records, bytes int64) {
	t.Helper()
	must(t, s.db.QueryRow("SELECT records,payload_bytes FROM usage WHERE id=1").Scan(&records, &bytes))
	return
}

// A large body goes to the bucket sealed and reads back; a small one stays in raw; usage
// and listed sizes equal a store without object storage.
func TestObjectBodies(t *testing.T) {
	ctx := context.Background()
	big, small := largeRaw("quarterly-plan-7f3a"), testRaw
	plain := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	for i, raw := range [][]byte{big, small} {
		_, err := plain.Import(ctx, testReceipt(fmt.Sprint(i)), bytes.NewReader(raw))
		must(t, err)
	}
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	bigID, err := s.Import(ctx, testReceipt("0"), bytes.NewReader(big))
	must(t, err)
	smallID, err := s.Append(ctx, "INBOX", bytes.NewReader(small), false)
	must(t, err)

	var stored int64
	must(t, s.db.QueryRow("SELECT length(raw) FROM messages WHERE id=?", bigID).Scan(&stored))
	if stored != 0 {
		t.Fatalf("large body left %d bytes in raw", stored)
	}
	must(t, s.db.QueryRow("SELECT length(raw) FROM messages WHERE id=?", smallID).Scan(&stored))
	if stored != int64(len(small)) {
		t.Fatal("small body moved")
	}
	keys := f.keys(t, testOwner)
	if len(keys) != 1 {
		t.Fatalf("bucket holds %d objects", len(keys))
	}
	if obj := f.raw(t, keys[0]); bytes.Contains(obj, []byte("quarterly-plan-7f3a")) || bytes.Contains(obj, []byte("attachment")) {
		t.Fatal("the bucket holds plaintext")
	}
	for id, want := range map[int64][]byte{bigID: big, smallID: small} {
		got, err := s.Raw(ctx, "INBOX", id)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("message %d read back: %v", id, err)
		}
	}
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	if got, err := c.GetRawMessage(ctx, "INBOX", int(bigID)); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("client read: %v", err)
	}
	r1, b1 := usage(t, s)
	r2, b2 := usage(t, plain)
	if r1 != r2 || b1 != b2 {
		t.Fatalf("usage %d/%d, without object storage %d/%d", r1, b1, r2, b2)
	}
	list, err := s.List(ctx, "INBOX", 0, 10)
	must(t, err)
	for _, m := range list {
		if m.ID == bigID && m.Size != int64(len(big)) {
			t.Fatalf("listed size %d", m.Size)
		}
	}
	var recount int64
	must(t, s.db.QueryRow("SELECT (SELECT coalesce(sum(length(raw)),0) FROM messages)+(SELECT coalesce(sum(size),0) FROM bodies)").Scan(&recount))
	if recount != b1 {
		t.Fatalf("recount %d, usage %d", recount, b1)
	}
}

// A lowered threshold (KYPOST_BODY_OBJECT_THRESHOLD) moves a body between it and the default
// to the bucket and keeps a smaller one in raw; 0 restores the default.
func TestObjectThresholdSetting(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesOnHetzner(t)
	SetObjectThreshold(16 << 10)
	t.Cleanup(func() { SetObjectThreshold(0) })
	sized := func(marker string, n int) []byte {
		return fmt.Appendf(nil, "From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: %s\r\n\r\n%s", marker, strings.Repeat("x", n))
	}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	// Append, as a keyless owner's Import goes to the bucket whatever its size.
	mid, err := s.Append(ctx, "INBOX", bytes.NewReader(sized("mid", 24<<10)), false)
	must(t, err)
	small, err := s.Append(ctx, "INBOX", bytes.NewReader(sized("small", 8<<10)), false)
	must(t, err)
	for id, want := range map[int64]bool{mid: true, small: false} {
		var n int
		must(t, s.db.QueryRow("SELECT count(*) FROM bodies WHERE message_id=?", id).Scan(&n))
		if (n == 1) != want {
			t.Fatalf("message %d in the bucket: %v, want %v", id, n == 1, want)
		}
	}
	if keys := f.keys(t, testOwner); len(keys) != 1 {
		t.Fatalf("bucket holds %d objects", len(keys))
	}
	SetObjectThreshold(0)
	if objectThreshold != ObjectThreshold {
		t.Fatalf("reset left %d", objectThreshold)
	}
}

// A crash between the object write and the commit acknowledges nothing and leaves one
// orphan, which the sweep keeps for the retention and then deletes; the redelivery is stored.
func TestObjectBodyCrashBeforeCommit(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	big := largeRaw("crash-body")
	crash := errors.New("crash")
	bodyCommitHook = func() error { return crash }
	_, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	bodyCommitHook = nil
	if !errors.Is(err, crash) {
		t.Fatal(err)
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM messages").Scan(&n))
	if n != 0 {
		t.Fatal("a row committed")
	}
	if len(f.keys(t, testOwner)) != 1 {
		t.Fatal("the crash should leave the uploaded object")
	}
	if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 0 {
		t.Fatalf("first sweep deleted %d: %v", d, err)
	}
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	if got, err := s.Raw(ctx, "INBOX", id); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("redelivery lost: %v", err)
	}
	// The retention passes for the orphan; the named object survives every sweep.
	_, err = s.db.Exec("UPDATE body_orphans SET seen_at=seen_at-?", int64(BodyRetention.Seconds())+1)
	must(t, err)
	if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 1 {
		t.Fatalf("sweep after retention deleted %d: %v", d, err)
	}
	if len(f.keys(t, testOwner)) != 1 {
		t.Fatal("sweep left the orphan or took the named body")
	}
	if got, err := s.Raw(ctx, "INBOX", id); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("named body after sweep: %v", err)
	}
	must(t, s.db.QueryRow("SELECT count(*) FROM body_orphans").Scan(&n))
	if n != 0 {
		t.Fatal("orphan record kept")
	}
}

// If the object cannot be written, no row commits: a row never names a missing body.
func TestObjectBodyWriteFailureCommitsNothing(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	t.Setenv("KY_TEST_S3_SECRET_KEY", "wrong-secret")
	f.o, _ = objecttest.New(t, f.cell)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	if _, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("lost"))); err == nil {
		t.Fatal("stored without its object")
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM messages").Scan(&n))
	if r, b := usage(t, s); n != 0 || r != 0 || b != 0 {
		t.Fatal("a row or usage committed")
	}
}

// A refused or replayed write deletes the object it uploaded.
func TestObjectBodyRefusalReleasesObject(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	big := largeRaw("replay")
	_, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	_, err = s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	if _, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("other"))); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if n := len(f.keys(t, testOwner)); n != 1 {
		t.Fatalf("%d objects for one message", n)
	}
}

// An expunge waits out capsule retention before the sweep hides the object with a marker.
func TestObjectBodyExpungeLateDelete(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesOnHetzner(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	big := largeRaw("expunged")
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	_, before := usage(t, s)
	must(t, s.Delete(ctx, "INBOX", id))
	if _, after := usage(t, s); before-after != int64(len(big)) {
		t.Fatalf("expunge released %d bytes", before-after)
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM body_tombstones").Scan(&n))
	if n != 1 {
		t.Fatal("no tombstone")
	}
	if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 0 || len(f.keys(t, testOwner)) != 1 {
		t.Fatalf("early sweep deleted %d: %v", d, err)
	}
	key := f.keys(t, testOwner)[0]
	_, err = s.db.Exec("UPDATE body_tombstones SET at=at-?", int64(BodyRetention.Seconds())+1)
	must(t, err)
	if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 1 || len(f.keys(t, testOwner)) != 0 {
		t.Fatalf("late sweep deleted %d: %v", d, err)
	}
	page, err := f.c.ListObjectVersions(ctx, key, s3.VersionCursor{})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("want a marker and the retained body after the sweep: %+v (%v)", page.Objects, err)
	}
}

// One org's store never reads another's object: a forged row resolves under its own prefix,
// and ciphertext copied there fails to open. Neither returns empty mail.
func TestObjectBodyCrossOrgRefused(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	orgB := "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a02"
	f.scope = func(o Owner) BodyScope {
		if o.Mailbox == "bob" {
			return BodyScope{Cell: f.cell, Org: orgB}
		}
		return BodyScope{Cell: f.cell, Org: bodyOrg}
	}
	alice := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	bobOwner := Owner{Issuer: testOwner.Issuer, Subject: "bob", Mailbox: "bob"}
	bob := openTest(t, filepath.Join(t.TempDir(), "mailbox"), bobOwner, testLimits)
	big := largeRaw("alice-only")
	_, err := alice.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	var object string
	var size int64
	var sum []byte
	must(t, alice.db.QueryRow("SELECT object,size,sha256 FROM bodies").Scan(&object, &size, &sum))
	bobID, err := bob.Append(ctx, "INBOX", bytes.NewReader(testRaw), false)
	must(t, err)
	_, err = bob.db.Exec("UPDATE messages SET raw=? WHERE id=?", []byte{}, bobID)
	must(t, err)
	_, err = bob.db.Exec("INSERT INTO bodies(message_id,object,size,sha256) VALUES(?,?,?,?)", bobID, object, size, sum)
	must(t, err)
	if got, err := bob.Raw(ctx, "INBOX", bobID); err == nil || got != nil {
		t.Fatalf("bob read alice's object reference: %v", err)
	}
	sealed := f.raw(t, vol.BodyPrefix(vol.DefaultAppPrefix, f.cell, bodyOrg, "alice")+object)
	_, err = f.c.Put(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, f.cell, orgB, "bob")+object, bytes.NewReader(sealed), int64(len(sealed)))
	must(t, err)
	if got, err := bob.Raw(ctx, "INBOX", bobID); err == nil || got != nil {
		t.Fatalf("bob opened alice's copied ciphertext: %v", err)
	}
}

// A mailbox placed in a cell this deployment does not serve stores nothing.
func TestObjectBodyOtherCellRefused(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	f.scope = func(Owner) BodyScope { return BodyScope{Cell: objecttest.Cell(), Org: bodyOrg} }
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	if _, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("foreign"))); !errors.Is(err, vol.ErrCell) {
		t.Fatal(err)
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM messages").Scan(&n))
	if n != 0 {
		t.Fatal("stored in another cell")
	}
}

// Re-encrypting a moved body writes a new object and tombstones the old one.
func TestObjectBodyReencrypt(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	old, next := largeRaw("before"), largeRaw("after-reencryption")
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(old))
	must(t, err)
	var oldObject string
	must(t, s.db.QueryRow("SELECT object FROM bodies").Scan(&oldObject))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	sum := sha256.Sum256(old)
	_, err = c.ReplaceRawMessageCAS(ctx, "INBOX", int(id), hex.EncodeToString(sum[:]), next)
	must(t, err)
	if got, err := s.Raw(ctx, "INBOX", id); err != nil || !bytes.Equal(got, next) {
		t.Fatalf("re-encrypted body: %v", err)
	}
	var tomb string
	must(t, s.db.QueryRow("SELECT object FROM body_tombstones").Scan(&tomb))
	if tomb != oldObject || len(f.keys(t, testOwner)) != 2 {
		t.Fatal("old object not tombstoned beside the new one")
	}
	if _, b := usage(t, s); b != int64(len(next)) {
		t.Fatalf("usage %d after re-encryption", b)
	}
}

// A bodies row whose size or digest does not match its object fails the read.
func TestObjectBodyRowMismatchRefused(t *testing.T) {
	ctx := context.Background()
	objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("digest")))
	must(t, err)
	for forge, args := range map[string][]any{"UPDATE bodies SET sha256=?": {make([]byte, 32)}, "UPDATE bodies SET size=size-1": nil} {
		tx, err := s.db.Begin()
		must(t, err)
		_, err = tx.Exec(forge, args...)
		must(t, err)
		_, err = s.body(ctx, tx, id, []byte{}, s.limits.MessageBytes)
		must(t, tx.Rollback())
		if !errors.Is(err, errBody) {
			t.Errorf("%s: %v", forge, err)
		}
	}
}

// A body expunged between reading raw and its bodies row is reported gone, never empty.
func TestObjectBodyVanishedBetweenReadsIsNotFound(t *testing.T) {
	ctx := context.Background()
	objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("vanishing")))
	must(t, err)
	_, err = s.db.Exec("DELETE FROM bodies WHERE message_id=?", id) // what a concurrent expunge leaves
	must(t, err)
	if got, err := s.Raw(ctx, "INBOX", id); !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("read after the body vanished: %q %v", got, err)
	}
}

// Bodies never rely on conditional writes. Concurrent deliveries of one message store exactly
// one body and one row, every racer gets that row's ID, and a replay returns it again, on a
// versioned bucket that ignores If-None-Match and on the fixture.
func TestObjectBodyConcurrentDuplicateDelivery(t *testing.T) {
	for name, setup := range map[string]func(*testing.T) *bodyFixture{"hetzner": objectBodiesOnHetzner, "fixture": objectBodiesForTest} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := setup(t)
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			big := largeRaw("racing-delivery")
			ids := make([]int64, 8)
			var wg sync.WaitGroup
			for i := range ids {
				wg.Go(func() {
					var err error
					for range 20 { // a racer that lost the receipt's insert retries, as receiving does
						if ids[i], err = s.Import(ctx, testReceipt("one"), bytes.NewReader(big)); err == nil {
							return
						}
					}
					t.Error(err)
				})
			}
			wg.Wait()
			replay, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
			must(t, err)
			for _, id := range ids {
				if id != replay {
					t.Fatalf("racers got %v, replay %d", ids, replay)
				}
			}
			var rows, bodies int
			must(t, s.db.QueryRow("SELECT (SELECT count(*) FROM messages),(SELECT count(*) FROM bodies)").Scan(&rows, &bodies))
			if rows != 1 || bodies != 1 || len(f.keys(t, testOwner)) != 1 {
				t.Fatalf("%d rows, %d bodies, %d objects", rows, bodies, len(f.keys(t, testOwner)))
			}
			if got, err := s.Raw(ctx, "INBOX", replay); err != nil || !bytes.Equal(got, big) {
				t.Fatalf("read back: %v", err)
			}
		})
	}
}

// A write over a stored body's key, even one sealed for that very key, never replaces what
// the mailbox reads: the row's digest refuses it, and the versioned bucket keeps the original.
func TestObjectBodyOverwriteCannotReplace(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesOnHetzner(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	big := largeRaw("original-body")
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(big))
	must(t, err)
	var object string
	must(t, s.db.QueryRow("SELECT object FROM bodies").Scan(&object))
	key := vol.BodyPrefix(vol.DefaultAppPrefix, f.cell, bodyOrg, testOwner.Mailbox) + object
	_, err = f.o.Write(ctx, key, largeRaw("forged-body"), 0)
	must(t, err)
	if got, err := s.Raw(ctx, "INBOX", id); !errors.Is(err, errBody) || got != nil {
		t.Fatalf("read after overwrite: %v", err)
	}
	if page, err := f.c.ListObjectVersions(ctx, key, s3.VersionCursor{}); err != nil || len(page.Objects) != 2 {
		t.Fatal("the original version is gone:", page.Objects, err)
	}
}

// At exactly BodyRetention an object stays, and a second later it goes: a time is noted before
// its commit, so the edge belongs to the message.
func TestObjectBodyStaysThroughItsRetention(t *testing.T) {
	ctx := context.Background()
	objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	const now = int64(2_000_000_000)
	cutoff := now - int64(BodyRetention.Seconds())
	if BodyRetention != 15*24*time.Hour {
		t.Fatal("BodyRetention is not the recovery window of 14 days and one more")
	}
	for _, table := range []string{"body_tombstones", "body_orphans"} {
		for i, at := range []int64{cutoff + 1, cutoff, cutoff - 1} {
			object := fmt.Sprint(table, i)
			_, err := s.db.Exec("INSERT INTO "+table+" VALUES(?,?)", object, at)
			must(t, err)
			if drop, err := s.judge(ctx, object, now, cutoff); err != nil || drop != (at < cutoff) {
				t.Fatalf("%s %d seconds past the retention: drop %t, %v", table, cutoff-at, drop, err)
			}
		}
	}
}

// One pass handles only so many objects and marks, and the next goes on. A mark past its time
// whose object is gone goes too; a newer one stays.
func TestBodySweepLimit(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	for i := range 5 {
		id, err := s.Import(ctx, testReceipt(fmt.Sprint(i)), bytes.NewReader(largeRaw(fmt.Sprint("limit-", i))))
		must(t, err)
		must(t, s.Delete(ctx, "INBOX", id))
	}
	_, err := s.db.Exec("UPDATE body_tombstones SET at=at-?", int64(BodyRetention.Seconds())+1)
	must(t, err)
	for _, q := range []string{"INSERT INTO body_tombstones SELECT 'gone',min(at) FROM body_tombstones", "INSERT INTO body_orphans SELECT 'gone too',min(at) FROM body_tombstones",
		"INSERT INTO body_orphans VALUES('just seen'," + s.epoch() + ")"} {
		_, err := s.db.Exec(q)
		must(t, err)
	}
	for _, want := range []struct{ deleted, objects, left int }{{3, 2, 0}, {2, 0, 0}, {0, 0, 2}} {
		left := 3
		if d, err := s.SweepBodies(ctx, &left); err != nil || d != want.deleted || len(f.keys(t, testOwner)) != want.objects || left != want.left {
			t.Fatalf("deleted %d, %d objects and %d of the limit left, want %+v (%v)", d, len(f.keys(t, testOwner)), left, want, err)
		}
	}
	var marks int
	must(t, s.db.QueryRow("SELECT (SELECT count(*) FROM body_tombstones)+(SELECT count(*) FROM body_orphans)").Scan(&marks))
	if marks != 1 {
		t.Fatalf("%d marks left, want the new one", marks)
	}
}

// After a restore every deleted or unnamed object starts its time again, whatever the marks in
// the backup say.
func TestRestoreStartsTheRetentionAgain(t *testing.T) {
	ctx := context.Background()
	f := objectBodiesForTest(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	if !s.postgres {
		t.Skip("a database restore is PostgreSQL's")
	}
	id, err := s.Import(ctx, testReceipt("one"), bytes.NewReader(largeRaw("deleted")))
	must(t, err)
	must(t, s.Delete(ctx, "INBOX", id))
	orphan, err := vol.NewObjectID()
	must(t, err)
	_, err = f.o.Write(ctx, s.bodyPrefix+orphan, []byte("never named"), 0)
	must(t, err)
	_, err = s.SweepBodies(ctx, new(1000)) // sees the orphan
	must(t, err)
	long := int64(2 * BodyRetention.Seconds())
	for _, q := range []string{"UPDATE body_tombstones SET at=at-?", "UPDATE body_orphans SET seen_at=seen_at-?"} {
		res, err := s.db.Exec(q, long)
		must(t, err)
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%s: %d rows", q, n)
		}
	}
	must(t, FenceRestored(ctx, s.db, ""))
	for _, back := range []int64{0, int64(BodyRetention.Seconds()) - 60} {
		_, err := s.db.Exec("UPDATE body_tombstones SET at=at-?", back)
		must(t, err)
		_, err = s.db.Exec("UPDATE body_orphans SET seen_at=seen_at-?", back)
		must(t, err)
		if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 0 || len(f.keys(t, testOwner)) != 2 {
			t.Fatalf("the sweep %d seconds after a restore deleted %d (%v)", back, d, err)
		}
	}
	for _, q := range []string{"UPDATE body_tombstones SET at=at-120", "UPDATE body_orphans SET seen_at=seen_at-120"} {
		_, err := s.db.Exec(q)
		must(t, err)
	}
	if d, err := s.SweepBodies(ctx, new(1000)); err != nil || d != 2 {
		t.Fatalf("the sweep past the retention deleted %d (%v)", d, err)
	}
}
