package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CheckStoredCopies runs an own copy's replacement on any layout: listing, grants, the kept
// original, its place in no count or export, its end after BodyRetention and at an erasure. objects
// lists the mailbox's stored objects, age moves every deleted body back, used is what the mailbox counts.
func CheckStoredCopies(t *testing.T, s *Store, objects func() int, age func(days int), grant func(id int64), used func() int64) {
	t.Helper()
	ctx := context.Background()
	c, err := NewClient(s, "one@example.test")
	must(t, err)
	raw := func(name string) []byte {
		return fmt.Appendf(nil, "From: one@example.test\r\nTo: b@example.test\r\nSubject: %s\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n%s\r\n", name, name)
	}
	sealed := []byte("From: one@example.test\r\nTo: b@example.test\r\nSubject: ...\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nsealed and a little longer\r\n")
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	add := func(folder, name string) int64 {
		t.Helper()
		id, err := s.Append(ctx, folder, bytes.NewReader(raw(name)), false)
		must(t, err)
		return id
	}
	sent, twin, notice := add("Sent", "sent"), add("Drafts", "sent"), add("INBOX", "notice")
	must(t, s.Move(ctx, "Drafts", twin, "Archive"))
	must(t, c.ImportMessage(ctx, "Sent", raw("imported"), ImportMeta{}))
	must(t, c.ImportMessage(ctx, "Archive", raw("elsewhere"), ImportMeta{}))
	received, err := s.Import(ctx, Receipt{Gateway: "maddy", Delivery: "d1", Sender: "b@example.test", Recipients: []Recipient{{Address: "one@example.test", Generation: 1}}}, bytes.NewReader(raw("received")))
	must(t, err)
	must(t, s.Move(ctx, "INBOX", received, "Sent"))
	list, err := c.StoredCopiesAfter(ctx, 0, 50)
	must(t, err)
	got := ""
	for _, r := range list {
		got += fmt.Sprintf("%s from %s own=%v imported=%v; ", r.Folder, r.Origin, r.Own(), r.Imported)
	}
	if want := "Sent from Sent own=true imported=false; Archive from Drafts own=true imported=false; INBOX from INBOX own=false imported=false; Sent from Sent own=true imported=true; Archive from Archive own=false imported=true; "; got != want {
		t.Fatalf("listed %q\nwant %q", got, want)
	}
	if list[2].ID != notice {
		t.Fatal("not in ID order")
	}
	imported := list[3].ID
	if ok, err := c.CopyGranted(ctx, imported); err != nil || ok {
		t.Fatalf("granted before anybody was: %v %v", ok, err)
	}
	grant(imported)
	if ok, err := c.CopyGranted(ctx, imported); err != nil || !ok {
		t.Fatalf("grant not seen: %v %v", ok, err)
	}

	before := objects()
	usedBefore := used()
	if err := c.ReplaceStoredCopy(ctx, "Sent", sent, sum([]byte("other")), sealed); err == nil {
		t.Fatal("replaced other bytes than the pass read")
	}
	if objects() != before {
		t.Fatal("an original was written for a refused replacement")
	}
	must(t, c.ReplaceStoredCopy(ctx, "Sent", sent, sum(raw("sent")), sealed))
	must(t, c.ReplaceStoredCopy(ctx, "Archive", twin, sum(raw("sent")), sealed)) // the same bytes, its own original
	if n := objects() - before; n != 2 {
		t.Fatalf("%d originals, want 2", n)
	}
	if grown := used() - usedBefore; grown != int64(2*(len(sealed)-len(raw("sent")))) {
		t.Fatalf("the mailbox grew by %d bytes: the originals count", grown)
	}
	for _, id := range []int64{sent, twin} {
		if b, err := s.DeletedOriginal(ctx, id); err != nil || !bytes.Equal(b, raw("sent")) {
			t.Fatalf("original of %d: %q %v", id, b, err)
		}
	}
	if b, err := s.Raw(ctx, "Sent", sent); err != nil || !bytes.Equal(b, sealed) {
		t.Fatalf("stored %q %v", b, err)
	}
	exported := 0
	folders, err := c.ExportFolders(ctx, "")
	must(t, err)
	must(t, c.Export(ctx, folders, func(m ExportMessage) error {
		exported++
		if bytes.Equal(m.Raw, raw("sent")) {
			t.Errorf("message %d: the export holds the kept original", m.ID)
		}
		return nil
	}))
	if exported != 6 {
		t.Errorf("exported %d messages, want 6", exported)
	}
	if _, err := s.SweepBodies(ctx, new(1000)); err != nil || objects()-before != 2 {
		t.Fatalf("swept early: %d left (%v)", objects()-before, err)
	}
	age(int(BodyRetention/(24*time.Hour)) - 1)
	if _, err := s.SweepBodies(ctx, new(1000)); err != nil || objects()-before != 2 {
		t.Fatalf("gone within BodyRetention: %d left (%v)", objects()-before, err)
	}
	age(2)
	if _, err := s.SweepBodies(ctx, new(1000)); err != nil || objects() != before {
		t.Fatalf("after BodyRetention: %d left (%v)", objects()-before, err)
	}
	if _, err := s.DeletedOriginal(ctx, sent); !errors.Is(err, ErrNotFound) {
		t.Fatalf("original after BodyRetention: %v", err)
	}
}

func TestStoredCopyLayouts(t *testing.T) {
	f := objectBodiesOnHetzner(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	CheckStoredCopies(t, s, func() int { return len(f.keys(t, testOwner)) }, func(days int) {
		_, err := s.db.Exec("UPDATE body_tombstones SET at=at-?", days*86400)
		must(t, err)
	}, func(id int64) {
		_, err := s.db.Exec("INSERT INTO shared_reads(member,message_id) VALUES('m1',?)", id)
		must(t, err)
	}, func() int64 { _, n := usage(t, s); return n })
}

// A crash between writing the original and the commit leaves the readable row and an orphan.
// Much later the sweep decides to delete that orphan, and just then the pass tries again: the
// original it keeps is another object, so the deletion can't take it.
func TestStoredCopyRetryOutlivesTheOrphanSweep(t *testing.T) {
	f := objectBodiesOnHetzner(t)
	SetObjectThreshold(1 << 20)
	t.Cleanup(func() { SetObjectThreshold(0) })
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	c, err := NewClient(s, "one@example.test")
	must(t, err)
	ctx, raw := context.Background(), []byte("From: one@example.test\r\nSubject: s\r\n\r\nreadable\r\n")
	id, err := s.Append(ctx, "Sent", bytes.NewReader(raw), false)
	must(t, err)
	SetObjectThreshold(1) // the sealed copy is an object too, so its commit has a hook
	h := sha256.Sum256(raw)
	sum, sealed := hex.EncodeToString(h[:]), []byte("From: one@example.test\r\nSubject: ...\r\n\r\nsealed\r\n")
	originals := func() (out []string) {
		for _, key := range f.keys(t, testOwner) {
			if b, _, err := f.o.Read(ctx, key); err == nil && bytes.Equal(b, raw) {
				out = append(out, strings.TrimPrefix(key, s.bodyPrefix))
			}
		}
		return out
	}
	bodyCommitHook = func() error { return errors.New("crashed") }
	t.Cleanup(func() { bodyCommitHook = nil })
	if err := c.ReplaceStoredCopy(ctx, "Sent", id, sum, sealed); err == nil {
		t.Fatal("the crash went unnoticed")
	}
	bodyCommitHook = nil
	if b, err := s.Raw(ctx, "Sent", id); err != nil || !bytes.Equal(b, raw) {
		t.Fatalf("after the crash: %q %v", b, err)
	}
	orphan := originals()
	if len(orphan) != 1 {
		t.Fatalf("orphans %v, want the first attempt's", orphan)
	}
	if _, err := s.SweepBodies(ctx, new(1000)); err != nil || len(originals()) != 1 {
		t.Fatalf("first sweep: %v (%v)", originals(), err)
	}
	_, err = s.db.Exec("UPDATE body_orphans SET seen_at=seen_at-?", 31*86400)
	must(t, err)

	now := time.Now().Unix()
	if drop, err := s.judge(ctx, orphan[0], now, now-int64(BodyRetention/time.Second)); err != nil || !drop {
		t.Fatalf("the sweep keeps an old orphan: %v %v", drop, err)
	}
	must(t, c.ReplaceStoredCopy(ctx, "Sent", id, sum, sealed)) // between the decision and the deletion
	must(t, f.o.Remove(ctx, s.bodyPrefix+orphan[0], 1))
	if _, err := s.SweepBodies(ctx, new(1000)); err != nil {
		t.Fatal(err)
	}
	if b, err := s.DeletedOriginal(ctx, id); err != nil || !bytes.Equal(b, raw) || len(originals()) != 1 {
		t.Fatalf("original %q (%v), objects %v", b, err, originals())
	}
}
