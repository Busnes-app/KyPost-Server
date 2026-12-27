package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

// CheckObjectsOutsideTransactions runs everything that replaces or checks a stored body, on
// any layout, and fails when object storage is asked while a transaction is open.
// open says how many transactions are open.
func CheckObjectsOutsideTransactions(t *testing.T, setup func() (s *Store, open func() int, grant func(id int64))) {
	t.Helper()
	b := watchedBodies(t)
	b.watchFree()
	t.Cleanup(InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	s, open, grant := setup()
	ctx := context.Background()
	c, err := NewClient(s, "one@example.test")
	must(t, err)
	doing, asked := "", map[string]int{}
	watch := func(what string) func() {
		return func() { // reads one at a time here
			asked[doing+" "+what]++
			if n := open(); n > 0 {
				t.Errorf("%s: %d transactions open during a %s", doing, n, what)
			}
		}
	}
	b.mu.Lock()
	b.onPut, b.onGet = watch("write"), watch("read")
	b.mu.Unlock()
	step := func(name string, reads, writes int, fn func() error) {
		t.Helper()
		doing = name
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r, w := asked[name+" read"], asked[name+" write"]; r != reads || w != writes {
			t.Errorf("%s: %d reads and %d writes of objects, want %d and %d", name, r, w, reads, writes)
		}
	}
	hash := func(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
	text := func(name string) []byte {
		return []byte("From: a@example.test\r\nTo: one@example.test\r\nSubject: " + name + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + strings.Repeat(name+"\r\n", 2000))
	}
	marker := strings.Repeat("ab", 32)
	encrypted := []byte("X-KyPost-Incoming: " + marker + "\r\nFrom: a@example.test\r\nTo: one@example.test\r\nSubject: ...\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n" +
		"--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n" + strings.Repeat(strings.Repeat("hQEM", 16)+"\r\n", 200) + "-----END PGP MESSAGE-----\r\n--b--\r\n")

	var id, inRow int64
	step("arrive", 0, 1, func() (err error) {
		id, err = s.Import(ctx, testReceipt("d1"), bytes.NewReader(text("arrived")))
		return
	})
	source, err := c.PrepareIncoming(ctx, int(id), false)
	must(t, err)
	doing = "prepare"
	replacement := 0
	step("prepare again", 1, 0, func() error { _, err := c.PrepareIncoming(ctx, int(id), false); return err })
	step("encrypt", 1, 1, func() (err error) { replacement, err = c.ReplaceIncoming(ctx, source, marker, encrypted); return })
	step("encrypt again", 1, 1, func() error {
		again, err := c.ReplaceIncoming(ctx, source, marker, encrypted)
		if again != replacement {
			t.Errorf("a repeat filed %d, not %d", again, replacement)
		}
		return err
	})
	step("move", 1, 0, func() error {
		return c.ApplyIncomingAction(ctx, source, replacement, marker, encrypted, "move", "Archive")
	})
	grant(int64(replacement))
	step("member", 1, 0, func() error {
		raw, err := s.RawShared(ctx, "m1", "Archive", int64(replacement))
		if !bytes.Equal(raw, encrypted) {
			t.Error("the member read other bytes")
		}
		return err
	})
	step("replace", 1, 1, func() error {
		_, err := c.ReplaceRawMessageCAS(ctx, "Archive", replacement, hash(encrypted), text("again"))
		return err
	})
	if _, err := c.ReplaceRawMessageCAS(ctx, "Archive", replacement, hash(encrypted), text("late")); err == nil {
		t.Error("replaced other bytes than the caller read")
	}
	SetObjectThreshold(0)
	step("append", 0, 0, func() (err error) { inRow, err = s.Append(ctx, "Sent", bytes.NewReader(text("own")), false); return })
	SetObjectThreshold(8 << 10)
	step("seal a copy", 0, 2, func() error { return c.ReplaceStoredCopy(ctx, "Sent", inRow, hash(text("own")), text("sealed")) })
	if raw, err := s.DeletedOriginal(ctx, inRow); err != nil || !bytes.Equal(raw, text("own")) {
		t.Errorf("the original was not kept: %v", err)
	}
	for _, m := range []struct {
		folder string
		id     int64
		want   []byte
	}{{"Archive", int64(replacement), text("again")}, {"Sent", inRow, text("sealed")}} {
		if raw, err := s.Raw(ctx, m.folder, m.id); err != nil || !bytes.Equal(raw, m.want) {
			t.Errorf("%s holds other bytes: %v", m.folder, err)
		}
	}
}

func TestObjectsOutsideTransactions(t *testing.T) {
	CheckObjectsOutsideTransactions(t, func() (*Store, func() int, func(int64)) {
		s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
		return s, func() int { return s.db.Stats().InUse }, func(id int64) {
			_, err := s.db.Exec("INSERT INTO shared_reads(member,message_id) VALUES('m1',?)", id)
			must(t, err)
		}
	})
}

// A message replaced between the read and the transaction is refused, not judged by the bytes
// read before.
func TestReplacedAfterItsObjectWasRead(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	b.watchFree()
	installTestSeal(t)
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	c, err := NewClient(s, "one@example.test")
	must(t, err)
	first, second := sealTestRaw(400), sealTestRaw(500)
	id, err := s.Append(ctx, "Archive", bytes.NewReader(first), false)
	must(t, err)
	hash := func(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
	once := false
	b.set(false, func() { // while the new body is written, somebody else replaces the message
		if once {
			return
		}
		once = true
		if _, err := c.ReplaceRawMessageCAS(ctx, "Archive", int(id), hash(first), second); err != nil {
			t.Error(err)
		}
	})
	if _, err := c.ReplaceRawMessageCAS(ctx, "Archive", int(id), hash(first), sealTestRaw(600)); err == nil {
		t.Fatal("two replacements of the same bytes")
	}
	if raw, err := s.Raw(ctx, "Archive", id); err != nil || !bytes.Equal(raw, second) {
		t.Fatalf("the first replacement is gone: %v", err)
	}
}
