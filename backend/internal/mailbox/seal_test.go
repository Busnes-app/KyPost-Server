package mailbox

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

const sealMarker = "merger-terms-91c4"

func sealTestRaw(n int) []byte {
	return []byte("From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: " + sealMarker + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + strings.Repeat(sealMarker+" body line\r\n", n))
}

func installTestSeal(t *testing.T) {
	t.Helper()
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	must(t, err)
	removeSeal := InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		sealed, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
		return sealed, nil, func() {}, err
	})
	t.Cleanup(removeSeal)
}

// assertSealed checks the DB rows (listed subject, stored bytes, read through any object
// body) and, on SQLite, every file under dir for the marker.
func assertSealed(t *testing.T, s *Store, dir, folder string, id int64) {
	t.Helper()
	ctx := context.Background()
	raw, err := s.Raw(ctx, folder, id)
	must(t, err)
	parsed, err := imapadapter.ParseRawContent(raw)
	if err != nil || !parsed.Content.PGPEncrypted || bytes.Contains(raw, []byte(sealMarker)) {
		t.Fatalf("message %d is not sealed: %v", id, err)
	}
	var subject string
	var inRow []byte
	must(t, s.db.QueryRow("SELECT subject,raw FROM messages WHERE id=?", id).Scan(&subject, &inRow))
	if strings.Contains(subject, sealMarker) || bytes.Contains(inRow, []byte(sealMarker)) {
		t.Fatal("plaintext in the messages row")
	}
	must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil && bytes.Contains(b, []byte(sealMarker)) {
			t.Errorf("plaintext in %s", path)
		}
		return err
	}))
}

// File imports (mbox, EML, IMAP) are sealed like delivered mail; re-importing the same
// message is still a duplicate; a draft is the user's own copy and is sealed too
// (owncopy.go).
func TestSealImportedMail(t *testing.T) {
	installTestSeal(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	s := openTest(t, dir, testOwner, testLimits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	raw := sealTestRaw(100)
	must(t, c.ImportMessage(ctx, "Archive", raw, ImportMeta{}))
	if err := c.ImportMessage(ctx, "Archive", raw, ImportMeta{}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("re-import of a sealed message: %v", err)
	}
	list, err := s.List(ctx, "Archive", 0, 10)
	must(t, err)
	if len(list) != 1 {
		t.Fatalf("one imported message expected: %+v", list)
	}
	assertSealed(t, s, dir, "Archive", list[0].ID)
	draft, err := s.Append(ctx, "Drafts", bytes.NewReader(testRaw), true)
	must(t, err)
	if got, err := s.Raw(ctx, "Drafts", draft); err != nil || bytes.Equal(got, testRaw) {
		t.Fatal("a draft, the account's own copy, was stored readable")
	}
}

// Mail whose sealed form exceeds the message limit is refused, never stored in plaintext.
func TestSealTooLargeRefuses(t *testing.T) {
	installTestSeal(t)
	ctx := context.Background()
	limits := Limits{MessageBytes: 64 << 10, PayloadBytes: 4 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	raw := sealTestRaw(2000) // ~58 KiB of plaintext: fits, sealed (armor) does not
	if int64(len(raw)) > limits.MessageBytes {
		t.Fatal("fixture too large")
	}
	if _, err := s.Import(ctx, testReceipt("big"), bytes.NewReader(raw)); !errors.Is(err, ErrSealTooLarge) || !errors.Is(err, ErrUnimportable) {
		t.Fatalf("oversized sealed mail: %v", err)
	}
	if list, err := s.List(ctx, "INBOX", 0, 10); err != nil || len(list) != 0 {
		t.Fatalf("stored anyway: %+v %v", list, err)
	}
}

// An owner without a usable key gets the mail as received (the seal returns it), and
// the backlog sweep's CAS replacement later seals it in place, subject column included.
func TestSealKeylessThenBacklog(t *testing.T) {
	removeSeal := InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	})
	t.Cleanup(removeSeal)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	s := openTest(t, dir, testOwner, testLimits)
	raw := sealTestRaw(100)
	msg, err := s.Import(ctx, testReceipt("keyless"), bytes.NewReader(raw))
	must(t, err)
	if got, err := s.Raw(ctx, "INBOX", msg); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("keyless mail not kept as received")
	}
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	refs, err := c.MessagesAfter(ctx, 0, 10)
	must(t, err)
	if len(refs) != 1 || refs[0] != (Ref{Folder: "INBOX", ID: msg}) {
		t.Fatalf("backlog listing: %+v", refs)
	}
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	must(t, err)
	sealed, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
	must(t, err)
	_, err = c.ReplaceRawMessageCAS(ctx, "INBOX", int(msg), hashIncoming(raw), sealed)
	must(t, err)
	c.Scrub(ctx)
	assertSealed(t, s, dir, "INBOX", msg)
}

// Large bodies go to object storage already sealed: the object read back is PGP/MIME.
func TestSealObjectBodies(t *testing.T) {
	f := objectBodiesForTest(t)
	installTestSeal(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	s := openTest(t, dir, testOwner, testLimits)
	msg, err := s.Import(ctx, testReceipt("big"), bytes.NewReader(sealTestRaw(ObjectThreshold/len(sealMarker))))
	must(t, err)
	keys := f.keys(t, testOwner)
	if len(keys) != 1 {
		t.Fatalf("one object expected: %v", keys)
	}
	if bytes.Contains(f.raw(t, keys[0]), []byte(sealMarker)) {
		t.Fatal("plaintext in the object")
	}
	assertSealed(t, s, dir, "INBOX", msg)
}

// A missing seal fails closed in multi-tenant mode: received mail is refused, never
// stored as received. Single mode (only tests run without a seal) still stores it.
func TestNoSealRefusesInMultiMode(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	if _, err := s.Import(ctx, testReceipt("single"), bytes.NewReader(sealTestRaw(1))); err != nil {
		t.Fatalf("single mode: %v", err)
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "00000000-0000-4000-8000-000000000001")
	t.Setenv("KY_CELLS", "test-1")
	if _, err := s.Import(ctx, testReceipt("multi"), bytes.NewReader(sealTestRaw(1))); !errors.Is(err, ErrNoSeal) {
		t.Fatalf("multi mode stored mail without a seal: %v", err)
	}
	if has, err := s.HasReceipt(ctx, "maddy", "multi"); err != nil || has {
		t.Fatalf("refused mail left a receipt: %v %v", has, err)
	}
}

// A keyless owner's mail in multi mode (object storage on) keeps no plaintext in any row:
// the body goes to the bucket whatever its size, the subject column is sealed under the org
// data key, and on PostgreSQL no WAL segment holds the marker. The client still reads both.
func TestSealKeylessMultiKeepsRowsCiphertext(t *testing.T) {
	f := objectBodiesForTest(t)
	removeSeal := InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	})
	t.Cleanup(removeSeal)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "mailbox")
	s := openTest(t, dir, testOwner, testLimits)
	var startWAL string
	if s.postgres {
		_ = s.db.QueryRow("SELECT pg_walfile_name(pg_current_wal_lsn())").Scan(&startWAL)
	}
	marker := "keyless-" + f.cell // unique per run: the WAL is the whole cluster's
	raw := []byte("From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: " + marker + "\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\n" + marker + " body\r\n")
	msg, err := s.Import(ctx, testReceipt("keyless"), bytes.NewReader(raw))
	must(t, err)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	must(t, c.ImportMessage(ctx, "Archive", []byte(strings.Replace(string(raw), "body", "imported", 1)), ImportMeta{}))
	if got, err := s.Raw(ctx, "INBOX", msg); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("keyless mail does not read back as received: %v", err)
	}
	for _, folder := range []string{"INBOX", "Archive"} {
		list, err := s.List(ctx, folder, 0, 10)
		if err != nil || len(list) != 1 || list[0].Subject != marker {
			t.Fatalf("%s lists %+v %v", folder, list, err)
		}
	}
	if keys := f.keys(t, testOwner); len(keys) != 2 {
		t.Fatalf("both messages belong in object storage: %v", keys)
	}
	rows, err := s.db.Query("SELECT subject,raw FROM messages")
	must(t, err)
	for rows.Next() {
		var subject string
		var inRow []byte
		must(t, rows.Scan(&subject, &inRow))
		if strings.Contains(subject, marker) || bytes.Contains(inRow, []byte(marker)) {
			t.Fatal("plaintext in a messages row")
		}
	}
	must(t, rows.Close())
	for _, key := range f.keys(t, testOwner) {
		if bytes.Contains(f.raw(t, key), []byte(marker)) {
			t.Fatal("plaintext in the object")
		}
	}
	if !s.postgres {
		must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err == nil && bytes.Contains(b, []byte(marker)) {
				t.Errorf("plaintext in %s", path)
			}
			return err
		}))
		return
	}
	walHasNo(t, s, startWAL, marker)
}

// walHasNo fails when any WAL segment written since startWAL holds marker
// (needs the throwaway test superuser). Filtering to segments >= startWAL
// avoids reading older segments from parallel packages that PostgreSQL
// checkpoints may recycle mid-scan.
func walHasNo(t *testing.T, s *Store, startWAL, marker string) {
	t.Helper()
	if _, err := s.db.Exec("SELECT pg_switch_wal()"); err != nil {
		t.Skipf("WAL not readable by the test role: %v", err)
	}
	rows, err := s.db.Query("SELECT name FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$' ORDER BY name")
	must(t, err)
	var names []string
	for rows.Next() {
		var name string
		must(t, rows.Scan(&name))
		if startWAL == "" || name >= startWAL {
			names = append(names, name)
		}
	}
	if err := rows.Close(); err != nil || len(names) == 0 {
		t.Fatalf("no WAL segments since %q: %v", startWAL, err)
	}
	for _, name := range names {
		var found bool
		must(t, s.db.QueryRow("SELECT position(convert_to(?, 'UTF8') in pg_read_binary_file('pg_wal/' || ?)) > 0", marker, name).Scan(&found))
		if found {
			t.Fatalf("plaintext in WAL segment %s", name)
		}
	}
}
