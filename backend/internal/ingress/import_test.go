package ingress

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

var mailboxLimits = mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 20}
var importRaw = []byte("From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: shared receipt\r\n\r\nraw body\x00\r\n")

func openMailbox(t *testing.T, root string, owner mailbox.Owner) *mailbox.Store {
	t.Helper()
	s, err := mailbox.Open(filepath.Join(root, owner.Mailbox), owner, mailboxLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func createImport(t *testing.T, s *Store, id string) {
	t.Helper()
	ctx := context.Background()
	for _, entry := range []struct{ address, owner string }{{"alice@example.test", "alice"}, {"alias@example.test", "alice"}, {"hidden@example.test", "bob"}} {
		if err := s.SetRoute(ctx, proofRoute(entry.address, entry.owner, 1)); err != nil {
			t.Fatal(err)
		}
		if err := s.Bind(ctx, "maddy", id, "sender@outside.test", entry.address); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Accept(ctx, "maddy", id, "sender@outside.test", bytes.NewReader(importRaw)); err != nil {
		t.Fatal(err)
	}
}
func TestMailboxImportPartialFailureAndReplay(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	createImport(t, s, "delivery")
	stores := map[string]*mailbox.Store{}
	resolve := func(owner mailbox.Owner) (*mailbox.Store, error) {
		if owner.Subject == "bob" {
			return nil, errors.New("mailbox unavailable")
		}
		store := openMailbox(t, root, owner)
		stores[owner.Subject] = store
		return store, nil
	}
	if err = s.Import(ctx, "maddy", "delivery", resolve); err == nil {
		t.Fatal("partial import acknowledged")
	}
	d, err := s.Get(ctx, "maddy", "delivery")
	if err != nil || d.State != "pending" || !bytes.Equal(d.Raw, importRaw) {
		t.Fatalf("holding lost after partial failure: %+v %v", d, err)
	}
	list, err := stores["alice"].List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("first mailbox not committed: %+v %v", list, err)
	}
	aliceID := list[0].ID
	// A user deletion between crash and retry must not recreate their message.
	if err = stores["alice"].Delete(ctx, "INBOX", aliceID); err != nil {
		t.Fatal(err)
	}
	for _, store := range stores {
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	// Model the lease deadline passing without sleeping five minutes.
	if _, err = s.db.Exec("UPDATE deliveries SET lease_until=0"); err != nil {
		t.Fatal(err)
	}
	resolve = func(owner mailbox.Owner) (*mailbox.Store, error) {
		store := openMailbox(t, root, owner)
		stores[owner.Subject] = store
		return store, nil
	}
	if err = s.Import(ctx, "maddy", "delivery", resolve); err != nil {
		t.Fatal(err)
	}
	d, err = s.Get(ctx, "maddy", "delivery")
	if err != nil || d.State != "archived" || len(d.Raw) != 0 {
		t.Fatalf("complete commit not acknowledged: %+v %v", d, err)
	}
	for owner, store := range stores {
		list, err = store.List(ctx, "INBOX", 0, 10)
		want := 1
		if owner == "alice" {
			want = 0
		}
		if err != nil || len(list) != want {
			t.Fatalf("owner %s duplicates/resurrection: %+v %v", owner, list, err)
		}
		if want == 1 {
			raw, err := store.Raw(ctx, "INBOX", list[0].ID)
			if err != nil || !bytes.Equal(raw, importRaw) {
				t.Fatal("recipient raw changed")
			}
		}
	}
}

func TestMailboxImporterRejectsWrongStoreAndReassignment(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	createImport(t, s, "wrong")
	wrong := openMailbox(t, root, mailbox.Owner{Issuer: "https://identity.example.test", Subject: "mallory", Mailbox: "mallory"})
	if err = s.Import(ctx, "maddy", "wrong", func(mailbox.Owner) (*mailbox.Store, error) { return wrong, nil }); !errors.Is(err, mailbox.ErrOwner) {
		t.Fatalf("wrong store: %v", err)
	}
	list, err := wrong.List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 0 {
		t.Fatal("wrong owner received mail")
	}
	createImport(t, s, "reassign")
	if err = s.SetRoute(ctx, proofRoute("alice@example.test", "mallory", 2)); err != nil {
		t.Fatal(err)
	}
	called := false
	if err = s.Import(ctx, "maddy", "reassign", func(mailbox.Owner) (*mailbox.Store, error) { called = true; return wrong, nil }); !errors.Is(err, ErrRoute) || called {
		t.Fatalf("reassigned owner resolved: %v %v", err, called)
	}
	d, err := s.Get(ctx, "maddy", "reassign")
	if err != nil || d.State != "quarantined" || !bytes.Equal(d.Raw, importRaw) {
		t.Fatal("reassignment lost holding bytes")
	}
}

func TestMailboxImporterCrashHelper(t *testing.T) {
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) != 3 {
		return
	}
	root, ready := args[1], args[2]
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Import(context.Background(), "maddy", "crash", func(owner mailbox.Owner) (*mailbox.Store, error) {
		if owner.Subject == "bob" {
			if err := os.WriteFile(ready, []byte("first committed"), 0o600); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Hour) // not select{}: with nothing left to run, Go ends that as a deadlock
		}
		return mailbox.Open(filepath.Join(root, owner.Mailbox), owner, mailboxLimits)
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestMailboxImporterSurvivesKilledWriter(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	createImport(t, s, "crash")
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(root, "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestMailboxImporterCrashHelper$", "--", root, ready)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	// The helper blocks forever once it has committed, so an exit before the
	// ready file is the only failure; a loaded runner just takes longer.
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	for {
		if _, err = os.Stat(ready); err == nil {
			break
		}
		select {
		case werr := <-exited:
			t.Fatalf("helper exited before it committed: %v: %s", werr, output.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-exited
	s, err = Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d, err := s.Get(ctx, "maddy", "crash")
	if err != nil || !bytes.Equal(d.Raw, importRaw) {
		t.Fatal("writer death lost accepted mail")
	}
	if _, err = s.db.Exec("UPDATE deliveries SET lease_until=0"); err != nil {
		t.Fatal(err)
	}
	stores := map[string]*mailbox.Store{}
	if err = s.Import(ctx, "maddy", "crash", func(owner mailbox.Owner) (*mailbox.Store, error) {
		store := openMailbox(t, root, owner)
		stores[owner.Subject] = store
		return store, nil
	}); err != nil {
		t.Fatal(err)
	}
	for owner, store := range stores {
		list, err := store.List(ctx, "INBOX", 0, 10)
		if err != nil || len(list) != 1 {
			t.Fatalf("crash recovery %s: %+v %v", owner, list, err)
		}
	}
	d, err = s.Get(ctx, "maddy", "crash")
	if err != nil || d.State != "archived" || len(d.Raw) != 0 {
		t.Fatal("all mailbox commits not acknowledged")
	}
}

func TestMailboxImporterRetainsBytesOnMidImportReassignment(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	createImport(t, s, "changing")
	stores := map[string]*mailbox.Store{}
	err = s.Import(ctx, "maddy", "changing", func(owner mailbox.Owner) (*mailbox.Store, error) {
		if owner.Subject == "bob" {
			if err := s.SetRoute(ctx, proofRoute("alice@example.test", "mallory", 2)); err != nil {
				return nil, err
			}
		}
		store := openMailbox(t, root, owner)
		stores[owner.Subject] = store
		return store, nil
	})
	if !errors.Is(err, ErrRoute) {
		t.Fatalf("reassignment acknowledged: %v", err)
	}
	d, err := s.Get(ctx, "maddy", "changing")
	if err != nil || d.State != "quarantined" || !bytes.Equal(d.Raw, importRaw) {
		t.Fatal("mid-import route change lost holding bytes")
	}
	// Committed copies remain with frozen owners; no address is resolved anew.
	for owner, store := range stores {
		if owner == "mallory" {
			t.Fatal("new owner received old mail")
		}
		list, err := store.List(ctx, "INBOX", 0, 10)
		if err != nil || len(list) != 1 {
			t.Fatalf("frozen copy lost for %s: %v", owner, err)
		}
	}
}

// More acknowledged imports than the record limit keep reception open, and
// every archived delivery still refuses re-delivery on exact replay.
func TestArchivedReceiptsFreeRecordLimitAndDedupe(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "alice", Mailbox: "alice"}
	box := openMailbox(t, root, owner)
	resolve := func(mailbox.Owner) (*mailbox.Store, error) { return box, nil }
	if err := s.SetRoute(ctx, proofRoute("alice@example.test", "alice", 1)); err != nil {
		t.Fatal(err)
	}
	ids := []string{"1", "2", "3", "4", "5"}
	for _, id := range ids {
		if err := s.Bind(ctx, "maddy", id, "sender@outside.test", "alice@example.test"); err != nil {
			t.Fatalf("reception stopped at %s: %v", id, err)
		}
		if err := s.Accept(ctx, "maddy", id, "sender@outside.test", bytes.NewReader(importRaw)); err != nil {
			t.Fatal(err)
		}
		if err := s.Import(ctx, "maddy", id, resolve); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range ids {
		if err := s.Bind(ctx, "maddy", id, "sender@outside.test", "alice@example.test"); err != nil {
			t.Fatalf("exact RCPT replay: %v", err)
		}
		if err := s.Accept(ctx, "maddy", id, "sender@outside.test", bytes.NewReader(importRaw)); err != nil {
			t.Fatalf("exact DATA replay: %v", err)
		}
		if err := s.Import(ctx, "maddy", id, resolve); !errors.Is(err, ErrLease) {
			t.Fatalf("archived delivery reclaimed: %v", err)
		}
		if err := s.Bind(ctx, "maddy", id, "sender@outside.test", "other@example.test"); !errors.Is(err, ErrConflict) {
			t.Fatalf("archived delivery gained a recipient: %v", err)
		}
		if err := s.Bind(ctx, "maddy", id, "forged@outside.test", "alice@example.test"); !errors.Is(err, ErrConflict) {
			t.Fatalf("archived delivery changed sender: %v", err)
		}
		if err := s.Accept(ctx, "maddy", id, "sender@outside.test", strings.NewReader("changed")); !errors.Is(err, ErrConflict) {
			t.Fatalf("archived delivery accepted other bytes: %v", err)
		}
	}
	list, err := box.List(ctx, "INBOX", 0, 100)
	if err != nil || len(list) != len(ids) {
		t.Fatalf("replay duplicated or lost mail: %d %v", len(list), err)
	}
	var stamped int
	now := time.Now().Unix()
	if err := s.db.QueryRow("SELECT COUNT(*) FROM archived WHERE archived_at BETWEEN ? AND ?", now-60, now+60).Scan(&stamped); err != nil || stamped != len(ids) {
		t.Fatalf("archived_at not UTC unix seconds: %d %v", stamped, err)
	}
	if rows, err := s.List(ctx, "maddy", 0, 100); err != nil || len(rows) != 0 {
		t.Fatalf("archived deliveries still listed: %+v %v", rows, err)
	}
	// The limit still bounds live obligations.
	for _, id := range []string{"live-1", "live-2"} {
		if err := s.Bind(ctx, "maddy", id, "", "alice@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Bind(ctx, "maddy", "live-3", "", "alice@example.test"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("live record limit: %v", err)
	}
}

// A writer that dies between the tombstone and the delete leaves the pending
// delivery intact; the retry imports once and archives.
func TestArchiveIsAtomicWithAcknowledgment(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "injects a failure with a SQLite trigger")
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	createImport(t, s, "torn")
	if _, err := s.db.Exec("CREATE TRIGGER crash BEFORE DELETE ON deliveries BEGIN SELECT RAISE(ABORT,'crash'); END"); err != nil {
		t.Fatal(err)
	}
	stores := map[mailbox.Owner]*mailbox.Store{}
	resolve := func(owner mailbox.Owner) (*mailbox.Store, error) {
		if stores[owner] == nil {
			stores[owner] = openMailbox(t, root, owner)
		}
		return stores[owner], nil
	}
	if err := s.Import(ctx, "maddy", "torn", resolve); err == nil {
		t.Fatal("torn archival acknowledged")
	}
	var tombstones int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM archived").Scan(&tombstones); err != nil || tombstones != 0 {
		t.Fatalf("tombstone survived a failed archival: %d %v", tombstones, err)
	}
	d, err := s.Get(ctx, "maddy", "torn")
	if err != nil || d.State != "pending" || !bytes.Equal(d.Raw, importRaw) || len(d.Bindings) != 3 {
		t.Fatalf("failed archival lost the obligation: %+v %v", d, err)
	}
	if _, err := s.db.Exec("DROP TRIGGER crash; UPDATE deliveries SET lease_until=0"); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(ctx, "maddy", "torn", resolve); err != nil {
		t.Fatal(err)
	}
	if d, err = s.Get(ctx, "maddy", "torn"); err != nil || d.State != "archived" {
		t.Fatalf("retry not archived: %+v %v", d, err)
	}
	for owner, store := range stores {
		if list, err := store.List(ctx, "INBOX", 0, 10); err != nil || len(list) != 1 {
			t.Fatalf("%s duplicated or lost: %d %v", owner.Subject, len(list), err)
		}
	}
}

// Receipts acknowledged before tombstones existed are archived on the next
// open; staged, pending and quarantined deliveries never are.
func TestArchiveMigratesOnlyImportedReceipts(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "builds a SQLite file from before tombstones")
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "holding")
	s, err := Open(dir, proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRoute(ctx, proofRoute("alice@example.test", "alice", 1)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"staged", "pending", "quarantined", "legacy", "downgraded"} {
		if err := s.Bind(ctx, "maddy", id, "sender@outside.test", "alice@example.test"); err != nil {
			t.Fatal(err)
		}
		if id != "staged" {
			if err := s.Accept(ctx, "maddy", id, "sender@outside.test", bytes.NewReader(importRaw)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.QuarantinePending(ctx, "maddy", "quarantined"); err != nil {
		t.Fatal(err)
	}
	// Model the pre-tombstone schema and its acknowledged receipt.
	if _, err := s.db.Exec("DROP TABLE archived; UPDATE deliveries SET state='imported',raw=NULL WHERE id='legacy'"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		s, err = OpenExisting(dir, proofLimits)
		if err != nil {
			t.Fatal(err)
		}
		downgraded := "pending"
		if round == 1 {
			downgraded = "archived"
		}
		for id, state := range map[string]string{"staged": "staged", "pending": "pending", "quarantined": "quarantined", "legacy": "archived", "downgraded": downgraded} {
			d, err := s.Get(ctx, "maddy", id)
			if err != nil || d.State != state || (state == "pending" || state == "quarantined") && !bytes.Equal(d.Raw, importRaw) || state != "archived" && len(d.Bindings) != 1 {
				t.Fatalf("%s after migration: %+v %v", id, d, err)
			}
		}
		if err := s.Bind(ctx, "maddy", "legacy", "sender@outside.test", "alice@example.test"); err != nil {
			t.Fatalf("migrated receipt replay: %v", err)
		}
		// An older binary run after the table exists still leaves 'imported'.
		if _, err := s.db.Exec("UPDATE deliveries SET state='imported',raw=NULL WHERE id='downgraded'"); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Every recipient of a multi-owner delivery replays after archival, and a lost
// ACK replay needs the archived digest.
func TestArchivedMultiRecipientReplay(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	createImport(t, s, "multi")
	claimed, err := s.Get(ctx, "maddy", "multi")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Import(ctx, "maddy", "multi", func(owner mailbox.Owner) (*mailbox.Store, error) { return openMailbox(t, root, owner), nil }); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"alice@example.test", "alias@example.test", "hidden@example.test"} {
		if err := s.Bind(ctx, "maddy", "multi", "sender@outside.test", address); err != nil {
			t.Fatalf("archived recipient %s replay: %v", address, err)
		}
	}
	if err := s.Acknowledge(ctx, "maddy", "multi", "lost", claimed.Digest); err != nil {
		t.Fatalf("lost ACK replay: %v", err)
	}
	if err := s.Acknowledge(ctx, "maddy", "multi", "lost", strings.Repeat("0", 64)); !errors.Is(err, ErrLease) {
		t.Fatalf("wrong-digest ACK replay: %v", err)
	}
}

// The tombstone of a delivery to an organisation's own domain knows its recipients again without
// naming them, whoever has those addresses now.
func TestArchivedOwnDomainRecipients(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const scope = ".aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	own, holder, other := "info@acme.example"+scope+".invalid", "alice@example.test"+scope+".holder.invalid", "else@acme.example"+scope+".invalid"
	bind := func(id, address string) error { return s.Bind(ctx, "maddy", id, "sender@outside.test", address) }
	for _, address := range []string{own, holder, other} {
		if err := s.SetRoute(ctx, proofRoute(address, "alice", 1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"mixed", "only"} {
		if err := errors.Join(bind(id, own), bind(id, holder)); err != nil {
			t.Fatal(err)
		}
	}
	createImport(t, s, "mixed")
	if err := s.Accept(ctx, "maddy", "only", "sender@outside.test", bytes.NewReader(importRaw)); err != nil {
		t.Fatal(err)
	}
	for id, plain := range map[string][]string{"mixed": {"alias@example.test", "alice@example.test", "hidden@example.test"}, "only": nil} {
		d, err := s.Claim(ctx, "maddy", id, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Acknowledge(ctx, "maddy", id, d.Lease, d.Digest); err != nil {
			t.Fatal(err)
		}
		if err := s.ScrubArchived(ctx, nil, func(a string) bool {
			if strings.HasSuffix(a, ".invalid") {
				t.Errorf("%s: the tombstone names %q", id, a)
			}
			return false
		}); err != nil {
			t.Fatal(err)
		}
		var recipients string
		if err := s.db.QueryRow("SELECT recipients FROM archived WHERE id=?", id).Scan(&recipients); err != nil {
			t.Fatal(err)
		}
		var named []string
		tokens := 0
		for r := range strings.SplitSeq(recipients, "\n") {
			if strings.Contains(r, "@") {
				named = append(named, r)
			} else {
				tokens++
			}
		}
		slices.Sort(named)
		if !slices.Equal(named, plain) || tokens != 2 {
			t.Errorf("%s: recipients %q", id, recipients)
		}
		if err := errors.Join(bind(id, own), bind(id, holder)); err != nil {
			t.Errorf("%s: its own recipients again: %v", id, err)
		}
		if err := bind(id, other); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: another recipient: %v", id, err)
		}
	}
	var left int
	if err := s.db.QueryRow("SELECT count(*) FROM mail_block_rcpts").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d tokens left, %v", left, err)
	}
}

// A small message with very many lines is parsed only with memory for it: without, it stays held
// and is imported by a later pass.
func TestImportOfManyLinesWaitsForMemory(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	raw := []byte("From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: lines\r\n\r\n" + strings.Repeat("a\n", 200_000))
	if err := s.SetRoute(ctx, proofRoute("alice@example.test", "alice", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind(ctx, "maddy", "d", "sender@outside.test", "alice@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, "maddy", "d", "sender@outside.test", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	d, err := s.Get(ctx, "maddy", "d")
	if err != nil {
		t.Fatal(err)
	}
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "alice", Mailbox: "alice"}
	store := openMailbox(t, root, owner)
	var held []func()
	for _, subject := range []string{"x", "y"} {
		_, done, err := mailbox.Importing(ctx, mailbox.Owner{Issuer: owner.Issuer, Subject: subject}, 25<<20)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, done)
	}
	err = s.ImportMailbox(ctx, d, "INBOX", store)
	for _, done := range held {
		done()
	}
	if !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("without memory: %v", err)
	}
	if err := s.ImportMailbox(ctx, d, "INBOX", store); err != nil {
		t.Fatal(err)
	}
	if list, err := store.List(ctx, "INBOX", 0, 10); err != nil || len(list) != 1 || list[0].Subject != "lines" {
		t.Fatalf("with memory: %+v, %v", list, err)
	}
}
