package ingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

// reverse is the test's CopyOrg "cipher": anything but the received bytes, and reversible.
func reverse(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return append([]byte("org:"), out...)
}

// An edge-sealed delivery writes sealed copies only: alice's to her key, bob's (keyless)
// under the org key. The received bytes reach neither table nor, on PostgreSQL, the WAL.
// alice's mailbox stores her copy byte for byte; bob's is opened at import.
func TestEdgeSealStoresOnlyCopies(t *testing.T) {
	ctx := context.Background()
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	marker := "edge-seal-" + hex.EncodeToString(nonce)
	// The marker once, then noise: a repeated marker would be compressed away in TOAST and
	// the WAL, and the scan below could no longer see it.
	noise := make([]byte, 6000)
	_, _ = rand.Read(noise)
	raw := []byte("From: sender@outside.test\r\nTo: alice@example.test\r\nSubject: " + marker + "\r\n\r\n" + marker + "\r\n" + hex.EncodeToString(noise) + "\r\n")
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(InstallOrgOpener(func(_ context.Context, owner mailbox.Owner, aad, c []byte) ([]byte, error) {
		if owner.Mailbox != "bob" || !bytes.Equal(aad, CopyAAD("maddy", "d", "bob")) {
			return nil, errors.New("wrong binding")
		}
		out := slices.Clone(c[len("org:"):])
		slices.Reverse(out)
		return out, nil
	}))
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "holding"), proofLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, owner := range []string{"alice", "bob"} {
		if err := s.SetRoute(ctx, proofRoute(owner+"@example.test", owner, 1)); err != nil {
			t.Fatal(err)
		}
		if err := s.Bind(ctx, "maddy", "d", "sender@outside.test", owner+"@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	member, err := pgpmailtest.GenerateIdentity("Member", "member@example.test")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey, member.ArmoredPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed := map[string]Copy{"alice": {Raw: alice, Kind: CopyOwner, Members: []string{"member-a"}}, "bob": {Raw: reverse(raw), Kind: CopyOrg}}
	// The received bytes as a copy, a missing copy or a foreign mailbox's: refused, and
	// nothing is written.
	for _, bad := range []map[string]Copy{
		{"alice": sealed["alice"], "bob": {Raw: raw, Kind: CopyOrg}},
		{"alice": sealed["alice"], "bob": {Raw: reverse(raw), Kind: CopyOrg, Members: []string{"member-a"}}},
		{"alice": sealed["alice"]},
		{"alice": sealed["alice"], "carol": sealed["bob"]},
	} {
		if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", raw, bad); !errors.Is(err, ErrConflict) {
			t.Fatalf("bad copies accepted: %v", err)
		}
	}
	if d, err := s.Get(ctx, "maddy", "d"); err != nil || d.State != "staged" || d.Copies != nil {
		t.Fatalf("refused accept wrote: %+v %v", d.State, err)
	}
	if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", raw, sealed); err != nil {
		t.Fatal(err)
	}
	// Exact replay: nothing written again. Other bytes: a conflict.
	if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", raw, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", append(raw, 'x'), nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed bytes replayed: %v", err)
	}
	d, err := s.Get(ctx, "maddy", "d")
	if err != nil || d.State != "pending" || d.Raw != nil || len(d.Copies) != 2 || !bytes.Equal(d.Copies["alice"].Raw, alice) {
		t.Fatalf("delivery %+v %v", d.State, err)
	}
	if held, err := s.HeldBytes(ctx, "alice"); err != nil || held != int64(len(alice)) {
		t.Fatalf("held %d %v", held, err)
	}
	if held, err := s.HeldBytesByMailbox(ctx); err != nil || held["bob"] != int64(len(sealed["bob"].Raw)) {
		t.Fatalf("held by mailbox %v %v", held, err)
	}
	noMarker(t, s, root, marker)

	stores := map[string]*mailbox.Store{}
	done := map[string]Done{}
	for _, m := range []string{"alice", "bob"} {
		stores[m] = openMailbox(t, root, mailbox.Owner{Issuer: "https://identity.example.test", Subject: m, Mailbox: m})
		if err := s.ImportMailbox(ctx, d, "INBOX", stores[m]); err != nil {
			t.Fatal(err)
		}
		done[m] = Imported
	}
	list, err := stores["alice"].List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("alice %v %v", list, err)
	}
	if got, err := stores["alice"].Raw(ctx, "INBOX", list[0].ID); err != nil || !bytes.Equal(got, alice) {
		t.Fatalf("alice's copy was not stored byte for byte: %v", err)
	}
	if got, err := stores["alice"].RawShared(ctx, "member-a", "INBOX", list[0].ID); err != nil || !bytes.Equal(got, alice) {
		t.Fatalf("member's grant did not survive edge spool and mailbox import: %v", err)
	}
	// Bob is keyless and no seal is installed: his copy opened to the received bytes.
	if list, err = stores["bob"].List(ctx, "INBOX", 0, 10); err != nil || len(list) != 1 || list[0].Subject != marker {
		t.Fatalf("bob %+v %v", list, err)
	}
	if _, err := s.Complete(ctx, "maddy", "d", done); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sealed").Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d copies outlived the delivery: %v", left, err)
	}
}

// noMarker fails when marker is in the buffer: SQLite files, or on PostgreSQL every
// kypost_ingress row and every WAL segment.
func noMarker(t *testing.T, s *Store, root, marker string) {
	t.Helper()
	if !s.postgres {
		dirHasNo(t, root, marker)
		return
	}
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM deliveries WHERE raw IS NOT NULL").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d deliveries hold bytes: %v", n, err)
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sealed WHERE position(convert_to(?, 'UTF8') in raw) > 0", marker).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d copies hold the plaintext: %v", n, err)
	}
	// The WAL is the whole cluster's; reading it needs the throwaway test superuser.
	db := s.db
	if _, err := db.Exec("SELECT pg_switch_wal()"); err != nil {
		t.Skipf("WAL not readable by the test role: %v", err)
	}
	rows, err := db.Query("SELECT name FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$'")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Close(); err != nil || len(names) == 0 {
		t.Fatalf("no WAL segments: %v", err)
	}
	for _, name := range names {
		var found bool
		if err := db.QueryRow("SELECT position(convert_to(?, 'UTF8') in pg_read_binary_file('pg_wal/' || ?)) > 0", marker, name).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if found {
			t.Fatalf("plaintext in WAL segment %s", name)
		}
	}
}
