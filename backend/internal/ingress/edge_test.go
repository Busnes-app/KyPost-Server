package ingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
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
	var walStart string
	if s.postgres {
		// Other test packages share this cluster and can force WAL recycling with DROP DATABASE.
		walConn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = walConn.Close() })
		slot := "edge_seal_" + hex.EncodeToString(nonce)
		if err := walConn.QueryRowContext(ctx, "SELECT lsn::text FROM pg_create_physical_replication_slot(?, true, true)", slot).Scan(&walStart); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := walConn.ExecContext(ctx, "SELECT pg_drop_replication_slot(?)", slot); err != nil {
				t.Errorf("drop WAL retention slot: %v", err)
			}
		})
	}
	// Copies in a file count and are stored as those in memory are.
	file, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	spilled := func(c Copy) Copy {
		if err := c.Spill(file); err != nil || c.Raw != nil {
			t.Fatalf("spilled: %d bytes left in memory, %v", len(c.Raw), err)
		}
		return c
	}
	full, err := os.Open(file.Name()) // takes no writes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = full.Close() })
	if c := sealed["alice"]; c.Spill(full) == nil || !bytes.Equal(c.Raw, alice) || c.length() != int64(len(alice)) {
		t.Fatal("a copy the file has no room for lost its bytes")
	}
	// The received bytes as a copy, a missing copy or a foreign mailbox's: refused, and
	// nothing is written.
	for _, bad := range []map[string]Copy{
		{"alice": sealed["alice"], "bob": {Raw: raw, Kind: CopyOrg}},
		{"alice": sealed["alice"], "bob": spilled(Copy{Raw: raw, Kind: CopyOrg})},
		{"alice": sealed["alice"], "bob": spilled(Copy{Kind: CopyOrg})},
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
	large := spilled(Copy{Raw: make([]byte, 2*proofLimits.MessageBytes+1), Kind: CopyOrg})
	if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", raw, map[string]Copy{"alice": sealed["alice"], "bob": large}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("a copy over the limit: %v", err)
	}
	inFile := map[string]Copy{"alice": spilled(sealed["alice"]), "bob": spilled(sealed["bob"])}
	if err := s.AcceptSealed(ctx, "maddy", "d", "sender@outside.test", raw, inFile); err != nil {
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
	if err != nil || d.State != "pending" || d.Raw != nil || len(d.Copies) != 2 || !bytes.Equal(d.Copies["alice"].Raw, alice) || !bytes.Equal(d.Copies["bob"].Raw, sealed["bob"].Raw) {
		t.Fatalf("delivery %+v %v", d.State, err)
	}
	if held, err := s.HeldBytes(ctx, "alice"); err != nil || held != int64(len(alice)) {
		t.Fatalf("held %d %v", held, err)
	}
	if held, err := s.HeldBytesByMailbox(ctx); err != nil || held["bob"] != int64(len(sealed["bob"].Raw)) {
		t.Fatalf("held by mailbox %v %v", held, err)
	}
	noMarker(t, s, root, marker, walStart)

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

// noMarker checks the SQLite files or the PostgreSQL spool tables and retained WAL.
func noMarker(t *testing.T, s *Store, root, marker, walStart string) {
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
	var walEnd string
	if err := s.db.QueryRow("SELECT pg_switch_wal()::text").Scan(&walEnd); err != nil {
		t.Fatal(err)
	}
	// Exercise the recycling boundary even when no other package happens to checkpoint.
	if _, err := s.db.Exec("CHECKPOINT"); err != nil {
		t.Fatal(err)
	}
	// Derive the filenames: a directory listing could silently omit a missing segment.
	// pg_walfile_name maps an exact boundary to the previous file, so start one byte in.
	var found string
	err := s.db.QueryRow(`WITH bounds AS (
		SELECT ?::pg_lsn AS lo, ?::pg_lsn AS hi, pg_size_bytes(current_setting('wal_segment_size')) AS step
	), segments AS (
		SELECT pg_walfile_name(lo + n) AS name FROM bounds, generate_series(1, (hi - lo)::bigint, step) AS g(n)
		UNION SELECT pg_walfile_name(hi) FROM bounds
	)
	SELECT name FROM segments
	WHERE position(convert_to(?, 'UTF8') in pg_read_binary_file('pg_wal/' || name)) > 0
	LIMIT 1`, walStart, walEnd, marker).Scan(&found)
	if err == nil {
		t.Fatalf("plaintext in WAL segment %s", found)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
}

func (s *Store) AcceptSealed(ctx context.Context, gateway, id, sender string, raw []byte, copies map[string]Copy) error {
	if copies == nil {
		copies = map[string]Copy{}
	}
	return s.AcceptSettling(ctx, gateway, id, sender, raw, copies, nil, nil, ScanUnknown)
}
