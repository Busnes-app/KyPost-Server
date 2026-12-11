package receipt

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func pgSigner(t *testing.T) (*Signer, *sql.DB, *sql.DB) {
	t.Helper()
	raw := dbbackend.FreshDatabaseForTest(t)
	root, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	signerRole, apiRole := "test_signer_"+randomID()[:12], "test_api_"+randomID()[:12]
	for _, role := range []string{signerRole, apiRole} {
		if _, err := root.Exec("CREATE ROLE " + role + " LOGIN PASSWORD 'receipt-fixture'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := root.Exec("DROP OWNED BY " + role + "; DROP ROLE " + role); err != nil {
				t.Error(err)
			}
		})
	}
	if _, err := root.Exec("GRANT CREATE ON DATABASE " + strings.TrimPrefix(u.Path, "/") + " TO " + signerRole + ", " + apiRole); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(signerRole, "receipt-fixture")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSigner(u.String(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Install(t.Context(), apiRole); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(apiRole, "receipt-fixture")
	dbbackend.SetURLForTest(t, u.String())
	if err := dbbackend.Check(t.Context()); err != nil {
		t.Fatal("ordinary role cannot initialize the application stores", err)
	}
	api, err := dbbackend.Pool("", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close() })
	if err := CheckAPI(t.Context(), api); err != nil {
		t.Fatal(err)
	}
	if err := CheckAPI(t.Context(), s.db); err == nil {
		t.Fatal("accepted signer credential for API process")
	}
	return s, api, root
}

func TestPostgresReceiptCustodyAndVerification(t *testing.T) {
	s, db, _ := pgSigner(t)
	ctx := t.Context()
	table := "kypost_receipt.receipt_verify_keys"
	for _, stmt := range []string{
		"INSERT INTO " + table + " DEFAULT VALUES",
		"UPDATE " + table + " SET state='active'",
		"DELETE FROM " + table,
		"TRUNCATE " + table,
		"ALTER TABLE " + table + " ADD COLUMN unauthorized text",
	} {
		if _, err := db.Exec(stmt); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Fatalf("API privilege check for %q: %v", stmt, err)
		}
	}
	if err := s.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAPIView(ctx, db); err != nil {
		t.Fatal(err)
	}
	message := sample(time.Now(), "")
	headers, err := s.Stamp(ctx, []Payload{message})
	if err != nil {
		t.Fatal(err)
	}
	p, _, _, err := parse(headers[0])
	if err != nil {
		t.Fatal(err)
	}
	check := func(header string, b Binding, valid bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = Verify(ctx, tx, header, b)
		if valid && err != nil || !valid && !errors.Is(err, ErrInvalid) {
			t.Fatalf("Verify valid=%t: %v", valid, err)
		}
	}
	check(headers[0], message.Binding, true)
	for _, other := range []Binding{
		{"elsewhere", p.OwnerID, p.MailboxID, p.CopyID},
		{p.Cell, "other-owner", p.MailboxID, p.CopyID},
		{p.Cell, p.OwnerID, "other-mailbox", p.CopyID},
		{p.Cell, p.OwnerID, p.MailboxID, "another-copy"},
	} {
		check(headers[0], other, false)
	}
	_, forged, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	correct, err := readKey(filepath.Join(s.dir, p.KeyID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(correct)
	var now time.Time
	if err := s.db.QueryRow("SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := func(stampTime time.Time, key ed25519.PrivateKey) string {
		t.Helper()
		p.Time = stampTime.Unix()
		h, err := sign(p, key)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	check(at(now, forged), message.Binding, false)
	check(at(now.Add(-6*time.Minute), correct), message.Binding, false)
	exec("UPDATE "+table+" SET activated_at=$1", now.Add(-31*24*time.Hour))
	check(at(now.Add(-30*24*time.Hour-time.Second), correct), message.Binding, false)
	check(at(now.Add(6*time.Minute), correct), message.Binding, false)
	exec("UPDATE "+table+" SET state='verify_only', last_signed_t=$1", now.Add(-10*time.Minute))
	check(at(now.Add(-6*time.Minute), correct), message.Binding, true)
	check(at(now.Add(-4*time.Minute), correct), message.Binding, false)
	for _, state := range []string{"published", "retired", "revoked"} {
		exec("UPDATE "+table+" SET state=$1", state)
		check(headers[0], message.Binding, false)
	}
}

func TestPostgresReceiptRefusesRoleSwitchedLogin(t *testing.T) {
	_, api, root := pgSigner(t)
	root.SetMaxOpenConns(1)
	var role string
	if err := api.QueryRowContext(t.Context(), "SELECT current_user").Scan(&role); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Exec("SET ROLE " + role); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := root.Exec("RESET ROLE"); err != nil {
			t.Error(err)
		}
	}()
	var switched bool
	if err := root.QueryRowContext(t.Context(), "SELECT current_user=$1 AND session_user<>current_user", role).Scan(&switched); err != nil || !switched {
		t.Fatalf("fixture did not switch from the database administrator: %t %v", switched, err)
	}
	if err := CheckAPI(t.Context(), root); err == nil {
		t.Fatal("API accepted a switched role with a privileged session login")
	}
}

func TestPostgresReceiptRotationAndRevocation(t *testing.T) {
	first, api, _ := pgSigner(t)
	second := &Signer{db: first.db, dir: first.dir, id: "second"}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := first.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	message := sample(time.Now(), "")
	headers, err := first.Stamp(ctx, []Payload{message})
	if err != nil {
		t.Fatal(err)
	}
	old, _, _, err := parse(headers[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(first.dir, old.KeyID+".key")
	if _, err := os.Stat(oldFile); err != nil {
		t.Fatal("old seed removed while second signer was still live", err)
	}
	fresh, err := second.Stamp(ctx, []Payload{message})
	if err != nil {
		t.Fatal(err)
	}
	target, _, _, err := parse(fresh[0])
	if err != nil || target.KeyID == old.KeyID {
		t.Fatal("second signer signed using stale target", err)
	}
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("acknowledged key still on disk", err)
	}
	verifyTx, err := api.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer verifyTx.Rollback()
	if _, err := Verify(ctx, verifyTx, headers[0], message.Binding); err != nil {
		t.Fatal("verify-only key rejected", err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- first.Revoke(ctx, old.KeyID) }()
	waitForLock := func(mode string, finished <-chan error) {
		t.Helper()
		for {
			var waiting bool
			err := verifyTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
			    WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
			    AND locktype='advisory' AND mode=$1 AND NOT granted)`, mode).Scan(&waiting)
			if err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			select {
			case err := <-finished:
				t.Fatalf("%s waiter returned before verifier commit: %v", mode, err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	waitForLock("ExclusiveLock", revoked)
	// This verifier commits before revocation. One that started already
	// but has not seen the key yet must see revoked after the exclusive lock.
	waitingTx, err := api.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer waitingTx.Rollback()
	waited := make(chan error, 1)
	go func() { _, err := Verify(ctx, waitingTx, headers[0], message.Binding); waited <- err }()
	waitForLock("ShareLock", waited)
	if err := verifyTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if err := <-waited; !errors.Is(err, ErrInvalid) {
		t.Fatalf("waiting verifier accepted revoked key: %v", err)
	}
	if _, err := Verify(ctx, waitingTx, headers[0], message.Binding); !errors.Is(err, ErrInvalid) {
		t.Fatalf("subsequent verifier accepted revoked key: %v", err)
	}
	if err := waitingTx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// A process that stops responding cannot keep stale material live.
	if err := first.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := first.db.ExecContext(ctx, `UPDATE kypost_receipt.receipt_signers
	    SET lease_until=clock_timestamp() WHERE signer_id=$1`, second.id); err != nil {
		t.Fatal(err)
	}
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(first.dir, target.KeyID+".key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired signer kept old private material", err)
	}
	fresh, err = second.Stamp(ctx, []Payload{message})
	if err != nil {
		t.Fatal(err)
	}
	rejoined, _, _, err := parse(fresh[0])
	if err != nil || rejoined.KeyID == target.KeyID {
		t.Fatal("returning signer was not fenced from the expired key", err)
	}
	if _, err := first.db.ExecContext(ctx, `UPDATE kypost_receipt.receipt_verify_keys
	    SET last_signed_t=clock_timestamp()-interval '31 days' WHERE kid=$1`, target.KeyID); err != nil {
		t.Fatal(err)
	}
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := first.db.QueryRowContext(ctx, `SELECT state FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`, target.KeyID).Scan(&state); err != nil || state != "retired" {
		t.Fatalf("verify-only tail was not retired: %q %v", state, err)
	}
}

func TestPostgresReceiptSeedCleanupRetriesAfterDurableCutoff(t *testing.T) {
	s, api, _ := pgSigner(t)
	ctx := t.Context()
	if err := s.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	message := sample(time.Now(), "")
	headers, err := s.Stamp(ctx, []Payload{message})
	if err != nil {
		t.Fatal(err)
	}
	p, _, _, err := parse(headers[0])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.dir, p.KeyID+".key")
	copied, err := readKey(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(copied)
	if err := s.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	// Obstruct the seed path with a nonempty directory so unlink fails
	// after the cutoff commits. Restore the seed before retrying cleanup.
	seed := filepath.Join(s.dir, "seed-fixture")
	if err := os.Rename(path, seed); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(path, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); !errors.Is(err, ErrSeedCleanupPending) {
		t.Fatalf("expected seed cleanup failure: %v", err)
	}
	var state string
	var cutoff, destroyed sql.NullTime
	readState := func() {
		t.Helper()
		if err := api.QueryRowContext(ctx, `SELECT state,last_signed_t,seed_destroyed_at
		    FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`, p.KeyID).Scan(&state, &cutoff, &destroyed); err != nil {
			t.Fatal(err)
		}
	}
	readState()
	if state != "verify_only" || !cutoff.Valid || destroyed.Valid {
		t.Fatalf("verification cutoff was not committed before destruction: %q %v %v", state, cutoff, destroyed)
	}
	// Leave enough time after the committed cutoff for a receipt to land
	// inside the global future window but beyond this key's cutoff plus skew.
	var now time.Time
	if err := api.QueryRowContext(ctx, `SELECT clock_timestamp() FROM pg_sleep(1)`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	p.Time = cutoff.Time.Add(clockSkew).Unix() + 1
	if time.Unix(p.Time, 0).After(now.Add(clockSkew)) {
		t.Fatal("test timestamp falls outside the global verification window")
	}
	late, err := sign(p, copied)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := api.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := Verify(ctx, tx, headers[0], p.Binding); err != nil {
		t.Fatal("old receipt should remain verifiable", err)
	}
	if _, err := Verify(ctx, tx, late, p.Binding); !errors.Is(err, ErrInvalid) {
		t.Fatalf("copied old seed signed beyond the cutoff: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(seed, path); err != nil {
		t.Fatal(err)
	}
	// An unavailable directory must also leave cleanup pending, even when
	// the expected seed path reports "not found".
	offline := s.dir + "-offline"
	if err := os.Rename(s.dir, offline); err != nil {
		t.Fatal(err)
	}
	err = s.Maintain(ctx)
	if moveErr := os.Rename(offline, s.dir); moveErr != nil {
		t.Fatal(moveErr)
	}
	readState()
	if !errors.Is(err, ErrSeedCleanupPending) || destroyed.Valid {
		t.Fatalf("unavailable signer directory was treated as clean: %v %v", destroyed, err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	readState()
	if state != "verify_only" || !destroyed.Valid || destroyed.Time.Before(cutoff.Time) {
		t.Fatalf("seed destruction was not recorded: %q %v", state, destroyed)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old seed remains on disk after successful cleanup: %v", err)
	}
}

func TestVerifyLocal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receipt-signer")
	now := time.Now()
	p := sample(now, "")
	s := Local(dir)
	headers, err := s.Stamp(t.Context(), []Payload{p})
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyLocal(dir, headers[0], p.Binding)
	if err != nil || got.Binding != p.Binding {
		t.Fatalf("local receipt did not verify: %v", err)
	}
	keyPath := filepath.Join(dir, localKeyFile)
	key, err := readKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(other)
	for _, b := range []Binding{
		{"elsewhere", p.OwnerID, p.MailboxID, p.CopyID},
		{p.Cell, "other-owner", p.MailboxID, p.CopyID},
		{p.Cell, p.OwnerID, "other-mailbox", p.CopyID},
		{p.Cell, p.OwnerID, p.MailboxID, "another-copy"},
	} {
		if _, err := VerifyLocal(dir, headers[0], b); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted mismatched binding %+v: %v", b, err)
		}
	}
	for _, tc := range []struct {
		name string
		kid  string
		at   time.Time
		key  ed25519.PrivateKey
	}{
		{"signature", got.KeyID, now, other},
		{"key ID", "another-key", now, key},
		{"too old", got.KeyID, now.Add(-maxAge - time.Second), key},
		{"too far in future", got.KeyID, now.Add(clockSkew + time.Minute), key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.KeyID, p.Time = tc.kid, tc.at.Unix()
			header, err := sign(p, tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyLocal(dir, header, p.Binding); !errors.Is(err, ErrInvalid) {
				t.Fatalf("local verifier accepted invalid receipt: %v", err)
			}
		})
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLocal(dir, headers[0], p.Binding); err == nil {
		t.Fatal("local verifier used a key with broader permissions")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLocal(dir, headers[0], p.Binding); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local verifier must fail closed without creating a seed: %v", err)
	}
	replaced, err := s.Stamp(t.Context(), []Payload{p})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLocal(dir, replaced[0], p.Binding); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLocal(dir, headers[0], p.Binding); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replacement key accepted an old receipt: %v", err)
	}
}
