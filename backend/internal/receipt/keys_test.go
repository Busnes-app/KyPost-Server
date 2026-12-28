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
	"sync"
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
	s, err := OpenSigner(u.String())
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
	// A stray right to change any receipt table, even one column, stops the start.
	var apiRole string
	if err := db.QueryRow("SELECT current_user").Scan(&apiRole); err != nil {
		t.Fatal(err)
	}
	for _, right := range []string{"INSERT ON kypost_receipt.receipt_signers", "DELETE ON kypost_receipt.receipt_target",
		"UPDATE (lease_until) ON kypost_receipt.receipt_signers", "UPDATE (state) ON " + table} {
		mustExec(t, s.db, "GRANT "+right+" TO "+apiRole)
		if err := CheckAPI(ctx, db); err == nil {
			t.Fatalf("accepted an API role with %s", right)
		}
		mustExec(t, s.db, "REVOKE "+right+" FROM "+apiRole)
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
	correct := s.key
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
	check(at(now.Add(-10*time.Minute), correct), message.Binding, true)
	check(at(now.Add(-10*time.Minute+2*time.Second), correct), message.Binding, false)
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

// cellSigner is another receiving server, whose role has only what a cell grants: it owns nothing.
func cellSigner(t *testing.T, root *sql.DB) *Signer {
	t.Helper()
	role := "test_cell_" + randomID()[:12]
	if _, err := root.Exec("CREATE ROLE " + role + ` LOGIN PASSWORD 'receipt-fixture';
	    GRANT USAGE ON SCHEMA kypost_receipt TO ` + role + `;
	    GRANT SELECT,INSERT,UPDATE,DELETE ON kypost_receipt.receipt_verify_keys, kypost_receipt.receipt_signers TO ` + role); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := root.Exec("DROP OWNED BY " + role + "; DROP ROLE " + role); err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	if err := root.QueryRow("SELECT '/' || current_database()").Scan(&u.Path); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, "receipt-fixture")
	s, err := OpenSigner(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func stampOne(t *testing.T, s *Signer) (Payload, string) {
	t.Helper()
	headers, err := s.Stamp(t.Context(), []Payload{sample(time.Now(), "")})
	if err != nil {
		t.Fatal(err)
	}
	p, _, _, err := parse(headers[0])
	if err != nil {
		t.Fatal(err)
	}
	return p, headers[0]
}

func checkReceipt(t *testing.T, api *sql.DB, header string, valid bool) {
	t.Helper()
	p, err := Inspect(header)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := api.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := Verify(t.Context(), tx, header, p.Binding); valid && err != nil || !valid && !errors.Is(err, ErrInvalid) {
		t.Fatalf("receipt of key %s, valid=%t: %v", p.KeyID, valid, err)
	}
}

func keyState(t *testing.T, api *sql.DB, kid string) (state string, cutoff sql.NullTime) {
	t.Helper()
	err := api.QueryRow(`SELECT state,last_signed_t FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`, kid).Scan(&state, &cutoff)
	if errors.Is(err, sql.ErrNoRows) {
		return "", cutoff
	}
	if err != nil {
		t.Fatal(err)
	}
	return state, cutoff
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresReceiptKeyPerServer(t *testing.T) {
	first, api, root := pgSigner(t)
	second := cellSigner(t, root)
	ctx := t.Context()
	// No change may be lost in a crash, whatever the role's default is. The fixture's own changes obey it too.
	root.SetMaxOpenConns(1)
	mustExec(t, root, `SET synchronous_commit = on`)
	mustExec(t, root, `CREATE FUNCTION public.receipt_durable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	    IF current_setting('synchronous_commit') <> 'on' THEN RAISE 'key change without a durable commit'; END IF; RETURN NEW; END $$;
	    CREATE TRIGGER receipt_durable BEFORE INSERT OR UPDATE ON kypost_receipt.receipt_verify_keys
	    FOR EACH ROW EXECUTE FUNCTION public.receipt_durable();
	    CREATE TRIGGER receipt_durable BEFORE INSERT OR UPDATE ON kypost_receipt.receipt_signers
	    FOR EACH ROW EXECUTE FUNCTION public.receipt_durable()`)
	for _, s := range []*Signer{first, second} {
		s.db.SetMaxOpenConns(1)
		mustExec(t, s.db, `SET synchronous_commit = off`)
	}
	a, fromFirst := stampOne(t, first)
	b, fromSecond := stampOne(t, second)
	if a.KeyID == b.KeyID {
		t.Fatal("two servers signed with one key")
	}
	if again, _ := stampOne(t, first); again.KeyID != a.KeyID {
		t.Fatal("a server changed its key while its lease was live")
	}
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{a.KeyID, b.KeyID} {
		if state, _ := keyState(t, api, kid); state != "active" {
			t.Fatalf("maintenance ended a live server's key: %q", state)
		}
	}
	checkReceipt(t, api, fromFirst, true)
	checkReceipt(t, api, fromSecond, true)

	// The second server stops answering. Any server ends its key; its earlier receipts still verify.
	stale := append(ed25519.PrivateKey(nil), second.key...)
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, second.id)
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	state, cutoff := keyState(t, api, b.KeyID)
	var now time.Time
	if err := api.QueryRow(`SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if state != "verify_only" || !cutoff.Valid || cutoff.Time.After(now) || cutoff.Time.Before(now.Add(-time.Minute)) {
		t.Fatalf("a key without a live server is %q, cutoff %v at %v", state, cutoff, now)
	}
	checkReceipt(t, api, fromSecond, true)
	// Just past the cutoff: a stolen key gets no allowance.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t=last_signed_t-interval '10 seconds' WHERE kid=$1`, b.KeyID)
	late := b
	late.Time = cutoff.Time.Add(-8 * time.Second).Unix()
	header, err := sign(late, stale)
	if err != nil {
		t.Fatal(err)
	}
	checkReceipt(t, api, header, false)

	// It wakes up again, and signs with a new key only.
	c, fresh := stampOne(t, second)
	if c.KeyID == b.KeyID {
		t.Fatal("a server went on with a key that had ended")
	}
	checkReceipt(t, api, fresh, true)

	for _, tc := range []struct{ age, want string }{{"30 days 4 minutes", "verify_only"}, {"30 days 6 minutes", ""}} {
		mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t=clock_timestamp()-$2::interval WHERE kid=$1`, b.KeyID, tc.age)
		if err := second.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		if state, _ := keyState(t, api, b.KeyID); state != tc.want {
			t.Fatalf("ended key after %s: %q, want %q", tc.age, state, tc.want)
		}
	}
	checkReceipt(t, api, fromSecond, false)
	checkReceipt(t, api, fromFirst, true)

	// A lease that ran out is not revived, even before anybody noticed: its key still says active.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, first.id)
	if d, _ := stampOne(t, first); d.KeyID == a.KeyID {
		t.Fatal("a server went on with an expired lease")
	}
	checkReceipt(t, api, fromFirst, true)
	if err := first.Revoke(ctx, a.KeyID); err != nil {
		t.Fatal(err)
	}
	checkReceipt(t, api, fromFirst, false)
}

// A server gets its key and its lease together or not at all, and never signs with an unpublished key.
func TestPostgresReceiptKeyNeedsItsLease(t *testing.T) {
	_, api, root := pgSigner(t)
	s := cellSigner(t, root)
	mustExec(t, root, `CREATE FUNCTION public.no_lease() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'no lease'; END $$;
	    CREATE TRIGGER no_lease BEFORE INSERT ON kypost_receipt.receipt_signers FOR EACH ROW EXECUTE FUNCTION public.no_lease()`)
	if headers, err := s.Stamp(t.Context(), []Payload{sample(time.Now(), "")}); err == nil || len(headers) != 0 {
		t.Fatalf("signed without a lease: %d receipts, %v", len(headers), err)
	}
	var keys int
	if err := api.QueryRow(`SELECT count(*) FROM kypost_receipt.receipt_verify_keys`).Scan(&keys); err != nil || keys != 0 || s.key != nil {
		t.Fatalf("%d keys published, private key kept=%t: %v", keys, s.key != nil, err)
	}
	mustExec(t, root, `DROP TRIGGER no_lease ON kypost_receipt.receipt_signers`)
	_, header := stampOne(t, s)
	checkReceipt(t, api, header, true)
}

func TestPostgresReceiptConcurrentStamps(t *testing.T) {
	s, api, _ := pgSigner(t)
	if n := s.db.Stats().MaxOpenConnections; n != 2 {
		t.Fatalf("the signer may open %d connections; docs/RECEIVING_SETUP.md and the cell sizing count 2", n)
	}
	var wg sync.WaitGroup
	headers := make([]string, 24)
	for i := range headers {
		wg.Go(func() {
			h, err := s.Stamp(t.Context(), []Payload{sample(time.Now(), "")})
			if err != nil {
				t.Error(err)
				return
			}
			headers[i] = h[0]
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, h := range headers {
		checkReceipt(t, api, h, true)
	}
	var keys int
	if err := api.QueryRow(`SELECT count(*) FROM kypost_receipt.receipt_verify_keys`).Scan(&keys); err != nil || keys != 1 {
		t.Fatalf("one server made %d keys: %v", keys, err)
	}
	// A delivery that waits for its turn still ends with its own deadline.
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := s.Heartbeat(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting signer ignored its deadline: %v", err)
	}
}

func TestPostgresReceiptRevocation(t *testing.T) {
	first, api, root := pgSigner(t)
	operator := cellSigner(t, root)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	old, header := stampOne(t, first)
	waitForLock := func(mode string, finished <-chan error) {
		t.Helper()
		for {
			var waiting bool
			err := root.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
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
				t.Fatalf("%s waiter returned early: %v", mode, err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	// A key does not change state during a signature.
	maintained := make(chan error, 1)
	if err := first.withActive(ctx, func(string, ed25519.PrivateKey, time.Time) error {
		go func() { maintained <- operator.Maintain(ctx) }()
		waitForLock("ExclusiveLock", maintained)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-maintained; err != nil {
		t.Fatal(err)
	}

	verifyTx, err := api.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer verifyTx.Rollback()
	if _, err := Verify(ctx, verifyTx, header, old.Binding); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- operator.Revoke(ctx, old.KeyID) }()
	waitForLock("ExclusiveLock", revoked)
	// This verifier commits before revocation. One that started already
	// but has not seen the key yet must see revoked after the exclusive lock.
	waitingTx, err := api.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer waitingTx.Rollback()
	waited := make(chan error, 1)
	go func() { _, err := Verify(ctx, waitingTx, header, old.Binding); waited <- err }()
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
	if _, err := Verify(ctx, waitingTx, header, old.Binding); !errors.Is(err, ErrInvalid) {
		t.Fatalf("subsequent verifier accepted revoked key: %v", err)
	}
	if err := waitingTx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// The running server goes on with a new key; the revoked one stays revoked.
	next, fresh := stampOne(t, first)
	if next.KeyID == old.KeyID {
		t.Fatal("signed with a revoked key")
	}
	checkReceipt(t, api, fresh, true)
	if err := operator.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, old.KeyID); state != "revoked" {
		t.Fatalf("revoked key became %q", state)
	}
	checkReceipt(t, api, header, false)
	if err := operator.Revoke(ctx, "no-such-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoking an unknown key: %v", err)
	}
}

// A preview database from the time of the shared seed: its active key was the target of all signers.
func TestPostgresReceiptInstallOverSharedKey(t *testing.T) {
	s, api, _ := pgSigner(t)
	ctx := t.Context()
	_, old, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at,activated_at)
	    VALUES ('shared',$1,'active',clock_timestamp(),clock_timestamp())`, old.Public().(ed25519.PublicKey))
	mustExec(t, s.db, `INSERT INTO kypost_receipt.receipt_target VALUES (1,'shared')`)
	var apiRole string
	if err := api.QueryRow(`SELECT current_user`).Scan(&apiRole); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(ctx, apiRole); err != nil {
		t.Fatal(err)
	}
	p := sample(time.Now(), "")
	p.KeyID, p.Time = "shared", time.Now().Unix()
	header, err := sign(p, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	checkReceipt(t, api, header, true)
	mustExec(t, s.db, `UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t=clock_timestamp()-interval '31 days' WHERE kid='shared'`)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, "shared"); state != "" {
		t.Fatalf("the shared key was not deleted: %q", state)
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
