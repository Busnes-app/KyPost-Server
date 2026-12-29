package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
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

// setup runs what the database administrator runs.
func setup(t *testing.T, root *sql.DB, api, signer string) {
	t.Helper()
	text, err := SetupSQL(api, signer)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, root, text)
}

func openSigner(t *testing.T, raw string) *Signer {
	t.Helper()
	s, err := OpenSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func currentUser(t *testing.T, db *sql.DB) (name string) {
	t.Helper()
	if err := db.QueryRow("SELECT current_user").Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

func randomID() string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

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
	if _, err := root.Exec("GRANT CREATE ON DATABASE " + strings.TrimPrefix(u.Path, "/") + " TO " + apiRole); err != nil {
		t.Fatal(err)
	}
	setup(t, root, apiRole, signerRole)
	u.User = url.UserPassword(signerRole, "receipt-fixture")
	s := openSigner(t, u.String())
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
	s, db, root := pgSigner(t)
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
	apiRole := currentUser(t, db)
	for _, right := range []string{"INSERT ON kypost_receipt.receipt_signers", "DELETE ON kypost_receipt.receipt_target",
		"UPDATE (lease_until) ON kypost_receipt.receipt_signers", "UPDATE (state) ON " + table,
		"SELECT ON kypost_receipt.receipt_signers", "SELECT (target_active_kid) ON kypost_receipt.receipt_target",
		"EXECUTE ON FUNCTION kypost_receipt.lease_key", "EXECUTE ON FUNCTION kypost_receipt.revoke_key"} {
		mustExec(t, root, "GRANT "+right+" TO "+apiRole)
		if err := CheckAPI(ctx, db); err == nil {
			t.Fatalf("accepted an API role with %s", right)
		}
		mustExec(t, root, "REVOKE "+right+" FROM "+apiRole)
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
		if _, err := root.Exec(query, args...); err != nil {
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

// cellSigner is another receiving server. All of a cell's servers use the same login.
func cellSigner(t *testing.T, s *Signer, root *sql.DB) *Signer {
	t.Helper()
	u, err := url.Parse(os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	if err := root.QueryRow("SELECT '/' || current_database()").Scan(&u.Path); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(currentUser(t, s.db), "receipt-fixture")
	return openSigner(t, u.String())
}

func count(t *testing.T, db *sql.DB, where string) (n int) {
	t.Helper()
	if err := db.QueryRow(`SELECT count(*) FROM kypost_receipt.receipt_verify_keys WHERE ` + where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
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
	second := cellSigner(t, first, root)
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
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, b.KeyID)
	if err := first.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	state, cutoff := keyState(t, api, b.KeyID)
	if state != "verify_only" || !cutoff.Valid || cutoff.Time.Unix() != b.Time {
		t.Fatalf("a key without a live server is %q, cutoff %v, last signature %d", state, cutoff, b.Time)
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
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, a.KeyID)
	if d, _ := stampOne(t, first); d.KeyID == a.KeyID {
		t.Fatal("a server went on with an expired lease")
	}
	checkReceipt(t, api, fromFirst, true)
	mustExec(t, root, `SELECT kypost_receipt.revoke_key($1)`, a.KeyID)
	checkReceipt(t, api, fromFirst, false)
}

// A server gets its key and its lease together or not at all, and never signs with an unpublished key.
func TestPostgresReceiptKeyNeedsItsLease(t *testing.T) {
	s, api, root := pgSigner(t)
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

// A key doesn't end while a verifier uses it, but nobody can keep it alive that way, and it signs no more meanwhile.
func TestPostgresReceiptKeyEndsAfterItsVerifiers(t *testing.T) {
	server, api, root := pgSigner(t)
	ctx := t.Context()
	other := cellSigner(t, server, root)
	expire := func(kid, ago string) {
		t.Helper()
		mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp()-$2::interval WHERE signer_id=$1`, kid, ago)
	}
	verifying := func(p Payload, header string) *sql.Tx {
		t.Helper()
		tx, err := api.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := Verify(ctx, tx, header, p.Binding); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	maintain := func(kid, want string) {
		t.Helper()
		if err := other.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		if state, _ := keyState(t, api, kid); state != want {
			t.Fatalf("key is %s, want %s", state, want)
		}
	}

	p, header := stampOne(t, server)
	tx := verifying(p, header)
	expire(p.KeyID, "9 minutes")
	maintain(p.KeyID, "active")
	if next, _ := stampOne(t, server); next.KeyID == p.KeyID {
		t.Fatal("a key without a lease signed")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	maintain(p.KeyID, "verify_only")
	checkReceipt(t, api, header, true)

	p, header = stampOne(t, server)
	verifying(p, header)
	expire(p.KeyID, "11 minutes")
	maintain(p.KeyID, "verify_only")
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
	second := cellSigner(t, first, root)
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
	if err := first.withActive(ctx, true, func(string, ed25519.PrivateKey, time.Time) error {
		go func() { maintained <- second.Maintain(ctx) }()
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
	go func() {
		_, err := root.ExecContext(ctx, `SELECT kypost_receipt.revoke_key($1)`, old.KeyID)
		revoked <- err
	}()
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
	if err := second.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, old.KeyID); state != "revoked" {
		t.Fatalf("revoked key became %q", state)
	}
	checkReceipt(t, api, header, false)
	if _, err := root.Exec(`SELECT kypost_receipt.revoke_key('no-such-key')`); err == nil {
		t.Fatalf("revoking an unknown key: %v", err)
	}
}

// The set-up on a database whose signer owned the schema and whose active key was the target of all signers.
// foreignReceiptTables replaces the schema with the first version's, owned by the role that made it.
func foreignReceiptTables(t *testing.T, root *sql.DB, owner string) {
	t.Helper()
	mustExec(t, root, `DROP SCHEMA kypost_receipt CASCADE;
	    CREATE SCHEMA kypost_receipt AUTHORIZATION `+owner+`; SET ROLE `+owner+`;
	    CREATE TABLE kypost_receipt.receipt_verify_keys (kid text PRIMARY KEY, public_key bytea NOT NULL, state text NOT NULL,
	        published_at timestamptz NOT NULL, activated_at timestamptz, last_signed_t timestamptz);
	    CREATE TABLE kypost_receipt.receipt_target (id integer PRIMARY KEY, target_active_kid text NOT NULL REFERENCES kypost_receipt.receipt_verify_keys(kid));
	    CREATE TABLE kypost_receipt.receipt_signers (signer_id text PRIMARY KEY, active_kid text NOT NULL, lease_until timestamptz NOT NULL);
	    RESET ROLE`)
}

func TestPostgresReceiptSetupOverSharedKey(t *testing.T) {
	s, api, root := pgSigner(t)
	ctx := t.Context()
	apiRole, signerRole := currentUser(t, api), currentUser(t, s.db)
	foreignReceiptTables(t, root, signerRole)
	mustExec(t, root, `CREATE SCHEMA receipt_foreign AUTHORIZATION `+signerRole+`; SET ROLE `+signerRole+`;
	    CREATE TABLE receipt_foreign.ran (who text);
	    CREATE FUNCTION receipt_foreign.note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	        INSERT INTO receipt_foreign.ran VALUES (current_user); RETURN coalesce(NEW, OLD); END $$;
	    CREATE FUNCTION receipt_foreign.note_default() RETURNS timestamptz LANGUAGE plpgsql AS $$ BEGIN
	        INSERT INTO receipt_foreign.ran VALUES (current_user); RETURN now(); END $$;
	    RESET ROLE`)
	keys := map[string]ed25519.PrivateKey{}
	for kid, row := range map[string]string{
		"shared":    `'active',clock_timestamp(),clock_timestamp(),NULL`,
		"ended":     `'verify_only',clock_timestamp(),clock_timestamp(),'infinity'`,
		"never":     `'verify_only',clock_timestamp(),clock_timestamp(),NULL`,
		"revoked":   `'revoked',clock_timestamp(),clock_timestamp(),clock_timestamp()`,
		"published": `'published',clock_timestamp(),NULL,NULL`,
	} {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[kid] = key
		mustExec(t, root, `INSERT INTO kypost_receipt.receipt_verify_keys VALUES ('`+kid+`',$1,`+row+`)`, key.Public().(ed25519.PublicKey))
	}
	mustExec(t, root, `INSERT INTO kypost_receipt.receipt_target VALUES (1,'shared')`)
	for _, table := range []string{"receipt_verify_keys", "receipt_target", "receipt_signers"} {
		mustExec(t, root, `SET ROLE `+signerRole+`; CREATE TRIGGER note BEFORE INSERT OR UPDATE OR DELETE ON kypost_receipt.`+table+`
		    FOR EACH ROW EXECUTE FUNCTION receipt_foreign.note(); RESET ROLE`)
	}
	mustExec(t, root, `ALTER TABLE kypost_receipt.receipt_verify_keys ALTER last_signed_t SET DEFAULT receipt_foreign.note_default()`)
	if err := s.CheckAPIView(ctx, api); err == nil {
		t.Fatal("a signer that owns the schema may start")
	}
	receipt := func(kid string) string {
		p := sample(time.Now(), "")
		p.KeyID, p.Time = kid, time.Now().Unix()
		header, err := sign(p, keys[kid])
		if err != nil {
			t.Fatal(err)
		}
		return header
	}
	headers := map[string]string{}
	for kid := range keys {
		headers[kid] = receipt(kid)
	}
	setup(t, root, apiRole, signerRole)
	var kept string
	if err := root.QueryRow(`SELECT string_agg(kid||' '||state||CASE WHEN last_signed_t>clock_timestamp() THEN ' no end' ELSE '' END, ', ' ORDER BY kid)
	    FROM kypost_receipt.receipt_verify_keys`).Scan(&kept); err != nil || kept != "ended verify_only, never verify_only, revoked revoked, shared verify_only" {
		t.Fatalf("keys after the change: %q, %v", kept, err)
	}
	if err := CheckAPI(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAPIView(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	// Writing to the new tables runs nothing of the old owner's either.
	stampOne(t, s)
	var ran, left int
	if err := root.QueryRow(`SELECT (SELECT count(*) FROM receipt_foreign.ran),
	    (SELECT count(*) FROM pg_trigger WHERE tgfoid='receipt_foreign.note()'::regprocedure) + (SELECT count(*) FROM pg_namespace WHERE nspname='kypost_receipt_old')`).Scan(&ran, &left); err != nil {
		t.Fatal(err)
	}
	if ran != 0 || left != 0 {
		t.Fatalf("the old owner's code ran %d times; %d of its objects are left", ran, left)
	}
	for kid, want := range map[string]bool{"shared": true, "ended": true, "never": false, "revoked": false, "published": false} {
		checkReceipt(t, api, headers[kid], want)
	}
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t=clock_timestamp()-interval '31 days' WHERE kid='shared'`)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, "shared"); state != "" {
		t.Fatalf("the shared key was not deleted: %q", state)
	}
	// A repeat leaves running servers alone.
	before, _ := stampOne(t, s)
	setup(t, root, apiRole, signerRole)
	if after, _ := stampOne(t, s); after.KeyID != before.KeyID {
		t.Fatal("a repeated set-up ended a live key")
	}
}

// Tables of the first version may already belong to the owner role, so they stay where they are. What their rows
// refer to must not keep an old key from being deleted: that would stop every new key as well.
func TestPostgresReceiptSetupOverOwnTables(t *testing.T) {
	s, api, root := pgSigner(t)
	ctx := t.Context()
	mustExec(t, root, `INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at,activated_at,last_signed_t)
	    SELECT kid, decode(repeat('ab',32),'hex'), 'verify_only', at, at, at
	    FROM (VALUES ('target'),('signer')) k(kid), (SELECT clock_timestamp()-interval '31 days' AS at) x;
	    INSERT INTO kypost_receipt.receipt_target VALUES (1,'target');
	    INSERT INTO kypost_receipt.receipt_signers VALUES ('old-server','signer',clock_timestamp()-interval '31 days');
	    CREATE FUNCTION public.receipt_note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'a trigger ran'; END $$;
	    CREATE TRIGGER note BEFORE DELETE ON kypost_receipt.receipt_target FOR EACH ROW EXECUTE FUNCTION public.receipt_note()`)
	if err := s.Maintain(ctx); err == nil {
		t.Fatal("the old target row blocks nothing: this test proves nothing")
	}
	setup(t, root, currentUser(t, api), currentUser(t, s.db))
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "kid IN ('target','signer')"); n != 0 {
		t.Fatalf("%d old keys are left", n)
	}
	_, header := stampOne(t, s)
	checkReceipt(t, api, header, true)
}

// Whoever may create schemas can create this one first, with tables that run code when they are read.
func TestPostgresReceiptSetupOverForeignSchema(t *testing.T) {
	s, api, root := pgSigner(t)
	apiRole, signerRole := currentUser(t, api), currentUser(t, s.db)
	mustExec(t, root, `CREATE SCHEMA receipt_foreign AUTHORIZATION `+apiRole+`; SET ROLE `+apiRole+`;
	    CREATE SEQUENCE receipt_foreign.ran;
	    CREATE FUNCTION receipt_foreign.note(text) RETURNS text IMMUTABLE LANGUAGE plpgsql AS $$ BEGIN
	        PERFORM nextval('receipt_foreign.ran'); RETURN $1; END $$;
	    RESET ROLE`)
	text, err := SetupSQL(apiRole, signerRole)
	if err != nil {
		t.Fatal(err)
	}
	const table = "kypost_receipt.receipt_verify_keys"
	for name, change := range map[string]string{
		"view": `ALTER TABLE ` + table + ` RENAME TO real; CREATE VIEW ` + table + ` AS
		    SELECT receipt_foreign.note(kid) AS kid,public_key,state,published_at,activated_at,last_signed_t FROM kypost_receipt.real`,
		"index":           `CREATE INDEX ON ` + table + ` ((receipt_foreign.note('x')))`,
		"partial index":   `CREATE INDEX ON ` + table + ` (kid) WHERE receipt_foreign.note('x')='x'`,
		"statistics":      `CREATE STATISTICS kypost_receipt.st ON (receipt_foreign.note('x')) FROM ` + table,
		"computed column": `ALTER TABLE ` + table + ` DROP COLUMN last_signed_t, ADD COLUMN last_signed_t timestamptz GENERATED ALWAYS AS (activated_at) STORED`,
		"other type":      `ALTER TABLE ` + table + ` ALTER state TYPE varchar`,
		"more tables":     `CREATE TABLE kypost_receipt.more (id integer)`,
	} {
		foreignReceiptTables(t, root, apiRole)
		mustExec(t, root, `INSERT INTO `+table+` VALUES ('k',sha256('k'),'active',now(),now(),now())`)
		mustExec(t, root, `SET ROLE `+apiRole+`; `+change+`; RESET ROLE; ALTER SEQUENCE receipt_foreign.ran RESTART`)
		if _, err := root.Exec(text); err == nil {
			t.Errorf("%s: the set-up took it over", name)
		}
		mustExec(t, root, `ROLLBACK`)
		var ran, whole bool
		if err := root.QueryRow(`SELECT (SELECT is_called FROM receipt_foreign.ran),
		    to_regnamespace('kypost_receipt') IS NOT NULL AND to_regnamespace('kypost_receipt_old') IS NULL`).Scan(&ran, &whole); err != nil {
			t.Fatal(err)
		}
		if ran || !whole {
			t.Errorf("%s: its code ran: %v, left as it was: %v", name, ran, whole)
		}
	}
	mustExec(t, root, `DROP SCHEMA kypost_receipt CASCADE; CREATE SCHEMA kypost_receipt AUTHORIZATION `+apiRole)
	setup(t, root, apiRole, signerRole)
	if err := s.CheckAPIView(t.Context(), api); err != nil {
		t.Fatal(err)
	}
	// Nobody may act as the owner of the tables.
	_, err = root.Exec(`BEGIN; GRANT kypost_receipt_owner TO ` + apiRole + `;` + text)
	mustExec(t, root, `ROLLBACK`)
	if err == nil || !strings.Contains(err.Error(), "no members") {
		t.Error("the set-up accepts a member of the owner role:", err)
	}
	// Nor may anybody still be signed in as it, from a time when it had a login. Other test
	// packages share the real role, so this one is another.
	owner := "test_owner_" + randomID()[:12]
	mustExec(t, root, `CREATE ROLE `+owner+` LOGIN PASSWORD 'receipt-fixture'`)
	t.Cleanup(func() { mustExec(t, root, `DROP OWNED BY `+owner+` CASCADE; DROP ROLE `+owner) })
	u, err := url.Parse(os.Getenv(dbbackend.EnvTestURL))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(owner, "receipt-fixture")
	session, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Ping(); err != nil {
		t.Fatal(err)
	}
	mustExec(t, root, `ALTER ROLE `+owner+` NOLOGIN`)
	text = strings.ReplaceAll(text, "kypost_receipt_owner", owner)
	_, err = root.Exec(text)
	mustExec(t, root, `ROLLBACK`)
	if err == nil || !strings.Contains(err.Error(), "no open session") {
		t.Error("the set-up accepts an open session of the owner role:", err)
	}
	session.Close()
	mustExec(t, root, `DROP SCHEMA kypost_receipt CASCADE`)
	waitUntil := time.Now().Add(10 * time.Second)
	for err = errors.New("not tried"); err != nil && time.Now().Before(waitUntil); time.Sleep(50 * time.Millisecond) {
		_, err = root.Exec(text)
		mustExec(t, root, `ROLLBACK`)
	}
	if err != nil {
		t.Error("the set-up refuses after the session ended:", err)
	}
}

// The simple protocol would show the lease secret in pg_stat_activity.
func TestSignerRefusesSimpleProtocol(t *testing.T) {
	const url = "postgres://signer@127.0.0.1/db"
	s, err := OpenSigner(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := OpenSigner(url + "?default_query_exec_mode=simple_protocol"); err == nil {
		t.Error("accepted the simple protocol")
	}
}

func TestSetupSQLNamesTwoRoles(t *testing.T) {
	for _, names := range [][2]string{{"", "signer"}, {"api", ""}, {"same", "same"}, {"api'; DROP TABLE x; --", "signer"}, {"api", "sig ner"}} {
		if text, err := SetupSQL(names[0], names[1]); err == nil || text != "" {
			t.Errorf("accepted roles %q", names)
		}
	}
}

// A receiving server that was taken over has the signer's login. That login reaches nothing but its functions.
func TestPostgresReceiptSignerRights(t *testing.T) {
	s, api, root := pgSigner(t)
	other := cellSigner(t, s, root)
	mine, _ := stampOne(t, s)
	theirs, header := stampOne(t, other)
	denied := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(query, args...); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("%s: %v", query, err)
		}
	}
	for _, table := range []string{"receipt_verify_keys", "receipt_signers", "receipt_target"} {
		table = "kypost_receipt." + table
		denied("SELECT * FROM " + table)
		denied("DELETE FROM " + table)
		denied("TRUNCATE " + table)
		denied("INSERT INTO " + table + " DEFAULT VALUES")
		denied("ALTER TABLE " + table + " ADD COLUMN x text")
	}
	denied("UPDATE kypost_receipt.receipt_verify_keys SET state='revoked'")
	denied("CREATE TABLE kypost_receipt.x (id integer)")
	denied("CREATE OR REPLACE FUNCTION kypost_receipt.lock_keys(p_exclusive boolean) RETURNS void LANGUAGE sql AS ''")
	denied("SELECT kypost_receipt.revoke_key($1)", theirs.KeyID)
	denied("SELECT kypost_receipt.contain_signers($1, clock_timestamp())", mine.KeyID)
	denied("SELECT kypost_receipt.lock_keys(true)")
	denied("SET ROLE kypost_receipt_owner")

	// The functions never replace the key of another server, and renew or use it only with its secret.
	call := func(query string, args ...any) (at sql.NullTime) {
		t.Helper()
		if err := s.db.QueryRow(query, args...).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	public := other.key.Public().(ed25519.PublicKey)
	const row = `SELECT s.lease_until, k.last_signed_t FROM kypost_receipt.receipt_signers s
	    JOIN kypost_receipt.receipt_verify_keys k ON k.kid=s.active_kid WHERE k.kid=$1`
	var lease, signed, leaseAfter, signedAfter time.Time
	if err := root.QueryRow(row, theirs.KeyID).Scan(&lease, &signed); err != nil {
		t.Fatal(err)
	}
	for name, proof := range map[string]any{"its public key": []byte(public), "my secret": s.secret[:], "nothing": nil, "no bytes": []byte{},
		"its secret and public key": append(other.secret[:], public...)} {
		for _, signing := range []bool{true, false} {
			if at := call(`SELECT kypost_receipt.lease_key($1,$2,$3)`, theirs.KeyID, proof, signing); at.Valid {
				t.Errorf("used another server's key with %s", name)
			}
		}
	}
	if err := root.QueryRow(row, theirs.KeyID).Scan(&leaseAfter, &signedAfter); err != nil || !leaseAfter.Equal(lease) || !signedAfter.Equal(signed) {
		t.Errorf("another server's lease or last signature changed: %v", err)
	}
	// Not even its own secret helps once the row holds somebody else's public key: the receipts would not verify.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET public_key=$1 WHERE kid=$2`, []byte(s.key.Public().(ed25519.PublicKey)), theirs.KeyID)
	if at := call(`SELECT kypost_receipt.lease_key($1,$2,true)`, theirs.KeyID, other.secret[:]); at.Valid {
		t.Error("used a key whose public half was replaced")
	}
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET public_key=$1 WHERE kid=$2`, []byte(public), theirs.KeyID)
	for name, args := range map[string][]any{
		"existing key": {theirs.KeyID, s.key.Public().(ed25519.PublicKey)}, "short key": {randomID(), []byte("short")},
		"free text": {"not a key ID", s.key.Public().(ed25519.PublicKey)}, "no ID": {nil, s.key.Public().(ed25519.PublicKey)},
	} {
		if _, err := s.db.Exec(`SELECT kypost_receipt.register_key($1,$2)`, args...); err == nil {
			t.Errorf("registered with %s", name)
		}
	}
	if _, err := s.db.Exec(`BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT kypost_receipt.maintain_keys(); COMMIT`); err == nil {
		t.Error("ran with an old snapshot")
	}
	if again, _ := stampOne(t, other); again.KeyID != theirs.KeyID {
		t.Error("the other server lost its key")
	}
	checkReceipt(t, api, header, true)

	// Any further right stops a receiving server's start.
	role := currentUser(t, s.db)
	if err := s.CheckAPIView(t.Context(), api); err != nil {
		t.Fatal(err)
	}
	for _, right := range []string{"SELECT (kid) ON kypost_receipt.receipt_verify_keys", "SELECT ON kypost_receipt.receipt_signers", "UPDATE (state) ON kypost_receipt.receipt_verify_keys",
		"DELETE ON kypost_receipt.receipt_target", "CREATE ON SCHEMA kypost_receipt", "EXECUTE ON FUNCTION kypost_receipt.contain_signers"} {
		mustExec(t, root, "GRANT "+right+" TO "+role)
		if err := s.CheckAPIView(t.Context(), api); err == nil {
			t.Errorf("a signer with %s may start", right)
		}
		mustExec(t, root, "REVOKE "+right+" FROM "+role)
	}
}

// A signature that is under way keeps its key until its commit, even if its lease runs out meanwhile, and the key
// then ends exactly at that signature. A look at the key without a signature does not count as one.
func TestPostgresReceiptSlowSignature(t *testing.T) {
	slow, api, root := pgSigner(t)
	other := cellSigner(t, slow, root)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := slow.CheckAPIView(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err := slow.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "last_signed_t IS NULL"); n != 1 {
		t.Fatal("a check or a heartbeat counted as a signature")
	}
	stampOne(t, slow)
	maintained := make(chan error, 1)
	var header string
	var signed Payload
	err := slow.withActive(ctx, true, func(kid string, key ed25519.PrivateKey, now time.Time) error {
		go func() {
			for { // until the lease is over
				if _, err := root.ExecContext(ctx, `SELECT pg_sleep(0.05)`); err != nil {
					maintained <- err
					return
				}
				if err := other.Maintain(ctx); err != nil {
					maintained <- err
					return
				}
				var state string
				if err := root.QueryRowContext(ctx, `SELECT state FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`, kid).Scan(&state); err != nil || state != "active" {
					maintained <- err
					return
				}
				if _, err := root.ExecContext(ctx, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, kid); err != nil {
					maintained <- err
					return
				}
			}
		}()
		time.Sleep(300 * time.Millisecond)
		if state, _ := keyState(t, api, kid); state != "active" {
			t.Errorf("the key became %q during a signature", state)
		}
		signed = sample(now, "")
		signed.KeyID, signed.Time = kid, now.Unix()
		var err error
		header, err = sign(signed, key)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-maintained; err != nil {
		t.Fatal(err)
	}
	state, cutoff := keyState(t, api, signed.KeyID)
	if state != "verify_only" || cutoff.Time.Unix() != signed.Time {
		t.Fatalf("key is %q until %v, last signature %d", state, cutoff.Time, signed.Time)
	}
	checkReceipt(t, api, header, true)
	if next, _ := stampOne(t, slow); next.KeyID == signed.KeyID {
		t.Fatal("signed with an ended key")
	}
}

// Point by point: revoking alone does not stop a server that was taken over; contain_signers does.
func TestPostgresReceiptContainment(t *testing.T) {
	trusted, api, root := pgSigner(t)
	bad := cellSigner(t, trusted, root)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	good, fromGood := stampOne(t, trusted)
	stolen, fromBad := stampOne(t, bad)
	mustExec(t, root, `SELECT kypost_receipt.revoke_key($1)`, stolen.KeyID)
	ended, before := stampOne(t, bad) // it just registers another
	if ended.KeyID == stolen.KeyID {
		t.Fatal("signed with a revoked key")
	}
	checkReceipt(t, api, before, true)
	// One of its keys has ended already. It still has the private key and could date a receipt back.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, ended.KeyID)
	if err := trusted.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	_, fromLast := stampOne(t, bad)

	// It has one registration under way that waits for the lock behind the operator.
	hold, err := root.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err := hold.ExecContext(ctx, `SELECT kypost_receipt.contain_signers($1, clock_timestamp() - interval '1 hour')`, "nobody"); err == nil {
		t.Fatal("contained without a trusted server")
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	hold, err = root.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var revoked int
	if err := hold.QueryRowContext(ctx, `SELECT kypost_receipt.contain_signers($1, clock_timestamp() - interval '1 hour')`, good.KeyID).Scan(&revoked); err != nil || revoked != 2 {
		t.Fatalf("revoked %d keys: %v", revoked, err)
	}
	late := make(chan error, 1)
	go func() {
		_, err := bad.db.ExecContext(ctx, `SELECT kypost_receipt.register_key($1,$2)`, randomID(), make([]byte, 32))
		late <- err
	}()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		if err := root.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
		    AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := hold.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-late; err == nil || !strings.Contains(err.Error(), "registering receipt keys is blocked") {
		t.Fatalf("a waiting registration: %v", err)
	}
	if headers, err := bad.Stamp(ctx, []Payload{sample(time.Now(), "")}); err == nil || len(headers) != 0 {
		t.Fatalf("the contained server signed %d receipts: %v", len(headers), err)
	}
	for _, header := range []string{fromBad, before, fromLast} {
		checkReceipt(t, api, header, false)
	}
	if n := count(t, api, "state='active'"); n != 1 {
		t.Fatalf("%d active keys", n)
	}
	// The other server signs on without a break, and its earlier receipts count.
	if again, header := stampOne(t, trusted); again.KeyID != good.KeyID {
		t.Fatal("the trusted server changed its key")
	} else {
		checkReceipt(t, api, header, true)
	}
	checkReceipt(t, api, fromGood, true)
	// After the password change the set-up lets servers register again.
	setup(t, root, currentUser(t, api), currentUser(t, trusted.db))
	_, header := stampOne(t, bad)
	checkReceipt(t, api, header, true)
	checkReceipt(t, api, fromBad, false)
}

// fillKeys adds n active keys with leases, as if one server had registered them.
func fillKeys(t *testing.T, root *sql.DB, n int, published, signed string) {
	t.Helper()
	mustExec(t, root, `WITH k AS (INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at,activated_at,last_signed_t)
	    SELECT md5($1 || n), decode(repeat('ab',32),'hex'), 'active', `+published+`, `+published+`, `+signed+`
	    FROM generate_series(1,$2::integer) n RETURNING kid)
	    INSERT INTO kypost_receipt.receipt_signers SELECT kid, kid, clock_timestamp()+interval '10 minutes' FROM k`, randomID(), n)
}

// A server that starts again and again neither fills the table nor keeps another server out.
func TestPostgresReceiptCrashLoop(t *testing.T) {
	s, api, root := pgSigner(t)
	ctx := t.Context()
	used, header := stampOne(t, s)

	fillKeys(t, root, 100, "clock_timestamp()", "NULL")
	loop := cellSigner(t, s, root)
	for range 3 {
		if err := loop.renew(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, api, "last_signed_t IS NULL"); n != 64 {
		t.Fatalf("%d unused keys", n)
	}
	if again, _ := stampOne(t, s); again.KeyID != used.KeyID {
		t.Fatal("a crash loop took a live server's key")
	}
	// Without its lease an unused key goes at once: it signed nothing.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp() WHERE signer_id=$1`, loop.kid)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, loop.kid); state != "" {
		t.Fatalf("an unused key without a lease is %q", state)
	}
	// A server whose unused key was dropped just registers again.
	for range 2 {
		if err := loop.renew(ctx); err != nil {
			t.Fatal(err)
		}
	}
	idle := cellSigner(t, s, root)
	if err := idle.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET published_at=published_at-interval '1 minute' WHERE kid=$1`, idle.kid)
	if err := loop.renew(ctx); err != nil {
		t.Fatal(err)
	}
	if state, _ := keyState(t, api, idle.kid); state != "" {
		t.Fatalf("the oldest unused key is %q", state)
	}
	_, fresh := stampOne(t, idle)
	checkReceipt(t, api, fresh, true)

	yesterday := "now()-interval '1 day'"
	fillKeys(t, root, 50_000, yesterday, yesterday)
	if err := loop.renew(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "true"); n != 50_000 {
		t.Fatalf("%d keys", n)
	}
	checkReceipt(t, api, header, true)
	checkReceipt(t, api, fresh, true)
}

// A server that was taken over registers and uses as many keys as it can.
func TestPostgresReceiptFlood(t *testing.T) {
	s, api, root := pgSigner(t)
	ctx := t.Context()
	used, header := stampOne(t, s)
	loop := cellSigner(t, s, root)
	// A server that was taken over fills the table with live keys that have just signed. Receipts of another
	// server's earlier key still verify; a revoked key goes first, however long it was in use.
	mustExec(t, root, `DELETE FROM kypost_receipt.receipt_signers WHERE signer_id=$1`, used.KeyID)
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET state='verify_only', published_at=published_at-interval '1 hour' WHERE kid=$1`, used.KeyID)
	mustExec(t, root, `INSERT INTO kypost_receipt.receipt_verify_keys (kid,public_key,state,published_at,activated_at,last_signed_t)
	    VALUES ('revoked',decode(repeat('ab',32),'hex'),'revoked',now()-interval '9 days',now()-interval '9 days',now())`)
	fillKeys(t, root, 50_000, "now()-interval '1 minute'", "now()")
	if err := loop.renew(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "true"); n != 50_000 {
		t.Fatalf("%d keys", n)
	}
	checkReceipt(t, api, header, true)
	if state, _ := keyState(t, api, "revoked"); state != "" {
		t.Fatalf("the revoked key is %q", state)
	}

	// Cleaning up after it goes in steps, and registering goes on in between.
	// Not for the keys that never signed: a run deletes those, and whether their random IDs come first is chance.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp()-interval '1 hour'
	    WHERE active_kid IN (SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE last_signed_t IS NOT NULL)`)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "state='verify_only'"); n != 1001 { // and used.KeyID
		t.Fatalf("one run ended %d keys", n)
	}
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET last_signed_t=last_signed_t-interval '31 days', published_at=published_at-interval '31 days' WHERE state='verify_only' AND kid<>$1;`, used.KeyID)
	mustExec(t, root, `UPDATE kypost_receipt.receipt_signers SET lease_until=clock_timestamp()+interval '1 hour'`)
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET state='verify_only', last_signed_t=last_signed_t-interval '31 days', published_at=published_at-interval '31 days'
	    WHERE kid IN (SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state='active' LIMIT 500)`)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, api, "true"); n != 49_000 {
		t.Fatalf("%d keys are left after one run", n)
	}

	// Containing it stops every other signer at once and revokes in steps.
	good, _ := stampOne(t, s)
	contain := func(want int) {
		t.Helper()
		var revoked, leases int
		if err := root.QueryRow(`SELECT kypost_receipt.contain_signers($1, clock_timestamp()-interval '1 hour')`, good.KeyID).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if err := root.QueryRow(`SELECT count(*) FROM kypost_receipt.receipt_signers`).Scan(&leases); err != nil {
			t.Fatal(err)
		}
		if revoked != want || leases != 1 {
			t.Fatalf("revoked %d keys, want %d; %d leases", revoked, want, leases)
		}
	}
	contain(1000)
	mustExec(t, root, `DELETE FROM kypost_receipt.receipt_verify_keys WHERE state<>'revoked' AND kid<>$1
	    AND kid NOT IN (SELECT kid FROM kypost_receipt.receipt_verify_keys WHERE state='active' AND kid<>$1 LIMIT 300)`, good.KeyID)
	contain(300)
	contain(0)
	if after, _ := stampOne(t, s); after.KeyID != good.KeyID {
		t.Fatal("the trusted server lost its key")
	}
}

// A database that was restored to an earlier moment, and a clock that was set back.
func TestPostgresReceiptRestoreAndClock(t *testing.T) {
	s, api, root := pgSigner(t)
	other := cellSigner(t, s, root)
	_, kept := stampOne(t, other)
	lost, header := stampOne(t, s)
	mustExec(t, root, `DELETE FROM kypost_receipt.receipt_signers WHERE signer_id=$1`, lost.KeyID)
	mustExec(t, root, `DELETE FROM kypost_receipt.receipt_verify_keys WHERE kid=$1`, lost.KeyID)
	if err := s.Heartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	next, fresh := stampOne(t, s)
	if next.KeyID == lost.KeyID {
		t.Fatal("signed with a key that the restored copy lacks")
	}
	checkReceipt(t, api, header, false)
	checkReceipt(t, api, kept, true)
	checkReceipt(t, api, fresh, true)

	// An operator may also have changed the row by hand, with the lease still there.
	mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET state='revoked' WHERE kid=$1`, next.KeyID)
	if p, _ := stampOne(t, s); p.KeyID == next.KeyID {
		t.Fatal("signed with a key that isn't active")
	} else {
		next = p
	}

	// Seen from the key, the clock went back: within the verifier's tolerance it goes on, beyond it a new key signs.
	for _, tc := range []struct {
		ahead string
		same  bool
	}{{"4 minutes", true}, {"6 minutes", false}} {
		mustExec(t, root, `UPDATE kypost_receipt.receipt_verify_keys SET activated_at=clock_timestamp()+$2::interval,
		    last_signed_t=clock_timestamp()+$2::interval WHERE kid=$1`, next.KeyID, tc.ahead)
		p, header := stampOne(t, s)
		if same := p.KeyID == next.KeyID; same != tc.same {
			t.Fatalf("clock back by %s: same key %t", tc.ahead, same)
		}
		checkReceipt(t, api, header, true)
		if _, last := keyState(t, api, next.KeyID); last.Time.Before(time.Now().Add(time.Minute)) {
			t.Fatal("a clock step back shortened the time that earlier receipts count")
		}
	}
}

func TestPostgresReceiptLockID(t *testing.T) {
	_, _, root := pgSigner(t)
	for _, kid := range []string{"shared", randomID(), randomID(), randomID(), randomID()} {
		var id int64
		if err := root.QueryRow(`SELECT kypost_receipt.key_lock_id($1)`, kid).Scan(&id); err != nil || id != keyLockID(kid) {
			t.Fatalf("lock of %s: %d, want %d: %v", kid, id, keyLockID(kid), err)
		}
	}
}

// A cell without receiving servers has the empty tables only, made by its operator: no functions and no signer.
func TestPostgresReceiptReaderWithoutSigner(t *testing.T) {
	_, api, root := pgSigner(t)
	mustExec(t, root, `DO $$ DECLARE f regprocedure; BEGIN
	    FOR f IN SELECT oid FROM pg_proc WHERE pronamespace='kypost_receipt'::regnamespace LOOP
	        EXECUTE 'DROP FUNCTION ' || f;
	    END LOOP; END $$`)
	if err := CheckAPI(t.Context(), api); err != nil {
		t.Fatal(err)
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
