package sharedv2_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

// The bootstrap resolvers (#13, #14) map a credential to the opaque scope it
// belongs to and bind the transaction to exactly that scope, in SQL: an
// unknown or expired key, a wrong issuer, an account without an org binding
// and a key matching two bindings all look the same and bind nothing. The
// runtime cannot bind a bootstrap transaction itself, nor move a resolved
// one to another scope, and a bound transaction sees only its scope's rows.
func TestBootstrapResolversBindOnlyWhatTheyResolve(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now().UnixMilli()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgA'), ('u2', 'orgB')`, nil},
		{`INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES
 ('u1', 'alice', 'https://id', 's1', '\x7b7d'), ('u2', 'bob', 'https://id', 's2', '\x7b7d'), ('u3', 'carol', NULL, NULL, '\x7b7d')`, nil},
		{`INSERT INTO kypost_state.sessions (token_hash, user_id, data, expires_at) VALUES
 ('live1', 'u1', '{}', $1), ('old1', 'u1', '{}', $2), ('live2', 'u2', '{}', $1), ('live3', 'u3', '{}', $1)`, []any{now + 60_000, now - 1}},
		// The last row is a platform row at a user path, as only a superuser
		// could write it: the runtime role never sees it.
		{`INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES
 ('config', 'native-domains.json', NULL, '\x7b7d', 0), ('state', 'users/u1/x.json', 'u1', '\x00', 0),
 ('state', 'users/u2/forged.json', NULL, '\x00', 0)`, nil},
	} {
		if _, err := e.Super.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}

	// bootstrap runs one bootstrap transaction: BEGIN and the queries in one
	// batch, as a caller does. Each query's result is the resolved scope when
	// it is a resolver, else what the transaction sees.
	const visible = `SELECT (SELECT coalesce(string_agg(token_hash, ',' ORDER BY token_hash), '') FROM kypost_state.sessions),
 (SELECT string_agg(path, ',' ORDER BY path) FROM kypost_volumes.documents)`
	type step struct {
		q    string
		args []any
	}
	bootstrap := func(steps ...step) (got [][2]string, err error) {
		t.Helper()
		err = dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
			defer func() { _, _ = c.Exec(ctx, "ROLLBACK") }()
			b := &pgx.Batch{}
			b.Queue(dbbackend.BootstrapBegin)
			for _, s := range steps {
				b.Queue(s.q, s.args...)
			}
			br := c.SendBatch(ctx, b)
			defer br.Close()
			if _, err := br.Exec(); err != nil {
				return err
			}
			for range steps {
				rows, err := br.Query()
				if err != nil {
					return err
				}
				a, b, _, err := dbbackend.ResolvedScope(rows)
				if err != nil {
					return err
				}
				got = append(got, [2]string{a, b})
			}
			return nil
		})
		return got, err
	}
	const session = `SELECT org_id, scope_id FROM kypost_state.sys_resolve_session($1, $2, $3)`
	const login = `SELECT org_id, scope_id FROM kypost_volumes.sys_resolve_login($1, $2, $3, $4, $5, $6)`
	// sess and signin carry the runtime's proof (dbbackend.SessionProof,
	// LoginProof), made with the scope key the test's SECRET_DIR holds.
	sess := func(token string) step {
		t.Helper()
		exp, proof, err := dbbackend.SessionProof(token)
		if err != nil {
			t.Fatal(err)
		}
		return step{session, []any{token, exp, proof}}
	}
	signin := func(issuer, subject, username string, kind dbbackend.ScopeKind) step {
		t.Helper()
		exp, proof, err := dbbackend.LoginProof(issuer, subject, username, kind)
		if err != nil {
			t.Fatal(err)
		}
		return step{login, []any{issuer, subject, username, string(kind), exp, proof}}
	}
	const scope, mbx = dbbackend.ScopeState, dbbackend.ScopeMailbox
	u1Sees := [2]string{"live1,old1", "native-domains.json,users/u1/x.json"}
	nothing := [2]string{"", "native-domains.json"}
	for _, c := range []struct {
		name       string
		s          step
		org, scope string
		sees       [2]string
	}{
		{"live session", sess("live1"), "orgA", "u1", u1Sees},
		{"another org's session", sess("live2"), "orgB", "u2", [2]string{"live2", "native-domains.json"}},
		{"expired session", sess("old1"), "", "", nothing},
		{"unknown session", sess("nope"), "", "", nothing},
		{"session of an unbound account", sess("live3"), "", "", nothing},
		{"sign-in by subject", signin("https://id", "s1", "", scope), "orgA", "u1", u1Sees},
		{"sign-in by username", signin("", "", "alice", scope), "orgA", "u1", u1Sees},
		// A mailbox capability sees no sessions or documents.
		{"sign-in for the mailbox", signin("https://id", "s1", "", mbx), "orgA", "u1", nothing},
		{"wrong issuer", signin("https://other", "s1", "", scope), "", "", nothing},
		{"unknown subject, known username", signin("https://id", "nope", "alice", scope), "", "", nothing},
		{"unknown username", signin("", "", "nobody", scope), "", "", nothing},
		{"empty username", signin("", "", "", scope), "", "", nothing},
		{"unbound account", signin("", "", "carol", scope), "", "", nothing},
	} {
		got, err := bootstrap(c.s, step{visible, nil})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got[0] != [2]string{c.org, c.scope} || got[1] != c.sees {
			t.Errorf("%s: resolved %q and sees %q, want (%q, %q) seeing %q", c.name, got[0], got[1], c.org, c.scope, c.sees)
		}
	}

	// A resolver binds only for a caller holding the scope key: SQL run as
	// kypost with a known identity and a missing, wrong, stale or
	// misdirected proof resolves and binds nothing, as an unknown key does.
	sec := time.Now().Unix()
	prove := func(k dbbackend.ScopeKey, label string, exp int64, fields ...string) string {
		var b []byte
		for _, f := range append([]string{label}, fields...) {
			b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
			b = append(b, f...)
		}
		b = binary.BigEndian.AppendUint64(b, uint64(exp))
		b = binary.BigEndian.AppendUint16(b, uint16(k.ID))
		m := hmac.New(sha256.New, k.Secret)
		m.Write(b)
		return strconv.Itoa(int(k.ID)) + "." + hex.EncodeToString(m.Sum(nil))
	}
	u1Login := func(k dbbackend.ScopeKey, label string, exp int64, kind string) step {
		return step{login, []any{"https://id", "s1", "", "scope", exp, prove(k, label, exp, "https://id", "s1", "", kind)}}
	}
	key := e.ScopeKey
	for _, c := range []struct {
		name string
		s    step
	}{
		{"no proof", step{login, []any{"https://id", "s1", "", "scope", sec + 20, ""}}},
		{"a malformed proof", step{login, []any{"https://id", "s1", "", "scope", sec + 20, "1.xyz"}}},
		{"a wrong proof", step{login, []any{"https://id", "s1", "", "scope", sec + 20, "1." + strings.Repeat("0", 64)}}},
		{"an expired proof", u1Login(key, "login-v1", sec-1, "scope")},
		{"a proof over 30 s ahead", u1Login(key, "login-v1", sec+90, "scope")},
		{"another kind's proof", u1Login(key, "login-v1", sec+20, "mailbox")},
		{"a session proof", u1Login(key, "session-v1", sec+20, "scope")},
		{"another identity's proof", step{login, []any{"https://id", "s1", "", "scope", sec + 20, prove(key, "login-v1", sec+20, "https://id", "s2", "", "scope")}}},
		{"a proof under an unknown key", u1Login(dbbackend.ScopeKey{ID: 9, Secret: key.Secret}, "login-v1", sec+20, "scope")},
		{"a session without proof", step{session, []any{"live1", sec + 20, ""}}},
		{"another session's proof", step{session, []any{"live1", sec + 20, prove(key, "session-v1", sec+20, "live2")}}},
	} {
		got, err := bootstrap(c.s, step{visible, nil})
		if err != nil || got[0] != [2]string{} || got[1] != nothing {
			t.Errorf("%s: resolved %q and sees %q (%v); want no row and nothing bound", c.name, got[0], got[1], err)
		}
	}
	soon := time.Now().Unix() + 1
	if got, err := bootstrap(step{`SELECT pg_catalog.pg_sleep(2.1)::text, ''`, nil}, u1Login(key, "login-v1", soon, "scope")); err != nil || got[1] != [2]string{} {
		t.Errorf("a proof that expired in an open transaction: %q, %v", got, err)
	}
	if got, err := bootstrap(u1Login(key, "login-v1", sec+20, "scope"), step{visible, nil}); err != nil || got[1] != u1Sees {
		t.Errorf("an independently made proof: %q, %v", got, err)
	}

	// Only the resolvers bind: the runtime cannot call the binder or the
	// proof check, and a resolved transaction cannot be moved to another
	// (org, entity), by either resolver. The same identity may move
	// between its own mailbox and scope capabilities, as admission does.
	for _, q := range []string{
		`SELECT kypost_rls.bind_capability('scope', 'orgB', 'u2'), '', ''`,
		`SELECT kypost_rls.verify_proof('login-v1', ARRAY['x'], 0, ''), ''`,
	} {
		if _, err := bootstrap(step{q, nil}); sqlState(err) != "42501" {
			t.Errorf("%s: %v, want 42501", q, err)
		}
	}
	for _, c := range []struct {
		name   string
		second step
	}{
		{"another session", sess("live2")},
		{"another sign-in", signin("https://id", "s2", "", scope)},
	} {
		if _, err := bootstrap(sess("live1"), c.second); sqlState(err) != "42501" {
			t.Errorf("rebinding to %s: %v, want 42501", c.name, err)
		}
	}
	got, err := bootstrap(signin("https://id", "s1", "", mbx), signin("https://id", "s1", "", scope), step{visible, nil})
	if err != nil || got[2] != u1Sees {
		t.Errorf("mailbox then scope of one account: %q, %v", got, err)
	}

	// Key rotation: a proof under any active key resolves, and one under a
	// deactivated key no longer does. A key deactivated mid-transaction
	// stops the capability it signed at the next statement.
	key2 := dbbackend.ScopeKey{ID: 2, Secret: []byte(strings.Repeat("k", 32))}
	ipad, opad := key2.Pads()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_rls.scope_keys (key_id, secret, ipad, opad, active, expires_at) VALUES (2, $1, $2, $3, true, 0)`,
		key2.Secret, ipad, opad); err != nil {
		t.Fatal(err)
	}
	for _, k := range []dbbackend.ScopeKey{key, key2} {
		if got, err := bootstrap(u1Login(k, "login-v1", sec+20, "scope"), step{visible, nil}); err != nil || got[1] != u1Sees {
			t.Errorf("a proof under active key %d: %q, %v", k.ID, got, err)
		}
	}
	err = dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
		defer func() { _, _ = c.Exec(ctx, "ROLLBACK") }()
		seen := func() (sees [2]string) {
			_ = c.QueryRow(ctx, visible).Scan(&sees[0], &sees[1])
			return sees
		}
		r := u1Login(key, "login-v1", sec+20, "scope") // the binder signs with key 2, the newest
		if _, err := c.Exec(ctx, dbbackend.BootstrapBegin); err != nil {
			return err
		}
		if _, err := c.Exec(ctx, r.q, r.args...); err != nil {
			return err
		}
		if got := seen(); got != u1Sees {
			t.Errorf("bound under key 2: sees %q", got)
		}
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_rls.scope_keys SET active = false WHERE key_id = 2`); err != nil {
			return err
		}
		if got := seen(); got != nothing {
			t.Errorf("after key 2 was deactivated mid-transaction: sees %q, want nothing", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bootstrap(u1Login(key2, "login-v1", sec+20, "scope"), step{visible, nil}); err != nil || got[0] != [2]string{} {
		t.Errorf("a proof under deactivated key 2: %q, %v", got, err)
	}

	// A caller never picks among rows: two rows are ErrResolverRows.
	if _, err := bootstrap(step{`SELECT * FROM (VALUES ('orgA', 'u1'), ('orgB', 'u1')) AS v`, nil}); !errors.Is(err, dbbackend.ErrResolverRows) {
		t.Errorf("two resolver rows: %v, want ErrResolverRows", err)
	}
	// Were a lookup key ever bound twice, the resolvers match nothing
	// rather than pick an org. (Provisioning refuses a database without
	// the unique keys; TestProvisionRequiresUniqueLookupKeys.)
	for _, q := range []string{
		`ALTER TABLE kypost_tenancy.user_orgs DROP CONSTRAINT user_orgs_pkey`,
		`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgB')`,
	} {
		if _, err := e.Super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, s := range []step{sess("live1"), signin("", "", "alice", scope)} {
		got, err := bootstrap(s, step{visible, nil})
		if err != nil || got[0] != [2]string{} || got[1] != nothing {
			t.Errorf("%v with two bindings: %q, %v; want no row and nothing bound", s.args[:1], got, err)
		}
	}
}

// The documents table stores only canonical paths, so platform_read's
// first-segment test cannot be sidestepped by spelling.
func TestDocumentPathsAreCanonical(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	for _, path := range []string{"/users/u1/x.json", "Users/u1/x.json", "USERS/x", "Mailboxes/m/x", "PICKUP/x",
		"a/../users/x", "./users/x", "users//x", "users/x/", "", "users/./x",
		"%75sers/x", "user%73/x", "u%2fsers/x", "ｕsers/x", "us ers/x", "users\\x/y"} {
		_, err := e.Super.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, path)
		if sqlState(err) != "23514" {
			t.Errorf("%q: %v, want a check violation", path, err)
		}
	}
	for _, path := range []string{"users/u1/x.json", "usersx/y", "native-domains.json", "orgs/o1/a%20b.json"} {
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
}

func TestPlatformDocumentsAreReadOnly(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES
 ('config', 'native-domains.json', NULL, '\x7b7d', 0), ('state', 'users/u1/x.json', 'u1', '\x00', 0)`); err != nil {
		t.Fatal(err)
	}
	// The runtime role reads platform documents but never writes one: not at
	// a platform path, not at a user, mailbox or pickup path, and a user
	// document cannot be turned into one.
	u1 := dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "u1"}
	for _, path := range []string{"native-domains-2.json", "users/u1/y.json", "mailboxes/m/y.json", "pickup/y.json"} {
		err := dbbackend.ScopedTx(ctx, u1, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, path)
			return err
		})
		if code := sqlState(err); code != "42501" {
			t.Errorf("platform document at %s: %v, want 42501", path, err)
		}
	}
	err := dbbackend.ScopedTx(ctx, u1, dbbackend.TxOptions{},
		func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE kypost_volumes.documents SET owner = NULL WHERE path = 'users/u1/x.json'`)
			return err
		})
	if code := sqlState(err); code != "42501" {
		t.Errorf("unowning a user document: %v, want 42501", err)
	}
	for _, q := range []string{
		`UPDATE kypost_volumes.documents SET body = '\x01' WHERE path = 'native-domains.json'`,
		`UPDATE kypost_volumes.documents SET owner = 'u1' WHERE path = 'native-domains.json'`,
		`DELETE FROM kypost_volumes.documents WHERE path = 'native-domains.json'`,
	} {
		var n int64
		err := dbbackend.ScopedTx(ctx, u1, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, q)
			n = tag.RowsAffected()
			return err
		})
		if err != nil || n != 0 {
			t.Errorf("%s: %d rows, %v; want none", q, n, err)
		}
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_volumes.documents WHERE path = 'native-domains.json' AND owner IS NULL AND body = '\x7b7d'`); got != 1 {
		t.Errorf("platform document changed under a capability")
	}
}

// Work an earlier test left behind reaches the database only once it is provisioned.
func TestSetupKeepsEarlierWorkOut(t *testing.T) {
	dbbackend.RequirePostgres(t)
	defer dbbackend.OweEveryForTest(time.Millisecond)()
	var over atomic.Bool
	defer over.Store(true)
	dbbackend.Owe(func(ctx context.Context) error {
		if over.Load() {
			return nil
		}
		_ = dbbackend.Check(ctx)
		return errors.New("still owed")
	})
	sharedv2test.Setup(t)
}
