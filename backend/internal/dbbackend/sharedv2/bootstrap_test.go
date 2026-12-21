package sharedv2_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

// The bootstrap resolvers (#13, #14) map a credential to the opaque scope it
// belongs to and nothing else: an unknown or expired key, a wrong issuer and
// an account without an org binding all look the same, a bootstrap
// transaction reads no tenant row until it binds the resolved scope, and
// binding it reveals only that scope's rows.
func TestBootstrapResolversAndBind(t *testing.T) {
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

	// resolve runs q in a bootstrap transaction: BEGIN and the resolver in
	// one batch, as a caller does.
	resolve := func(q string, args ...any) (org, scope string) {
		t.Helper()
		err := dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
			defer func() { _, _ = c.Exec(ctx, "ROLLBACK") }()
			b := &pgx.Batch{}
			b.Queue(dbbackend.BootstrapBegin)
			b.Queue(q, args...)
			br := c.SendBatch(ctx, b)
			defer br.Close()
			if _, err := br.Exec(); err != nil {
				return err
			}
			err := br.QueryRow().Scan(&org, &scope)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		})
		if err != nil {
			t.Fatalf("%s %v: %v", q, args, err)
		}
		return org, scope
	}
	const session = `SELECT org_id, scope_id FROM kypost_state.sys_resolve_session($1)`
	const login = `SELECT org_id, scope_id FROM kypost_volumes.sys_resolve_login($1, $2, $3)`
	for _, c := range []struct {
		name, q    string
		args       []any
		org, scope string
	}{
		{"live session", session, []any{"live1"}, "orgA", "u1"},
		{"another org's session", session, []any{"live2"}, "orgB", "u2"},
		{"expired session", session, []any{"old1"}, "", ""},
		{"unknown session", session, []any{"nope"}, "", ""},
		{"session of an unbound account", session, []any{"live3"}, "", ""},
		{"sign-in by subject", login, []any{"https://id", "s1", ""}, "orgA", "u1"},
		{"sign-in by username", login, []any{"", "", "alice"}, "orgA", "u1"},
		{"wrong issuer", login, []any{"https://other", "s1", ""}, "", ""},
		{"unknown subject, known username", login, []any{"https://id", "nope", "alice"}, "", ""},
		{"unknown username", login, []any{"", "", "nobody"}, "", ""},
		{"empty username", login, []any{"", "", ""}, "", ""},
		{"unbound account", login, []any{"", "", "carol"}, "", ""},
	} {
		if org, scope := resolve(c.q, c.args...); org != c.org || scope != c.scope {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.name, org, scope, c.org, c.scope)
		}
	}

	// Unbound, the transaction sees platform documents only; bound to the
	// resolved scope, exactly that account's rows as well. Two round trips.
	err := dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
		b := &pgx.Batch{}
		b.Queue(dbbackend.BootstrapBegin)
		b.Queue(session, "live1")
		b.Queue(`SELECT (SELECT count(*) FROM kypost_state.sessions), (SELECT count(*) FROM kypost_volumes.documents)`)
		br := c.SendBatch(ctx, b)
		var org, scope string
		var sessions, docs int64
		_, err := br.Exec()
		if err == nil {
			err = br.QueryRow().Scan(&org, &scope)
		}
		if err == nil {
			err = br.QueryRow().Scan(&sessions, &docs)
		}
		if cerr := br.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if sessions != 0 || docs != 1 {
			t.Errorf("unbound: %d sessions, %d documents visible, want 0 and the one platform document", sessions, docs)
		}
		q, args, err := dbbackend.Bind(dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: scope})
		if err != nil {
			return err
		}
		b = &pgx.Batch{}
		b.Queue(q, args...)
		b.Queue(`SELECT pg_catalog.string_agg(token_hash, ',' ORDER BY token_hash) FROM kypost_state.sessions`)
		b.Queue(`SELECT pg_catalog.string_agg(path, ',' ORDER BY path) FROM kypost_volumes.documents`)
		b.Queue(`ROLLBACK`)
		br = c.SendBatch(ctx, b)
		defer br.Close()
		if _, err := br.Exec(); err != nil {
			return err
		}
		var tokens, paths string
		if err := br.QueryRow().Scan(&tokens); err != nil {
			return err
		}
		if err := br.QueryRow().Scan(&paths); err != nil {
			return err
		}
		if tokens != "live1,old1" || paths != "native-domains.json,users/u1/x.json" {
			t.Errorf("bound to u1: sessions %q, documents %q", tokens, paths)
		}
		_, err = br.Exec()
		return err
	})
	if err != nil {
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
	err = dbbackend.ScopedTx(ctx, u1, dbbackend.TxOptions{},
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
