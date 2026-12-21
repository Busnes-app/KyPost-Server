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
	const session = `SELECT org_id, scope_id FROM kypost_state.sys_resolve_session($1)`
	const login = `SELECT org_id, scope_id FROM kypost_volumes.sys_resolve_login($1, $2, $3, $4)`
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
		{"sign-in by subject", login, []any{"https://id", "s1", "", "scope"}, "orgA", "u1"},
		{"sign-in by username", login, []any{"", "", "alice", "scope"}, "orgA", "u1"},
		{"sign-in for the mailbox", login, []any{"https://id", "s1", "", "mailbox"}, "orgA", "u1"},
		{"wrong issuer", login, []any{"https://other", "s1", "", "scope"}, "", ""},
		{"unknown subject, known username", login, []any{"https://id", "nope", "alice", "scope"}, "", ""},
		{"unknown username", login, []any{"", "", "nobody", "scope"}, "", ""},
		{"empty username", login, []any{"", "", "", "scope"}, "", ""},
		{"unbound account", login, []any{"", "", "carol", "scope"}, "", ""},
	} {
		got, err := bootstrap(step{c.q, c.args}, step{visible, nil})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got[0] != [2]string{c.org, c.scope} {
			t.Errorf("%s: resolved %q, want (%q, %q)", c.name, got[0], c.org, c.scope)
		}
		// Bound, a scope capability sees that account's sessions and
		// documents; a mailbox capability, and no capability, see platform
		// documents only.
		want := [2]string{"", "native-domains.json"}
		if c.org == "orgA" && (len(c.args) < 4 || c.args[3] == "scope") {
			want = [2]string{"live1,old1", "native-domains.json,users/u1/x.json"}
		} else if c.org == "orgB" {
			want = [2]string{"live2", "native-domains.json"}
		}
		if got[1] != want {
			t.Errorf("%s: sees %q, want %q", c.name, got[1], want)
		}
	}

	// Only the resolvers bind: the runtime cannot call the binder, and a
	// resolved transaction cannot be moved to another (org, entity), by
	// either resolver. The same identity may move between its own mailbox
	// and scope capabilities, as admission does.
	if _, err := bootstrap(step{`SELECT kypost_rls.bind_capability('scope', 'orgB', 'u2'), '', ''`, nil}); sqlState(err) != "42501" {
		t.Errorf("binding without a resolver: %v, want 42501", err)
	}
	for _, c := range []struct {
		name   string
		second step
	}{
		{"another session", step{session, []any{"live2"}}},
		{"another sign-in", step{login, []any{"https://id", "s2", "", "scope"}}},
	} {
		if _, err := bootstrap(step{session, []any{"live1"}}, c.second); sqlState(err) != "42501" {
			t.Errorf("rebinding to %s: %v, want 42501", c.name, err)
		}
	}
	got, err := bootstrap(step{login, []any{"https://id", "s1", "", "mailbox"}}, step{login, []any{"https://id", "s1", "", "scope"}}, step{visible, nil})
	if err != nil || got[2] != [2]string{"live1,old1", "native-domains.json,users/u1/x.json"} {
		t.Errorf("mailbox then scope of one account: %q, %v", got, err)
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
	for _, s := range []step{{session, []any{"live1"}}, {login, []any{"", "", "alice", "scope"}}} {
		got, err := bootstrap(s, step{visible, nil})
		if err != nil || got[0] != [2]string{} || got[1] != [2]string{"", "native-domains.json"} {
			t.Errorf("%v with two bindings: %q, %v; want no row and nothing bound", s.args, got, err)
		}
	}
}

// The documents table stores only canonical paths, so platform_read's
// first-segment test cannot be sidestepped by spelling.
func TestDocumentPathsAreCanonical(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	for _, path := range []string{"/users/u1/x.json", "Users/u1/x.json", "USERS/x", "Mailboxes/m/x", "PICKUP/x",
		"a/../users/x", "./users/x", "users//x", "users/x/", "", "users/./x"} {
		_, err := e.Super.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, path)
		if sqlState(err) != "23514" {
			t.Errorf("%q: %v, want a check violation", path, err)
		}
	}
	for _, path := range []string{"users/u1/x.json", "usersx/y", "native-domains.json"} {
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
