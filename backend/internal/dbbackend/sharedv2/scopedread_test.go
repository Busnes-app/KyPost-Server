package sharedv2_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

var mbxB = dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgB", EntityID: "mbxB"}

// subjects lists every message the scope's connection sees, without a condition of its own.
func subjects(ctx context.Context, s dbbackend.Scope) (out []string, err error) {
	err = dbbackend.ScopedRead(ctx, s, func(ctx context.Context, r dbbackend.Reader) error {
		rows, err := r.Query(ctx, `SELECT org_id || ' ' || subject FROM kypost_mail.messages ORDER BY id`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

func TestScopedReadRunsOneReadOnlyQuery(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	var name string
	read := func(q string, args ...any) error {
		return dbbackend.ScopedRead(ctx, mbxA, func(ctx context.Context, r dbbackend.Reader) error {
			return r.QueryRow(ctx, q, args...).Scan(&name)
		})
	}
	if err := read(`SELECT name FROM kypost_mail.folders WHERE mailbox_id = $1`, "mbxA"); err != nil || name != "INBOX" {
		t.Fatalf("one row: %q %v", name, err)
	}
	if err := read(`SELECT name FROM kypost_mail.folders WHERE mailbox_id = $1`, "mbxB"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("another organisation's row: %q %v", name, err)
	}
	if err := read(`INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ('orgA', 'mbxA', 'x') RETURNING name`); sqlState(err) != "25006" {
		t.Fatalf("a write: %v, want 25006", err)
	}
	if err := read(`SELECT nothing`); sqlState(err) != "42703" {
		t.Fatalf("a wrong query: %v, want 42703", err)
	}
	if err := dbbackend.ScopedRead(ctx, mbxA, func(ctx context.Context, r dbbackend.Reader) error {
		if err := r.QueryRow(ctx, `SELECT name FROM kypost_mail.folders`).Scan(&name); err != nil {
			return err
		}
		return r.QueryRow(ctx, `SELECT name FROM kypost_mail.folders`).Scan(&name)
	}); !errors.Is(err, dbbackend.ErrOneQuery) {
		t.Fatalf("a second query: %v", err)
	}
	if err := dbbackend.ScopedRead(ctx, dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA"}, func(context.Context, dbbackend.Reader) error { return nil }); err == nil {
		t.Fatal("a scope without a mailbox was accepted")
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_mail.folders WHERE mailbox_id = 'mbxA'`); n != 1 {
		t.Fatalf("mbxA has %d folders, want INBOX", n)
	}
}

// Two organisations take turns on the only connection, also after every way a read can end.
// Each sees its own mail, and nothing of a scope is left on the connection between two turns.
func TestOrganisationsTakeTurnsOnOneConnection(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	dbbackend.OneConnectionForTest(t)
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	if _, err := e.super.Exec(ctx, `CREATE FUNCTION public.leaves_a_setting() RETURNS text LANGUAGE sql AS
 $$ SELECT set_config('kypost.org_id', 'orgB', false) $$`); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	read := func(ctx context.Context, s dbbackend.Scope, q string, then error) error {
		return dbbackend.ScopedRead(ctx, s, func(ctx context.Context, r dbbackend.Reader) error {
			rows, err := r.Query(ctx, q)
			if err != nil {
				return err
			}
			rows.Next() // and leaves the rest unread
			return errors.Join(rows.Err(), then)
		})
	}
	ends := map[string]func(dbbackend.Scope) error{
		"success":   func(s dbbackend.Scope) error { return read(ctx, s, `SELECT id FROM kypost_mail.messages`, nil) },
		"a refusal": func(s dbbackend.Scope) error { return read(ctx, s, `SELECT id FROM kypost_mail.messages`, refused) },
		"a server error": func(s dbbackend.Scope) error {
			return read(ctx, s, `SELECT 1 / (id - id) FROM kypost_mail.messages`, nil)
		},
		"a session setting": func(s dbbackend.Scope) error {
			return read(ctx, s, `SELECT set_config('kypost.org_id', 'orgB', false)`, nil)
		},
		"a setting made by a function": func(s dbbackend.Scope) error {
			return read(ctx, s, `SELECT $$--$$, public.leaves_a_setting()`, nil)
		},
		"a cancelled request": func(s dbbackend.Scope) error {
			ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancel()
			return read(ctx, s, `SELECT pg_sleep(5)`, nil)
		},
		"no query": func(s dbbackend.Scope) error {
			return dbbackend.ScopedRead(ctx, s, func(context.Context, dbbackend.Reader) error { return nil })
		},
		"a transaction": func(s dbbackend.Scope) error {
			return dbbackend.ScopedTx(ctx, s, dbbackend.TxOptions{ReadOnly: true}, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `SELECT 1`)
				return err
			})
		},
		"a transaction ended with its reset": func(dbbackend.Scope) error {
			return dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
				if _, err := c.Exec(ctx, dbbackend.BootstrapBegin+`; SET LOCAL kypost.org_id = 'orgA'; SELECT set_config('kypost.entity_id', 'x', false)`); err != nil {
					return err
				}
				return pgdialect.RollbackAndReset(ctx, c)
			})
		},
		"a sign-in left open": func(dbbackend.Scope) error {
			return dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
				_, err := c.Exec(ctx, dbbackend.BootstrapBegin+`; SET LOCAL kypost.org_id = 'orgA'`)
				return err
			})
		},
	}
	fails := map[string]bool{"a refusal": true, "a server error": true, "a cancelled request": true}
	left := func(after string) (pid int) {
		t.Helper()
		if err := dbbackend.BootstrapConn(ctx, func(ctx context.Context, c *pgx.Conn) error {
			var settings string
			if err := c.QueryRow(ctx, `SELECT pg_backend_pid(), concat(current_setting('kypost.cap_kind', true), current_setting('kypost.org_id', true),
 current_setting('kypost.entity_id', true), current_setting('kypost.cap_exp', true), current_setting('kypost.cap_sig', true))`).Scan(&pid, &settings); err != nil {
				return err
			}
			if settings != "" {
				t.Errorf("after %s the connection still carries %q", after, settings)
			}
			return nil
		}); err != nil {
			t.Errorf("after %s: %v", after, err)
		}
		return pid
	}
	for what, end := range ends {
		for _, turn := range []struct{ first, next dbbackend.Scope }{{mbxA, mbxB}, {mbxB, mbxA}} {
			before := left("the turns so far")
			if err := end(turn.first); (err != nil) != fails[what] {
				t.Errorf("%s: %v", what, err)
			}
			org := turn.next.OrgID
			if got, err := subjects(ctx, turn.next); err != nil || len(got) != 2 || slices.ContainsFunc(got, func(s string) bool { return s[:4] != org }) {
				t.Errorf("after %s, %s sees %q (%v)", what, org, got, err)
			}
			_ = end(turn.first)
			if kept := left(what) == before; kept != (what != "a cancelled request" && what != "a sign-in left open") {
				t.Errorf("after %s the connection was kept: %t", what, kept)
			}
		}
	}
}

// The same through PgBouncer in transaction mode (KYPOST_TEST_TXPOOLER, its host:port), where the
// organisations' reads come from several client connections and share one server connection.
func TestOrganisationsTakeTurnsThroughAPooler(t *testing.T) {
	pooler := os.Getenv("KYPOST_TEST_TXPOOLER")
	if pooler == "" {
		t.Skip("KYPOST_TEST_TXPOOLER not set")
	}
	e := setup(t)
	ctx := t.Context()
	u, err := url.Parse(e.roleURL("kypost"))
	if err != nil {
		t.Fatal(err)
	}
	u.Host = pooler
	dbbackend.SetURLForTest(t, u.String())
	var pids sync.Map
	var g sync.WaitGroup
	for _, s := range []dbbackend.Scope{mbxA, mbxB, mbxA, mbxB} {
		g.Go(func() {
			for i := range 25 {
				got, err := subjects(ctx, s)
				if err != nil || len(got) != 2 || slices.ContainsFunc(got, func(m string) bool { return m[:4] != s.OrgID }) {
					t.Errorf("%s sees %q (%v)", s.OrgID, got, err)
				}
				query, fails := `SELECT pg_backend_pid()`, i%3 == 2
				if fails {
					query = `SELECT 1 / (id - id)::int FROM kypost_mail.messages`
				}
				var pid int
				err = dbbackend.ScopedRead(ctx, s, func(ctx context.Context, r dbbackend.Reader) error {
					return r.QueryRow(ctx, query).Scan(&pid)
				})
				if fails != (sqlState(err) == "22012") || !fails && err != nil {
					t.Errorf("%s: %v", query, err)
				}
				if !fails {
					pids.Store(pid, true)
				}
			}
		})
	}
	g.Wait()
	n := 0
	pids.Range(func(any, any) bool { n++; return true })
	if n != 1 {
		t.Errorf("%d server connections, want one that both take turns on", n)
	}
}
