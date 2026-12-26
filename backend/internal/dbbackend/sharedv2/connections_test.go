package sharedv2_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
)

// A query on the wrong connection is refused by the database or finds nothing; no code
// checks which one it is on.
func TestAQueryOnTheWrongConnectionFailsClosed(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	serve(t)
	dbbackend.SetURLsForTest(t, e.roleURL("kypost_system"), e.roleURL("kypost"))
	if err := dbbackend.Check(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	stores, err := dbbackend.Pool("kypost_state", false)
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()
	// An account has no database of its own here, so code that still asks for one is refused.
	if db, err := dbbackend.Open(filepath.Join(os.Getenv("STATE_DIR"), "users", "userA", "state.db"), dbbackend.Options{Create: true}); err == nil || !strings.Contains(err.Error(), "no database of its own") {
		t.Errorf("an account's own store: %v %v", db, err)
	}
	if err := stores.QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 2 {
		t.Errorf("a store's handle sees %d sessions (%v), want both tenants'", n, err)
	}
	for _, q := range []string{
		`SELECT count(*) FROM kypost_mail.messages`, `SELECT count(*) FROM kypost_mail.outbox`,
		`SELECT count(*) FROM kypost_user_state.decisions`, `SELECT count(*) FROM kypost_rls.scope_keys`,
		`UPDATE kypost_mail.messages SET subject = '' RETURNING 1`,
	} {
		if err := stores.QueryRowContext(ctx, q).Scan(&n); sqlState(err) != "42501" {
			t.Errorf("a store's handle, %s: %v, want it refused", q, err)
		}
	}
	// Even with a capability: the policies are for the role kypost.
	if _, err := stores.ExecContext(ctx, `SELECT * FROM kypost_rls.verified_mailbox_cap()`); sqlState(err) != "42501" {
		t.Errorf("a store's handle verifies a capability: %v", err)
	}

	in := func(what string, s dbbackend.Scope, q string, want int) {
		t.Helper()
		if err := dbbackend.ScopedTx(ctx, s, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, q).Scan(&n)
		}); err != nil || n != want {
			t.Errorf("%s: %d rows (%v), want %d", what, n, err, want)
		}
	}
	mail := dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA", EntityID: "mbxA"}
	user := dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "userA"}
	in("mail in its scope", mail, `SELECT count(*) FROM kypost_mail.messages`, 2)
	in("every session, in a user's scope", user, `SELECT count(*) FROM kypost_state.sessions`, 1)
	in("every session, in a mailbox's scope", mail, `SELECT count(*) FROM kypost_state.sessions`, 0)
	if err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM kypost_state.sessions`).Scan(&n)
	}); err != nil || n != 0 {
		t.Errorf("every session, without a scope: %d (%v)", n, err)
	}
}

func TestServingNeedsBothRolesOnOneDatabase(t *testing.T) {
	e := setup(t)
	serve(t)
	other, err := url.Parse(dbbackend.FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	legacy := other.String()
	other.User = url.User("kypost")
	system, tenant := e.roleURL("kypost_system"), e.roleURL("kypost")
	for name, x := range map[string]struct {
		system, tenant string
		want           error
	}{
		"both roles":            {system, tenant, nil},
		"swapped":               {tenant, system, dbbackend.ErrRoles},
		"one role twice":        {system, system, dbbackend.ErrRoles},
		"only the runtime role": {tenant, tenant, dbbackend.ErrRoles},
		"a superuser":           {e.url, tenant, dbbackend.ErrRoles},
		"a superuser's tenants": {system, e.url, dbbackend.ErrRoles},
		"another database":      {system, other.String(), dbbackend.ErrRoles},
		"today's layout":        {legacy, tenant, dbbackend.ErrRoles},
		"today's layout, alone": {legacy, legacy, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dbbackend.SetURLsForTest(t, x.system, x.tenant)
			if err := dbbackend.Check(t.Context()); !errors.Is(err, x.want) {
				t.Errorf("%v, want %v", err, x.want)
			}
		})
	}
}

// serve makes the process serve the shared_v2 layout until the test ends.
func serve(t *testing.T) {
	t.Helper()
	release, err := sharedv2.Release()
	if err != nil {
		t.Fatal(err)
	}
	dbbackend.ServeSharedLayout(release)
	t.Cleanup(func() { dbbackend.ServeSharedLayout("") })
}
