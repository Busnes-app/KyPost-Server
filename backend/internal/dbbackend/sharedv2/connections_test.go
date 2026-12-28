package sharedv2_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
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

// A role widened after provisioning stops the next start; put back, it starts again.
func TestServingRefusesWidenedRoles(t *testing.T) {
	e := setup(t)
	serve(t)
	ctx := t.Context()
	release, err := sharedv2test.LockRoles(ctx) // the roles are everybody's
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	between := fmt.Sprintf("kt_between_%x", time.Now().UnixNano())
	defer func() {
		if _, err := e.super.Exec(context.Background(), `DROP OWNED BY `+between+`; DROP ROLE IF EXISTS `+between); err != nil {
			t.Error(err)
		}
	}()
	if _, err := e.super.Exec(ctx, `CREATE ROLE `+between); err != nil {
		t.Fatal(err)
	}
	// The weekly partitions that a running server adds and drops are no difference.
	const week = "kypost_user_state.decisions_w1"
	if _, err := e.super.Exec(ctx, `SELECT kypost_user_state.sys_rotate_decision_partitions();
		CREATE TABLE `+week+` PARTITION OF kypost_user_state.decisions FOR VALUES FROM (604800) TO (1209600);
		ALTER TABLE `+week+` OWNER TO kypost_owner`); err != nil {
		t.Fatal(err)
	}
	var super string
	if err := e.super.QueryRow(ctx, `SELECT quote_ident(pg_get_userbyid(datdba)) FROM pg_database WHERE datname = current_database()`).Scan(&super); err != nil {
		t.Fatal(err)
	}
	// Who may connect is the operator's business, and so are objects of theirs that give everybody
	// nothing, or no more than a new function does.
	if _, err := e.super.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pg_stat_statements; CREATE SCHEMA theirs; GRANT USAGE ON SCHEMA theirs TO PUBLIC;
		CREATE TABLE theirs.numbers (n INT); GRANT SELECT ON theirs.numbers TO `+between+`;
		CREATE FUNCTION theirs.one() RETURNS INT LANGUAGE sql AS 'SELECT 1'; GRANT EXECUTE ON FUNCTION theirs.one() TO `+between+`;
		CREATE FUNCTION theirs.lookup() RETURNS INT LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
		REVOKE EXECUTE ON FUNCTION theirs.lookup() FROM PUBLIC; GRANT EXECUTE ON FUNCTION theirs.lookup() TO `+between+`;
		DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO `+between+`', current_database()); END $$`); err != nil {
		t.Fatal(err)
	}
	// The signer's schema, with the one right a hosted server needs in it.
	if _, err := e.super.Exec(ctx, `CREATE SCHEMA kypost_receipt; GRANT USAGE ON SCHEMA kypost_receipt TO kypost_system;
		CREATE TABLE kypost_receipt.receipt_verify_keys (kid TEXT, public_key BYTEA); CREATE TABLE kypost_receipt.receipt_target (id INT);
		GRANT SELECT ON kypost_receipt.receipt_verify_keys TO kypost_system`); err != nil {
		t.Fatal(err)
	}
	start := func() error {
		dbbackend.SetURLsForTest(t, e.roleURL("kypost_system"), e.roleURL("kypost"))
		return dbbackend.Check(ctx)
	}
	for _, x := range []struct{ widen, undo, want string }{
		{`ALTER ROLE kypost SUPERUSER`, `ALTER ROLE kypost NOSUPERUSER`, "role kypost is a superuser"},
		{`ALTER ROLE kypost_system SUPERUSER`, `ALTER ROLE kypost_system NOSUPERUSER`, "role kypost_system is a superuser"},
		{`ALTER ROLE kypost BYPASSRLS`, `ALTER ROLE kypost NOBYPASSRLS`, "role kypost is a superuser, bypasses"},
		{`ALTER ROLE kypost_system BYPASSRLS`, `ALTER ROLE kypost_system NOBYPASSRLS`, "role kypost_system is a superuser, bypasses"},
		{`GRANT kypost_owner TO kypost`, `REVOKE kypost_owner FROM kypost`, "role kypost is a member of kypost_owner"},
		{`GRANT pg_read_all_data TO kypost_system`, `REVOKE pg_read_all_data FROM kypost_system`, "role kypost_system is a member of pg_read_all_data"},
		{`GRANT kypost_sysfn TO ` + between + `; GRANT ` + between + ` TO kypost WITH INHERIT FALSE`,
			`REVOKE kypost_sysfn FROM ` + between + `; REVOKE ` + between + ` FROM kypost`, "is a member of "},
		{`GRANT USAGE ON SCHEMA kypost_rls TO kypost_system`, `REVOKE USAGE ON SCHEMA kypost_rls FROM kypost_system`,
			"not from provisioning: schema kypost_rls gives kypost_system USAGE"},
		{`GRANT SELECT ON kypost_rls.scope_keys TO kypost`, `REVOKE SELECT ON kypost_rls.scope_keys FROM kypost`,
			"not from provisioning: table kypost_rls.scope_keys gives kypost SELECT"},
		{`GRANT SELECT (secret) ON kypost_rls.scope_keys TO PUBLIC`, `REVOKE SELECT (secret) ON kypost_rls.scope_keys FROM PUBLIC`,
			"not from provisioning: table kypost_rls.scope_keys column secret gives PUBLIC SELECT"},
		{`GRANT EXECUTE ON FUNCTION kypost_rls.capability(TEXT[]) TO kypost`, `REVOKE EXECUTE ON FUNCTION kypost_rls.capability(TEXT[]) FROM kypost`,
			"not from provisioning: function kypost_rls.capability(p_kinds text[]) gives kypost EXECUTE"},
		{`GRANT SELECT ON kypost_state.sessions TO ` + between, `REVOKE SELECT ON kypost_state.sessions FROM ` + between,
			"not from provisioning: table kypost_state.sessions gives " + between + " SELECT"},
		{`REVOKE SELECT ON kypost_state.sessions FROM kypost`, `GRANT SELECT ON kypost_state.sessions TO kypost`,
			"missing: table kypost_state.sessions gives kypost SELECT"},
		{`ALTER TABLE kypost_rls.purge_nonces OWNER TO kypost`, `ALTER TABLE kypost_rls.purge_nonces OWNER TO kypost_owner`,
			"not from provisioning: table kypost_rls.purge_nonces belongs to kypost;"},
		{`ALTER TABLE kypost_mail.messages NO FORCE ROW LEVEL SECURITY`, `ALTER TABLE kypost_mail.messages FORCE ROW LEVEL SECURITY`,
			"not from provisioning: table kypost_mail.messages belongs to kypost_owner, row security;"},
		{`ALTER TABLE kypost_state.sessions DISABLE ROW LEVEL SECURITY`, `ALTER TABLE kypost_state.sessions ENABLE ROW LEVEL SECURITY`,
			"missing: table kypost_state.sessions belongs to kypost_owner, row security"},
		{`CREATE POLICY more ON kypost_state.sessions TO kypost USING (true)`, `DROP POLICY more ON kypost_state.sessions`,
			"not from provisioning: policy more on table kypost_state.sessions"},
		{`GRANT SELECT ON ` + week + ` TO kypost`, `REVOKE SELECT ON ` + week + ` FROM kypost`,
			"not from provisioning: table " + week + " gives kypost SELECT"},
		{`ALTER TABLE ` + week + ` OWNER TO kypost`, `ALTER TABLE ` + week + ` OWNER TO kypost_owner`,
			"not from provisioning: table " + week + " belongs to kypost"},
		{`DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO kypost', current_database()); END $$`, `DO $$ BEGIN EXECUTE format('REVOKE CREATE ON DATABASE %I FROM kypost', current_database()); END $$`,
			"not from provisioning: the database gives kypost CREATE"},
		{`DO $$ BEGIN EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO PUBLIC', current_database()); END $$`, `DO $$ BEGIN EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); END $$`,
			"not from provisioning: the database gives PUBLIC TEMPORARY"},
		{`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO kypost', current_database()); END $$`, `DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO ` + super + `', current_database()); END $$`,
			"not from provisioning: the database belongs to kypost"},
		{`GRANT CREATE ON SCHEMA public TO PUBLIC`, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
			"not from provisioning: elsewhere: schema public gives PUBLIC CREATE"},
		{`GRANT CREATE ON SCHEMA public TO kypost_system`, `REVOKE CREATE ON SCHEMA public FROM kypost_system`,
			"not from provisioning: elsewhere: schema public is granted to kypost_system"},
		{`CREATE SCHEMA planted AUTHORIZATION kypost`, `DROP SCHEMA planted`,
			"not from provisioning: elsewhere: schema planted belongs to kypost"},
		{`CREATE TYPE kypost_mail.planted AS ENUM (); ALTER TYPE kypost_mail.planted OWNER TO kypost`, `DROP TYPE kypost_mail.planted`,
			"not from provisioning: elsewhere: type kypost_mail.planted belongs to kypost"},
		{`GRANT INSERT ON kypost_receipt.receipt_verify_keys TO kypost_system`, `REVOKE INSERT ON kypost_receipt.receipt_verify_keys FROM kypost_system`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`GRANT SELECT ON kypost_receipt.receipt_verify_keys TO kypost_system WITH GRANT OPTION`, `REVOKE GRANT OPTION FOR SELECT ON kypost_receipt.receipt_verify_keys FROM kypost_system`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`GRANT UPDATE (public_key) ON kypost_receipt.receipt_verify_keys TO kypost_system`, `REVOKE UPDATE (public_key) ON kypost_receipt.receipt_verify_keys FROM kypost_system`,
			"not from provisioning: elsewhere: column public_key of table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`GRANT SELECT ON kypost_receipt.receipt_verify_keys TO kypost`, `REVOKE SELECT ON kypost_receipt.receipt_verify_keys FROM kypost`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost"},
		{`GRANT SELECT ON kypost_receipt.receipt_verify_keys TO PUBLIC`, `REVOKE SELECT ON kypost_receipt.receipt_verify_keys FROM PUBLIC`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys gives PUBLIC SELECT"},
		{`GRANT CREATE ON SCHEMA kypost_receipt TO kypost_system`, `REVOKE CREATE ON SCHEMA kypost_receipt FROM kypost_system`,
			"not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		{`GRANT SELECT ON kypost_receipt.receipt_target TO kypost_system`, `REVOKE SELECT ON kypost_receipt.receipt_target FROM kypost_system`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_target is granted to kypost_system"},
		{`GRANT USAGE ON SCHEMA kypost_receipt TO PUBLIC`, `REVOKE USAGE ON SCHEMA kypost_receipt FROM PUBLIC`,
			"not from provisioning: elsewhere: schema kypost_receipt gives PUBLIC USAGE"},
		{`ALTER TABLE kypost_receipt.receipt_verify_keys ENABLE ROW LEVEL SECURITY`, `ALTER TABLE kypost_receipt.receipt_verify_keys DISABLE ROW LEVEL SECURITY`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		// Their owner may be a role nobody can be, as here, but not one that signs in or has members.
		{`ALTER SCHEMA kypost_receipt OWNER TO ` + between + `; ALTER TABLE kypost_receipt.receipt_verify_keys OWNER TO ` + between + `; ALTER ROLE ` + between + ` LOGIN`,
			`ALTER ROLE ` + between + ` NOLOGIN`, "not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		{`CREATE ROLE ` + between + `_member; GRANT ` + between + ` TO ` + between + `_member`, `DROP ROLE ` + between + `_member`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`ALTER TABLE kypost_receipt.receipt_verify_keys OWNER TO ` + super + `; ALTER ROLE ` + between + ` LOGIN`,
			`ALTER ROLE ` + between + ` NOLOGIN; ALTER SCHEMA kypost_receipt OWNER TO ` + super,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		// Nor may something be left that could run as that owner, or as the reader: wherever it is, whoever may call it.
		{`CREATE FUNCTION kypost_receipt.planted() RETURNS void LANGUAGE sql SECURITY DEFINER AS 'SELECT'; REVOKE ALL ON FUNCTION kypost_receipt.planted() FROM PUBLIC;
			ALTER FUNCTION kypost_receipt.planted() OWNER TO ` + between, `DROP FUNCTION kypost_receipt.planted()`,
			"not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		// The set-up's own functions are allowed by schema, name, arguments and owner, all four.
		{`ALTER SCHEMA kypost_receipt OWNER TO ` + between + `; CREATE FUNCTION kypost_receipt.register_key(integer) RETURNS void LANGUAGE sql AS 'SELECT';
			ALTER FUNCTION kypost_receipt.register_key(integer) OWNER TO ` + between,
			`DROP FUNCTION kypost_receipt.register_key(integer); ALTER SCHEMA kypost_receipt OWNER TO ` + super,
			"not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		{`ALTER SCHEMA kypost_receipt OWNER TO ` + between + `; CREATE SCHEMA kt_receipt_like AUTHORIZATION ` + between + `;
			CREATE FUNCTION kt_receipt_like.register_key(text, bytea) RETURNS void LANGUAGE sql AS 'SELECT';
			ALTER FUNCTION kt_receipt_like.register_key(text, bytea) OWNER TO ` + between,
			`DROP SCHEMA kt_receipt_like CASCADE; ALTER SCHEMA kypost_receipt OWNER TO ` + super,
			"not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		{`ALTER SCHEMA kypost_receipt OWNER TO ` + between + `; CREATE ROLE ` + between + `_other; CREATE FUNCTION kypost_receipt.register_key(text, bytea) RETURNS void LANGUAGE sql AS 'SELECT';
			ALTER FUNCTION kypost_receipt.register_key(text, bytea) OWNER TO ` + between + `_other`,
			`DROP FUNCTION kypost_receipt.register_key(text, bytea); DROP ROLE ` + between + `_other; ALTER SCHEMA kypost_receipt OWNER TO ` + super,
			"not from provisioning: elsewhere: schema kypost_receipt is granted to kypost_system"},
		{`CREATE FUNCTION public.planted() RETURNS void LANGUAGE sql AS 'SELECT'; ALTER FUNCTION public.planted() OWNER TO ` + between, `DROP FUNCTION public.planted()`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`CREATE TYPE public.planted AS ENUM (); ALTER TYPE public.planted OWNER TO ` + between, `DROP TYPE public.planted`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys is granted to kypost_system"},
		{`ALTER TABLE kypost_receipt.receipt_verify_keys OWNER TO kypost_system`, `ALTER TABLE kypost_receipt.receipt_verify_keys OWNER TO ` + super + `; GRANT SELECT ON kypost_receipt.receipt_verify_keys TO kypost_system`,
			"not from provisioning: elsewhere: table kypost_receipt.receipt_verify_keys belongs to kypost_system"},
		{`GRANT SELECT ON pg_catalog.pg_authid TO kypost`, `REVOKE SELECT ON pg_catalog.pg_authid FROM kypost`,
			"not from provisioning: elsewhere: table pg_authid is granted to kypost"},
		{`GRANT SET ON PARAMETER session_replication_role TO kypost`, `REVOKE SET ON PARAMETER session_replication_role FROM kypost`,
			"not from provisioning: elsewhere: parameter session_replication_role is granted to kypost"},
		{`GRANT SELECT ON pg_catalog.pg_authid TO PUBLIC`, `REVOKE SELECT ON pg_catalog.pg_authid FROM PUBLIC`,
			"not from provisioning: elsewhere: table pg_authid gives PUBLIC SELECT"},
		{`GRANT SELECT (rolpassword) ON pg_catalog.pg_authid TO PUBLIC`, `REVOKE SELECT (rolpassword) ON pg_catalog.pg_authid FROM PUBLIC`,
			"not from provisioning: elsewhere: column rolpassword of table pg_authid gives PUBLIC SELECT"},
		{`GRANT EXECUTE ON FUNCTION pg_catalog.pg_read_file(TEXT) TO PUBLIC`, `REVOKE EXECUTE ON FUNCTION pg_catalog.pg_read_file(TEXT) FROM PUBLIC`,
			"not from provisioning: elsewhere: function pg_read_file(text) gives PUBLIC EXECUTE"},
		{`GRANT SET ON PARAMETER session_replication_role TO PUBLIC`, `REVOKE SET ON PARAMETER session_replication_role FROM PUBLIC`,
			"not from provisioning: elsewhere: parameter session_replication_role gives PUBLIC SET"},
		{`CREATE VIEW public.planted AS SELECT * FROM kypost_mail.messages; GRANT SELECT ON public.planted TO PUBLIC`, `DROP VIEW public.planted`,
			"not from provisioning: elsewhere: view public.planted gives PUBLIC SELECT"},
		{`CREATE VIEW information_schema.planted AS SELECT * FROM kypost_mail.messages; GRANT SELECT ON information_schema.planted TO PUBLIC`, `DROP VIEW information_schema.planted`,
			"not from provisioning: elsewhere: view information_schema.planted gives PUBLIC SELECT"},
		{`CREATE FUNCTION public.planted() RETURNS SETOF kypost_mail.messages LANGUAGE sql SECURITY DEFINER AS 'SELECT * FROM kypost_mail.messages'`, `DROP FUNCTION public.planted()`,
			"not from provisioning: elsewhere: function public.planted() gives PUBLIC EXECUTE"},
	} {
		if err := start(); err != nil {
			t.Fatalf("before %s: %v", x.widen, err)
		}
		if _, err := e.super.Exec(ctx, x.widen); err != nil {
			t.Fatal(x.widen, err)
		}
		if err := start(); !errors.Is(err, dbbackend.ErrRoleRights) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("after %s: %v", x.widen, err)
		}
		if _, err := e.super.Exec(context.Background(), x.undo); err != nil {
			t.Fatal(x.undo, err)
		}
	}
	if err := start(); err != nil {
		t.Fatal("put back:", err)
	}
	release() // the roles are as before, and provisioning takes this lock itself
	// Provisioning takes away what it did not give, and a changed policy is back.
	if _, err := e.super.Exec(ctx, `GRANT UPDATE ON kypost_state.sessions TO kypost_system WITH GRANT OPTION;
		ALTER POLICY tenant_iso ON kypost_mail.messages USING (true)`); err != nil {
		t.Fatal(err)
	}
	if err := start(); !errors.Is(err, dbbackend.ErrRoleRights) || !strings.Contains(err.Error(), "policy tenant_iso on table kypost_mail.messages") ||
		!strings.Contains(err.Error(), "to pass it on") {
		t.Error("a changed policy and a right that can be passed on:", err)
	}
	if _, err := e.super.Exec(ctx, `REVOKE GRANT OPTION FOR UPDATE ON kypost_state.sessions FROM kypost_system`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	if err := start(); err != nil {
		t.Fatal("provisioned again:", err)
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
