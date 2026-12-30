package sharedv2_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

// kypost_system has what system_areas.txt lists and nothing else, in every schema of KyPost's.
func TestSystemRoleReachesOnlyItsList(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	want, err := sharedv2.SystemTablesForTest()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := e.super.Query(ctx, `SELECT c.oid::regclass::text, n.nspname, p.priv,
			has_table_privilege('kypost_system', c.oid, p.priv),
			p.priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') AND has_any_column_privilege('kypost_system', c.oid, p.priv)
		FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace,
			unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) AS p(priv)
		WHERE n.nspname LIKE 'kypost\_%' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`)
	if err != nil {
		t.Fatal(err)
	}
	var table, schema, priv string
	var whole, column bool
	seen := 0
	if _, err := pgx.ForEachRow(rows, []any{&table, &schema, &priv, &whole, &column}, func() error {
		// "UPDATE (step)" is a right on columns only.
		listedColumns := strings.Contains(want[table]+",", priv+" (")
		listed := !listedColumns && strings.Contains(", "+want[table]+",", ", "+priv+",")
		if whole != listed || column != (listed || listedColumns) && priv != "DELETE" && priv != "TRUNCATE" && priv != "TRIGGER" && priv != "MAINTAIN" {
			t.Errorf("%s on %s: whole table %t, a column %t; listed %q", priv, table, whole, column, want[table])
		}
		if whole || column {
			seen++
			if schema == "kypost_mail" || schema == "kypost_user_state" || schema == "kypost_rls" {
				t.Errorf("%s on %s: mail, mailbox state and keys are for a tenant's scope only", priv, table)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if seen < len(want) {
		t.Errorf("%d rights found for %d listed tables", seen, len(want))
	}
	for what, query := range map[string]string{
		"schemas of mail, state or keys": `SELECT count(*) FROM unnest(ARRAY['kypost_mail', 'kypost_user_state', 'kypost_rls']) AS s WHERE has_schema_privilege('kypost_system', s, 'USAGE')`,
		"functions but an erasure's two": `SELECT count(*) FROM pg_proc AS p JOIN pg_namespace AS n ON n.oid = p.pronamespace
			WHERE n.nspname LIKE 'kypost\_%' AND has_function_privilege('kypost_system', p.oid, 'EXECUTE')
			AND p.oid NOT IN ('kypost_tenancy.sys_other_orgs(text, text[])'::regprocedure, 'kypost_ingress.sys_purge_audits(text, text, integer)'::regprocedure)`,
		"places to create": `SELECT count(*) FROM pg_namespace WHERE has_schema_privilege('kypost_system', oid, 'CREATE')`,
		"database rights":  `SELECT count(*) FROM unnest(ARRAY['CREATE', 'TEMPORARY']) AS p WHERE has_database_privilege('kypost_system', current_database(), p)`,
		"memberships": `SELECT count(*) FROM pg_roles AS r WHERE r.rolname <> 'kypost_system'
			AND (pg_has_role('kypost_system', r.oid, 'MEMBER') OR NOT r.rolsuper AND pg_has_role(r.oid, 'kypost_system', 'MEMBER'))`,
		"owned objects": `SELECT count(*) FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass AND deptype = 'o'
			AND refobjid = 'kypost_system'::regrole`,
	} {
		if n := count(t, e.super, query); n != 0 {
			t.Errorf("kypost_system has %d %s", n, what)
		}
	}
}

// What the role can't do, tried as the role itself. PostgreSQL lets every role change its own
// password and session settings (its timeouts too); that is no way to more rows or rights.
func TestSystemRoleIsContained(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	system, runtime := e.connect(t, "kypost_system"), e.connect(t, "kypost")

	// It works across tenants where the runtime role needs a scope.
	const sessions = `SELECT count(*) FROM kypost_state.sessions`
	if n := count(t, system, sessions); n != 2 {
		t.Errorf("the system role sees %d sessions, want both tenants'", n)
	}
	if n := count(t, runtime, sessions); n != 0 {
		t.Errorf("the runtime role sees %d sessions without a scope", n)
	}
	for name, want := range map[string]string{"idle_in_transaction_session_timeout": "30s", "statement_timeout": "1min", "transaction_timeout": "0"} {
		var got string
		if err := system.QueryRow(ctx, `SELECT current_setting($1)`, name).Scan(&got); err != nil || got != want {
			t.Errorf("kypost_system %s = %q, %v; want %s", name, got, err, want)
		}
	}

	tx, err := system.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	const denied = "42501"
	for _, sql := range []string{
		// Mail, mailbox state, keys.
		`SELECT count(*) FROM kypost_mail.messages`,
		`SELECT count(*) FROM kypost_mail.message_bodies`,
		`SELECT count(*) FROM kypost_user_state.native_devices`,
		`SELECT count(*) FROM kypost_rls.scope_keys`,
		`SELECT * FROM kypost_rls.verified_mailbox_cap()`,
		`SELECT count(*) FROM kypost_state.decisions`,
		// An erasure's authorisation, and the purges.
		`UPDATE kypost_tenancy.org_purges SET auth_order_hash = '\x00'`,
		`UPDATE kypost_tenancy.org_purges SET state = 'done'`,
		`INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at, auth_order_hash) VALUES ('orgA', '', 0, 1, '\x00')`,
		`DELETE FROM kypost_tenancy.org_purges`,
		`SELECT kypost_tenancy.sys_authorize_purge('\x00', 1::smallint, '\x00', '\x00')`,
		`SELECT kypost_tenancy.sys_purge_list('orgA', '', '')`,
		`SELECT count(*) FROM kypost_rls.database_id`,
		`SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`,
		`SELECT kypost_user_state.sys_purge_scope('orgA', 'userA')`,
		// Its own role, other roles, grants and policies.
		`ALTER ROLE kypost_system BYPASSRLS`,
		`ALTER ROLE kypost_system SUPERUSER`,
		`ALTER ROLE kypost_system CREATEROLE`,
		`ALTER ROLE kypost PASSWORD 'x'`,
		`CREATE ROLE kypost_more`,
		`GRANT kypost_sysfn TO kypost_system`,
		`GRANT SELECT ON kypost_mail.messages TO kypost_system`,
		`CREATE POLICY more ON kypost_state.sessions TO kypost USING (true)`,
		`DROP POLICY tenant_iso ON kypost_state.sessions`,
		`ALTER TABLE kypost_state.sessions NO FORCE ROW LEVEL SECURITY`,
		`ALTER DEFAULT PRIVILEGES FOR ROLE kypost_owner GRANT ALL ON TABLES TO kypost_system`,
		`TRUNCATE kypost_state.sessions`,
		// New objects.
		`CREATE SCHEMA more`,
		`CREATE TABLE kypost_state.more (x INT)`,
		`CREATE TABLE public.more (x INT)`,
		`CREATE TEMPORARY TABLE more (x INT)`,
		`CREATE FUNCTION public.more() RETURNS INT LANGUAGE sql AS 'SELECT 1'`,
		`CREATE INDEX more ON kypost_state.sessions (data)`,
		// Another role.
		`SET ROLE kypost`, `SET ROLE kypost_owner`, `SET ROLE kypost_sysfn`, `SET ROLE kypost_purge`, `SET SESSION AUTHORIZATION kypost`,
	} {
		wantDenied(t, tx, denied, sql)
	}
	// A grant without the right to pass it on is only a warning, and gives nothing.
	if _, err := tx.Exec(ctx, `INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', '', 0, 1);
		UPDATE kypost_tenancy.org_purges SET step = 1; GRANT SELECT ON kypost_ingress.deliveries TO kypost`); err != nil {
		t.Error("the purge's own steps:", err)
	}
	if n := count(t, tx, `SELECT count(*) FROM pg_class WHERE has_table_privilege('kypost', 'kypost_ingress.deliveries', 'SELECT')`); n != 0 {
		t.Error("the system role gave the runtime role a right")
	}

	for _, role := range []string{"kypost", "kypost_receiving", "kypost_purge"} {
		other, err := e.connect(t, role).Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		wantDenied(t, other, denied, `SET ROLE kypost_system`)
		wantDenied(t, other, denied, `SET SESSION AUTHORIZATION kypost_system`)
		_ = other.Rollback(ctx)
	}
}

// An older release's provisioning would put older functions, policies and grants back, and
// another build with the same number would take the place of the one whose servers run.
func TestProvisionRefusesAnotherReleasesDatabase(t *testing.T) {
	for name, tc := range map[string]struct{ change, want string }{
		"newer": {`INSERT INTO kypost_catalog.releases (n, definitions) SELECT max(n) + 1, 'newer' FROM kypost_catalog.releases`,
			"a newer release provisioned this database"},
		"same number": {`UPDATE kypost_catalog.releases SET definitions = 'another build'`,
			"another build with other table definitions of the same number"},
	} {
		t.Run(name, func(t *testing.T) { provisionRefused(t, tc.change, tc.want) })
	}
}

func provisionRefused(t *testing.T, change, want string) {
	e := setup(t)
	ctx := t.Context()
	const all = `SELECT string_agg(r::text, ' ' ORDER BY n) FROM kypost_catalog.releases AS r`
	if _, err := e.super.Exec(ctx, change+`; DROP POLICY tenant_iso ON kypost_state.sessions`); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err := e.super.QueryRow(ctx, all).Scan(&before); err != nil {
		t.Fatal(err)
	}
	purge := sharedv2test.PurgeKeys()
	if err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatal("provisioning over another release:", err)
	}
	if err := e.super.QueryRow(ctx, all).Scan(&after); err != nil || before != after {
		t.Fatal(fmt.Sprintf("the refused run changed the releases: %q, before %q", after, before), err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM pg_policy WHERE polname = 'tenant_iso' AND polrelid = 'kypost_state.sessions'::regclass`); n != 0 {
		t.Error("the refused run put an older policy back")
	}
}

// A right on single columns that this release doesn't give, as after a release that dropped it,
// goes with the revocation of the table's rights.
func TestProvisionRevokesColumnGrants(t *testing.T) {
	e := setup(t)
	extra := []struct{ role, table, column, right string }{
		{"kypost_sysfn", "kypost_tenancy.org_purges", "done_at", "UPDATE"},
		{"kypost_system", "kypost_mail.messages", "digest", "SELECT"},
		{"kypost", "kypost_catalog.releases", "definitions", "UPDATE"},
	}
	has := func(i int) (ok bool) {
		t.Helper()
		if err := e.super.QueryRow(t.Context(), `SELECT has_column_privilege($1, $2, $3, $4)`,
			extra[i].role, extra[i].table, extra[i].column, extra[i].right).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for i, g := range extra {
		if has(i) {
			t.Fatalf("test setup: %+v is there already", g)
		}
		if _, err := e.super.Exec(t.Context(), fmt.Sprintf(`GRANT %s (%s) ON %s TO %s`, g.right, g.column, g.table, g.role)); err != nil {
			t.Fatal(err)
		}
		if !has(i) {
			t.Fatalf("test setup: %+v was not given", g)
		}
	}
	e.provision(t)
	for i, g := range extra {
		if has(i) {
			t.Errorf("%+v survived provisioning", g)
		}
	}
}
