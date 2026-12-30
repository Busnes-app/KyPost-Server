package sharedv2_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func TestProvisionIsIdempotentAndHardened(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.provision(t) // a second run converges
	if n := count(t, e.super, `SELECT count(*) FROM kypost_mail.messages`); n != 4 {
		t.Fatalf("re-provisioning changed data: %d messages, want 4", n)
	}

	rows, err := e.super.Query(ctx, `SELECT rolname, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication, rolbypassrls, rolcanlogin
		FROM pg_catalog.pg_roles WHERE rolname LIKE 'kypost%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	type attrs struct{ priv, bypass, login bool }
	got := map[string]attrs{}
	for rows.Next() {
		var name string
		var a attrs
		if err := rows.Scan(&name, &a.priv, &a.bypass, &a.login); err != nil {
			t.Fatal(err)
		}
		got[name] = a
	}
	for name, want := range map[string]attrs{
		"kypost_owner": {}, "kypost_sysfn": {bypass: true},
		"kypost": {login: true}, "kypost_system": {login: true}, "kypost_receiving": {login: true}, "kypost_purge": {login: true},
	} {
		if got[name] != want {
			t.Errorf("role %s = %+v, want %+v", name, got[name], want)
		}
	}

	// Every SECURITY DEFINER function: owned by kypost_sysfn, search_path pinned
	// to pg_catalog. No function in a provisioned schema is executable by PUBLIC.
	type fn struct {
		name, owner, config string
		definer, public     bool
	}
	rows, err = e.super.Query(ctx, `SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner), COALESCE(array_to_string(p.proconfig, ','), ''),
		p.prosecdef, EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS a
		                     WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
		FROM pg_proc AS p JOIN pg_namespace AS n ON n.oid = p.pronamespace
		WHERE n.nspname LIKE 'kypost\_%' AND n.nspname <> 'kypost_receipt'`)
	if err != nil {
		t.Fatal(err)
	}
	definers := 0
	for rows.Next() {
		var f fn
		if err := rows.Scan(&f.name, &f.owner, &f.config, &f.definer, &f.public); err != nil {
			t.Fatal(err)
		}
		if f.public {
			t.Errorf("%s is executable by PUBLIC", f.name)
		}
		if f.definer {
			definers++
			// #11 creates and drops decision partitions, which needs the table owner.
			owner, config := "kypost_sysfn", "search_path=pg_catalog"
			if f.name == "kypost_user_state.sys_rotate_decision_partitions()" {
				owner, config = "kypost_owner", "search_path=pg_catalog,lock_timeout=1s"
			}
			if f.owner != owner || f.config != config {
				t.Errorf("SECURITY DEFINER %s: owner %s, config %q", f.name, f.owner, f.config)
			}
		}
	}
	if definers != 38 { // 3 verifiers + the 11 audited system/purge functions + 2 bootstrap resolvers + 2 ingress prunes + 2 dispatch resolvers + the thread backfill list + the unsettled-mailbox list + the missing-body list + the unfinished-outbox list + the sealed-push check + the 2 restore checks + the forgetting of deleted messages + the purge list, ledger and state + the other-org check and the hand-over trigger of an erasure + the 3 audit sweeps + an erasure's audits + the mark for a reported failure
		t.Errorf("%d SECURITY DEFINER functions, want 38", definers)
	}

	// Shared tables: owned by kypost_owner, FORCE RLS, one tenant_iso policy each.
	if n := count(t, e.super, `SELECT count(*) FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname IN ('kypost_mail', 'kypost_user_state') AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		  AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner) = 'kypost_owner'
		  AND EXISTS (SELECT 1 FROM pg_policy AS p WHERE p.polrelid = c.oid AND p.polname = 'tenant_iso')`); n != 37 {
		t.Errorf("%d shared tables are owned, forced and policed, want 37 (21 mail + 16 user state)", n)
	}
	if n := count(t, e.super, `SELECT count(*) FROM pg_namespace AS n
		WHERE (n.nspname LIKE 'kypost\_%' OR n.nspname = 'public')
		  AND (has_schema_privilege('kypost', n.oid, 'CREATE') OR has_schema_privilege('kypost_receiving', n.oid, 'CREATE')
		       OR has_schema_privilege('kypost_purge', n.oid, 'CREATE'))`); n != 0 {
		t.Errorf("a workload role can CREATE in %d schemas", n)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_state.meta WHERE key = 'storage_layout' AND value = 'shared_v2'`); n != 1 {
		t.Error("storage_layout is not recorded")
	}

	// The fence: this build's stores refuse the shared_v2 database.
	dbbackend.SetURLForTest(t, e.url)
	_, err = dbbackend.Open(filepath.Join(t.TempDir(), "x.db"), dbbackend.Options{Kind: state.Kind, Create: true})
	if !errors.Is(err, dbbackend.ErrSharedLayout) {
		t.Fatalf("opening a store on a shared_v2 database: %v, want ErrSharedLayout", err)
	}
	// It records the layout, which the replica fingerprint's key
	// requirement follows (app.replicaSignerFiles).
	if !dbbackend.SharedLayoutSeen() {
		t.Error("the fence did not record the shared_v2 layout")
	}

	// A database still holding per-user legacy schemas is refused.
	if _, err := e.super.Exec(ctx, `CREATE SCHEMA kypost_f_00`); err != nil {
		t.Fatal(err)
	}
	purge := sharedv2test.PurgeKeys()
	err = sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), purge)
	if err == nil || !strings.Contains(err.Error(), "kypost_f_") {
		t.Fatalf("provisioning over legacy schemas: %v", err)
	}
}

// Provisioning creates the fixed tables of an empty database (setup's starts
// empty), and runs a store's DDL again only when a release changed it.
func TestProvisionCreatesTheFixedTables(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if n := count(t, e.super, `SELECT count(*) FROM kypost_catalog.stores AS s JOIN pg_namespace AS n ON n.nspname = s.schema
		WHERE n.nspname IN ('kypost_state', 'kypost_ingress', 'kypost_cloudflare', 'kypost_native_authority', 'kypost_volumes', 'kypost_tenancy')
		  AND pg_get_userbyid(n.nspowner) = 'kypost_owner'`); n != 6 {
		t.Fatalf("%d fixed schemas are catalogued and owned by kypost_owner, want 6", n)
	}
	table := `SELECT count(*) FROM pg_class AS c WHERE c.oid = to_regclass('kypost_tenancy.send_domains')
		AND pg_get_userbyid(c.relowner) = 'kypost_owner' AND has_table_privilege('kypost', c.oid, 'SELECT')`
	if _, err := e.super.Exec(ctx, `DROP TABLE kypost_tenancy.send_domains`); err != nil {
		t.Fatal(err)
	}
	// The recorded DDL is this build's: nothing is created, and the gap is named.
	err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), sharedv2test.PurgeKeys())
	if err == nil || !strings.Contains(err.Error(), "kypost_tenancy.send_domains") {
		t.Fatalf("provisioning with a fixed table lost: %v", err)
	}
	// A newer release's DDL is not run over with this one's.
	if _, err := e.super.Exec(ctx, `UPDATE kypost_catalog.stores SET ddl = 'later' WHERE schema = 'kypost_tenancy'`); err != nil {
		t.Fatal(err)
	}
	err = sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), sharedv2test.PurgeKeys())
	if err == nil || !strings.Contains(err.Error(), "kypost_tenancy was provisioned by a newer release") {
		t.Fatalf("provisioning over a newer release: %v", err)
	}
	// An earlier release's database: its DDL knew no such table.
	dbbackend.KnowFixedDDLForTest(t, "kypost_tenancy", "earlier")
	if _, err := e.super.Exec(ctx, `UPDATE kypost_catalog.stores SET ddl = 'earlier' WHERE schema = 'kypost_tenancy'`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	if n := count(t, e.super, table); n != 1 {
		t.Fatal("the later release's table is missing, or its owner or grant is wrong")
	}
}

// A lost schema is named, never replaced with an empty one.
func TestProvisionRefusesALostSchema(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	purge := sharedv2test.PurgeKeys()
	for _, schema := range []string{"kypost_state", "kypost_ingress", "kypost_cloudflare", "kypost_native_authority", "kypost_volumes", "kypost_tenancy"} {
		away := schema + "_away"
		if _, err := e.super.Exec(ctx, `ALTER SCHEMA `+schema+` RENAME TO `+away); err != nil {
			t.Fatal(err)
		}
		if err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), schema+" is recorded but missing") {
			t.Errorf("provisioning without %s: %v", schema, err)
		}
		if _, err := e.super.Exec(ctx, `ALTER SCHEMA `+away+` RENAME TO `+schema); err != nil {
			t.Fatal(err)
		}
	}
	e.provision(t)
}

// Provisioning runs what is in KyPost's schemas as a superuser and gives its functions to
// kypost_sysfn, so it refuses, and names, everything it did not put there itself.
func TestProvisionRefusesStrangers(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	purge := sharedv2test.PurgeKeys()
	const fn = `CREATE FUNCTION kypost_state.planted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS 'BEGIN RETURN NEW; END';`
	for _, x := range []struct{ plant, undo, want string }{
		{fn + `ALTER FUNCTION kypost_state.planted() OWNER TO kypost`, `DROP FUNCTION kypost_state.planted()`, "function kypost_state.planted() belongs to kypost"},
		{`CREATE FUNCTION public.planted() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'; CREATE TRIGGER planted BEFORE INSERT ON kypost_state.meta FOR EACH ROW EXECUTE FUNCTION public.planted()`,
			`DROP FUNCTION public.planted() CASCADE`, "trigger planted on kypost_state.meta"},
		{`CREATE RULE planted AS ON DELETE TO kypost_state.meta DO INSTEAD NOTHING`, `DROP RULE planted ON kypost_state.meta`, "rule planted on kypost_state.meta"},
		{`CREATE OPERATOR kypost_state.=== (LEFTARG = text, RIGHTARG = text, FUNCTION = texteq)`, `DROP OPERATOR kypost_state.=== (text, text)`, "operator kypost_state.==="},
		{`ALTER TABLE kypost_state.sessions OWNER TO kypost`, `ALTER TABLE kypost_state.sessions OWNER TO kypost_owner`, "table kypost_state.sessions belongs to kypost"},
		{`ALTER SCHEMA kypost_ingress OWNER TO kypost`, `ALTER SCHEMA kypost_ingress OWNER TO kypost_owner`, "schema kypost_ingress belongs to kypost"},
		{`CREATE TYPE kypost_mail.planted AS ENUM (); ALTER TYPE kypost_mail.planted OWNER TO kypost`, `DROP TYPE kypost_mail.planted`, "type kypost_mail.planted belongs to kypost"},
		{`GRANT SELECT (value) ON kypost_state.meta TO pg_monitor`, `REVOKE ALL ON kypost_state.meta FROM pg_monitor`, "table kypost_state.meta is granted to pg_monitor"},
		// Rights by which a role could still put something there, or that no REVOKE here takes away.
		{`GRANT CREATE ON SCHEMA kypost_mail TO kypost`, `REVOKE CREATE ON SCHEMA kypost_mail FROM kypost`, "schema kypost_mail gives kypost CREATE"},
		{`GRANT CREATE ON SCHEMA kypost_state TO PUBLIC`, `REVOKE CREATE ON SCHEMA kypost_state FROM PUBLIC`, "schema kypost_state gives PUBLIC CREATE"},
		{`GRANT USAGE ON SCHEMA kypost_mail TO PUBLIC`, `REVOKE USAGE ON SCHEMA kypost_mail FROM PUBLIC`, "schema kypost_mail is granted to PUBLIC"},
		{`GRANT SELECT ON kypost_state.meta TO PUBLIC`, `REVOKE SELECT ON kypost_state.meta FROM PUBLIC`, "table kypost_state.meta is granted to PUBLIC"},
		{`GRANT TRIGGER ON kypost_mail.messages TO kypost_receiving`, `REVOKE TRIGGER ON kypost_mail.messages FROM kypost_receiving`, "table kypost_mail.messages gives kypost_receiving TRIGGER"},
		{`GRANT SELECT ON kypost_state.meta TO kypost WITH GRANT OPTION`, `REVOKE GRANT OPTION FOR SELECT ON kypost_state.meta FROM kypost`, "table kypost_state.meta gives kypost SELECT with the right to pass it on"},
		{`ALTER DEFAULT PRIVILEGES IN SCHEMA kypost_mail GRANT SELECT ON TABLES TO kypost_receiving`, `ALTER DEFAULT PRIVILEGES IN SCHEMA kypost_mail REVOKE SELECT ON TABLES FROM kypost_receiving`, "give kypost_receiving SELECT"},
		{`ALTER DEFAULT PRIVILEGES FOR ROLE kypost_owner GRANT INSERT ON TABLES TO PUBLIC`, `ALTER DEFAULT PRIVILEGES FOR ROLE kypost_owner REVOKE INSERT ON TABLES FROM PUBLIC`, "default privileges of kypost_owner give PUBLIC INSERT"},
		{`DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO kypost', current_database()); END $$`, `DO $$ BEGIN EXECUTE format('REVOKE CREATE ON DATABASE %I FROM kypost', current_database()); END $$`, "the database gives kypost CREATE"},
		{`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO kypost', current_database()); END $$`, `DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO kypost_owner', current_database()); END $$`, "the database belongs to kypost"},
		{`CREATE SCHEMA planted AUTHORIZATION kypost`, `DROP SCHEMA planted`, "elsewhere: schema planted belongs to kypost"},
		{`GRANT SELECT ON pg_catalog.pg_authid TO kypost_system`, `REVOKE SELECT ON pg_catalog.pg_authid FROM kypost_system`, "elsewhere: table pg_authid is granted to kypost_system"},
		{`GRANT SELECT ON pg_catalog.pg_authid TO PUBLIC`, `REVOKE SELECT ON pg_catalog.pg_authid FROM PUBLIC`, "elsewhere: table pg_authid gives PUBLIC SELECT"},
		{`CREATE SCHEMA planted; GRANT CREATE ON SCHEMA planted TO PUBLIC`, `DROP SCHEMA planted`, "elsewhere: schema planted gives PUBLIC CREATE"},
	} {
		if _, err := e.super.Exec(ctx, x.plant); err != nil {
			t.Fatal(x.want, err)
		}
		if err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("provisioning with a %s: %v", x.want, err)
		}
		if _, err := e.super.Exec(ctx, x.undo); err != nil {
			t.Fatal(x.want, err)
		}
	}
	// What an earlier release gave a role of ours, and this one does not, is taken away: grants,
	// row policies and rights on the database.
	if _, err := e.super.Exec(ctx, `GRANT TRUNCATE ON kypost_mail.messages, kypost_state.meta TO kypost, kypost_sysfn;
 GRANT USAGE ON SCHEMA kypost_cloudflare TO kypost_purge, kypost_sysfn;
 GRANT EXECUTE ON FUNCTION kypost_rls.capability(TEXT[]) TO kypost;
 GRANT CREATE ON SCHEMA public TO PUBLIC, kypost;
 CREATE POLICY from_before ON kypost_mail.messages TO kypost USING (true);
 CREATE POLICY from_before ON kypost_volumes.documents TO kypost USING (true);
 DO $$ BEGIN EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO PUBLIC, kypost', current_database()); END $$`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	for what, query := range map[string]string{
		"tables":     `SELECT count(*) FROM unnest(ARRAY['kypost_mail.messages', 'kypost_state.meta']) AS r, unnest(ARRAY['kypost', 'kypost_sysfn']) AS who WHERE has_table_privilege(who, r, 'TRUNCATE')`,
		"schemas":    `SELECT count(*) FROM unnest(ARRAY['kypost_purge', 'kypost_sysfn']) AS who WHERE has_schema_privilege(who, 'kypost_cloudflare', 'USAGE') OR has_schema_privilege(who, 'public', 'CREATE')`,
		"functions":  `SELECT count(*) FROM pg_proc WHERE oid = 'kypost_rls.capability(text[])'::regprocedure AND has_function_privilege('kypost', oid, 'EXECUTE')`,
		"policies":   `SELECT count(*) FROM pg_policy WHERE polname = 'from_before'`,
		"a database": `SELECT count(*) FROM unnest(ARRAY['kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge', 'kypost_sysfn']) AS who WHERE has_database_privilege(who, current_database(), 'TEMPORARY') OR has_database_privilege(who, current_database(), 'CREATE')`,
	} {
		if n := count(t, e.super, query); n != 0 {
			t.Errorf("%s: %d old grants stay", what, n)
		}
	}
}

// Nobody but a superuser is a member of a role of ours, directly or through others, and those
// are members of nothing. Roles are the cluster's, so a new, empty database is refused too.
func TestProvisionRefusesMembersOfItsRoles(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	release, err := sharedv2test.LockRoles(ctx) // the memberships are everybody's
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	suffix := fmt.Sprintf("%x", time.Now().UnixNano())
	login, between := "kt_login_"+suffix, "kt_between_"+suffix
	defer func() {
		if _, err := e.super.Exec(context.Background(), `DROP ROLE IF EXISTS `+login+`, `+between); err != nil {
			t.Error(err)
		}
	}()
	if _, err := e.super.Exec(ctx, `CREATE ROLE `+login+` LOGIN; CREATE ROLE `+between); err != nil {
		t.Fatal(err)
	}
	empty, err := pgx.Connect(ctx, dbbackend.FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close(context.Background())
	purge := sharedv2test.PurgeKeys()
	for _, x := range []struct{ grant, undo, want string }{
		{`GRANT kypost_sysfn TO ` + login, `REVOKE kypost_sysfn FROM ` + login, "role " + login + " is a member of kypost_sysfn"},
		{`GRANT kypost_owner TO ` + login + ` WITH INHERIT FALSE, SET TRUE`, `REVOKE kypost_owner FROM ` + login, "role " + login + " is a member of kypost_owner"},
		{`GRANT kypost_sysfn TO ` + between + ` WITH INHERIT FALSE; GRANT ` + between + ` TO ` + login, `REVOKE kypost_sysfn FROM ` + between, "is a member of kypost_sysfn"},
		{`GRANT kypost TO ` + login, `REVOKE kypost FROM ` + login, "role " + login + " is a member of kypost "},
		{`GRANT kypost_owner TO kypost_receiving`, `REVOKE kypost_owner FROM kypost_receiving`, "role kypost_receiving is a member of kypost_owner"},
		{`GRANT kypost_system TO kypost`, `REVOKE kypost_system FROM kypost`, "role kypost is a member of kypost_system"},
		{`GRANT pg_read_all_data TO kypost`, `REVOKE pg_read_all_data FROM kypost`, "role kypost is a member of pg_read_all_data"},
	} {
		if _, err := e.super.Exec(ctx, x.grant); err != nil {
			t.Fatal(x.grant, err)
		}
		for name, conn := range map[string]*pgx.Conn{"a provisioned": e.super, "an empty": empty} {
			if err := sharedv2.Provision(ctx, conn, e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), x.want) {
				t.Errorf("%s database after %s: %v", name, x.grant, err)
			}
		}
		if _, err := e.super.Exec(ctx, x.undo); err != nil {
			t.Fatal(x.undo, err)
		}
	}
	if err := sharedv2.Provision(ctx, empty, e.scopeKeys(t), purge); err != nil {
		t.Fatal("the empty database afterwards:", err)
	}
}

// Today's layout is not converted: its runtime role owns the schemas.
func TestProvisionRefusesThePerStoreLayout(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("STATE_DIR", t.TempDir())
	conn, err := pgx.Connect(t.Context(), dbbackend.FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if err := dbbackend.Check(t.Context()); err != nil { // what a server's start creates
		t.Fatal(err)
	}
	err = sharedv2test.Provision(t.Context(), conn, []dbbackend.ScopeKey{{ID: 1, Secret: make([]byte, 32)}}, sharedv2test.PurgeKeys())
	if err == nil || !strings.Contains(err.Error(), "earlier per-store layout") {
		t.Fatalf("provisioning the per-store layout: %v", err)
	}
}

// busyText starts what Provision says after a lock wait of three seconds.
const busyText = "a table or one of KyPost's roles is in use"

// A server's open transaction does not make provisioning wait, and every request queue
// behind it, until it ends.
func TestProvisionGivesUpOnABusyTable(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	busy, err := e.connect(t, "").Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Rollback(context.Background()) }()
	if _, err := busy.Exec(ctx, `SELECT FROM kypost_volumes.documents`); err != nil {
		t.Fatal(err)
	}
	purge := sharedv2test.PurgeKeys()
	if err := sharedv2test.Provision(ctx, e.super, e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), busyText) {
		t.Fatalf("provisioning beside an open transaction: %v", err)
	}
	if err := busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
}

// The same for a role's row that another transaction keeps: the wait for it is as short.
func TestProvisionGivesUpOnABusyRole(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	release, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other, err := e.connect(t, "").Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.Background()) }()
	if _, err := other.Exec(ctx, `ALTER ROLE kypost_owner NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	purge := sharedv2test.PurgeKeys()
	if err := sharedv2.Provision(ctx, e.connect(t, ""), e.scopeKeys(t), purge); err == nil || !strings.Contains(err.Error(), busyText) {
		t.Fatalf("provisioning beside a held role: %v", err)
	}
}

// Another database's provisioning holds the cluster-wide role rows: this one
// waits, loses the race for the row, rolls back whole and runs again.
func TestProvisionRetriesALostRoleRace(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	release, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other, err := e.connect(t, "").Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.Background()) }()
	if _, err := other.Exec(ctx, `ALTER ROLE kypost_owner NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	conn := e.connect(t, "")
	pid := conn.PgConn().PID()
	purge := sharedv2test.PurgeKeys()
	done := make(chan error, 1)
	go func() { done <- sharedv2.Provision(ctx, conn, e.scopeKeys(t), purge) }()
	for count(t, e.super, fmt.Sprintf(`SELECT count(*) FROM pg_stat_activity WHERE pid = %d AND wait_event_type = 'Lock'`, pid)) == 0 {
		select {
		case err := <-done:
			t.Fatalf("provisioning did not wait for the role row: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := other.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("provisioning after a lost role race: %v", err)
	}
}

// A database the PR 1 build provisioned, whose mailboxes_org_active included
// the usage counters, converges to the key-only index on re-provisioning.
func TestProvisionConvergesMailboxesOrgActive(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `DROP INDEX kypost_mail.mailboxes_org_active;
CREATE INDEX mailboxes_org_active ON kypost_mail.mailboxes (org_id) INCLUDE (records, payload_bytes) WHERE status = 'active'`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	var def string
	if err := e.super.QueryRow(ctx, `SELECT pg_get_indexdef('kypost_mail.mailboxes_org_active'::regclass)`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(def, "INCLUDE") || !strings.Contains(def, "(org_id) WHERE (status = 'active'::text)") {
		t.Fatalf("mailboxes_org_active did not converge: %s", def)
	}
}

// A database provisioned before PR 2b (receipts bound to messages, no
// expunged_at) converges on re-provisioning.
func TestProvisionConvergesRetentionSchema(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `ALTER TABLE kypost_mail.receipts DROP CONSTRAINT receipts_mailbox_fkey;
ALTER TABLE kypost_mail.receipts ADD FOREIGN KEY (org_id, mailbox_id, message_id)
    REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT;
DROP INDEX kypost_mail.messages_expunged;
ALTER TABLE kypost_mail.messages DROP COLUMN expunged_at`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	var fks []string
	rows, err := e.super.Query(ctx, `SELECT conname || ' ' || confrelid::regclass::text FROM pg_constraint
 WHERE conrelid = 'kypost_mail.receipts'::regclass AND contype = 'f' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var fk string
		if err := rows.Scan(&fk); err != nil {
			t.Fatal(err)
		}
		fks = append(fks, fk)
	}
	if strings.Join(fks, ",") != "receipts_mailbox_fkey kypost_mail.mailboxes" {
		t.Fatalf("receipts foreign keys = %v", fks)
	}
	if n := count(t, e.super, `SELECT count(*) FROM pg_attribute WHERE attrelid = 'kypost_mail.messages'::regclass AND attname = 'expunged_at'`); n != 1 {
		t.Fatal("expunged_at was not added")
	}
}

// A failure counts as reported only if a decision says so: in a database from before the column,
// and again after a time with the release that writes only the decision.
func TestProvisionMarksOnlyReportedFailures(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	add := func(message, status string) {
		t.Helper()
		if _, err := e.super.Exec(ctx, `INSERT INTO kypost_user_state.deferrals (org_id, scope_id, message_id, attempts, first_at, last_at)
			SELECT org_id, scope_id, $1, 1, 1, 1 FROM kypost_user_state.scopes WHERE scope_id IN ('userA', 'userB')`, message); err != nil {
			t.Fatal(err)
		}
		if _, err := e.super.Exec(ctx, `INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id, message_id, status)
			SELECT 'orgA', 'userA', 1, 100 + count(*), $1, $2 FROM kypost_user_state.deferrals WHERE $2 <> ''`, message, status); err != nil {
			t.Fatal(err)
		}
	}
	reported := func() string {
		t.Helper()
		var got string
		if err := e.super.QueryRow(ctx, `SELECT COALESCE(string_agg(scope_id || ' ' || message_id, ',' ORDER BY scope_id, message_id), '') FROM kypost_user_state.deferrals WHERE reported`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if _, err := e.super.Exec(ctx, `ALTER TABLE kypost_user_state.deferrals DROP COLUMN reported`); err != nil {
		t.Fatal(err)
	}
	add("quiet", "")
	add("sorted", "applied")
	add("told", "failed")
	e.provision(t)
	if got := reported(); got != "userA told" {
		t.Fatalf("reported after the update: %q", got)
	}
	add("back", "failed")
	e.provision(t)
	if got := reported(); got != "userA back,userA told" {
		t.Fatalf("reported after going back and updating again: %q", got)
	}
}

// A database with phones in it, provisioned before native_signin, gets the column with 0.
func TestProvisionAddsNativeSignInToExistingDevices(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `ALTER TABLE kypost_user_state.native_devices DROP COLUMN native_signin;
INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, platform, seq) VALUES ('orgA', 'userA', 'phone', 'android', 1)`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.provision(t)
		if n := count(t, e.super, `SELECT count(*) FROM kypost_user_state.native_devices WHERE device_id = 'phone' AND native_signin = 0`); n != 1 {
			t.Fatal("the paired phone did not get native_signin = 0")
		}
	}
}

func TestScopeKeyRotationRetiresTheOldKey(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	k2 := dbbackend.ScopeKey{ID: 2, Secret: make([]byte, 32)}
	_, _ = rand.Read(k2.Secret)
	purge := sharedv2test.PurgeKeys()
	if err := sharedv2test.Provision(ctx, e.super, []dbbackend.ScopeKey{k2}, purge); err != nil {
		t.Fatal(err)
	}
	c := e.connect(t, "kypost")
	exp := soon()
	if n := count(t, e.capTx(t, c, "mailbox", "orgA", "mbxA", exp, ""), `SELECT count(*) FROM kypost_mail.messages`); n != 0 {
		t.Fatalf("a capability signed with the retired key 1 read %d rows", n)
	}
	sig := mac(k2.Secret, 2, "mailbox", "orgA", "mbxA", exp)
	if n := count(t, e.capTx(t, c, "mailbox", "orgA", "mbxA", exp, sig), `SELECT count(*) FROM kypost_mail.messages`); n != 2 {
		t.Fatalf("a capability signed with the new key 2 read %d rows, want 2", n)
	}
}

// The bootstrap resolvers rely on unique lookup keys; provisioning refuses a
// database where one is missing, naming it.
func TestProvisionRequiresUniqueLookupKeys(t *testing.T) {
	e := setup(t)
	if _, err := e.super.Exec(context.Background(), `ALTER TABLE kypost_volumes.accounts DROP CONSTRAINT accounts_username_key`); err != nil {
		t.Fatal(err)
	}
	err := sharedv2test.Provision(context.Background(), e.super, e.scopeKeys(t), sharedv2test.PurgeKeys())
	if err == nil || !strings.Contains(err.Error(), "kypost_volumes.accounts needs a unique key on (username)") {
		t.Fatalf("provisioning without a unique username: %v", err)
	}
}

// A server opens a shared_v2 database only when it was provisioned with the server's own
// table definitions, creates and changes nothing in it, and has no per-account databases.
func TestServingNeedsAProvisionedRelease(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	release, err := sharedv2.Release()
	if err != nil {
		t.Fatal(err)
	}
	open := func(definitions string, path ...string) error {
		t.Helper()
		dbbackend.SetURLsForTest(t, e.roleURL("kypost_system"), e.roleURL("kypost"))
		dbbackend.ServeSharedLayout(definitions)
		file := filepath.Join(append([]string{os.Getenv("STATE_DIR")}, path...)...)
		db, err := dbbackend.Open(file, dbbackend.Options{Kind: state.Kind, DDL: `CREATE TABLE never (id INT)`, Create: true})
		if err != nil {
			return err
		}
		defer db.Close()
		_, err = db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('probe', '1') ON CONFLICT (key) DO NOTHING`)
		return err
	}
	t.Cleanup(func() { dbbackend.ServeSharedLayout("") })
	stores := `SELECT pg_catalog.string_agg(s::text, ' ' ORDER BY s.path) FROM kypost_catalog.stores AS s`
	var before, after string
	if err := e.super.QueryRow(ctx, stores).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := open(release, "state.db"); err != nil {
		t.Fatalf("opening a fixed store as the runtime role: %v", err)
	}
	if err := e.super.QueryRow(ctx, stores).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM pg_class WHERE relname = 'never'`); n != 0 || before != after {
		t.Fatalf("opening a fixed store changed the database: %d tables created, catalogue %q, before %q", n, after, before)
	}
	if err := open(release, "users", "u1", "state.db"); err == nil || !strings.Contains(err.Error(), "shared_v2 layout") {
		t.Fatalf("opening an account's own database: %v", err)
	}
	if err := open("other"); !errors.Is(err, dbbackend.ErrNotProvisioned) {
		t.Fatalf("a release the database was not provisioned for: %v", err)
	}
	if err := open(""); !errors.Is(err, dbbackend.ErrSharedLayout) {
		t.Fatalf("a build that does not serve the layout: %v", err)
	}

	// A rollout: the release before stays in the list.
	if _, err := e.super.Exec(ctx, `UPDATE kypost_catalog.releases SET n = n - 1, definitions = 'before'`); err != nil {
		t.Fatal(err)
	}
	e.provision(t)
	for _, r := range []string{"before", release} {
		if err := open(r, "state.db"); err != nil {
			t.Fatalf("release %q during a rollout: %v", r, err)
		}
	}
}
