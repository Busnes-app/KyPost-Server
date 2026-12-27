package sharedv2_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

func firstSetup(t *testing.T, conn *pgx.Conn) error {
	return firstSetupAs(t, conn, conn.Config().Database, conn.Config())
}

// firstSetupAs names database and lets the servers' URLs lead where server does.
func firstSetupAs(t *testing.T, conn *pgx.Conn, database string, server *pgx.ConnConfig) error {
	t.Helper()
	logins := map[string]*pgx.ConnConfig{}
	for _, role := range dbbackend.LoginRoles {
		logins[role] = server.Copy()
		logins[role].User, logins[role].Password = role, "first-"+role
	}
	unlock, err := sharedv2test.LockRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	// The servers' role is there before, as on every cluster.
	if n := count(t, conn, `SELECT count(*) FROM pg_roles WHERE rolname = 'kypost'`); n == 0 {
		if _, err := conn.Exec(context.Background(), `CREATE ROLE kypost LOGIN`); err != nil {
			t.Fatal(err)
		}
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	keys, err := dbbackend.ParseScopeKeys([]byte("1 " + base64.StdEncoding.EncodeToString(secret) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return sharedv2.FirstSetup(context.Background(), conn, database, logins, keys, sharedv2test.PurgeKeys())
}

func superConn(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func TestFirstSetup(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	ctx := context.Background()
	url := dbbackend.FreshDatabaseForTest(t)
	conn := superConn(t, url)

	// Somebody else in the database: refused, and nothing is left behind.
	other := superConn(t, url)
	if err := firstSetup(t, conn); err == nil || !strings.Contains(err.Error(), "1 other sessions (postgres in ") {
		t.Fatalf("with another session: %v", err)
	}
	if n := count(t, conn, `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'kypost%'`); n != 0 {
		t.Fatalf("a refused run left %d schemas", n)
	}
	_ = other.Close(ctx)

	// Cut off just before the end, then twice to the end.
	if _, err := conn.Exec(ctx, `CREATE FUNCTION pg_temp.stop() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
		IF to_regclass('kypost_catalog.releases') IS NOT NULL THEN RAISE EXCEPTION 'cut off'; END IF; END $$;
		CREATE EVENT TRIGGER stop ON ddl_command_end EXECUTE FUNCTION pg_temp.stop()`); err != nil {
		t.Fatal(err)
	}
	if err := firstSetup(t, conn); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("a run cut off: %v", err)
	}
	if n := count(t, conn, `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'kypost%'`); n != 0 {
		t.Fatalf("a run cut off left %d schemas", n)
	}
	if _, err := conn.Exec(ctx, `DROP EVENT TRIGGER stop; DROP FUNCTION pg_temp.stop()`); err != nil {
		t.Fatal(err)
	}
	const kyposts = `SELECT hashtext(COALESCE(rolpassword, '')) FROM pg_authid WHERE rolname = 'kypost'`
	own := count(t, conn, kyposts)
	const verifiers = `SELECT count(*) FROM pg_authid WHERE rolname IN ('kypost_system', 'kypost_purge') AND rolpassword LIKE 'SCRAM-SHA-256$4096:%'`
	for range 2 {
		if err := firstSetup(t, conn); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, conn, verifiers); n != 2 {
		t.Fatalf("%d of 2 roles have a password", n)
	}
	if count(t, conn, kyposts) != own {
		t.Fatal("kypost was given another password: it brings its own")
	}
	settings, err := sharedv2.DescribeRoleSettings(ctx, conn)
	if err != nil || !strings.Contains(settings, "kypost: ") || !strings.Contains(settings, "transaction_timeout=60s") {
		t.Fatalf("settings %q, %v", settings, err)
	}

	// A database a server has used.
	if _, err := conn.Exec(ctx, `INSERT INTO kypost_mail.mailboxes
		(org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
		VALUES ('org', 'mbx', 'iss', 'subj', 'active', 1, 1, 1, 'ns', 'rg', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := firstSetup(t, conn); err == nil || !strings.Contains(err.Error(), "kypost_mail.mailboxes is not empty") {
		t.Fatalf("with a mailbox: %v", err)
	}
}

func TestFirstSetupRefusesOtherDatabases(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	ctx := context.Background()
	for name, c := range map[string]struct{ sql, want string }{
		"another app":      {`CREATE TABLE public.notes (id int)`, "holds public.notes, which is not KyPost's"},
		"its own schema":   {`CREATE SCHEMA app; CREATE VIEW app.v AS SELECT 1`, "holds app.v, which is not KyPost's"},
		"a function":       {`CREATE FUNCTION public.f() RETURNS int LANGUAGE sql AS 'SELECT 1'`, "holds function public.f, which is not KyPost's"},
		"an empty schema":  {`CREATE SCHEMA app`, "holds schema app, which is not KyPost's"},
		"per-store layout": {`CREATE SCHEMA kypost_f_1; CREATE TABLE kypost_f_1.messages (id int)`, "earlier per-store layout"},
	} {
		t.Run(name, func(t *testing.T) {
			conn := superConn(t, dbbackend.FreshDatabaseForTest(t))
			if _, err := conn.Exec(ctx, c.sql); err != nil {
				t.Fatal(err)
			}
			if err := firstSetup(t, conn); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if n := count(t, conn, `SELECT count(*) FROM pg_namespace WHERE nspname = 'kypost_rls'`); n != 0 {
				t.Fatal("a refused run left its schemas")
			}
		})
	}
}

// A release that changes tables, on a database in use: only on the servers' own one, only with every
// server gone, and all of it or nothing.
func TestLaterRelease(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	ctx := context.Background()
	url := dbbackend.FreshDatabaseForTest(t)
	conn := superConn(t, url)
	keys, err := dbbackend.ParseScopeKeys([]byte("1 " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	later := func(database string, server *pgx.ConnConfig) error {
		return sharedv2.LaterRelease(ctx, conn, database, server, keys, sharedv2test.PurgeKeys())
	}
	refused := func(what, want string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	cfg := conn.Config()
	refused("a new database", "was never set up for KyPost", later(cfg.Database, cfg))
	if n := count(t, conn, `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'kypost%'`); n != 0 {
		t.Fatalf("a refused run left %d schemas", n)
	}
	without := func(what, undo, redo string) {
		t.Helper()
		if _, err := conn.Exec(ctx, undo); err != nil {
			t.Fatal(err)
		}
		refused(what, "was never set up for KyPost", later(cfg.Database, cfg))
		if _, err := conn.Exec(ctx, redo); err != nil {
			t.Fatal(err)
		}
	}
	without("only a table of that name", `CREATE SCHEMA kypost_rls; CREATE SCHEMA kypost_catalog; CREATE TABLE kypost_catalog.releases (n BIGINT)`,
		`DROP SCHEMA kypost_rls, kypost_catalog CASCADE`)

	// In use, set up by the release before.
	if err := sharedv2.Provision(ctx, conn, keys, sharedv2test.PurgeKeys()); err != nil {
		t.Fatal(err)
	}
	without("no release", `CREATE TEMP TABLE kept AS TABLE kypost_catalog.releases; DELETE FROM kypost_catalog.releases`,
		`INSERT INTO kypost_catalog.releases TABLE kept; DROP TABLE kept`)
	without("no layout", `DELETE FROM kypost_state.meta WHERE key = 'storage_layout'`,
		`INSERT INTO kypost_state.meta (key, value) VALUES ('storage_layout', 'shared_v2')`)
	if _, err := conn.Exec(ctx, `UPDATE kypost_catalog.releases SET n = n - 1, definitions = 'before';
		INSERT INTO kypost_mail.mailboxes
		(org_id, mailbox_id, issuer, subject, status, message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
		VALUES ('org', 'mbx', 'iss', 'subj', 'active', 1, 1, 1, 'ns', 'rg', 1)`); err != nil {
		t.Fatal(err)
	}
	refused("another name", `not to "another"`, later("another", cfg))
	elsewhere := superConn(t, dbbackend.FreshDatabaseForTest(t)).Config()
	refused("servers on another database", "leads to database", later(cfg.Database, elsewhere))
	server := superConn(t, strings.Replace(url, "postgres@", "kypost@", 1))
	refused("a server still connected", "1 other sessions (kypost in ", later(cfg.Database, cfg))
	_ = server.Close(ctx)

	if _, err := conn.Exec(ctx, `CREATE FUNCTION pg_temp.stop() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'cut off'; END $$;
		CREATE EVENT TRIGGER stop ON ddl_command_end WHEN TAG IN ('GRANT') EXECUTE FUNCTION pg_temp.stop()`); err != nil {
		t.Fatal(err)
	}
	refused("a run cut off", "cut off", later(cfg.Database, cfg))
	if _, err := conn.Exec(ctx, `DROP EVENT TRIGGER stop; DROP FUNCTION pg_temp.stop()`); err != nil {
		t.Fatal(err)
	}
	const releases = `SELECT count(*) FROM kypost_catalog.releases`
	if n := count(t, conn, releases); n != 1 {
		t.Fatalf("%d releases after refused runs, want the one before", n)
	}
	for range 2 {
		if err := later(cfg.Database, cfg); err != nil {
			t.Fatal(err)
		}
		if r, m := count(t, conn, releases), count(t, conn, `SELECT count(*) FROM kypost_mail.mailboxes`); r != 2 || m != 1 {
			t.Fatalf("%d releases and %d mailboxes, want 2 and 1", r, m)
		}
	}
}

// The roles' settings hold in every database of the cluster, so the roles' sessions in another
// one count as well. The changes themselves run in a transaction that is taken back.
func TestRoleSettings(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	unlock, err := sharedv2test.LockRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	tx, err := e.super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	settings := func() string {
		var s string
		if err := tx.QueryRow(ctx, `SELECT array_to_string(rolconfig, ',') FROM pg_roles WHERE rolname = 'kypost'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	cluster := sharedv2.SessionsForTest(t, 0)
	shared := settings()
	if err := sharedv2.RoleSettingsForTest(ctx, tx, true); err != nil {
		t.Fatal(err)
	}
	if s := settings(); strings.Contains(s, "statement_timeout") || strings.Contains(s, "transaction_timeout=") || !strings.Contains(s, "idle_in_transaction_session_timeout=30s") {
		t.Fatalf("per-store settings: %s", s)
	}
	if err := sharedv2.RoleSettingsForTest(ctx, tx, false); err != nil {
		t.Fatal(err)
	}
	for _, v := range strings.Split(shared, ",") {
		if !strings.Contains(settings(), v) {
			t.Fatalf("shared settings again: %s, want %s", settings(), shared)
		}
	}
	runtime := superConn(t, strings.Replace(dbbackend.FreshDatabaseForTest(t), "postgres@", "kypost@", 1))
	cluster()
	if err := sharedv2.RoleSettingsForTest(ctx, tx, true); err == nil || !strings.Contains(err.Error(), "kypost in "+runtime.Config().Database) {
		t.Fatalf("with a server connected to another database: %v", err)
	}
}

// The superuser's URL and the servers' must mean the same cluster, and the operator the same
// database; a pooler's own password look-up in it is no hindrance.
func TestFirstSetupInTheRightPlace(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	conn := superConn(t, dbbackend.FreshDatabaseForTest(t))
	if _, err := conn.Exec(context.Background(), `CREATE FUNCTION public.pgbouncer_lookup(name) RETURNS name LANGUAGE sql AS 'SELECT $1'`); err != nil {
		t.Fatal(err)
	}
	if err := firstSetup(t, conn); err != nil {
		t.Fatal(err)
	}
	if err := firstSetupAs(t, conn, "another", conn.Config()); err == nil || !strings.Contains(err.Error(), `not to "another"`) {
		t.Fatalf("another database: %v", err)
	}
	gone := conn.Config()
	gone.Database = "kypost_no_such_database"
	if err := firstSetupAs(t, conn, conn.Config().Database, gone); err == nil || !strings.Contains(err.Error(), "does not sign in") {
		t.Fatalf("a servers' URL that does not sign in: %v", err)
	}
	// Another start time stands in for another cluster.
	elsewhere := superConn(t, dbbackend.FreshDatabaseForTest(t))
	if _, err := elsewhere.Exec(context.Background(), `CREATE FUNCTION public.pg_postmaster_start_time() RETURNS timestamptz LANGUAGE sql AS 'SELECT now()'`); err != nil {
		t.Fatal(err)
	}
	other := elsewhere.Config()
	other.RuntimeParams["search_path"] = "public, pg_catalog"
	if err := firstSetupAs(t, conn, conn.Config().Database, other); err == nil || !strings.Contains(err.Error(), "different PostgreSQL clusters") {
		t.Fatalf("another cluster: %v", err)
	}
}

// The database's name may lead to every node of the cluster. The roles are tried on the one that
// was set up, not on a standby that hasn't heard of them yet.
func TestFirstSetupSignsInOnTheSameServer(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 0)
	servers, err := pgx.ParseConfig(dbbackend.FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg, dials := servers.Copy(), 0
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials++; dials > 1 {
			return nil, errors.New("led to another server")
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if err := firstSetupAs(t, conn, servers.Database, servers); err != nil {
		t.Fatal(err)
	}
}

func TestFirstSetupWaitsForAPooler(t *testing.T) {
	dbbackend.RequirePostgres(t)
	sharedv2.SessionsForTest(t, 30*time.Second)
	url := dbbackend.FreshDatabaseForTest(t)
	conn, other := superConn(t, url), superConn(t, url)
	time.AfterFunc(time.Second, func() { _ = other.Close(context.Background()) })
	if err := firstSetup(t, conn); err != nil {
		t.Fatal(err)
	}
}

// RFC 7677's example: from its client proof follows the stored key, and the server signature
// is the server key's.
func TestScramVerifier(t *testing.T) {
	b64 := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	mac := func(key []byte, text string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(text))
		return h.Sum(nil)
	}
	const message = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	v, err := sharedv2.ScramVerifierForTest("pencil", b64("W22ZaJ0SNY7soEsUEjb6gQ=="))
	if err != nil {
		t.Fatal(err)
	}
	keys, ok := strings.CutPrefix(v, "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$")
	stored, server, ok2 := strings.Cut(keys, ":")
	if !ok || !ok2 {
		t.Fatal(v)
	}
	client := mac(b64(stored), message)
	for i, p := range b64("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=") {
		client[i] ^= p
	}
	if sum := sha256.Sum256(client); !bytes.Equal(sum[:], b64(stored)) {
		t.Error("stored key")
	}
	if !bytes.Equal(mac(b64(server), message), b64("6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")) {
		t.Error("server key")
	}
	for _, bad := range []string{"", "pässword", "a\nb"} {
		if _, err := sharedv2.ScramVerifierForTest(bad, nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoginURLs(t *testing.T) {
	set := func(system string) {
		t.Setenv(dbbackend.EnvURL, "postgres://kypost:a@db/kypost")
		t.Setenv(dbbackend.EnvSystemURL, system)
		t.Setenv(dbbackend.EnvPurgeURL, "postgres://kypost_purge:c@db/kypost")
	}
	set("postgres://kypost_system:b@db/kypost")
	if p, err := dbbackend.LoginURLs(); err != nil || p["kypost"].Password != "a" || p["kypost_system"].Password != "b" || p["kypost_purge"].Password != "c" {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"", "postgres://kypost:hidden@db/kypost", "postgres://kypost_system@db/kypost", "postgres://kypost_system:hidden@db:x/kypost"} {
		set(bad)
		if _, err := dbbackend.LoginURLs(); err == nil || strings.Contains(err.Error(), "hidden") || !strings.Contains(err.Error(), dbbackend.EnvSystemURL) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
