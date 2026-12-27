package sharedv2_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
)

var firstPasswords = map[string]string{"kypost": "first-kypost", "kypost_system": "first-system", "kypost_purge": "first-purge"}

func firstSetup(t *testing.T, conn *pgx.Conn) error {
	t.Helper()
	unlock, err := sharedv2test.LockRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	keys, err := dbbackend.ParseScopeKeys([]byte("1 " + base64.StdEncoding.EncodeToString(secret) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return sharedv2.FirstSetup(context.Background(), conn, keys, sharedv2test.PurgeKeys(), firstPasswords)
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
	if _, err := conn.Exec(ctx, `CREATE FUNCTION public.stop() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
		IF to_regclass('kypost_catalog.releases') IS NOT NULL THEN RAISE EXCEPTION 'cut off'; END IF; END $$;
		CREATE EVENT TRIGGER stop ON ddl_command_end EXECUTE FUNCTION public.stop()`); err != nil {
		t.Fatal(err)
	}
	if err := firstSetup(t, conn); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("a run cut off: %v", err)
	}
	if n := count(t, conn, `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'kypost%'`); n != 0 {
		t.Fatalf("a run cut off left %d schemas", n)
	}
	if _, err := conn.Exec(ctx, `DROP EVENT TRIGGER stop; DROP FUNCTION public.stop()`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := firstSetup(t, conn); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, conn, `SELECT count(*) FROM pg_authid WHERE rolname = ANY ($1) AND rolpassword LIKE 'SCRAM-SHA-256$4096:%'`, dbbackend.LoginRoles); n != 3 {
		t.Fatalf("%d of 3 roles have a password", n)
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

func TestLoginPasswords(t *testing.T) {
	set := func(system string) {
		t.Setenv(dbbackend.EnvURL, "postgres://kypost:a@db/kypost")
		t.Setenv(dbbackend.EnvSystemURL, system)
		t.Setenv(dbbackend.EnvPurgeURL, "postgres://kypost_purge:c@db/kypost")
	}
	set("postgres://kypost_system:b@db/kypost")
	if p, err := dbbackend.LoginPasswords(); err != nil || p["kypost"] != "a" || p["kypost_system"] != "b" || p["kypost_purge"] != "c" {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"", "postgres://kypost:hidden@db/kypost", "postgres://kypost_system@db/kypost", "postgres://kypost_system:hidden@db:x/kypost"} {
		set(bad)
		if _, err := dbbackend.LoginPasswords(); err == nil || strings.Contains(err.Error(), "hidden") || !strings.Contains(err.Error(), dbbackend.EnvSystemURL) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
