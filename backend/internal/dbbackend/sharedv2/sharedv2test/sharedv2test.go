// Package sharedv2test provisions a fresh shared_v2 database for the shared
// store packages' tests (test-only, like pgtest). Provisioning creates the
// fixed schemas from the real store DDL.
package sharedv2test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	_ "github.com/Busnes-app/kypost-server/backend/internal/cfreceiving" // fixed stores
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	_ "github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	_ "github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// Env is one provisioned database. The process points at it as the runtime
// role kypost (so ScopedTx runs under capability RLS), with a scope key in
// SECRET_DIR; Super is a superuser session for setup and inspection.
type Env struct {
	SuperURL string
	Super    *pgx.Conn
	ScopeKey dbbackend.ScopeKey // key 1, the runtime's capability and proof key
}

// Setup provisions a fresh database, skipping without KYPOST_TEST_DATABASE_URL.
func Setup(t testing.TB) *Env {
	t.Helper()
	dbbackend.RequirePostgres(t)
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	t.Setenv("STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("CONFIG_DIR", filepath.Join(dir, "config"))
	t.Setenv("SECRET_DIR", secret)
	t.Setenv("KYPOST_TENANCY", "multi")
	e := &Env{SuperURL: dbbackend.NewDatabaseForTest(t)}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	for _, d := range []string{"secret", "state", "config"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	line := []byte("1 " + base64.StdEncoding.EncodeToString(key) + "\n")
	if err := os.WriteFile(filepath.Join(secret, dbbackend.ScopeKeyFile), line, 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := dbbackend.ParseScopeKeys(line)
	if err != nil {
		t.Fatal(err)
	}
	e.ScopeKey = keys[0]
	if e.Super, err = pgx.Connect(context.Background(), e.SuperURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Super.Close(context.Background()) })
	if err := Provision(context.Background(), e.Super, keys, PurgeKeys()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	dbbackend.UseDatabaseForTest(t, e.RoleURL("kypost"))
	return e
}

// rolesLock serializes Provision across every test package sharing a cluster.
const rolesLock int64 = 0x4b79_5332_526f_6c65 // "KyS2Role"

// Provision is sharedv2.Provision under a lock taken in the database
// KYPOST_TEST_DATABASE_URL names (LockRoles), so test packages provisioning
// their databases at once take turns instead of racing for the role rows.
func Provision(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []sharedv2.PurgeKey) error {
	release, err := LockRoles(ctx)
	if err != nil {
		return err
	}
	defer release()
	return sharedv2.Provision(ctx, conn, scope, purge)
}

// LockRoles keeps every other test package from provisioning until release.
func LockRoles(ctx context.Context) (release func(), err error) {
	lock, err := pgx.Connect(ctx, os.Getenv(dbbackend.EnvTestURL))
	if err != nil {
		return nil, err
	}
	release = func() { _ = lock.Close(context.Background()) }
	if _, err := lock.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1)`, rolesLock); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// RoleURL is the database URL for role, trust authentication as in CI.
func (e *Env) RoleURL(role string) string {
	u, _ := url.Parse(e.SuperURL)
	u.User = url.User(role)
	return u.String()
}

// Repartition rebuilds the given mail tables, still empty, with n parts each: all three as an
// older release set them up (16), or fewer of them for a mix that provisioning must refuse.
// None given = all three.
func Repartition(t testing.TB, super *pgx.Conn, n int, tables ...string) {
	t.Helper()
	if len(tables) == 0 {
		tables = []string{"messages", "message_bodies", "changes"}
	}
	_, err := super.Exec(context.Background(), fmt.Sprintf(`DO $$
DECLARE t TEXT; c TEXT; opts TEXT; i INT;
BEGIN
  FOREACH t IN ARRAY ARRAY[%s] LOOP
    FOR c, opts IN SELECT k.relname, array_to_string(k.reloptions, ', ') FROM pg_inherits AS h JOIN pg_class AS k ON k.oid = h.inhrelid
        WHERE h.inhparent = format('kypost_mail.%%I', t)::regclass LOOP
      EXECUTE format('ALTER TABLE kypost_mail.%%I DETACH PARTITION kypost_mail.%%I', t, c);
      EXECUTE format('DROP TABLE kypost_mail.%%I', c);
    END LOOP;
    FOR i IN 0..%[2]d - 1 LOOP
      EXECUTE format('CREATE TABLE kypost_mail.%%I PARTITION OF kypost_mail.%%I FOR VALUES WITH (MODULUS %[2]d, REMAINDER %%s) WITH (%%s)',
        t || '_p' || lpad(i::text, 2, '0'), t, i, opts);
      EXECUTE format('ALTER TABLE kypost_mail.%%I OWNER TO kypost_owner', t || '_p' || lpad(i::text, 2, '0'));
    END LOOP;
  END LOOP;
END $$`, "'"+strings.Join(tables, "', '")+"'", n))
	if err != nil {
		t.Fatalf("rebuilding %v with %d parts: %v", tables, n, err)
	}
}

// Int runs a one-value integer query as the superuser.
func (e *Env) Int(t testing.TB, sql string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := e.Super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// Serve makes the process serve this database's layout until the test ends, as a multi-tenant
// server does: the stores as kypost_system, the tenants as kypost.
func (e *Env) Serve(t testing.TB) {
	t.Helper()
	release, err := sharedv2.Release()
	if err != nil {
		t.Fatal(err)
	}
	dbbackend.ServeSharedLayout(release)
	t.Cleanup(func() { dbbackend.ServeSharedLayout("") })
	dbbackend.SetURLsForTest(t, e.RoleURL("kypost_system"), e.RoleURL("kypost"))
	// The start's check of the roles, not beside a test that changes them.
	unlock, err := LockRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := dbbackend.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Mount keeps this environment's documents and accounts in tables, as the start of a
// multi-tenant server does. Call it after Serve.
func (e *Env) Mount(t testing.TB) {
	t.Helper()
	stateDir, configDir := os.Getenv("STATE_DIR"), os.Getenv("CONFIG_DIR")
	db, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	release, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	for root, dir := range map[string]string{"state": stateDir, "config": configDir} {
		table, err := vol.NewTable(db, root, vol.TableOptions{MasterKey: bytes.Repeat([]byte{7}, 32),
			Owner: func(_ context.Context, path string, body []byte) (string, error) { // as app's table
				kind, rest, _ := strings.Cut(path, "/")
				if kind == "pickup" {
					var record struct{ SenderUserID string }
					err := json.Unmarshal(body, &record)
					return record.SenderUserID, err
				}
				id, _, _ := strings.Cut(rest, "/")
				a, found, err := sso.NewLifecycleStore(configDir).NativeMailboxAssignment(id)
				if kind != "mailboxes" || err != nil || !found {
					return "", errors.Join(vol.ErrPath, err)
				}
				return a.UserID(), nil
			},
			Org: func(ctx context.Context, id string) (org string, err error) {
				err = db.QueryRowContext(ctx, `SELECT convert_from(record, 'UTF8')::jsonb->>'orgId' FROM accounts WHERE id = ?`, id).Scan(&org)
				return org, err
			}})
		if err != nil {
			t.Fatal(err)
		}
		unmount, err := vol.MountFenced(dir, table, state.VolFence(stateDir))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(unmount)
	}
}
