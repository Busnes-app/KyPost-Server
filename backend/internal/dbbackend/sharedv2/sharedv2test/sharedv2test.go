// Package sharedv2test provisions a fresh shared_v2 database for the shared
// store packages' tests (test-only, like pgtest). The fixed schemas come from
// the real store DDL, as provisioning requires.
package sharedv2test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"

	_ "github.com/Busnes-app/kypost-server/backend/internal/cfreceiving" // fixed stores
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	_ "github.com/Busnes-app/kypost-server/backend/internal/ingress"
	_ "github.com/Busnes-app/kypost-server/backend/internal/sso"
	_ "github.com/Busnes-app/kypost-server/backend/internal/state"
	_ "github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	_ "github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// The fixed stores' production catalog paths (dbbackend.rootSchemas), by Kind.File.
var fixedStores = map[string]string{
	"state.db": "state/state.db", "ingress.db": "state/receiving/ingress.db", "cloudflare.db": "state/receiving/cloudflare.db",
	"native-authority.db": "config/native-authority.db", "volumes.db": "state/volumes.db", "tenancy.db": "state/tenancy.db",
}

// Env is one provisioned database. The process points at it as the runtime
// role kypost (so ScopedTx runs under capability RLS), with a scope key in
// SECRET_DIR; Super is a superuser session for setup and inspection.
type Env struct {
	SuperURL string
	Super    *pgx.Conn
	Purge    ed25519.PrivateKey // signs purge orders for key 1, cell "testcell"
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
	e := &Env{SuperURL: dbbackend.FreshDatabaseForTest(t)}
	for _, k := range dbbackend.KindsForTest() {
		rel, ok := fixedStores[k.File]
		if !ok {
			continue
		}
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		db, err := dbbackend.Open(p, dbbackend.Options{Kind: k.Name, DDL: k.DDL, Create: true})
		if err == nil {
			err = db.Ping()
			_ = db.Close()
		}
		if err != nil {
			t.Fatalf("creating fixed store %s: %v", k.Name, err)
		}
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := os.MkdirAll(secret, 0o700); err != nil {
		t.Fatal(err)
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
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e.Purge = priv
	if e.Super, err = pgx.Connect(context.Background(), e.SuperURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Super.Close(context.Background()) })
	if err := Provision(context.Background(), e.Super, keys, []sharedv2.PurgeKey{{ID: 1, Cell: "testcell", PublicKey: pub}}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	dbbackend.SetURLForTest(t, e.RoleURL("kypost"))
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

// Int runs a one-value integer query as the superuser.
func (e *Env) Int(t testing.TB, sql string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := e.Super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}
