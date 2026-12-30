// Package dbbackend chooses where the stores keep their databases: a SQLite file each (the
// default), or one schema each in a single Postgres database when KYPOST_DATABASE_URL or
// KYPOST_DATABASE_URL_FILE is set. A store still names its database by the SQLite path it
// would use; on Postgres that path picks the schema (SchemaName) and the catalog table
// kypost_catalog.stores records it, so backup, migration and restore list the schemas
// without reversing names.
package dbbackend

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

const (
	EnvURL     = "KYPOST_DATABASE_URL"
	EnvURLFile = "KYPOST_DATABASE_URL_FILE"
	// EnvSystemURL is the same database as kypost_system (sharedv2/system_areas.txt), beside
	// EnvURL as kypost. Only the shared_v2 layout has the two roles.
	EnvSystemURL     = "KYPOST_SYSTEM_DATABASE_URL"
	EnvSystemURLFile = "KYPOST_SYSTEM_DATABASE_URL_FILE"
	// EnvTestURL puts a test binary's stores on Postgres; it is ignored outside tests.
	EnvTestURL = "KYPOST_TEST_DATABASE_URL"
	// EnvTestSkipStaleSweep skips the startup stale-schema sweep of the databases at these URLs
	// ("1": of any). A test binary adds each one it swept, for its child processes, which would
	// otherwise first drop what its earlier tests left; ignored outside tests.
	EnvTestSkipStaleSweep = "KYPOST_TEST_SKIP_STALE_SWEEP"
)

var (
	ErrBoth    = errors.New("set KYPOST_DATABASE_URL or KYPOST_DATABASE_URL_FILE, not both; the same goes for KYPOST_SYSTEM_DATABASE_URL and its _FILE")
	ErrURLFile = errors.New("a database URL's file (KYPOST_DATABASE_URL_FILE, KYPOST_SYSTEM_DATABASE_URL_FILE) cannot be read or is empty")
	// ErrRoles refuses connections that are not the layout's.
	ErrRoles = errors.New("the shared_v2 layout needs KYPOST_DATABASE_URL as the role kypost and KYPOST_SYSTEM_DATABASE_URL as kypost_system, both on the same database; today's layout has no second URL")
	// ErrRoleRights refuses roles that could get around the separation of organizations.
	ErrRoleRights = errors.New("KyPost's database roles have other rights than shared-v2 provision gives them")
	// ErrNotFound is a missing database on Postgres; it is an os.ErrNotExist, as a
	// missing file is.
	ErrNotFound = fmt.Errorf("database not found in the Postgres catalog: %w", os.ErrNotExist)
)

// A process on the shared_v2 layout has two pools. The database, not the code, keeps them
// apart: a store's own handle (Open, Pool) runs as kypost_system, which has no right on mail
// and mailbox state, and a scoped transaction as kypost, which sees no tenant's row without
// its capability. So a query on the wrong one is refused or finds nothing.
type selection struct {
	url    string // the stores' handles, the catalog and the locks; "" is SQLite
	tenant string // ScopedTx, SystemTx and BootstrapConn; url itself on today's layout
	// operator: url is a superuser's, for both pools (RunAsOperator).
	operator bool
	err      error // a Postgres configuration that cannot be used; never falls back to SQLite
}

var (
	mu        sync.Mutex
	selected  *selection
	catalog   *sql.DB             // the pool with no search_path: catalog reads and writes
	ready     bool                // catalog and citext exist
	served    bool                // the database is on the shared_v2 layout: no open creates or changes anything
	release   string              // the shared_v2 table definitions this process serves ("": none)
	sweptURLs = map[string]bool{} // test URLs whose stale kt_* schemas were swept by this process
)

func current() selection {
	mu.Lock()
	defer mu.Unlock()
	if selected == nil {
		s := load()
		selected = &s
	}
	return *selected
}

func load() selection {
	raw, err := readURL(EnvURL, EnvURLFile)
	if raw == "" && err == nil && testHook() {
		raw = os.Getenv(EnvTestURL)
	}
	system, systemErr := readURL(EnvSystemURL, EnvSystemURLFile)
	if err == nil {
		err = systemErr
	}
	if system == "" {
		return selection{url: raw, tenant: raw, err: err}
	}
	if raw == "" && err == nil {
		err = ErrRoles
	}
	return selection{url: system, tenant: raw, err: err}
}

func readURL(env, fileEnv string) (string, error) {
	raw, file := os.Getenv(env), os.Getenv(fileEnv)
	switch {
	case raw != "" && file != "":
		return "", ErrBoth
	case file != "":
		b, err := os.ReadFile(file)
		raw = strings.TrimSpace(string(b))
		if err != nil || raw == "" {
			return "", ErrURLFile
		}
	}
	if raw == "" {
		return "", nil
	}
	// A URL, not a keyword DSN: the stores set search_path in its query.
	if u, err := url.Parse(raw); err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return raw, pgdialect.ErrBadURL
	}
	if _, err := pgdialect.Config(raw); err != nil {
		return raw, pgdialect.ErrBadURL
	}
	return raw, nil
}

// Postgres reports whether the stores run on Postgres. A configuration error still
// reports true: every open then fails with it instead of falling back to SQLite.
func Postgres() bool {
	s := current()
	return s.url != "" || s.err != nil
}

// Name is the backend for health and status: "postgres" or "sqlite".
func Name() string {
	if Postgres() {
		return "postgres"
	}
	return "sqlite"
}

// Describe names the database server for logs: host and database name only.
func Describe() string { return pgdialect.Describe(current().url) }

// Check validates the configuration and the server before anything is written: one
// variable, a URL that parses, Postgres 16 or newer, UTF8 with the C locale. It then
// creates citext and the catalog. Errors never carry the URL. A nil error on SQLite.
func Check(ctx context.Context) error {
	if !Postgres() {
		return nil
	}
	_, err := root(ctx)
	return err
}

// inspecting is set while the process may only look (Inspecting).
var inspecting atomic.Bool

// Inspecting switches the process between looking at a database and using it. While it looks,
// PostgreSQL refuses every write of a handle opened since, Open creates and changes no
// schema, and Check no catalog: a store that is missing is ErrNotFound. A handle keeps what
// it was opened with, so open them again afterwards. fence-restored-database only.
func Inspecting(on bool) {
	mu.Lock()
	defer mu.Unlock()
	inspecting.Store(on)
	if catalog != nil {
		_ = catalog.Close()
	}
	catalog, ready = nil, false
}

// Inspects reports whether this process may only look.
func Inspects() bool { return inspecting.Load() }

// RunAsOperator makes this process use url, a superuser's on the same database, instead of
// both roles of the shared_v2 layout. fence-restored-database only, before anything connects:
// its fences span every tenant and tables whose triggers forbid the change.
func RunAsOperator(ctx context.Context, url string) error {
	s := current()
	if s.err != nil {
		return s.err
	}
	if s.url == s.tenant {
		return ErrRoles
	}
	const who = `SELECT rolsuper, session_user::text, current_database() || ' ' || pg_postmaster_start_time() FROM pg_roles WHERE rolname = session_user`
	at := map[string]bool{}
	for _, c := range []struct{ url, role string }{{s.url, "kypost_system"}, {s.tenant, "kypost"}, {url, ""}} {
		cfg, err := pgdialect.Config(c.url)
		if err != nil {
			return pgdialect.ErrBadURL
		}
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return fmt.Errorf("connecting to Postgres at %s: %w", pgdialect.Describe(c.url), scrub(err, c.url))
		}
		var super bool
		var role, where string
		err = conn.QueryRow(ctx, who).Scan(&super, &role, &where)
		_ = conn.Close(ctx)
		if err != nil {
			return scrub(err, c.url)
		}
		if c.role != "" && role != c.role {
			return ErrRoles
		}
		if c.role == "" && !super {
			return fmt.Errorf("%s is not a superuser", role)
		}
		at[where] = true
	}
	if len(at) != 1 {
		return errors.New("the superuser's URL is of another database than KYPOST_DATABASE_URL and KYPOST_SYSTEM_DATABASE_URL")
	}
	mu.Lock()
	defer mu.Unlock()
	if catalog != nil {
		return errors.New("dbbackend: RunAsOperator after the first connection")
	}
	selected = &selection{url: url, tenant: url, operator: true}
	return nil
}

func root(ctx context.Context) (*sql.DB, error) {
	s := current()
	if s.err != nil {
		return nil, s.err
	}
	mu.Lock()
	defer mu.Unlock()
	if catalog == nil {
		db, err := facadeLocked(s.url, "", inspecting.Load(), false)
		if err != nil {
			return nil, err
		}
		catalog = db
	}
	if ready {
		return catalog, nil
	}
	where := pgdialect.Describe(s.url)
	if err := catalog.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("connecting to Postgres at %s: %w", where, scrub(err, s.url))
	}
	err := checkLayout(ctx, catalog)
	if served = errors.Is(err, ErrSharedLayout) && release != ""; served {
		err = checkRelease(ctx, catalog, release)
	}
	if err == nil {
		err = checkRolesLocked(ctx, catalog, s)
	}
	if errors.Is(err, ErrSharedLayout) || errors.Is(err, ErrNotProvisioned) || errors.Is(err, ErrRoles) || errors.Is(err, ErrRoleRights) {
		return nil, fmt.Errorf("Postgres at %s: %w", where, err)
	} else if err != nil {
		return nil, fmt.Errorf("Postgres at %s: %w", where, scrub(err, s.url))
	}
	if served {
		ready = true
		slog.Info("database: Postgres", "action", "connect", "target", where)
		return catalog, nil
	}
	if err := prepareServer(func(q string, dest ...any) error { return catalog.QueryRowContext(ctx, q).Scan(dest...) },
		func(q string) error {
			if inspecting.Load() {
				return nil // what is missing is reported, not created
			}
			_, err := catalog.ExecContext(ctx, q)
			return err
		}); err != nil {
		return nil, fmt.Errorf("Postgres at %s: %w", where, scrub(err, s.url))
	}
	if inspecting.Load() {
		var present bool
		if err := catalog.QueryRowContext(ctx, `SELECT to_regclass('kypost_catalog.stores') IS NOT NULL`).Scan(&present); err != nil {
			return nil, scrub(err, s.url)
		}
		if !present {
			return nil, fmt.Errorf("the database on %s holds no KyPost data", where)
		}
	}
	if skip := strings.Fields(os.Getenv(EnvTestSkipStaleSweep)); testHook() && !inspecting.Load() && !slices.Contains(skip, "1") && !slices.Contains(skip, s.url) && !sweptURLs[s.url] {
		if err := dropStaleTestSchemas(ctx, catalog); err != nil {
			return nil, err
		}
		sweptURLs[s.url] = true
		if err := os.Setenv(EnvTestSkipStaleSweep, strings.Join(append(skip, s.url), " ")); err != nil {
			return nil, err
		}
	}
	ready = true
	slog.Info("database: Postgres", "action", "connect", "target", where)
	return catalog, nil
}

// scrubbedError is a driver error without its secrets that still says what kind it was: a wait
// that ran out, or a caller that ended, tells nothing about the data asked for.
type scrubbedError struct {
	msg   string
	cause error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.cause }

// scrub removes the URL and its password from a driver error, which may quote a DSN.
func scrub(err error, rawURL string) error {
	msg := err.Error()
	if u, e := url.Parse(rawURL); e == nil && u.User != nil {
		if p, ok := u.User.Password(); ok && p != "" {
			msg = strings.ReplaceAll(msg, p, "***")
		}
	}
	if strings.Contains(msg, rawURL) {
		msg = strings.ReplaceAll(msg, rawURL, "(database URL)")
	}
	for _, cause := range []error{ErrPoolWait, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, cause) {
			return &scrubbedError{msg: msg, cause: cause}
		}
	}
	return errors.New(msg)
}

// prepareServer creates the store catalog, after refusing a server or database whose text
// rules differ from SQLite's. NOCASE and lower() fold ASCII only and compare bytes, which on
// Postgres needs the C locale and citext; labels, addresses and routing rest on those
// comparisons. The version and encoding are read before anything is created.
func prepareServer(scan func(sql string, dest ...any) error, exec func(sql string) error) error {
	var recent, utf8, lowerASCII, bytewise bool
	if err := scan(`SELECT current_setting('server_version_num')::int>=160000, current_setting('server_encoding')='UTF8', lower('É')='É', 'B'<'a'`, &recent, &utf8, &lowerASCII, &bytewise); err != nil {
		return fmt.Errorf("checking the server: %w", err)
	}
	if !recent {
		return errors.New("Postgres 16 or newer is required")
	}
	if !utf8 || !lowerASCII || !bytewise {
		return errLocale
	}
	if err := exec(`CREATE EXTENSION IF NOT EXISTS citext SCHEMA public`); err != nil {
		return fmt.Errorf("creating the citext extension: %w", err)
	}
	var keepsAccents, foldsASCII bool
	if err := scan(`SELECT 'É'::public.citext OPERATOR(public.<>) 'é'::public.citext, 'A'::public.citext OPERATOR(public.=) 'a'::public.citext`, &keepsAccents, &foldsASCII); err != nil {
		return fmt.Errorf("checking citext: %w", err)
	}
	if !keepsAccents || !foldsASCII {
		return errLocale
	}
	if err := exec(catalogDDL); err != nil {
		return fmt.Errorf("creating the store catalog: %w", err)
	}
	return nil
}

// ErrSharedLayout refuses a database provisioned for the shared_v2 layout (KyPost
// database redesign) to a process that did not call ServeSharedLayout.
var ErrSharedLayout = errors.New("this database uses the shared_v2 storage layout, which only a multi-tenant server serves (KYPOST_TENANCY=multi)")

var sharedLayoutSeen atomic.Bool

// SharedLayoutSeen reports whether this process found a database recording
// the shared_v2 layout. The replica fingerprint derives its rls-scope.key
// requirement from it.
func SharedLayoutSeen() bool { return sharedLayoutSeen.Load() }

// checkLayout is the storage_layout fence: kypost_state.meta records
// storage_layout = shared_v2 once a database is provisioned for shared tables
// (kypost-server shared-v2 provision), and every store open then refuses.
func checkLayout(ctx context.Context, db *sql.DB) error {
	var present bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('kypost_state.meta') IS NOT NULL`).Scan(&present); err != nil || !present {
		return err
	}
	var layout string
	err := db.QueryRowContext(ctx, `SELECT value FROM kypost_state.meta WHERE key = 'storage_layout'`).Scan(&layout)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("reading the storage layout: %w", err)
	case layout == "shared_v2":
		sharedLayoutSeen.Store(true)
		return ErrSharedLayout
	default:
		return fmt.Errorf("unknown storage layout %q", layout)
	}
}

// ErrNotProvisioned refuses a shared_v2 database that lacks this release's table definitions.
var ErrNotProvisioned = errors.New("this database was not provisioned for this release; run this release's `kypost-server shared-v2 provision` on it first")

// ServeSharedLayout lets this process's stores open a database on the shared_v2 layout that
// was provisioned with these table definitions (sharedv2.Release), now or by a release since:
// a rollout provisions first, while pods of the release before still start. "" ends it.
func ServeSharedLayout(definitions string) {
	mu.Lock()
	defer mu.Unlock()
	release, ready = definitions, false
}

func checkRelease(ctx context.Context, db *sql.DB, definitions string) error {
	var known bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('kypost_catalog.releases') IS NOT NULL`).Scan(&known); err != nil {
		return err
	}
	if known {
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_catalog.releases WHERE definitions = ?)`, definitions).Scan(&known); err != nil {
			return fmt.Errorf("reading the provisioned releases: %w", err)
		}
	}
	if !known {
		return ErrNotProvisioned
	}
	return nil
}

// checkRolesLocked refuses two URLs on today's layout, and on shared_v2 anything but
// kypost_system for the stores and kypost for the tenants, on one database. Swapped or equal
// roles would fail closed too, but only query by query.
func checkRolesLocked(ctx context.Context, stores *sql.DB, s selection) error {
	if !served {
		if s.tenant != s.url || s.operator {
			return ErrRoles
		}
		return nil
	}
	if s.operator {
		return nil // RunAsOperator checked it
	}
	const who = `SELECT session_user::text, current_database() || ' ' || pg_postmaster_start_time()`
	var system, tenant, at, tenantAt string
	if err := stores.QueryRowContext(ctx, who).Scan(&system, &at); err != nil {
		return err
	}
	p, err := sharedLocked(s.tenant)
	if err != nil {
		return err
	}
	if err := p.QueryRow(ctx, who).Scan(&tenant, &tenantAt); err != nil {
		return scrub(err, s.tenant)
	}
	if system != "kypost_system" || tenant != "kypost" || at != tenantAt {
		return fmt.Errorf("%w (the stores connect as %s, the tenants as %s, the same database: %t)", ErrRoles, system, tenant, at == tenantAt)
	}
	err = CheckRoleRights(ctx, p)
	if err == nil {
		err = checkRights(ctx, p)
	}
	if err != nil && !errors.Is(err, ErrRoleRights) {
		return scrub(err, s.tenant)
	}
	return err
}

// checkRights refuses a database whose owners, grants or row security are not those the last
// provisioning recorded (sharedv2/sql/08_fixed.sql, current_rights). One more grant to the
// runtime role can open the capability keys, or every organization's rows.
func checkRights(ctx context.Context, p *pgxpool.Pool) error {
	rows, err := p.Query(ctx, `WITH given AS (
  SELECT unnest(r.rights) AS line FROM kypost_catalog.releases AS r WHERE r.n = (SELECT max(n) FROM kypost_catalog.releases)),
 found AS (SELECT line FROM kypost_catalog.current_rights() AS line)
SELECT x.what FROM (
  SELECT 'not from provisioning: ' || line AS what FROM (SELECT line FROM found EXCEPT SELECT line FROM given) AS more
  UNION ALL SELECT 'missing: ' || line FROM (SELECT line FROM given EXCEPT SELECT line FROM found) AS less
) AS x ORDER BY x.what DESC LIMIT 5`)
	if err != nil {
		return err
	}
	differences, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(differences) == 0 {
		return err
	}
	return fmt.Errorf("%w: %s; put that right, or run `kypost-server shared-v2 provision` of the newest release that provisioned this database again", ErrRoleRights, strings.Join(differences, "; "))
}

// roleRightsSQL names the first of KyPost's roles whose attributes are not those of
// sharedv2/sql/01_roles.sql, or the first membership of or in one, direct or through other
// roles, inherited or by SET ROLE: they are members of nothing (not of each other, nor of
// pg_read_all_data), and nobody but a superuser is a member of one. A member of kypost_sysfn
// reads the capability keys. Roles are the cluster's, so a new database can meet old ones.
const roleRightsSQL = `WITH ours AS (SELECT * FROM pg_catalog.pg_roles
 WHERE rolname IN ('kypost_owner', 'kypost_sysfn', 'kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge'))
SELECT pg_catalog.format('role %s is a superuser, bypasses row security or may create roles or databases or replicate', o.rolname)
 FROM ours AS o WHERE o.rolsuper OR o.rolcreatedb OR o.rolcreaterole OR o.rolreplication OR o.rolbypassrls <> (o.rolname = 'kypost_sysfn')
UNION ALL
SELECT pg_catalog.format('role %s is a member of %s (perhaps through another role)', m.rolname, x.rolname)
 FROM pg_catalog.pg_roles AS m JOIN pg_catalog.pg_roles AS x ON x.oid <> m.oid
 WHERE NOT m.rolsuper AND x.rolname <> 'pg_database_owner' AND (m.oid IN (SELECT oid FROM ours) OR x.oid IN (SELECT oid FROM ours))
 AND pg_catalog.pg_has_role(m.oid, x.oid, 'MEMBER')
ORDER BY 1 LIMIT 1`

// CheckRoleRights is run by provisioning, after it set the roles' attributes, and by every
// start on the shared_v2 layout: PostgreSQL's row security is only as good as its roles.
func CheckRoleRights(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) error {
	var problem string
	if err := db.QueryRow(ctx, roleRightsSQL).Scan(&problem); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("%w: %s; take that away and try again", ErrRoleRights, problem)
}

func servesShared() bool {
	mu.Lock()
	defer mu.Unlock()
	return served
}

var errLocale = errors.New("the Postgres database must use encoding UTF8 with the C locale (LC_COLLATE and LC_CTYPE C), so names compare exactly as on SQLite; create it with CREATE DATABASE kypost ENCODING 'UTF8' LOCALE 'C' TEMPLATE template0")

// catalogDDL is the same on every start and changes no row of stores. On a database that
// already has the catalog it only writes the functions again, with the same text; in one from
// before the stamp it adds that column, in one from before commit_marks that empty table, and
// in one from before the list of phones the two tables of that list, which name the accounts of
// stores. So root may run it before the check for a restored database (app/restore_mark.go),
// which reads this catalog. Keep it that way.
const catalogDDL = `CREATE SCHEMA IF NOT EXISTS kypost_catalog;
CREATE TABLE IF NOT EXISTS kypost_catalog.stores (
 path TEXT PRIMARY KEY, schema TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, ddl TEXT NOT NULL);
ALTER TABLE kypost_catalog.stores ADD COLUMN IF NOT EXISTS stamp BIGINT NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION kypost_catalog.touch_store() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 UPDATE kypost_catalog.stores SET stamp = stamp + 1 WHERE schema = TG_TABLE_SCHEMA; RETURN NULL; END $$;
CREATE OR REPLACE FUNCTION kypost_catalog.no_user_agent() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 NEW.user_agent := ''; RETURN NEW; END $$;
` + pgdialect.MarkDDL + devicesDDL

func sharedPool() (*pgxpool.Pool, error) {
	url := current().url // takes mu itself
	mu.Lock()
	defer mu.Unlock()
	return sharedLocked(url)
}

// PruneCommitMarks deletes the marks of settled commits that nobody asks for any more
// (pgdialect.Settled). Without PostgreSQL there are none.
func PruneCommitMarks(ctx context.Context) error {
	if !Postgres() {
		return nil
	}
	if _, err := root(ctx); err != nil {
		return err
	}
	pool, err := sharedPool()
	if err != nil {
		return err
	}
	return pgdialect.PruneMarks(ctx, pool)
}

// SchemaName maps a database path to its schema and catalog path. Under STATE_DIR or
// CONFIG_DIR the catalog path is "state/<rel>" or "config/<rel>"; the install-wide
// files get readable names and every other file (one per account or mailbox) a fixed
// prefix and a hash, so a name is at most 41 bytes whatever the IDs are. Names hold only
// [a-z0-9_] and are still quoted wherever they reach SQL. A test binary maps any other
// path to a schema of its own.
func SchemaName(path string) (schema, rel string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	for _, r := range []struct{ dir, prefix string }{{config.StateDir(), "state"}, {config.ConfigDir(), "config"}} {
		if testNames() {
			break
		}
		dir, e := filepath.Abs(r.dir)
		if e != nil {
			continue
		}
		if p, e := filepath.Rel(dir, abs); e == nil && p != "." && p != ".." && !strings.HasPrefix(p, ".."+string(filepath.Separator)) {
			rel = r.prefix + "/" + filepath.ToSlash(p)
			return SchemaForRel(rel), rel, nil
		}
	}
	if testHook() {
		sum := sha256.Sum256([]byte(abs))
		return "kt_" + hex.EncodeToString(sum[:12]), abs, nil
	}
	return "", "", errors.New("a database path is outside STATE_DIR and CONFIG_DIR")
}

// SchemaForRel is the schema of a catalog path ("state/users/<id>/state.db").
func SchemaForRel(rel string) string {
	if name, ok := rootSchemas[rel]; ok {
		return name
	}
	sum := sha256.Sum256([]byte(rel))
	return "kypost_f_" + hex.EncodeToString(sum[:16])
}

var rootSchemas = map[string]string{
	"state/state.db":                "kypost_state",
	"state/receiving/ingress.db":    "kypost_ingress",
	"state/receiving/cloudflare.db": "kypost_cloudflare",
	"config/native-authority.db":    "kypost_native_authority",
	"state/volumes.db":              "kypost_volumes", // table-mode volume documents
	"state/tenancy.db":              "kypost_tenancy", // multi-tenant installs only
}

// Options say how Open treats a store's schema.
type Options struct {
	Kind      string // the store kind recorded in the catalog; a mismatch is refused ("" opens any)
	DDL       string // Postgres DDL, run when the schema is created or the DDL changed
	Create    bool   // create a missing schema; otherwise a missing one is ErrNotFound
	ReadOnly  bool   // a read-only pool: REPEATABLE READ snapshots, no writer lock
	RowWrites bool   // volumes accounts only: explicit row locks and SERIALIZABLE invariants

	Context context.Context // ends Open's reads of the catalog, not an upgrade it began; nil is Background
}

// Open returns a handle on the schema for path. Each schema has its own writer lock, which
// keeps SQLite's one writer per file; reads take no lock. The handle holds no connection:
// each statement or transaction borrows one from the process's shared pool (shared.go).
func Open(path string, o Options) (*sql.DB, error) {
	ctx := o.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if inspecting.Load() {
		o.Create, o.ReadOnly, o.RowWrites = false, true, false
	}
	cat, err := root(ctx)
	if err != nil {
		return nil, err
	}
	schema, rel, err := SchemaName(path)
	if err != nil {
		return nil, err
	}
	if err := refusePurged(cat.QueryRowContext(ctx, tombstoneQuery, directoryAncestors(rel))); err != nil {
		return nil, err
	}
	if servesShared() {
		if _, ok := rootSchemas[rel]; !ok {
			return nil, fmt.Errorf("%s has no database of its own on the shared_v2 layout", rel)
		}
		o.DDL, o.Create = "", false // provisioning's work; the runtime role may not
	}
	digest := ddlDigest(o.DDL)
	var kind, stored, held string
	err = cat.QueryRowContext(ctx, `SELECT kind, ddl, schema FROM kypost_catalog.stores WHERE path=?`, rel).Scan(&kind, &stored, &held)
	switch {
	case err == nil && held != schema:
		return nil, fmt.Errorf("the catalog maps %s to schema %s, not %s", rel, held, schema)
	case errors.Is(err, sql.ErrNoRows) && !o.Create:
		return nil, fmt.Errorf("%w: %s", ErrNotFound, rel)
	case errors.Is(err, sql.ErrNoRows), err == nil && kind == o.Kind && o.DDL != "" && stored != digest && !o.ReadOnly:
		// Cut off by a caller's bound, it would start again at every open.
		if err = ensureSchema(SameTurn(ctx), cat, schema, rel, o); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, scrub(err, current().url)
	case strings.HasPrefix(kind, pendingPrefix):
		return nil, fmt.Errorf("%s is still being prepared", rel)
	case o.Kind != "" && kind != o.Kind:
		return nil, fmt.Errorf("%s is a %s store, not %s", rel, kind, o.Kind)
	}
	if o.RowWrites && (o.Kind != "volumes" || o.ReadOnly) {
		return nil, errors.New("row writers are restricted to volume accounts")
	}
	return pool(schema, o.ReadOnly, o.RowWrites)
}

// Pool opens a handle on an existing schema without consulting the catalog.
func Pool(schema string, readOnly bool) (*sql.DB, error) {
	return pool(schema, readOnly, false)
}

func pool(schema string, readOnly, rowWrites bool) (*sql.DB, error) {
	s := current()
	if s.err != nil {
		return nil, s.err
	}
	mu.Lock()
	defer mu.Unlock()
	if inspecting.Load() {
		readOnly, rowWrites = true, false
	}
	return facadeLocked(s.url, schema, readOnly, rowWrites)
}

func ddlDigest(ddl string) string {
	sum := sha256.Sum256([]byte(ddl))
	return hex.EncodeToString(sum[:])
}

// QuoteIdent quotes an identifier for SQL.
func QuoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// ensureSchema creates the schema, runs the DDL and records the catalog row in one
// transaction under the catalog's writer lock, so two processes opening a new store at
// once create it once.
func ensureSchema(ctx context.Context, cat *sql.DB, schema, rel string, o Options) error {
	tx, err := cat.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := CreateSchemaTx(ctx, tx, schema, rel, o.Kind, o.DDL); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateSchemaTx is ensureSchema inside the caller's transaction (migration, restore,
// mailbox preparation). It leaves search_path on the schema for the rest of tx.
func CreateSchemaTx(ctx context.Context, tx *sql.Tx, schema, rel, kind, ddl string) error {
	if err := refusePurged(tx.QueryRowContext(ctx, tombstoneQuery, directoryAncestors(rel))); err != nil {
		return err
	}
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT kind FROM kypost_catalog.stores WHERE path=?`, rel).Scan(&existing)
	if err == nil && existing != kind {
		return fmt.Errorf("%s is a %s store, not %s", rel, existing, kind)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+QuoteIdent(schema)+`; SET LOCAL search_path TO `+QuoteIdent(schema)+`, public`); err != nil {
		return err
	}
	if ddl != "" {
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("creating the %s schema: %w", kind, err)
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO kypost_catalog.stores(path, schema, kind, ddl) VALUES(?,?,?,?)
 ON CONFLICT(path) DO UPDATE SET ddl=excluded.ddl`, rel, schema, kind, ddlDigest(ddl)); err != nil || kind != "state" || ddl == "" {
		return err
	}
	return trackDevicesTx(ctx, tx, schema, rel)
}

// Exists reports whether the catalog holds the database for path: the Postgres answer to
// "does the file exist".
func Exists(path string) (bool, error) { return ExistsContext(context.Background(), path) }

// ExistsContext is Exists within ctx, for a caller that holds a fence.
func ExistsContext(ctx context.Context, path string) (bool, error) {
	kind, err := catalogKind(ctx, path)
	return kind != "", err
}

// Used is Exists for an install-wide database that provisioning may have created empty
// (ProvisionFixed): table, the one its first use writes, holds a row.
func Used(path, table string) (bool, error) {
	if held, err := Exists(path); err != nil || !held {
		return false, err
	}
	db, err := Open(path, Options{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer db.Close()
	var used bool
	err = db.QueryRow(`SELECT EXISTS (SELECT 1 FROM ` + QuoteIdent(table) + `)`).Scan(&used)
	return used, err
}

// Settled is Exists without a pending database, which nobody can have opened or used yet.
func Settled(path string) (bool, error) {
	kind, err := catalogKind(context.Background(), path)
	return kind != "" && !strings.HasPrefix(kind, pendingPrefix), err
}

// catalogKind is the catalog's kind of the database for path, "" when it has none.
func catalogKind(ctx context.Context, path string) (string, error) {
	cat, err := root(ctx)
	if err != nil {
		return "", err
	}
	schema, rel, err := SchemaName(path)
	if err != nil {
		return "", err
	}
	var kind string
	err = cat.QueryRowContext(ctx, `SELECT kind FROM kypost_catalog.stores WHERE path=? AND schema=?`, rel, schema).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return kind, err
}

// Remove drops the schemas of every database at or under path and their catalog rows, in
// one transaction: the Postgres side of deleting an account's directory.
func Remove(ctx context.Context, path string) error {
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	_, rel, err := SchemaName(filepath.Join(path, "x.db"))
	if err != nil {
		return err
	}
	prefix := strings.TrimSuffix(rel, "x.db")
	tx, err := cat.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The rows first and in path order, then the schemas, as Stage and Unstage lock them.
	rows, err := tx.QueryContext(ctx, `SELECT schema FROM kypost_catalog.stores WHERE left(path, length(?))=? AND kind<>? ORDER BY path FOR UPDATE`, prefix, prefix, purgedKind)
	if err != nil {
		return err
	}
	var schemas []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return err
		}
		schemas = append(schemas, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, s := range schemas {
		if _, err := tx.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+QuoteIdent(s)+` CASCADE`); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM kypost_catalog.stores WHERE left(path, length(?))=? AND kind<>?`, prefix, prefix, purgedKind); err != nil {
		return err
	}
	return tx.Commit()
}

// DirsUnder lists the directories directly under dir whose name starts with prefix and
// that hold a catalogued database, pending ones included.
func DirsUnder(ctx context.Context, dir, prefix string) ([]string, error) {
	cat, err := root(ctx)
	if err != nil {
		return nil, err
	}
	_, rel, err := SchemaName(filepath.Join(dir, "x.db"))
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(rel, "x.db")
	rows, err := cat.QueryContext(ctx, `SELECT DISTINCT split_part(substr(path, length(?)+1), '/', 1) FROM kypost_catalog.stores WHERE left(path, length(?))=? AND kind<>?`, base, base+prefix, base+prefix, purgedKind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// Begin starts a transaction on the catalog pool, under its writer lock: for work that
// spans schemas (publishing a prepared mailbox, migration, restore).
func Begin(ctx context.Context) (*sql.Tx, error) {
	cat, err := root(ctx)
	if err != nil {
		return nil, err
	}
	return cat.BeginTx(ctx, nil)
}

// SchemaBytes is the size of the tables, indexes and TOAST of the schema db's pool is on:
// DiskUsageBytes on Postgres, without the tables named in except. Zero when unreadable, as a missing
// file is on SQLite.
func SchemaBytes(db *sql.DB, except ...string) int64 {
	n, _ := ReadSchemaBytes(context.Background(), db, except...)
	return n
}

// ReadSchemaBytes is SchemaBytes on q, a pool or an open transaction, within ctx.
func ReadSchemaBytes(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, except ...string) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(sum(pg_total_relation_size(c.oid)), 0)::bigint FROM pg_class c
 WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND NOT (c.relname::text = ANY(string_to_array(?, ',')))`, strings.Join(except, ",")).Scan(&n)
	return n, err
}

// SQL picks a statement's text for the backend: the SQLite text unchanged, or a Postgres
// one where the translator cannot cover the difference (types it cannot infer, SQLite
// functions or catalogs).
func SQL(sqlite, postgres string) string {
	if Postgres() {
		return postgres
	}
	return sqlite
}

// Preparing a directory of new databases (mailbox preparation) on Postgres: Stage moves
// the databases at the keys' paths to the values' paths in one transaction, marked
// pending, so no open finds them; the caller then publishes the directory and Settles
// them, or Unstages them if publication failed. A pending database left at a destination
// by an earlier attempt is dropped first, under guard as in Unstage; a settled one is
// refused, never replaced. beforeCommit runs last inside Stage's transaction.
func Stage(ctx context.Context, moves map[string]string, guard DropGuard, beforeCommit func() error) error {
	tx, err := Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// One order for everybody who locks several catalog rows.
	for _, from := range slices.SortedFunc(maps.Keys(moves), func(a, b string) int { return strings.Compare(moves[a], moves[b]) }) {
		to := moves[from]
		oldSchema, oldRel, err := SchemaName(from)
		if err != nil {
			return err
		}
		newSchema, newRel, err := SchemaName(to)
		if err != nil {
			return err
		}
		if err := refusePurged(tx.QueryRowContext(ctx, tombstoneQuery, directoryAncestors(newRel))); err != nil {
			return err
		}
		var kind string
		switch err := tx.QueryRowContext(ctx, `SELECT kind FROM kypost_catalog.stores WHERE path=? FOR UPDATE`, newRel).Scan(&kind); {
		case err == nil && !strings.HasPrefix(kind, pendingPrefix):
			return fmt.Errorf("%s already holds a database", newRel)
		case err == nil:
			if err := guard.check(ctx, tx); err != nil {
				return err
			}
			if err := dropTx(ctx, tx, newSchema, newRel); err != nil {
				return err
			}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE kypost_catalog.stores SET path=?, schema=?, kind=?||kind WHERE path=? AND schema=?`, newRel, newSchema, pendingPrefix, oldRel, oldSchema)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(fmt.Errorf("%w: %s", ErrNotFound, oldRel), err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER SCHEMA `+QuoteIdent(oldSchema)+` RENAME TO `+QuoteIdent(newSchema)); err != nil {
			return err
		}
		if testHook() {
			if _, err := tx.ExecContext(ctx, `COMMENT ON SCHEMA `+QuoteIdent(newSchema)+` IS 'path:`+strings.ReplaceAll(newRel, "'", "''")+`'`); err != nil {
				return err
			}
		}
		// The account has its place only now, so the list of its phones starts here.
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM kypost_catalog.stores WHERE path=?`, newRel).Scan(&kind); err != nil {
			return err
		}
		if kind == pendingPrefix+"state" {
			if _, err := tx.ExecContext(ctx, `SET LOCAL search_path TO `+QuoteIdent(newSchema)+`, public`); err != nil {
				return err
			}
			if err := trackDevicesTx(ctx, tx, newSchema, newRel); err != nil {
				return err
			}
		}
	}
	if err := beforeCommit(); err != nil {
		return err
	}
	return tx.Commit()
}

const pendingPrefix = "pending:"

// Settle makes the pending databases at paths openable. Settled ones are left alone.
func Settle(ctx context.Context, paths ...string) error {
	tx, err := Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, p := range paths {
		_, rel, err := SchemaName(p)
		if err != nil {
			return err
		}
		if err := refusePurged(tx.QueryRowContext(ctx, tombstoneQuery, directoryAncestors(rel))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE kypost_catalog.stores SET kind=substr(kind, ?) WHERE path=? AND left(kind, ?)=?`, len(pendingPrefix)+1, rel, len(pendingPrefix), pendingPrefix); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DropGuard decides, inside the transaction that would drop a pending database, whether it
// may go: an error keeps it. It runs after that database's catalog row is locked FOR UPDATE,
// so whoever claims the storage holds the row FOR KEY SHARE until its own commit: either the
// guard sees the claim, or the claim finds the storage gone. Nil allows every drop.
type DropGuard func(context.Context, *sql.Tx) error

func (g DropGuard) check(ctx context.Context, tx *sql.Tx) error {
	if g == nil {
		return nil
	}
	return g(ctx, tx)
}

// Unstage drops the pending databases at paths, all or, if guard refuses, none. Settled ones
// are left alone.
func Unstage(ctx context.Context, guard DropGuard, paths ...string) error {
	tx, err := Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	pending := map[string]string{}
	for _, p := range slices.Sorted(slices.Values(paths)) {
		schema, rel, err := SchemaName(p)
		if err != nil {
			return err
		}
		var kind string
		err = tx.QueryRowContext(ctx, `SELECT kind FROM kypost_catalog.stores WHERE path=? AND schema=? FOR UPDATE`, rel, schema).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !strings.HasPrefix(kind, pendingPrefix) {
			continue
		}
		if err != nil {
			return err
		}
		pending[rel] = schema
	}
	if len(pending) == 0 {
		return nil
	}
	if err := guard.check(ctx, tx); err != nil {
		return err
	}
	for rel, schema := range pending {
		if err := dropTx(ctx, tx, schema, rel); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func dropTx(ctx context.Context, tx *sql.Tx, schema, rel string) error {
	if _, err := tx.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+QuoteIdent(schema)+` CASCADE`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM kypost_catalog.stores WHERE path=?`, rel)
	return err
}

// OpenFile opens an existing database for a helper that opens the file directly rather
// than through its store: a Postgres schema where Held says so (read-only when query has
// mode=ro), else the SQLite file at path with the URI query. A missing database is an
// os.ErrNotExist.
func OpenFile(path, query string) (*sql.DB, error) {
	if pg, err := Held(path); err != nil {
		return nil, err
	} else if !pg {
		return OpenSQLiteFile(path, query)
	}
	ro := false
	if q, err := url.ParseQuery(query); err == nil {
		ro = q.Get("mode") == "ro"
	}
	return Open(path, Options{ReadOnly: ro})
}

// OpenSQLiteFile opens the existing SQLite file at path with the URI query, on either
// backend: restore staging, capsule members and the copies' SQLite side.
func OpenSQLiteFile(path, query string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(abs); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs, RawQuery: query}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// LivePath is the database path a catalog path names: under STATE_DIR or CONFIG_DIR, or
// itself (a test schema's absolute path).
func (s Store) LivePath() string {
	if rest, ok := strings.CutPrefix(s.Path, "state/"); ok {
		return filepath.Join(config.StateDir(), filepath.FromSlash(rest))
	}
	if rest, ok := strings.CutPrefix(s.Path, "config/"); ok {
		return filepath.Join(config.ConfigDir(), filepath.FromSlash(rest))
	}
	return s.Path
}

// Pending reports a database still being prepared (Stage), not yet published.
func (s Store) Pending() bool { return strings.HasPrefix(s.Kind, pendingPrefix) }

// KindBytes is the size of every catalogued schema of the given kinds.
func KindBytes(ctx context.Context, kinds ...string) (int64, error) {
	cat, err := root(ctx)
	if err != nil {
		return 0, err
	}
	var n int64
	err = cat.QueryRowContext(ctx, `SELECT COALESCE(sum(pg_total_relation_size(c.oid)), 0)::bigint FROM pg_class c
 JOIN pg_namespace ns ON ns.oid = c.relnamespace JOIN kypost_catalog.stores s ON s.schema = ns.nspname
 WHERE c.relkind = 'r' AND s.kind = ANY(?)`, kinds).Scan(&n)
	return n, err
}

// ScratchDir is backup's scratch directory under STATE_DIR: the SQLite copies a backup
// exports and validates live there.
const ScratchDir = "backup-scratch"

// Held reports whether the database at path lives in Postgres: the rule for every open
// of an existing database. On a Postgres install every path under STATE_DIR and
// CONFIG_DIR is Postgres, catalogued or not, so no live database is ever read from a
// SQLite file left beside it; paths outside them (restore staging, capsule members,
// snapshots) are SQLite files. A test schema path is Postgres when catalogued. Any
// catalog or configuration error is returned: callers fail closed, never fall back.
func Held(path string) (bool, error) {
	if !Postgres() {
		return false, nil
	}
	if s := current(); s.err != nil {
		return false, s.err
	}
	_, rel, err := SchemaName(path)
	switch {
	case err != nil, rel == "state/"+ScratchDir || strings.HasPrefix(rel, "state/"+ScratchDir+"/"):
		return false, nil // outside the data roots, or backup scratch: SQLite files
	case strings.HasPrefix(rel, "state/") || strings.HasPrefix(rel, "config/"):
		return true, nil
	}
	return Exists(path)
}

// Present reports whether the database at path exists: a catalogued schema, or a regular
// file where Held says SQLite. An error reads as absent.
func Present(path string) bool {
	if pg, err := Held(path); err != nil {
		return false
	} else if pg {
		held, err := Exists(path)
		return err == nil && held
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// ErrLiveDatabase refuses a staging-only SQLite helper pointed at a live Postgres store.
var ErrLiveDatabase = errors.New("this check runs on restore staging or a capsule's SQLite files, not on the live Postgres database")

// SQLiteOnly is the guard of the helpers that open restore staging and capsule members
// as SQLite files directly: a path Held says is Postgres, or an error deciding it, is
// refused, so none of them can answer from a file left at a live path.
func SQLiteOnly(path string) error {
	pg, err := Held(path)
	if err != nil {
		return err
	}
	if pg {
		return ErrLiveDatabase
	}
	return nil
}

// OnlySession refuses while any session but this process's own, which carry name as their
// application_name, is connected to the database. A role that may not see other sessions'
// details still sees that they exist. Sessions a stopped process or PgBouncer leaves behind
// (its login query runs in this database, and it closes one a second after its last use) get
// onlySessionWait to go. So a process that comes and goes within it is not reported: what
// such a process may do is the caller's to prevent, with a lock.
func OnlySession(ctx context.Context, name string) error {
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	var own string
	if err := cat.QueryRowContext(ctx, `SELECT current_setting('application_name')`).Scan(&own); err != nil {
		return scrub(err, current().url)
	}
	if own != name {
		return errors.New("the database URL or the pooler sets another application_name; remove it so that this command can tell its sessions from others")
	}
	for deadline := time.Now().Add(onlySessionWait); ; {
		var others int
		var which string
		// Background workers have no role; a pooler or a monitor counts as somebody else.
		// Name and age tell a running server from a login lookup that is about to go; a role that
		// may not see them gets NULL and unknown. Any client picks its own name, so only known
		// ones are printed; KyPost's servers set none.
		if err := cat.QueryRowContext(ctx, `SELECT count(*), COALESCE(string_agg(DISTINCT format('%s %s since %s', usename, CASE
  WHEN application_name IN ('', 'pgbouncer', 'psql', 'postgres_exporter') THEN quote_literal(application_name)
  WHEN application_name LIKE 'fence-restored-database-%' THEN 'fence-restored-database'
  WHEN application_name IS NULL THEN 'unknown' ELSE 'another application' END, COALESCE(date_trunc('second', now() - backend_start)::text, 'unknown')), '; '), '') FROM pg_stat_activity
 WHERE datname = current_database() AND usesysid IS NOT NULL AND application_name IS DISTINCT FROM ?`, name).Scan(&others, &which); err != nil {
			return scrub(err, current().url)
		}
		if others == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d other sessions are connected to this database (user, application and age: %s); stop every KyPost process and close them first", others, which)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

const onlySessionWait = 10 * time.Second
