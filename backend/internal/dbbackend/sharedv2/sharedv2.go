// Package sharedv2 provisions the foundation of the shared_v2 storage layout
// (KyPost database redesign, docs/superpowers/specs/2026-12-20-kypost-db-redesign.md,
// PR 1): the role split, the kypost_mail / kypost_user_state / kypost_rls
// schemas, capability-bound FORCE RLS, the hardened SECURITY DEFINER catalog
// and the fixed-schema privilege hardening. No runtime path calls it; only the
// operator command `kypost-server shared-v2 provision|check` does, and a
// provisioned database is fenced from this build's stores by storage_layout.
package sharedv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

//go:embed sql/*.sql
var sqlFiles embed.FS

// systemAreas lists what still runs as kypost_system: per area its install-wide tables with
// the role's privileges, and the code that uses each. Provisioning grants exactly this, and
// TestSystemAreasAreComplete fails when code uses one of the tables without being listed.
//
//go:embed system_areas.txt
var systemAreas string

// releaseLine is "<number> <Release()>". A change of either's inputs needs the next number
// (TestReleaseIsNumbered), so that provisioning can tell a newer release's database.
//
//go:embed release.txt
var releaseLine string

// provisionLock serializes provisioners of one database.
const provisionLock int64 = 0x4b79_5332_5072_6f76 // "KyS2Prov"

// PurgeKey is one pinned key pair of the purge authority. An order needs both signatures.
type PurgeKey struct {
	ID      int16
	Cell    string
	Ed25519 ed25519.PublicKey
	SLHDSA  []byte // SLH-DSA-SHA2-192s, 48 bytes
}

// ParsePurgeKeys reads "<key id> <cell> <hex Ed25519 key> <hex SLH-DSA key>" lines.
func ParsePurgeKeys(b []byte) ([]PurgeKey, error) {
	var keys []PurgeKey
	seen := map[int16]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		f := strings.Fields(text)
		if len(f) != 4 {
			return nil, fmt.Errorf("purge verify keys line %d: want \"<key id> <cell> <hex Ed25519 key> <hex SLH-DSA-SHA2-192s key>\"", line)
		}
		id, err := strconv.ParseInt(f[0], 10, 16)
		if err != nil || id < 1 || seen[int16(id)] {
			return nil, fmt.Errorf("purge verify keys line %d: key id must be a unique 1..32767", line)
		}
		pub, err := hex.DecodeString(f[2])
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("purge verify keys line %d: the Ed25519 key must be 32 bytes of hex", line)
		}
		slh, err := hex.DecodeString(f[3])
		if err != nil || len(slh) != 48 {
			return nil, fmt.Errorf("purge verify keys line %d: the SLH-DSA-SHA2-192s key must be 48 bytes of hex", line)
		}
		if len(keys) > 0 && keys[0].Cell != f[1] {
			return nil, fmt.Errorf("purge verify keys line %d: every key must be of one cell, this database's", line)
		}
		seen[int16(id)] = true
		keys = append(keys, PurgeKey{ID: int16(id), Cell: f[1], Ed25519: pub, SLHDSA: slh})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("purge verify keys: no key")
	}
	return keys, nil
}

// Provision applies the shared_v2 foundation to the database conn is on, in
// one transaction, and records storage_layout = shared_v2. conn must be a
// superuser session (creating a BYPASSRLS role and moving ownership need it).
// It refuses PostgreSQL < 18 and a database whose KyPost schemas it did not make
// itself (refuseStrangers), which includes every one on the per-store layout,
// and a member of one of its roles (dbbackend.CheckRoleRights). An empty database is enough:
// the install-wide schemas are created here from the stores' own DDL (the
// binary must link every store package), and a release that changes that DDL is
// provisioned again before it runs. Re-running converges: roles, grants,
// policies and functions are re-asserted, keys re-synced (keys absent from the
// lists are deactivated). The roles are cluster-wide while its
// lock holds in one database, so provisioning two databases of a cluster at
// once can lose a race for a role's row; that rolls back whole and runs again.
// A run waits its turn behind another one in the same database, and at most three
// seconds for any other lock.
func Provision(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	return provisionWith(ctx, conn, scope, purge, nil)
}

// hooks are FirstSetup's and LaterRelease's own steps in the transaction: before anything else, once the database
// is known to be KyPost's or empty, and as the last thing.
type hooks struct{ begin, ours, end func(pgx.Tx) error }

func provisionWith(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey, first *hooks) error {
	if len(scope) == 0 || len(purge) == 0 {
		return errors.New("provisioning needs at least one scope key and one purge verify key")
	}
	err := needSuperuser(ctx, conn)
	if err != nil {
		return err
	}
	for range provisionAttempts {
		if err = provision(ctx, conn, scope, purge, first); !roleRaced(err) {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "55P03" {
				return fmt.Errorf("a table or one of KyPost's roles is in use, perhaps because another database of this cluster is being provisioned, and nothing was changed; stop the servers, or wait for a quiet moment, and run provisioning again: %w", err)
			}
			return err
		}
	}
	return fmt.Errorf("another database of this cluster kept changing the same roles; run provisioning again: %w", err)
}

// provisionAttempts bounds Provision's runs. No pause between them: the lost
// race waited for the winner's commit, and the next one waits the same way.
const provisionAttempts = 10

// roleRaced reports the one error a concurrent change of a role's row gives.
// XX000 covers every internal error, so the message must match too; PostgreSQL
// never translates it.
func roleRaced(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "XX000" && pg.Message == "tuple concurrently updated"
}

func needSuperuser(ctx context.Context, conn *pgx.Conn) error {
	var super bool
	var version int
	if err := conn.QueryRow(ctx, `SELECT r.rolsuper, pg_catalog.current_setting('server_version_num')::int
		FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user`).Scan(&super, &version); err != nil {
		return err
	}
	if !super {
		return errors.New("this command must run as a PostgreSQL superuser")
	}
	if version < 180000 {
		return errors.New("the shared_v2 layout needs PostgreSQL 18 or newer (transaction_timeout)")
	}
	return nil
}

func provision(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey, first *hooks) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, provisionLock); err != nil {
			return err
		}
		// A second run in this database has waited its turn above, holding nothing. Every later
		// wait is short: for a role's row, which another database's provisioning may hold, and
		// for a table, where requests queue behind this transaction's own wait.
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout TO '3s'`); err != nil {
			return err
		}
		// Every name below resolves in pg_catalog or is written with its schema: other roles
		// may create in public.
		if _, err := tx.Exec(ctx, `SET LOCAL search_path TO pg_catalog`); err != nil {
			return err
		}
		if first != nil {
			if err := first.begin(tx); err != nil {
				return err
			}
		}
		names, err := sqlNames()
		if err != nil {
			return err
		}
		run := func(name string) error {
			b, err := sqlFiles.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(b)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			return nil
		}
		// The roles first: the check below trusts kypost_owner and kypost_sysfn, which no
		// workload role may be a member of.
		if err := run(names[0]); err != nil {
			return err
		}
		if err := dbbackend.CheckRoleRights(ctx, tx); err != nil {
			return err
		}
		if err := refuseStrangers(ctx, tx); err != nil {
			return err
		}
		if first != nil {
			if err := first.ours(tx); err != nil {
				return err
			}
		}
		if err := dbbackend.ProvisionFixed(ctx, tx); err != nil {
			return err
		}
		for _, name := range names[1:] {
			if err := run(name); err != nil {
				return err
			}
		}
		if err := syncKeys(ctx, tx, scope, purge); err != nil {
			return err
		}
		if err := grantSystem(ctx, tx); err != nil {
			return err
		}
		// After every change of a right: it records them.
		if err := recordRelease(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO kypost_state.meta (key, value) VALUES ('storage_layout', 'shared_v2')
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`); err != nil || first == nil {
			return err
		}
		return first.end(tx)
	})
}

// schemas are the ones provisioning creates and gives to kypost_owner.
var schemas = []string{"kypost_rls", "kypost_mail", "kypost_user_state", "kypost_catalog", "kypost_state", "kypost_ingress",
	"kypost_tenancy", "kypost_volumes", "kypost_native_authority", "kypost_cloudflare"}

// strangersSQL names what is in the schemas $1 and was not put there by provisioning: anything
// another role than kypost_owner, kypost_sysfn or a superuser owns (its owner could have
// changed it), operators and rules, a trigger that runs a function from elsewhere, and a
// grant to PUBLIC or to a role KyPost does not have. It also names every right by which
// somebody else could still put something there while provisioning runs, or that the
// REVOKEs in sql/ would not take away: CREATE on a schema or the database, TRIGGER and
// REFERENCES on a table, a right that can be passed on or was, and default privileges, which
// would give rights on what provisioning creates. All other rights are only taken away.
const strangersSQL = `WITH ours AS (SELECT * FROM pg_namespace WHERE nspname = ANY ($1)),
supers AS (SELECT oid FROM pg_roles WHERE rolsuper),
trusted AS (SELECT oid FROM supers UNION SELECT oid FROM pg_roles WHERE rolname IN ('kypost_owner', 'kypost_sysfn')),
known AS (SELECT oid FROM trusted UNION SELECT oid FROM pg_roles WHERE rolname IN ('kypost', 'kypost_system', 'kypost_receiving', 'kypost_purge')),
rels AS (SELECT c.* FROM pg_class AS c JOIN ours ON ours.oid = c.relnamespace),
fns AS (SELECT p.* FROM pg_proc AS p JOIN ours ON ours.oid = p.pronamespace),
acls AS (
  SELECT 'schema ' || nspname AS what, nspowner AS owner, nspacl AS acl FROM ours
  UNION ALL SELECT 'table ' || oid::regclass::text, relowner, relacl FROM rels
  UNION ALL SELECT 'table ' || a.attrelid::regclass::text, rels.relowner, a.attacl FROM pg_attribute AS a JOIN rels ON rels.oid = a.attrelid
  UNION ALL SELECT 'function ' || oid::regprocedure::text, proowner, proacl FROM fns),
grants AS (SELECT what, owner, x.grantor, x.grantee, x.privilege_type AS priv, x.is_grantable,
    CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END AS name
  FROM acls, aclexplode(acls.acl) AS x WHERE x.grantee <> owner AND x.grantee NOT IN (SELECT oid FROM supers))
SELECT DISTINCT what FROM (
  SELECT 'schema ' || nspname || ' belongs to ' || pg_get_userbyid(nspowner) AS what FROM ours WHERE nspowner NOT IN (SELECT oid FROM trusted)
  UNION ALL SELECT 'table ' || oid::regclass::text || ' belongs to ' || pg_get_userbyid(relowner) FROM rels WHERE relowner NOT IN (SELECT oid FROM trusted)
  UNION ALL SELECT 'function ' || oid::regprocedure::text || ' belongs to ' || pg_get_userbyid(proowner) FROM fns WHERE proowner NOT IN (SELECT oid FROM trusted)
  UNION ALL SELECT 'type ' || t.oid::regtype::text || ' belongs to ' || pg_get_userbyid(t.typowner) FROM pg_type AS t JOIN ours ON ours.oid = t.typnamespace
    WHERE t.typrelid = 0 AND t.typcategory <> 'A' AND t.typowner NOT IN (SELECT oid FROM trusted)
  UNION ALL SELECT 'operator ' || o.oid::regoperator::text FROM pg_operator AS o JOIN ours ON ours.oid = o.oprnamespace
  UNION ALL SELECT 'rule ' || r.rulename || ' on ' || rels.oid::regclass::text FROM pg_rewrite AS r JOIN rels ON rels.oid = r.ev_class WHERE rels.relkind NOT IN ('v', 'm')
  UNION ALL SELECT 'trigger ' || g.tgname || ' on ' || rels.oid::regclass::text FROM pg_trigger AS g JOIN rels ON rels.oid = g.tgrelid
    WHERE NOT g.tgisinternal AND g.tgfoid NOT IN (SELECT oid FROM fns)
  UNION ALL SELECT what || ' is granted to ' || name FROM grants WHERE grantee NOT IN (SELECT oid FROM known)
  UNION ALL SELECT what || ' gives ' || name || ' ' || priv FROM grants WHERE priv IN ('CREATE', 'TRIGGER', 'REFERENCES')
  UNION ALL SELECT what || ' gives ' || name || ' ' || priv || ' with the right to pass it on, or by another role than its owner' FROM grants WHERE is_grantable OR grantor <> owner
  UNION ALL SELECT 'the database belongs to ' || pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()
    AND datdba NOT IN (SELECT oid FROM supers UNION SELECT oid FROM pg_roles WHERE rolname = 'kypost_owner')
  UNION ALL SELECT 'the database gives ' || CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END || ' CREATE'
    FROM pg_database AS d, aclexplode(d.datacl) AS x WHERE d.datname = current_database() AND x.privilege_type = 'CREATE'
    AND x.grantee <> d.datdba AND x.grantee NOT IN (SELECT oid FROM supers)
  UNION ALL SELECT 'default privileges of ' || pg_get_userbyid(d.defaclrole) || ' give ' || CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END || ' ' || x.privilege_type
    FROM pg_default_acl AS d, aclexplode(d.defaclacl) AS x
    WHERE (d.defaclnamespace IN (SELECT oid FROM ours)
        OR d.defaclnamespace = 0 AND pg_get_userbyid(d.defaclrole) IN (current_user, 'kypost_owner', 'kypost_sysfn'))
      AND x.grantee <> d.defaclrole AND x.grantee NOT IN (SELECT oid FROM supers)
      AND NOT (x.grantee = 0 AND d.defaclobjtype IN ('f', 'T')) -- what PostgreSQL gives PUBLIC anyway
) AS found ORDER BY what`

// refuseStrangers refuses a database whose KyPost schemas provisioning did not make itself.
// 09_ownership.sql gives their SECURITY DEFINER functions to kypost_sysfn, which reads the
// capability keys, and this transaction runs their code as a superuser; on the per-store
// layout the runtime role owns these schemas and could have put anything there. Such a
// database is not converted: the shared layout starts in a new one.
func refuseStrangers(ctx context.Context, tx pgx.Tx) error {
	var perStore bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname LIKE 'kypost\_f\_%')
		OR to_regnamespace('kypost_rls') IS NULL AND EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = ANY ($1))`, schemas).Scan(&perStore); err != nil {
		return err
	}
	if perStore {
		return errors.New("this database holds KyPost's earlier per-store layout (kypost_f_* or fixed schemas a server created); it is not converted: provision a new, empty database")
	}
	rows, err := tx.Query(ctx, strangersSQL, schemas)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return nil
	}
	more := ""
	if n := len(found) - 10; n > 0 {
		found, more = found[:10], fmt.Sprintf("; and %d more", n)
	}
	return fmt.Errorf("KyPost's schemas in this database are not only provisioning's own: %s%s; remove that, or provision a new, empty database", strings.Join(found, "; "), more)
}

// Release identifies this build's table definitions: the fixed stores' DDL and the SQL files.
// A release's servers open only a database provisioned with it (dbbackend.ServeSharedLayout).
func Release() (string, error) {
	fixed, err := dbbackend.FixedDefinitions()
	if err != nil {
		return "", err
	}
	names, err := sqlNames()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = io.WriteString(h, fixed)
	_, _ = io.WriteString(h, systemAreas)
	for _, name := range names {
		b, err := sqlFiles.ReadFile(name)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s %x\n", name, sha256.Sum256(b))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// recordRelease adds this release to those the database was provisioned for, and refuses when
// a newer one is there: this run would put older functions, policies and grants back. Earlier
// ones stay, because their servers still run during a rollout and changes are additive. Another
// build with this release's number is refused too: in its place its servers would find
// themselves unprovisioned at their next start. Nor does it record as provisioned what
// somebody else gave a role of KyPost, or everybody, outside its schemas: provisioning gives
// nothing there.
func recordRelease(ctx context.Context, tx pgx.Tx) error {
	release, err := Release()
	if err != nil {
		return err
	}
	var n, newest int64
	var recorded string
	if _, err := fmt.Sscan(releaseLine, &n); err != nil {
		return fmt.Errorf("release.txt: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT r.n, r.definitions FROM kypost_catalog.releases AS r ORDER BY r.n DESC LIMIT 1`).Scan(&newest, &recorded); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if newest > n {
		return fmt.Errorf("a newer release provisioned this database (table definitions %d, this release has %d): use that release's image", newest, n)
	}
	if newest == n && recorded != release {
		return fmt.Errorf("another build with other table definitions of the same number %d provisioned this database: use that build's image, or a release with a higher number", n)
	}
	var elsewhere string
	if err := tx.QueryRow(ctx, `SELECT coalesce(pg_catalog.string_agg(line, '; ' ORDER BY line), '')
		FROM kypost_catalog.current_rights() AS line WHERE line LIKE 'elsewhere: %'`).Scan(&elsewhere); err != nil {
		return err
	}
	if elsewhere != "" {
		return fmt.Errorf("KyPost's roles, or everybody, may use more outside its schemas than PostgreSQL gives: %s; take that away and try again", elsewhere)
	}
	_, err = tx.Exec(ctx, `INSERT INTO kypost_catalog.releases (n, definitions, rights)
		VALUES ($1, $2, ARRAY(SELECT kypost_catalog.current_rights()))
		ON CONFLICT (n) DO UPDATE SET at = pg_catalog.now(), rights = EXCLUDED.rights`, n, release)
	return err
}

// systemTables reads systemAreas: each install-wide table kypost_system may use, and the
// privileges, as GRANT writes them.
func systemTables() (map[string]string, error) {
	tables := map[string]string{}
	for line := range strings.Lines(systemAreas) {
		line = strings.TrimRight(line, "\n")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "\t") {
			continue
		}
		table, privileges, ok := strings.Cut(line, " ")
		if _, twice := tables[table]; !ok || twice {
			return nil, fmt.Errorf("system_areas.txt: %q has no privileges, or is there twice", line)
		}
		tables[table] = privileges
	}
	return tables, nil
}

// grantSystem gives kypost_system what system_areas.txt lists, after sql/ took everything
// away. It sees every tenant's rows there, as today's runtime role does; it has no function
// and nothing in kypost_mail, kypost_user_state or kypost_rls.
func grantSystem(ctx context.Context, tx pgx.Tx) error {
	tables, err := systemTables()
	if err != nil {
		return err
	}
	for table, privileges := range tables {
		schema, _, _ := strings.Cut(table, ".")
		if _, err := tx.Exec(ctx, `GRANT USAGE ON SCHEMA `+schema+` TO kypost_system; GRANT `+privileges+` ON `+table+` TO kypost_system`); err != nil {
			return fmt.Errorf("system_areas.txt: %s: %w", table, err)
		}
		// Its row policy, and the sequence behind an identity column, which code reads by name.
		var then string
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.concat_ws('; ',
			CASE WHEN c.relrowsecurity THEN 'CREATE POLICY system_all ON ' || c.oid::pg_catalog.regclass || ' FOR ALL TO kypost_system USING (true) WITH CHECK (true)' END,
			(SELECT pg_catalog.string_agg('GRANT USAGE ON SEQUENCE ' || s.oid::pg_catalog.regclass || ' TO kypost_system', '; ')
			 FROM pg_catalog.pg_depend AS d JOIN pg_catalog.pg_class AS s ON s.oid = d.objid AND s.relkind = 'S'
			 WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = c.oid AND d.deptype IN ('a', 'i')))
			FROM pg_catalog.pg_class AS c WHERE c.oid = $1::text::pg_catalog.regclass`, table).Scan(&then); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, then); err != nil {
			return err
		}
	}
	return nil
}

func sqlNames() ([]string, error) {
	names, err := fs.Glob(sqlFiles, "sql/*.sql")
	slices.Sort(names)
	return names, err
}

func syncKeys(ctx context.Context, tx pgx.Tx, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	ids := make([]int16, 0, len(scope))
	for _, k := range scope {
		ipad, opad := k.Pads()
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_rls.scope_keys (key_id, secret, ipad, opad, active, expires_at)
			VALUES ($1, $2, $3, $4, true, 0)
			ON CONFLICT (key_id) DO UPDATE SET secret = EXCLUDED.secret, ipad = EXCLUDED.ipad, opad = EXCLUDED.opad,
			    active = true, expires_at = 0`, k.ID, k.Secret, ipad, opad); err != nil {
			return err
		}
		ids = append(ids, k.ID)
	}
	if _, err := tx.Exec(ctx, `UPDATE kypost_rls.scope_keys SET active = false WHERE key_id <> ALL ($1)`, ids); err != nil {
		return err
	}
	ids = ids[:0]
	for _, k := range purge {
		var cell string
		if err := tx.QueryRow(ctx, `UPDATE kypost_rls.database_id SET cell = COALESCE(cell, $1) RETURNING cell`, k.Cell).Scan(&cell); err != nil {
			return err
		}
		if cell != k.Cell {
			return fmt.Errorf("purge verify key %d is of the cell %q, but this database belongs to the cell %q", k.ID, k.Cell, cell)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_rls.purge_verify_keys (key_id, cell, public_key, slhdsa_public_key, active, expires_at)
			VALUES ($1, $2, $3, $4, true, 0)
			ON CONFLICT (key_id) DO UPDATE SET cell = EXCLUDED.cell, public_key = EXCLUDED.public_key,
			    slhdsa_public_key = EXCLUDED.slhdsa_public_key, active = true, expires_at = 0`,
			k.ID, k.Cell, []byte(k.Ed25519), k.SLHDSA); err != nil {
			return err
		}
		ids = append(ids, k.ID)
	}
	_, err := tx.Exec(ctx, `UPDATE kypost_rls.purge_verify_keys SET active = false WHERE key_id <> ALL ($1)`, ids)
	return err
}

// Check is the live probe the cutover acceptance window runs as the runtime
// role (KYPOST_DATABASE_URL, SECRET_DIR/rls-scope.key): the role cannot bypass
// RLS, create objects or read capability keys; a signed capability verifies to
// exactly its scope; the same GUCs with a forged MAC verify to nothing.
func Check(ctx context.Context, out io.Writer) error {
	probe := dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "kypost-check", EntityID: "kypost-check"}
	return dbbackend.ScopedTx(ctx, probe, dbbackend.TxOptions{ReadOnly: true}, func(ctx context.Context, tx pgx.Tx) error {
		var super, bypass, create, keys bool
		if err := tx.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls,
			EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname LIKE 'kypost\_%'
			        AND pg_catalog.has_schema_privilege(n.oid, 'CREATE')),
			pg_catalog.has_table_privilege('kypost_rls.scope_keys', 'SELECT')
			FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user`).Scan(&super, &bypass, &create, &keys); err != nil {
			return err
		}
		if super || bypass || create || keys {
			return fmt.Errorf("runtime role is not contained: superuser=%t bypassrls=%t create=%t reads_scope_keys=%t", super, bypass, create, keys)
		}
		var org, mbx *string
		if err := tx.QueryRow(ctx, `SELECT v.org_id, v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v`).Scan(&org, &mbx); err != nil {
			return err
		}
		if org == nil || mbx == nil || *org != probe.OrgID || *mbx != probe.EntityID {
			return errors.New("a signed capability did not verify; is rls-scope.key loaded with shared-v2 provision?")
		}
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('kypost.cap_sig',
			pg_catalog.split_part(pg_catalog.current_setting('kypost.cap_sig'), '.', 1) || '.' || pg_catalog.repeat('0', 64), true)`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT v.org_id, v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v`).Scan(&org, &mbx); err != nil {
			return err
		}
		if org != nil || mbx != nil {
			return errors.New("a forged capability verified")
		}
		_, err := fmt.Fprintln(out, "shared_v2 check passed: runtime role contained, capability verified, forgery refused")
		return err
	})
}
