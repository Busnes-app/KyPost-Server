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

// provisionLock serializes provisioners of one database.
const provisionLock int64 = 0x4b79_5332_5072_6f76 // "KyS2Prov"

// PurgeKey is one pinned Ed25519 public key of the purge authority.
type PurgeKey struct {
	ID        int16
	Cell      string
	PublicKey ed25519.PublicKey
}

// ParsePurgeKeys reads "<key id> <cell> <hex public key>" lines.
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
		if len(f) != 3 {
			return nil, fmt.Errorf("purge verify keys line %d: want \"<key id> <cell> <hex public key>\"", line)
		}
		id, err := strconv.ParseInt(f[0], 10, 16)
		if err != nil || id < 1 || seen[int16(id)] {
			return nil, fmt.Errorf("purge verify keys line %d: key id must be a unique 1..32767", line)
		}
		pub, err := hex.DecodeString(f[2])
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("purge verify keys line %d: public key must be 32 bytes of hex", line)
		}
		seen[int16(id)] = true
		keys = append(keys, PurgeKey{ID: int16(id), Cell: f[1], PublicKey: pub})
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
// It refuses PostgreSQL < 18 and a database that still holds legacy per-user
// stores: moving those is migrate-shared-tables (PR 5). An empty database is
// enough: the install-wide schemas are created here from the stores' own DDL
// (the binary must link every store package), and a release that changes that
// DDL is provisioned again before it runs. Re-running converges: roles, grants, policies and functions are re-asserted, keys re-synced (keys
// absent from the lists are deactivated). The roles are cluster-wide while its
// lock holds in one database, so provisioning two databases of a cluster at
// once can lose a race for a role's row; that rolls back whole and runs again.
func Provision(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	if len(scope) == 0 || len(purge) == 0 {
		return errors.New("provisioning needs at least one scope key and one purge verify key")
	}
	var super bool
	var version int
	if err := conn.QueryRow(ctx, `SELECT r.rolsuper, pg_catalog.current_setting('server_version_num')::int
		FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user`).Scan(&super, &version); err != nil {
		return err
	}
	if !super {
		return errors.New("shared-v2 provision must run as a PostgreSQL superuser")
	}
	if version < 180000 {
		return errors.New("the shared_v2 layout needs PostgreSQL 18 or newer (transaction_timeout)")
	}
	var err error
	for range provisionAttempts {
		if err = provision(ctx, conn, scope, purge); !roleRaced(err) {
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

func provision(ctx context.Context, conn *pgx.Conn, scope []dbbackend.ScopeKey, purge []PurgeKey) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, provisionLock); err != nil {
			return err
		}
		var legacy bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('kypost_catalog.stores') IS NOT NULL
			AND EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname LIKE 'kypost\_f\_%')`).Scan(&legacy); err != nil {
			return err
		}
		if legacy {
			return errors.New("this database still holds legacy per-user kypost_f_* stores; migrate-shared-tables must move them before provisioning")
		}
		if err := dbbackend.ProvisionFixed(ctx, tx); err != nil {
			return err
		}
		release, err := Release()
		if err != nil {
			return err
		}
		names, err := sqlNames()
		if err != nil {
			return err
		}
		for _, name := range names {
			b, err := sqlFiles.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(b)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if err := syncKeys(ctx, tx, scope, purge); err != nil {
			return err
		}
		// Releases provisioned after this one no longer find their definitions: this run may
		// have put older functions and policies back.
		if _, err := tx.Exec(ctx, `DELETE FROM kypost_catalog.releases AS r
			USING kypost_catalog.releases AS mine WHERE mine.definitions = $1 AND r.n > mine.n`, release); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_catalog.releases (definitions) VALUES ($1) ON CONFLICT DO NOTHING`, release); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO kypost_state.meta (key, value) VALUES ('storage_layout', 'shared_v2')
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
		return err
	})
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
	for _, name := range names {
		b, err := sqlFiles.ReadFile(name)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s %x\n", name, sha256.Sum256(b))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_rls.purge_verify_keys (key_id, cell, public_key, active, expires_at)
			VALUES ($1, $2, $3, true, 0)
			ON CONFLICT (key_id) DO UPDATE SET cell = EXCLUDED.cell, public_key = EXCLUDED.public_key, active = true, expires_at = 0`,
			k.ID, k.Cell, []byte(k.PublicKey)); err != nil {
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
