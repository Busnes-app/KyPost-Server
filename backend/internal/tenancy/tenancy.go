// Package tenancy holds the multi-tenant install record and side tables
// (docs/superpowers/specs/2026-11-20-tenancy-design.md, K1-K4). A single-tenant install
// never writes any of it.
package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	_ "modernc.org/sqlite"
)

// File is the multi-only store in STATE_DIR, Kind its catalog kind. The side tables live
// here rather than in state.db and native-authority.db, whose copies and exact-schema
// checks would refuse an extra table.
const (
	File = "tenancy.db"
	Kind = "tenancy"
)

// The entitlement cache (orgs, K8), its home_region new in this unreleased series (multi
// startup is gated, so orgs has no prior shape), and foreign_orgs, the orgs of other cells
// (MH9), held as ID, cell and revision only so no lookup ever finds them. The two org
// roots (K3/K4). user_orgs and
// subject_orgs are write-once: an UPDATE is refused, and writers use plain INSERT.
// receiving_gateways holds the MX hosts' pinned keys (gateways.go); its rows are never
// deleted and only gain revoked_at and retired_at. sender_blocks and sender_evidence are
// the multi-mode sender block list and its evidence (ingress.TableSenders). org_purges,
// its org_purge_members snapshot and the never-changed address_tombstones are the purge's
// (purge.go); restore_reads records, per restore hold, that KyIdentity was read in full
// after the restore; purged_mailboxes is each finished purge's mailboxes, which restore
// qualification no longer requires. import_leases and retired_bindings are receiving import's per-mailbox
// leases and done-records (imports.go, RX R8). org_storage is each org's storage pool
// grant from KyIdentity, the sequence of KyPost's usage reports, the pool and the
// receiving grace dates of an overrun (storage.go). masked_creations is each org's
// masked-address creations of the last 24 hours, counted for all orgs together too (masked.go). key_lookups is each member's
// recipient-key lookups of the last 24 hours, by keyed hash (key_lookups.go).
// Shared volume documents live separately in volumes.db (MH2).
const gatewaysKept = `CREATE TRIGGER IF NOT EXISTS receiving_gateways_kept BEFORE DELETE ON receiving_gateways BEGIN SELECT RAISE(ABORT, 'gateway pins are never deleted'); END;`

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS orgs (
 id TEXT PRIMARY KEY,
 status TEXT NOT NULL CHECK(status IN ('active','suspended','deletion_scheduled','deleted')),
 revision INTEGER NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 quotas_json TEXT NOT NULL, polled_at INTEGER NOT NULL, home_region TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS foreign_orgs (id TEXT PRIMARY KEY, home_region TEXT NOT NULL, revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS org_poll (id INTEGER PRIMARY KEY CHECK(id = 1), polled_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_orgs (user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''));
CREATE INDEX IF NOT EXISTS user_orgs_org ON user_orgs(org_id);
CREATE TABLE IF NOT EXISTS subject_orgs (
 issuer TEXT NOT NULL, subject TEXT NOT NULL, org_id TEXT NOT NULL CHECK(org_id <> ''),
 PRIMARY KEY(issuer, subject));
CREATE INDEX IF NOT EXISTS subject_orgs_org ON subject_orgs(org_id);
CREATE TRIGGER IF NOT EXISTS user_orgs_write_once BEFORE UPDATE ON user_orgs BEGIN SELECT RAISE(ABORT, 'org bindings are write-once'); END;
CREATE TRIGGER IF NOT EXISTS subject_orgs_write_once BEFORE UPDATE ON subject_orgs BEGIN SELECT RAISE(ABORT, 'org bindings are write-once'); END;
CREATE TABLE IF NOT EXISTS receiving_gateways (
 id TEXT NOT NULL, spki_sha256 TEXT NOT NULL UNIQUE,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, retired_at INTEGER,
 PRIMARY KEY(id, spki_sha256));
` + gatewaysKept + `
CREATE TRIGGER IF NOT EXISTS receiving_gateways_final BEFORE UPDATE ON receiving_gateways
 WHEN NEW.id IS NOT OLD.id OR NEW.spki_sha256 IS NOT OLD.spki_sha256 OR NEW.created_at IS NOT OLD.created_at
  OR NEW.expires_at IS NOT OLD.expires_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
  OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
 BEGIN SELECT RAISE(ABORT, 'a gateway pin only ever gains revoked_at and retired_at'); END;
CREATE TABLE IF NOT EXISTS sender_blocks (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('address','domain')), value TEXT NOT NULL, until INTEGER,
 source TEXT NOT NULL CHECK(source IN ('manual','automatic')), level INTEGER NOT NULL, created_at INTEGER NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sender_evidence (
 kind TEXT NOT NULL CHECK(kind IN ('address','domain','good','unblocked')), id TEXT NOT NULL, ref TEXT NOT NULL,
 hits TEXT NOT NULL, level INTEGER NOT NULL, last INTEGER NOT NULL, blocked INTEGER NOT NULL, PRIMARY KEY(kind, id));
CREATE INDEX IF NOT EXISTS sender_evidence_ref ON sender_evidence(kind, ref, blocked);
CREATE INDEX IF NOT EXISTS sender_evidence_last ON sender_evidence(kind, last);
CREATE TABLE IF NOT EXISTS org_purges (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, step INTEGER NOT NULL, started_at INTEGER NOT NULL, done_at INTEGER,
 PRIMARY KEY(org_id, subject));
CREATE TABLE IF NOT EXISTS org_purge_members (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('user','mailbox','subject')),
 issuer TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(org_id, subject, kind, issuer, id));
CREATE TABLE IF NOT EXISTS address_tombstones (hmac TEXT PRIMARY KEY);
CREATE TRIGGER IF NOT EXISTS address_tombstones_kept BEFORE DELETE ON address_tombstones BEGIN SELECT RAISE(ABORT, 'address tombstones are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS address_tombstones_final BEFORE UPDATE ON address_tombstones BEGIN SELECT RAISE(ABORT, 'address tombstones are never changed'); END;
CREATE TABLE IF NOT EXISTS restore_reads (epoch TEXT PRIMARY KEY, read_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS purged_mailboxes (mailbox TEXT PRIMARY KEY, org_id TEXT NOT NULL, subject TEXT NOT NULL, purged_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS import_leases (mailbox TEXT PRIMARY KEY, holder TEXT NOT NULL, lease_until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS retired_bindings (gateway TEXT NOT NULL, id TEXT NOT NULL, mailbox TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(gateway, id, mailbox));
CREATE TABLE IF NOT EXISTS mailbox_report_grants (mailbox TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(mailbox,actor));
CREATE TABLE IF NOT EXISTS mailbox_members (mailbox TEXT PRIMARY KEY, members TEXT NOT NULL);
-- org_storage is new in this unreleased series; multi startup is gated, so it has no prior shape.
CREATE TABLE IF NOT EXISTS org_storage (org_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, used_bytes INTEGER NOT NULL, admitted_bytes INTEGER NOT NULL DEFAULT 0, reported_bytes INTEGER NOT NULL DEFAULT 0, grant_revision INTEGER NOT NULL DEFAULT 0, ceiling_bytes INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 pool_bytes INTEGER NOT NULL DEFAULT 0, org_used_bytes INTEGER NOT NULL DEFAULT 0, over_since INTEGER NOT NULL DEFAULT 0, first_over INTEGER NOT NULL DEFAULT 0, grace_end INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS masked_creations (org_id TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS masked_creations_org ON masked_creations(org_id, at);
CREATE INDEX IF NOT EXISTS masked_creations_at ON masked_creations(at);
CREATE TABLE IF NOT EXISTS key_lookups (org_id TEXT NOT NULL, user_id TEXT NOT NULL, address_mac TEXT NOT NULL, miss INTEGER NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(user_id, address_mac));
CREATE INDEX IF NOT EXISTS key_lookups_org ON key_lookups(org_id, at);
CREATE INDEX IF NOT EXISTS key_lookups_at ON key_lookups(at);

`

const pgSchema = `
CREATE TABLE IF NOT EXISTS orgs (
 id TEXT PRIMARY KEY,
 status TEXT NOT NULL CHECK(status IN ('active','suspended','deletion_scheduled','deleted')),
 revision BIGINT NOT NULL, enabled BIGINT NOT NULL CHECK(enabled IN (0,1)),
 quotas_json TEXT NOT NULL, polled_at BIGINT NOT NULL, home_region TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS foreign_orgs (id TEXT PRIMARY KEY, home_region TEXT NOT NULL, revision BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS org_poll (id BIGINT PRIMARY KEY CHECK(id = 1), polled_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS user_orgs (user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''));
CREATE INDEX IF NOT EXISTS user_orgs_org ON user_orgs(org_id);
CREATE TABLE IF NOT EXISTS subject_orgs (
 issuer TEXT NOT NULL, subject TEXT NOT NULL, org_id TEXT NOT NULL CHECK(org_id <> ''),
 PRIMARY KEY(issuer, subject));
CREATE INDEX IF NOT EXISTS subject_orgs_org ON subject_orgs(org_id);
CREATE OR REPLACE FUNCTION org_binding_write_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'org bindings are write-once'; END $$;
CREATE OR REPLACE TRIGGER user_orgs_write_once BEFORE UPDATE ON user_orgs FOR EACH ROW EXECUTE FUNCTION org_binding_write_once();
CREATE OR REPLACE TRIGGER subject_orgs_write_once BEFORE UPDATE ON subject_orgs FOR EACH ROW EXECUTE FUNCTION org_binding_write_once();
CREATE TABLE IF NOT EXISTS receiving_gateways (
 id TEXT NOT NULL, spki_sha256 TEXT NOT NULL UNIQUE,
 created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, revoked_at BIGINT, retired_at BIGINT,
 PRIMARY KEY(id, spki_sha256));
CREATE OR REPLACE FUNCTION receiving_gateway_final() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'gateway pins are never deleted'; END IF;
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.spki_sha256 IS DISTINCT FROM OLD.spki_sha256 OR NEW.created_at IS DISTINCT FROM OLD.created_at
  OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
  OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at) THEN
  RAISE EXCEPTION 'a gateway pin only ever gains revoked_at and retired_at'; END IF;
 RETURN NEW; END $$;
CREATE OR REPLACE TRIGGER receiving_gateways_final BEFORE UPDATE OR DELETE ON receiving_gateways FOR EACH ROW EXECUTE FUNCTION receiving_gateway_final();
CREATE TABLE IF NOT EXISTS sender_blocks (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('address','domain')), value TEXT NOT NULL, until BIGINT,
 source TEXT NOT NULL CHECK(source IN ('manual','automatic')), level BIGINT NOT NULL, created_at BIGINT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sender_evidence (
 kind TEXT NOT NULL CHECK(kind IN ('address','domain','good','unblocked')), id TEXT NOT NULL, ref TEXT NOT NULL,
 hits TEXT NOT NULL, level BIGINT NOT NULL, last BIGINT NOT NULL, blocked BIGINT NOT NULL, PRIMARY KEY(kind, id));
CREATE INDEX IF NOT EXISTS sender_evidence_ref ON sender_evidence(kind, ref, blocked);
CREATE INDEX IF NOT EXISTS sender_evidence_last ON sender_evidence(kind, last);
CREATE TABLE IF NOT EXISTS org_purges (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, step BIGINT NOT NULL, started_at BIGINT NOT NULL, done_at BIGINT,
 PRIMARY KEY(org_id, subject));
CREATE TABLE IF NOT EXISTS org_purge_members (
 org_id TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('user','mailbox','subject')),
 issuer TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(org_id, subject, kind, issuer, id));
CREATE TABLE IF NOT EXISTS address_tombstones (hmac TEXT PRIMARY KEY);
CREATE OR REPLACE FUNCTION address_tombstone_kept() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'address tombstones are never deleted or changed'; END $$;
CREATE OR REPLACE TRIGGER address_tombstones_kept BEFORE UPDATE OR DELETE ON address_tombstones FOR EACH ROW EXECUTE FUNCTION address_tombstone_kept();
CREATE TABLE IF NOT EXISTS restore_reads (epoch TEXT PRIMARY KEY, read_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS purged_mailboxes (mailbox TEXT PRIMARY KEY, org_id TEXT NOT NULL, subject TEXT NOT NULL, purged_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS import_leases (mailbox TEXT PRIMARY KEY, holder TEXT NOT NULL, lease_until BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS retired_bindings (gateway TEXT NOT NULL, id TEXT NOT NULL, mailbox TEXT NOT NULL, at BIGINT NOT NULL, PRIMARY KEY(gateway, id, mailbox));
CREATE TABLE IF NOT EXISTS mailbox_report_grants (mailbox TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(mailbox,actor));
CREATE TABLE IF NOT EXISTS mailbox_members (mailbox TEXT PRIMARY KEY, members TEXT NOT NULL);
-- org_storage is new in this unreleased series; multi startup is gated, so it has no prior shape.
CREATE TABLE IF NOT EXISTS org_storage (org_id TEXT PRIMARY KEY, seq BIGINT NOT NULL, used_bytes BIGINT NOT NULL, admitted_bytes BIGINT NOT NULL DEFAULT 0, reported_bytes BIGINT NOT NULL DEFAULT 0, grant_revision BIGINT NOT NULL DEFAULT 0, ceiling_bytes BIGINT NOT NULL, expires_at BIGINT NOT NULL,
 pool_bytes BIGINT NOT NULL DEFAULT 0, org_used_bytes BIGINT NOT NULL DEFAULT 0, over_since BIGINT NOT NULL DEFAULT 0, first_over BIGINT NOT NULL DEFAULT 0, grace_end BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS masked_creations (org_id TEXT NOT NULL, at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS masked_creations_org ON masked_creations(org_id, at);
CREATE INDEX IF NOT EXISTS masked_creations_at ON masked_creations(at);
CREATE TABLE IF NOT EXISTS key_lookups (org_id TEXT NOT NULL, user_id TEXT NOT NULL, address_mac TEXT NOT NULL, miss BIGINT NOT NULL, at BIGINT NOT NULL, PRIMARY KEY(user_id, address_mac));
CREATE INDEX IF NOT EXISTS key_lookups_org ON key_lookups(org_id, at);
CREATE INDEX IF NOT EXISTS key_lookups_at ON key_lookups(at);

`

const pgStorageErasureMigration = `ALTER TABLE org_purges ADD COLUMN IF NOT EXISTS storage_erasure_due_at BIGINT;`

const pgMemberSendMigration = `ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS member_send_revision BIGINT NOT NULL DEFAULT -1,
 ADD COLUMN IF NOT EXISTS member_send_per_hour BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS member_recipients_per_day BIGINT NOT NULL DEFAULT 0;`

const sharedJunkSchema = `
CREATE TABLE IF NOT EXISTS shared_junk_moves (
 token TEXT PRIMARY KEY, mailbox TEXT NOT NULL, actor TEXT NOT NULL, owner_id TEXT NOT NULL,
 message_id BIGINT NOT NULL, reference_generation TEXT NOT NULL, revision BIGINT NOT NULL,
 undo BIGINT NOT NULL, next_attempt_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS shared_junk_due ON shared_junk_moves(next_attempt_at);
`

const pgStorageDirtyMigration = `ALTER TABLE org_storage
 ADD COLUMN IF NOT EXISTS dirty_gen BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS scanned_gen BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS clean_gen BIGINT NOT NULL DEFAULT 0;`

const pgDDL = pgSchema + sharedJunkSchema + mailDomainSchema + mailDomainKeySchema + pgStorageErasureMigration + pgMemberSendMigration + pgExternalSendMigration + pgExportMigration + pgStorageDirtyMigration + pgMailDomainMigration + pgMailDomainSendingMigration

func init() {
	dbbackend.Register(dbbackend.Kind{Name: Kind, File: File, DDL: pgDDL, CreateSQLite: func(path string) error {
		db, err := openSQLite(path, true)
		if err == nil {
			err = db.Close()
		}
		return err
	}})
}

// Open opens the store in stateDir. Only a multi install's first start creates it; any
// other open of a missing store is os.ErrNotExist.
func Open(stateDir string, create bool) (*sql.DB, error) {
	path := filepath.Join(stateDir, File)
	pg := dbbackend.Postgres()
	if !create {
		held, err := dbbackend.Held(path)
		if err != nil {
			return nil, err
		}
		pg = held
	}
	if !pg {
		return openSQLite(path, create)
	}
	db, err := dbbackend.Open(path, dbbackend.Options{Kind: Kind, DDL: pgDDL, Create: create})
	if errors.Is(err, dbbackend.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", os.ErrNotExist, File)
	}
	return db, err
}

func openSQLite(path string, create bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if !create {
		if _, err := os.Lstat(abs); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs}).String()+
		"?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, err
	}
	if err := prepareSQLite(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteMemberSend(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteExternalSend(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteExport(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteStorageDirty(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteMailDomains(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrateSQLiteMailDomainSending(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func prepareSQLite(db *sql.DB) error {
	if _, err := db.Exec(sqliteSchema + sharedJunkSchema + mailDomainSchema + mailDomainKeySchema); err != nil {
		return err
	}
	const column = `SELECT count(*) FROM pragma_table_info('org_purges') WHERE name='storage_erasure_due_at'`
	var n int
	if err := db.QueryRow(column).Scan(&n); err != nil || n != 0 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(column).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE org_purges ADD COLUMN storage_erasure_due_at INTEGER`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func migrateSQLiteMemberSend(db *sql.DB) error {
	const installed = `SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='member_send_revision')`
	var exists bool
	if err := db.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN member_send_revision INTEGER NOT NULL DEFAULT -1;
		ALTER TABLE orgs ADD COLUMN member_send_per_hour INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE orgs ADD COLUMN member_recipients_per_day INTEGER NOT NULL DEFAULT 0;`); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateSQLiteStorageDirty(db *sql.DB) error {
	const installed = `SELECT EXISTS(SELECT 1 FROM pragma_table_info('org_storage') WHERE name='dirty_gen')`
	var exists bool
	if err := db.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE org_storage ADD COLUMN dirty_gen INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE org_storage ADD COLUMN scanned_gen INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE org_storage ADD COLUMN clean_gen INTEGER NOT NULL DEFAULT 0;`); err != nil {
		return err
	}
	return tx.Commit()
}

// Errors of Check. None names a value: the staff org is an identifier we do not log.
var (
	ErrNotEmpty      = errors.New("KYPOST_TENANCY=multi needs an empty install at its first start, and this one already holds data")
	ErrModeMismatch  = errors.New("this install is multi-tenant: start it with KYPOST_TENANCY=multi and its KYPOST_STAFF_ORG_ID")
	ErrStaffMismatch = errors.New("KYPOST_STAFF_ORG_ID differs from this install's staff org")
	ErrDamaged       = errors.New("this install's tenancy record is damaged; preserve the database and repair it")
)

// Check applies K1 at start. With no record, single mode writes nothing and multi mode, on
// an empty install, creates the side tables and then the record, under the replica-config
// lock so concurrent first starts write it once. A record refuses a start with another
// mode or staff org. empty is consulted only on a multi first start.
func Check(ctx context.Context, st *state.Store, stateDir, mode, staffOrg string, empty func() (bool, error)) error {
	if mode != config.TenancyMulti {
		recMode, recStaff, err := st.TenancyRecord()
		switch {
		case err != nil:
			return fmt.Errorf("tenancy check: %w", err)
		case recMode != "" || recStaff != "":
			return ErrModeMismatch
		}
		return nil
	}
	return st.Serialized(ctx, "replica-config", func(context.Context) error {
		recMode, recStaff, err := st.TenancyRecord()
		switch {
		case err != nil:
			return fmt.Errorf("tenancy check: %w", err)
		case recMode == "" && recStaff == "":
			ok, err := empty()
			if err != nil {
				return fmt.Errorf("tenancy check: %w", err)
			}
			if !ok {
				return ErrNotEmpty
			}
			db, err := Open(stateDir, true)
			if err != nil {
				return fmt.Errorf("tenancy check: %w", err)
			}
			_ = db.Close()
			if err := st.RecordTenancy(mode, staffOrg); err != nil {
				return err
			}
			return nil
		case recMode != config.TenancyMulti || !config.ValidOrgID(recStaff):
			return ErrDamaged
		case recStaff != staffOrg:
			return ErrStaffMismatch
		}
		db, err := Open(stateDir, false)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDamaged, err)
		}
		if err := db.Close(); err != nil {
			return err
		}
		return nil
	})
}

// Empty reports whether an install holds no data yet: no accounts, no per-user or
// per-mailbox directory, and no native authority or receiving buffer.
func Empty(accounts int, configDir, stateDir string) (bool, error) {
	if accounts > 0 {
		return false, nil
	}
	for _, dir := range []string{filepath.Join(configDir, "users"), filepath.Join(stateDir, "users"), filepath.Join(stateDir, "mailboxes")} {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		if len(entries) > 0 {
			return false, nil
		}
	}
	// The first row each of the two databases gets: provisioning creates them empty.
	for path, table := range map[string]string{filepath.Join(configDir, "native-authority.db"): "meta", filepath.Join(stateDir, "receiving", "ingress.db"): "limits"} {
		pg, err := dbbackend.Held(path)
		if err != nil {
			return false, err
		}
		held := false
		if pg {
			held, err = dbbackend.Used(path, table)
		} else if _, err = os.Lstat(path); err == nil {
			held = true
		} else if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil || held {
			return false, err
		}
	}
	return true, nil
}

// ErrOrgMismatch refuses a binding that already names another org. It names no value.
var ErrOrgMismatch = errors.New("the account is bound to another org")

// BindSubject records a KyIdentity subject's org once (K "Identity binding", step 1).
// A repeat with the same org is a no-op; another org is ErrOrgMismatch and changes nothing.
func BindSubject(ctx context.Context, db *sql.DB, issuer, subject, org string) error {
	return bind(ctx, db, org, `INSERT INTO subject_orgs(issuer, subject, org_id) VALUES(?, ?, ?) ON CONFLICT DO NOTHING`,
		`SELECT org_id FROM subject_orgs WHERE issuer = ? AND subject = ?`, issuer, subject)
}

// BindUser records an account's org once (step 3), as BindSubject does.
func BindUser(ctx context.Context, db *sql.DB, userID, org string) error {
	return bind(ctx, db, org, `INSERT INTO user_orgs(user_id, org_id) VALUES(?, ?) ON CONFLICT DO NOTHING`,
		`SELECT org_id FROM user_orgs WHERE user_id = ?`, userID)
}

// ON CONFLICT DO NOTHING never replaces a row, unlike SQLite's INSERT OR REPLACE, so an
// existing binding stays and the comparison below decides.
func bind(ctx context.Context, db *sql.DB, org, insert, query string, key ...any) error {
	if db == nil || !config.ValidOrgID(org) {
		return ErrOrgMismatch
	}
	if _, err := db.ExecContext(ctx, insert, append(key, org)...); err != nil {
		return err
	}
	got, err := lookup(ctx, db, query, key...)
	if err == nil && got != org {
		err = ErrOrgMismatch
	}
	return err
}

// SubjectOrg returns the subject's recorded org, "" when it has none.
func SubjectOrg(ctx context.Context, db *sql.DB, issuer, subject string) (string, error) {
	return lookup(ctx, db, `SELECT org_id FROM subject_orgs WHERE issuer = ? AND subject = ?`, issuer, subject)
}

// KnownOrg reports whether the entitlement cache (orgs, K8) has a row for org, in any
// status. Staff select an org only from the cache; the staff org is exempt (K8).
func KnownOrg(ctx context.Context, db *sql.DB, org string) (bool, error) {
	id, err := lookup(ctx, db, `SELECT id FROM orgs WHERE id = ?`, org)
	return id != "", err
}

func lookup(ctx context.Context, db *sql.DB, query string, key ...any) (string, error) {
	if db == nil {
		return "", ErrOrgMismatch
	}
	var org string
	err := db.QueryRowContext(ctx, query, key...).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return org, err
}
