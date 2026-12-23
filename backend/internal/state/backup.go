package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// ErrNotFound is what Setting returns for a key never written or deleted. A key
// set to "" is present. The backup adapter maps this onto the library's.
var ErrNotFound = errors.New("state: setting not found")

// MaskedDomainsSetting is the meta key of the administrator's masked-address domains,
// comma-separated. In hosted mode they are the relay domain (masked-address design D2).
const MaskedDomainsSetting = "masked_address_domains"

// Setting reads one install-wide key from meta.
func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetSetting writes one install-wide key.
func (s *Store) SetSetting(key, value string) error { return setMeta(s.db, key, value) }

// SettingsWithPrefixes reads every meta key starting with one of prefixes in one statement:
// a coherent snapshot of a pairing, never one half of two.
func (s *Store) SettingsWithPrefixes(prefixes ...string) (map[string]string, error) {
	q, args := `SELECT key, value FROM meta WHERE 1=0`, []any{}
	for _, p := range prefixes {
		q += ` OR substr(key, 1, ?) = ?`
		args = append(args, len(p), p)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// DeleteSetting removes one key; absent is not an error.
func (s *Store) DeleteSetting(key string) error {
	_, err := s.db.Exec(`DELETE FROM meta WHERE key = ?`, key)
	return err
}

// BackupAudit is one row of the backup audit.
type BackupAudit struct {
	ID      int64  `json:"id"`
	At      string `json:"at"`
	Action  string `json:"action"`
	Actor   string `json:"actor"`
	Target  string `json:"target"`
	Outcome string `json:"outcome"`
	Details string `json:"details"`
}

// RecordBackupAudit appends one row. details is marshalled to JSON; nil is "{}".
func (s *Store) RecordBackupAudit(action, actor, target, outcome string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	d, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("backup audit details: %w", err)
	}
	_, err = s.db.Exec(`INSERT INTO backup_audit(at, action, actor, target, outcome, details) VALUES(?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), action, actor, target, outcome, string(d))
	return err
}

// RecentBackupAudit returns up to limit rows, newest first.
func (s *Store) RecentBackupAudit(limit int) ([]BackupAudit, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, at, action, actor, target, outcome, details FROM backup_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupAudit{}
	for rows.Next() {
		var r BackupAudit
		if err := rows.Scan(&r.ID, &r.At, &r.Action, &r.Actor, &r.Target, &r.Outcome, &r.Details); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UnfinishedAudits returns the newest row of action for each target that is still at
// "started".
func (s *Store) UnfinishedAudits(ctx context.Context, action string) ([]BackupAudit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, action, actor, target, outcome, details FROM backup_audit
		WHERE id IN (SELECT max(id) FROM backup_audit WHERE action = ? GROUP BY target) AND outcome = 'started' ORDER BY id`, action)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupAudit
	for rows.Next() {
		var r BackupAudit
		if err := rows.Scan(&r.ID, &r.At, &r.Action, &r.Actor, &r.Target, &r.Outcome, &r.Details); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SnapshotDB returns a consistent copy of the SQLite database at path,
// including rows still in its WAL. scratchDir must be a 0700 directory the
// caller owns and removes; the copy is written there under a fresh name and
// read back, at most one byte past the capsule's per-file cap.
func SnapshotDB(ctx context.Context, path, scratchDir string) ([]byte, error) {
	dest := filepath.Join(scratchDir, fmt.Sprintf("snap-%d.db", time.Now().UnixNano()))
	defer os.Remove(dest)
	if err := SnapshotDBToFile(ctx, path, dest); err != nil {
		return nil, err
	}
	f, err := os.Open(dest)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, recoveryclient.MaxCapsuleFileBytes+1))
}

// SnapshotDBToFile writes a consistent copy of the SQLite database at path to
// dest, which must not exist, through the library's VACUUM INTO; nothing is
// buffered in memory. It opens a fresh handle because the collector runs in
// whichever process was asked (api or daemon) and neither holds every user's
// store; WAL locking is what makes a third reader safe.
//
// On Postgres it exports the store's schema into dest instead, a SQLite file with the same
// schema and rows, so a capsule's members are the same on both backends.
func SnapshotDBToFile(ctx context.Context, path, dest string) error {
	if pg, err := dbbackend.Held(path); err != nil {
		return err
	} else if pg {
		return dbbackend.ExportSQLite(ctx, path, dest)
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if err := recoveryclient.SQLiteSnapshot(ctx, db, dest); err != nil {
		return fmt.Errorf("snapshot %s: %w", path, err)
	}
	return nil
}

// BackupSettingsTransaction publishes a multi-row pairing change atomically.
func (s *Store) BackupSettingsTransaction(fn func(recoveryclient.Settings) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(backupSettingsTx{tx}); err != nil {
		return err
	}
	return tx.Commit()
}

type backupSettingsTx struct{ tx *sql.Tx }

func (s backupSettingsTx) Get(k string) (string, error) {
	var v string
	err := s.tx.QueryRow("SELECT value FROM meta WHERE key = ?", k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", recoveryclient.ErrNotFound
	}
	return v, err
}
func (s backupSettingsTx) Set(k, v string) error { return setMeta(s.tx, k, v) }
func (s backupSettingsTx) Delete(k string) error {
	_, err := s.tx.Exec("DELETE FROM meta WHERE key = ?", k)
	return err
}

// EncryptionPolicySetting is the meta key of Admin → Server → Security's encryption
// policy, JSON {"key":..., "incoming":...} written by the api.
const EncryptionPolicySetting = "encryption_policy"

// IncomingEncryptionOff reports whether the administrator turned incoming encryption
// off. A missing or unreadable policy is the default, required: never off. Multi-tenant
// mode is never off, whatever is stored: one install-wide policy serves every org.
func (s *Store) IncomingEncryptionOff() bool {
	if mode, _, err := config.Tenancy(); err != nil || mode == config.TenancyMulti {
		return false
	}
	raw, err := s.Setting(EncryptionPolicySetting)
	var p struct{ Key, Incoming string }
	return err == nil && json.Unmarshal([]byte(raw), &p) == nil && p.Incoming == "off" && (p.Key == "required" || p.Key == "optional")
}
