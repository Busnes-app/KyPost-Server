package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// The restore fences of a state.db, one implementation each: restore runs them on its
// stopped, staged SQLite file, fence-restored-database on the restored PostgreSQL schemas.

// tableTest reports whether the database has a table. A capsule can be older than one.
type tableTest func(name string) (bool, error)

func everyTable(string) (bool, error) { return true, nil }

// fenceStaged runs fence in one transaction on a restore's staged global state.db. A
// missing file has nothing to fence.
func fenceStaged(stateDir string, fence func(*sql.Tx, tableTest) error) (err error) {
	path, err := filepath.Abs(filepath.Join(stateDir, "state.db"))
	if err != nil {
		return err
	}
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("restored state is not a regular database")
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fence(tx, func(name string) (bool, error) {
		var n int
		err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
		return n != 0, err
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoredMeta is every key of the meta table, but for those of KyPost's own backups
// (BackupSetting), and what fence-restored-database does to it in the install's own store:
// "ended", "renewed" or "kept". The command refuses a database with any other key, so one
// stays listed for as long as a database may hold it.
var RestoredMeta = map[string]string{
	// Records of the old deployment's live processes and sign-ins.
	"replica_config_fingerprint": "ended", "replica_volume_id": "ended", "sso_epoch": "ended", "session_revocation_seq": "ended",
	// A pairing token names the subscriber; outside sending waits.
	"subscriber_id": "renewed", "external_cell_restore_until": "renewed",
	// When a revocation last renewed it. The new ID and the end of all sessions and agent tokens do the rest.
	"subscriber_rotated_at": "kept",
	// What the install is, and settings: later changes to them are lost (RestoreReport.NotCovered).
	"tenancy_mode": "kept", "staff_org_id": "kept", "storage_layout": "kept", "volume_stores": "kept", "json_migrated_at": "kept", "mail_source": "kept",
	"encryption_policy": "kept", "masked_address_domains": "kept", "rate_limit_exempt_networks": "kept", "native_delivery_mode": "kept",
	// The mark itself: the command raises it with its last step.
	"restore_id": "kept", "restore_mark": "kept",
	// Progress and notices. The next pass goes on from them, or finds the same work again.
	"ai_credits_exhausted": "kept", "ai_credits_exhausted_at": "kept", "checkpoint": "kept", "checkpoint_held_since": "kept", "daemon_health": "kept",
	"external_cell_budget_alert": "kept", "external_cell_budget_seeded": "kept", "last_cleanup_at": "kept", "last_poll_tick": "kept", "recipient_keys_unread_at": "kept", "lost_bodies": "kept",
	"ollama_update_notified_version": "kept", "server_update_notified_version": "kept", "pull_seq": "kept", "sorter_generation": "kept",
	// Goes with the account's rows, which the same dump holds.
	"masked_addresses_moved": "kept",
	// The browser push keys' scope stays with the push keys; every target is removed.
	"push_auth_scope": "kept", "push_auth_scrub_pending": "kept", "push_auth_swept_at": "kept", "push_auth_checked_at": "kept", "push_auth_rewritten_at": "kept",
}

// BackupSetting reports whether a meta key is a setting of KyPost's own backups. The backup
// client writes some of them; a restore keeps them all, and a hosted cell has none.
func BackupSetting(key string) bool {
	return strings.HasPrefix(key, "kyrecovery_") || strings.HasPrefix(key, "backup_")
}

// FenceRestoredScheduledSends: the original server may already have sent what the backup
// still lists as waiting, so waiting rows return to Drafts and interrupted ones become
// uncertain.
func FenceRestoredScheduledSends(stateDir string) error {
	return fenceStaged(stateDir, fenceScheduledSends)
}

func fenceScheduledSends(tx *sql.Tx, has tableTest) error {
	if ok, err := has("scheduled_sends"); err != nil || !ok {
		return err
	}
	if _, err := tx.Exec(`UPDATE scheduled_sends SET status='returning', reason=?, next_attempt=0 WHERE status='scheduled'`, ScheduledRestored); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE scheduled_sends SET status='uncertain', reason=?, sealed=NULL WHERE status='sending'`, ScheduledInterrupted)
	return err
}

// FenceRestoredExternalCellBudget holds a multi install's outside sending for 24 hours: a
// snapshot cannot account for deliveries made after it was taken.
func FenceRestoredExternalCellBudget(stateDir string) error {
	return fenceStaged(stateDir, fenceExternalCellBudget)
}

func fenceExternalCellBudget(tx *sql.Tx, _ tableTest) error {
	mode, err := metaString(tx, MetaTenancyMode)
	if err != nil || mode == "" || mode == "single" {
		return err
	}
	if mode != "multi" {
		return errors.New("outside sending restore tenancy is unknown")
	}
	prior, err := externalCellRestoreUntil(tx)
	if err != nil {
		return err
	}
	until := max(prior, time.Now().Add(24*time.Hour).Unix())
	return setMeta(tx, ExternalCellRestoreKey, strconv.FormatInt(until, 10))
}

// FenceRestoredAgentTokens revokes every agent token: the backup may hold tokens the user
// had already revoked, and an agent reconnects with a fresh token after a restore.
func FenceRestoredAgentTokens(stateDir string) error {
	return fenceStaged(stateDir, fenceAgentTokens)
}

func fenceAgentTokens(tx *sql.Tx, has tableTest) error {
	if ok, err := has("agent_tokens"); err != nil || !ok {
		return err
	}
	_, err := tx.Exec(`DELETE FROM agent_tokens`)
	return err
}

// ResetReplicaState clears what belonged to the old deployment's live processes: sessions
// and their revocation marks, one-time authority, unfinished app sign-ins, rate windows,
// registered instances, import jobs, the shared configuration record, the volume ID, the SSO
// epoch and the revocation sequence. Spent challenges and replay IDs still inside their
// window are kept (they only refuse); expired ones go.
func ResetReplicaState(stateDir string) error { return fenceStaged(stateDir, resetReplicaState) }

func resetReplicaState(tx *sql.Tx, has tableTest) error {
	now := time.Now().UnixMilli()
	for _, table := range []string{"sessions", "session_revocations", "auth_challenges", "sso_native_flows", "security_windows", "replica_instances", "import_jobs", "spent_challenges", "replay_ids"} {
		if ok, err := has(table); err != nil {
			return err
		} else if !ok {
			continue
		}
		q := `DELETE FROM ` + table
		if table == "spent_challenges" || table == "replay_ids" {
			q += ` WHERE expires_at <= ` + strconv.FormatInt(now, 10)
		}
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DELETE FROM meta WHERE key IN ('replica_config_fingerprint', 'replica_volume_id', 'sso_epoch', 'session_revocation_seq')`)
	return err
}

// RevokeRestoredDevices removes an account's notification targets and paired devices, and
// with a new subscriber ID every outstanding stateless pairing token.
func RevokeRestoredDevices(tx *sql.Tx) error {
	subscriber, err := fsutil.NewUUIDv4()
	if err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM native_devices`, `DELETE FROM notifications`} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	// A pairing token names the ID, so without one there is no token to refuse.
	_, err = tx.Exec(`UPDATE meta SET value=? WHERE key=?`, subscriber, metaSubscriberID)
	return err
}

// RestoredPhones is what a restore keeps of userID's paired devices before it removes them: a
// note of 100 days (RevokedNativeDevice.SignInAgain) per phone, from the start of today. It
// admits nobody. It lets the server tell the phone, once KyIdentity has said who still has
// access, whether to sign in again or to erase its mail. With the phone's KyIdentity sign-in, a
// later logout of that one finds it (RevokeEndedNativeDevices).
func RestoredPhones(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, userID string, now time.Time) ([]RevokedNativeDevice, error) {
	rows, err := db.QueryContext(ctx, `SELECT device_id, secret_hash, sso_sid, sso_issued_at FROM native_devices WHERE secret_hash <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevokedNativeDevice
	for rows.Next() {
		rec := restoredPhone(userID, now)
		if err := rows.Scan(&rec.DeviceID, &rec.SecretHash, &rec.SSOSID, &rec.SSOIssuedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func restoredPhone(userID string, now time.Time) RevokedNativeDevice {
	day := now.UTC().Truncate(24 * time.Hour)
	return RevokedNativeDevice{UserID: userID, RevokedAt: day.Unix(), ExpiresAt: day.Add(24*time.Hour + RevocationTombstoneTTL).Unix(), SignInAgain: true}
}

// KeepRestoredPhones writes RestoredPhones' notes into the install's own store. A tombstone
// with the phone's present secret stays; one with another secret is of an earlier pairing and
// gives way, as in RecordRevokedNativeDevices. Notes fill the table to half of its limit at
// most, so that later removals find room: a phone past that has no note and hears a plain
// 401. One transaction for all, or a repeat after a crash would count its own notes.
func KeepRestoredPhones(ctx context.Context, tx *sql.Tx, notes []RevokedNativeDevice) error {
	rows, err := tx.QueryContext(ctx, `SELECT device_id, secret_hash FROM revoked_native_devices`)
	if err != nil {
		return err
	}
	defer rows.Close()
	held := map[string]string{}
	for rows.Next() {
		var id, secretHash string
		if err := rows.Scan(&id, &secretHash); err != nil {
			return err
		}
		held[id] = secretHash
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	_, total := revokedNativeCaps()
	room, keep := total/2-len(held), map[string]RevokedNativeDevice{} // by device: a statement may write a row only once
	for _, rec := range notes {
		secretHash, replaces := held[rec.DeviceID]
		if _, twice := keep[rec.DeviceID]; twice || (replaces && secretHash == rec.SecretHash) {
			continue
		}
		if !replaces {
			if room <= 0 {
				continue
			}
			room--
		}
		keep[rec.DeviceID] = rec
	}
	for some := range slices.Chunk(slices.Collect(maps.Values(keep)), 1000) {
		args := make([]any, 0, 7*len(some))
		for _, rec := range some {
			args = append(args, rec.DeviceID, rec.UserID, rec.SecretHash, rec.RevokedAt, rec.ExpiresAt, rec.SSOSID, rec.SSOIssuedAt)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at, row_live, sign_in_again, sso_sid, sso_issued_at)
			VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?)`+strings.Repeat(", (?, ?, ?, ?, ?, 0, 1, ?, ?)", len(some)-1)+`
			ON CONFLICT(device_id) DO UPDATE SET user_id = excluded.user_id, secret_hash = excluded.secret_hash, revoked_at = excluded.revoked_at, expires_at = excluded.expires_at,
			  row_live = 0, sign_in_again = 1, sso_sid = excluded.sso_sid, sso_issued_at = excluded.sso_issued_at`, args...); err != nil {
			return err
		}
	}
	return nil
}

// NoteRestoredPhones does both on a staged restore, for the account whose state is in
// accountDir; installDir has the install's own. A backup from before either table had a
// device's sign-in gives no notes.
func NoteRestoredPhones(ctx context.Context, installDir, accountDir, userID string, now time.Time) error {
	signIn := func(tx *sql.Tx, table string) (ok bool, err error) {
		err = tx.QueryRowContext(ctx, `SELECT count(*) = 2 FROM pragma_table_info(?) WHERE name IN ('sso_sid', 'sso_issued_at')`, table).Scan(&ok)
		return ok, err
	}
	var notes []RevokedNativeDevice
	if err := fenceStaged(accountDir, func(tx *sql.Tx, _ tableTest) error {
		ok, err := signIn(tx, "native_devices")
		if err == nil && ok {
			notes, err = RestoredPhones(ctx, tx, userID, now)
		}
		return err
	}); err != nil || len(notes) == 0 {
		return err
	}
	return fenceStaged(installDir, func(tx *sql.Tx, _ tableTest) error {
		if ok, err := signIn(tx, "revoked_native_devices"); err != nil || !ok {
			return err
		}
		return KeepRestoredPhones(ctx, tx, notes)
	})
}

// FenceRestoredDevices is RevokeRestoredDevices on one account's staged state: its state.db,
// if it has one, and what the first start would still import into it.
func FenceRestoredDevices(stateDir string) error {
	if err := StripRestoredDevices(stateDir); err != nil {
		return err
	}
	return fenceStaged(stateDir, func(tx *sql.Tx, _ tableTest) error { return RevokeRestoredDevices(tx) })
}

// StripRestoredDevices removes the same from a state.json, which migrateJSONIfPresent imports
// into a state.db that is missing or has not had it yet; without a subscriber ID the account
// gets a new one. The file is read into the import's own type and written from it, so the
// import finds what it would have found, less these three. A key it does not know goes: it
// never read one. decisions.json holds no credentials, and state.json.migrated is not in a
// backup and never imported.
func StripRestoredDevices(stateDir string) error {
	path := filepath.Join(stateDir, "state.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	sf.NativeDevices, sf.Notifications, sf.SubscriberID = nil, nil, ""
	if raw, err = json.MarshalIndent(sf, "", "  "); err != nil {
		return err
	}
	return fsutil.AtomicWriteFile(path, raw, 0o600)
}

// FenceRestored runs every fence above, in one transaction, on a restored PostgreSQL state
// schema that no other process uses. Only the global store holds the deployment's tables'
// rows; an account's store holds devices.
func FenceRestored(ctx context.Context, db *sql.DB, global bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if global {
		for _, fence := range []func(*sql.Tx, tableTest) error{fenceScheduledSends, fenceExternalCellBudget, fenceAgentTokens, resetReplicaState} {
			if err := fence(tx, everyTable); err != nil {
				return err
			}
		}
	}
	if err := RevokeRestoredDevices(tx); err != nil {
		return err
	}
	return tx.Commit()
}
