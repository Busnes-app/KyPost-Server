package state

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
