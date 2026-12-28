package tenancy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// The purge's records (K "Purge (`deleted`)", "Delete everything"). One org_purges row per
// scope says a purge started and its last finished step; org_purge_members is the snapshot
// it is driven by, written with the row and deleted when the row is marked done.

// PurgeScope is one purge: a whole org (Subject "") or one erased member's subject.
type PurgeScope struct{ Org, Subject string }

// Subject is a KyIdentity subject under its issuer.
type Subject struct{ Issuer, Subject string }

// PurgeSnapshot is what a purge removes: every step and the final check read it, never
// user_orgs, which step 5 deletes.
type PurgeSnapshot struct {
	Users, Mailboxes []string
	Subjects         []Subject
}

// ErrNoLivePurge refuses the ledger's named trigger exception without a live org_purges row.
var ErrNoLivePurge = errors.New("tenancy: no live purge for this scope")

// StartPurge records scope's row and snapshot in one transaction. A scope that already has
// a row keeps it and its snapshot: started reports whether this call wrote them.
func StartPurge(ctx context.Context, db *sql.DB, scope PurgeScope, snap PurgeSnapshot, now time.Time) (started bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	// Publish a purge boundary on the existing org row. Account publishers
	// hold this row shared; after the touch they retry stale snapshots and
	// observe the durable whole-org/member purge record before committing.
	if _, err = tx.ExecContext(ctx, `UPDATE orgs SET revision=revision WHERE id=?`, scope.Org); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO org_purges(org_id, subject, step, started_at) VALUES(?, ?, 0, ?) ON CONFLICT DO NOTHING`, scope.Org, scope.Subject, now.Unix())
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if err := addPurgeMembers(ctx, tx, scope, snap); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// PurgeMembers reads scope's snapshot.
func PurgeMembers(ctx context.Context, db *sql.DB, scope PurgeScope) (PurgeSnapshot, error) {
	var snap PurgeSnapshot
	rows, err := db.QueryContext(ctx, `SELECT kind, issuer, id FROM org_purge_members WHERE org_id = ? AND subject = ? ORDER BY kind, issuer, id`, scope.Org, scope.Subject)
	if err != nil {
		return snap, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, issuer, id string
		if err := rows.Scan(&kind, &issuer, &id); err != nil {
			return snap, err
		}
		switch kind {
		case "user":
			snap.Users = append(snap.Users, id)
		case "mailbox":
			snap.Mailboxes = append(snap.Mailboxes, id)
		default:
			snap.Subjects = append(snap.Subjects, Subject{issuer, id})
		}
	}
	return snap, rows.Err()
}

// PurgeStatus distinguishes live-data completion from the object lifecycle's expected expiry.
type PurgeStatus struct {
	Step                int        `json:"step"`
	StartedAt           time.Time  `json:"started_at"`
	DoneAt              *time.Time `json:"done_at,omitempty"`
	StorageErasureDueAt *time.Time `json:"storage_erasure_due_at,omitempty"`
	WaitingFor          string     `json:"waiting_for,omitempty"` // what an unfinished purge cannot go on without
}

func ReadPurgeStatus(ctx context.Context, db *sql.DB, scope PurgeScope) (PurgeStatus, error) {
	var status PurgeStatus
	var started int64
	var done, due sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT step, started_at, done_at, storage_erasure_due_at FROM org_purges WHERE org_id=? AND subject=?`, scope.Org, scope.Subject).Scan(&status.Step, &started, &done, &due); err != nil {
		return status, err
	}
	status.StartedAt = time.Unix(started, 0).UTC()
	if done.Valid {
		at := time.Unix(done.Int64, 0).UTC()
		status.DoneAt = &at
	}
	if due.Valid {
		at := time.Unix(due.Int64, 0).UTC()
		status.StorageErasureDueAt = &at
	}
	return status, nil
}

// LivePurges lists the purges not yet marked done.
func LivePurges(ctx context.Context, db *sql.DB) ([]PurgeScope, error) {
	return purgeScopes(ctx, db, `SELECT org_id, subject FROM org_purges WHERE done_at IS NULL ORDER BY org_id, subject`)
}

func purgeScopes(ctx context.Context, db *sql.DB, query string, args ...any) ([]PurgeScope, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PurgeScope
	for rows.Next() {
		var s PurgeScope
		if err := rows.Scan(&s.Org, &s.Subject); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// The states of a purge on the shared_v2 layout, in their order (sys_advance_purge).
const (
	AdmissionBlocked = "admission_blocked"
	RowsRemoved      = "db_rows_removed"
	ObjectsDeleted   = "s3_objects_deleted"
	BackupsExpired   = "backups_expired"
)

// SharedPurge is how far scope's purge got there: the runner's last finished step and when it
// finished (Unix time, 0 while it hasn't), the erased storage, and the hash of the signed
// order, nil while there is none.
type SharedPurge struct {
	Step   int
	DoneAt int64
	State  string
	Order  []byte
}

func ReadSharedPurge(ctx context.Context, db *sql.DB, scope PurgeScope) (p SharedPurge, err error) {
	err = db.QueryRowContext(ctx, `SELECT step, COALESCE(done_at, 0), state, auth_order_hash FROM org_purges WHERE org_id = ? AND subject = ?`, scope.Org, scope.Subject).Scan(&p.Step, &p.DoneAt, &p.State, &p.Order)
	return p, err
}

// UnerasedPurges lists the purges of the shared_v2 layout that the daemon still works on: not
// done, or done and its objects not yet recorded as deleted.
func UnerasedPurges(ctx context.Context, db *sql.DB) ([]PurgeScope, error) {
	return purgeScopes(ctx, db, `SELECT org_id, subject FROM org_purges WHERE done_at IS NULL OR state = ? ORDER BY org_id, subject`, RowsRemoved)
}

// ObjectsFoundLate moves a finished purge's storage_erasure_due_at by the whole days since,
// and one more: an object deleted only now stays in the bucket's versions that much longer.
func ObjectsFoundLate(ctx context.Context, db *sql.DB, scope PurgeScope, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE org_purges SET storage_erasure_due_at = storage_erasure_due_at + 86400 * (1 + (? - done_at) / 86400) WHERE org_id = ? AND subject = ? AND done_at IS NOT NULL`, now.Unix(), scope.Org, scope.Subject)
	return err
}

// UnexpiredPurges lists the purges of the shared_v2 layout that only wait for their backups to
// expire: those that no longer have to, by now, or those that still do.
func UnexpiredPurges(ctx context.Context, db *sql.DB, now time.Time, over bool) ([]PurgeScope, error) {
	return purgeScopes(ctx, db, `SELECT org_id, subject FROM org_purges WHERE done_at IS NOT NULL AND state = ? AND (storage_erasure_due_at < ?) = ? ORDER BY org_id, subject`, ObjectsDeleted, now.Unix(), over)
}

// PurgeLive is nil while scope has a row not yet marked done: the key of the ledger's
// named trigger exception.
func PurgeLive(ctx context.Context, db *sql.DB, scope PurgeScope) error {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM org_purges WHERE org_id = ? AND subject = ? AND done_at IS NULL`, scope.Org, scope.Subject).Scan(&n)
	if err == nil && n == 0 {
		err = ErrNoLivePurge
	}
	return err
}

// Purged reports whether org, or subject in it, has a purge row, live or done: such a
// subject is never provisioned again.
func Purged(ctx context.Context, db *sql.DB, org, subject string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM org_purges WHERE org_id = ? AND (subject = '' OR subject = ?)`, org, subject).Scan(&n)
	return n > 0, err
}

// PurgeStep reads the last finished step of a live purge: 0 while no pass got past the first.
func PurgeStep(ctx context.Context, db *sql.DB, scope PurgeScope) (step int, err error) {
	err = db.QueryRowContext(ctx, `SELECT step FROM org_purges WHERE org_id = ? AND subject = ? AND done_at IS NULL`, scope.Org, scope.Subject).Scan(&step)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNoLivePurge
	}
	return step, err
}

// MarkPurgeStep records the last finished step; a resumed purge still runs every step.
func MarkPurgeStep(ctx context.Context, db *sql.DB, scope PurgeScope, step int) error {
	_, err := db.ExecContext(ctx, `UPDATE org_purges SET step = ? WHERE org_id = ? AND subject = ? AND done_at IS NULL`, step, scope.Org, scope.Subject)
	return err
}

// FinishPurge marks scope done, records its mailboxes as purged and deletes its snapshot,
// in one transaction. A nonzero erasure deadline records the bucket policy, not observed expiry.
func FinishPurge(ctx context.Context, db *sql.DB, scope PurgeScope, now, storageErasureDueAt time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var due sql.NullInt64
	if !storageErasureDueAt.IsZero() {
		due = sql.NullInt64{Int64: storageErasureDueAt.Unix(), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE org_purges SET done_at = ?, storage_erasure_due_at = ? WHERE org_id = ? AND subject = ? AND done_at IS NULL`, now.Unix(), due, scope.Org, scope.Subject); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO purged_mailboxes(mailbox, org_id, subject, purged_at)
 SELECT id, org_id, subject, ? FROM org_purge_members WHERE org_id = ? AND subject = ? AND kind = 'mailbox'
 ON CONFLICT DO NOTHING`, now.Unix(), scope.Org, scope.Subject); err != nil {
		return err
	}
	// The shared_v2 layout keeps a signed purge's entries: they keep the erased IDs out.
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if !shared {
		if _, err := tx.ExecContext(ctx, `DELETE FROM org_purge_members WHERE org_id = ? AND subject = ?`, scope.Org, scope.Subject); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeletedOrgsToPurge lists the cached deleted orgs without a purge row of their own, live
// or done. A purge row of one member does not count, and ForgetRestored deletes the done
// rows, so a restored install purges every deleted org again.
func DeletedOrgsToPurge(ctx context.Context, db *sql.DB) ([]string, error) {
	return queryColumn(ctx, db, `SELECT id FROM orgs WHERE status = ? AND NOT EXISTS (SELECT 1 FROM org_purges p WHERE p.org_id = orgs.id AND p.subject = '') ORDER BY id`, suitedir.OrgDeleted)
}

// OrgSubjects lists org's recorded subjects; a non-empty subject limits it to that one.
func OrgSubjects(ctx context.Context, db *sql.DB, org, subject string) ([]Subject, error) {
	rows, err := db.QueryContext(ctx, `SELECT issuer, subject FROM subject_orgs WHERE org_id = ? AND (? = '' OR subject = ?) ORDER BY issuer, subject`, org, subject, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subject
	for rows.Next() {
		var s Subject
		if err := rows.Scan(&s.Issuer, &s.Subject); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RemoveUserOrgs deletes the accounts' user_orgs and key_lookups rows (purge step 5).
func RemoveUserOrgs(ctx context.Context, db *sql.DB, ids []string) error {
	for _, id := range ids {
		if err := purgeReportGrants(ctx, db, "", id); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM shared_junk_moves WHERE actor=? OR owner_id=?`, id, id); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM key_lookups WHERE user_id = ?`, id); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM user_orgs WHERE user_id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// UserOrgRows counts the rows RemoveUserOrgs deletes and the memberships (the final check).
func UserOrgRows(ctx context.Context, db *sql.DB, ids []string) (int, error) {
	total := 0
	for _, id := range ids {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM shared_junk_moves WHERE actor=? OR owner_id=?)+(SELECT count(*) FROM mailbox_report_grants WHERE actor=?)+(SELECT count(*) FROM mailbox_members WHERE members LIKE ?)+(SELECT count(*) FROM key_lookups WHERE user_id = ?)+(SELECT count(*) FROM user_orgs WHERE user_id = ?)`, id, id, id, `%"`+id+`"%`, id, id).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// DocumentRows counts what volumes.PurgeDocuments should have removed, without creating a
// store: the accounts' documents, and on the shared_v2 layout not those of a mailbox that
// stays, but all of the mailboxes that go.
func DocumentRows(ctx context.Context, stateDir string, ids, mailboxes []string) (int, error) {
	db, err := volumes.Open(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer db.Close()
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	count := func(query string, args ...any) error {
		var n int
		err := db.QueryRowContext(ctx, query, args...).Scan(&n)
		total += n
		return err
	}
	owned := `SELECT count(*) FROM documents WHERE owner = ?`
	if shared {
		owned += ` AND NOT (path >= 'mailboxes/' AND path < 'mailboxes0')`
		for _, box := range mailboxes {
			if err := count(`SELECT count(*) FROM documents WHERE path >= ? AND path < ?`, "mailboxes/"+box+"/", "mailboxes/"+box+"0"); err != nil {
				return 0, err
			}
		}
	}
	for _, id := range ids {
		if err := count(owned, id); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// Purge uses the same revocation lock as an administrator, including
// grants retained for a member who has already lost read membership.
// Release the query connection before beginning any revocation.
func purgeReportGrants(ctx context.Context, db *sql.DB, mailbox, actor string) error {
	rows, err := db.QueryContext(ctx, "SELECT mailbox,actor FROM mailbox_report_grants WHERE mailbox=? OR actor=?", mailbox, actor)
	if err != nil {
		return err
	}
	defer rows.Close()
	type grant struct{ mailbox, actor string }
	var grants []grant
	for rows.Next() {
		var g grant
		if err := rows.Scan(&g.mailbox, &g.actor); err != nil {
			return err
		}
		grants = append(grants, g)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range grants {
		if err := SetReportGrant(ctx, db, g.mailbox, g.actor, false); err != nil {
			return err
		}
	}
	return nil
}

// importTables are the per-mailbox rows: receiving import's (imports.go) and shared
// mailbox members (members.go).
var importTables = []string{"import_leases", "retired_bindings", "mailbox_members", "mailbox_report_grants", "shared_junk_moves"}

// PurgeImports deletes the mailboxes' import leases, retired-binding records and members.
func PurgeImports(ctx context.Context, db *sql.DB, mailboxes []string) error {
	for _, m := range mailboxes {
		if err := purgeReportGrants(ctx, db, m, ""); err != nil {
			return err
		}
		if err := SetMailboxMembers(ctx, db, m, nil); err != nil {
			return err
		}
	}
	for _, table := range importTables {
		if table == "mailbox_report_grants" {
			continue
		}
		for _, m := range mailboxes {
			if _, err := db.ExecContext(ctx, `DELETE FROM `+table+` WHERE mailbox = ?`, m); err != nil {
				return err
			}
		}
	}
	return nil
}

// ImportRows counts the mailboxes' import rows (the final check).
func ImportRows(ctx context.Context, db *sql.DB, mailboxes []string) (int, error) {
	total := 0
	for _, table := range importTables {
		for _, m := range mailboxes {
			var n int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE mailbox = ?`, m).Scan(&n); err != nil {
				return 0, err
			}
			total += n
		}
	}
	return total, nil
}

func queryColumn(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// TombstoneKeyFile is the address tombstones' HMAC key in SECRET_DIR (K10, M open question 4).
const TombstoneKeyFile = "address-tombstone.key"

// ErrTombstoneKeyMissing refuses to mint a new key while tombstones exist: they were made
// under the lost key, and a new one would let every tombstoned address be reissued.
var ErrTombstoneKeyMissing = errors.New("tenancy: address tombstones exist but " + TombstoneKeyFile + " is missing; restore it from the backup")

// TombstoneKey reads the key, creating it exclusively only while no tombstone exists.
func TombstoneKey(ctx context.Context, db *sql.DB, secretDir string) ([]byte, error) {
	path := filepath.Join(secretDir, TombstoneKeyFile)
	key, err := cryptutil.LoadKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	switch n, err := TombstoneCount(ctx, db); {
	case err != nil:
		return nil, err
	case n > 0:
		return nil, ErrTombstoneKeyMissing
	}
	return cryptutil.LoadOrCreateKey(path)
}

// Tombstone is an address's tombstone: an HMAC under key, so no plain address is kept.
func Tombstone(key []byte, address string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.ToLower(strings.TrimSpace(address))))
	return hex.EncodeToString(m.Sum(nil))
}

// AddTombstones records the hashes; a repeat is a no-op.
func AddTombstones(ctx context.Context, db *sql.DB, hashes []string) error {
	for _, h := range hashes {
		if _, err := db.ExecContext(ctx, `INSERT INTO address_tombstones(hmac) VALUES(?) ON CONFLICT DO NOTHING`, h); err != nil {
			return err
		}
	}
	return nil
}

// TombstoneCount counts the address tombstones.
func TombstoneCount(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM address_tombstones`).Scan(&n)
	return n, err
}

// Tombstoned reports whether hash is a tombstone.
func Tombstoned(ctx context.Context, db *sql.DB, hash string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM address_tombstones WHERE hmac = ?`, hash).Scan(&n)
	return n > 0, err
}

// Tombstones returns every tombstone, for a purge that checks many addresses. A million
// take about 150 MB; a cell has as many as addresses it ever deleted.
func Tombstones(ctx context.Context, db *sql.DB) (map[string]struct{}, error) {
	rows, err := db.QueryContext(ctx, `SELECT hmac FROM address_tombstones`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		out[hash] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err // never a part of them
	}
	return out, nil
}

// RecordRestoreRead records that, during the restore hold epoch, a poll of every org from
// revision 0 and a read of every erased subject both succeeded (K "Delete everything").
func RecordRestoreRead(ctx context.Context, db *sql.DB, epoch string, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO restore_reads(epoch, read_at) VALUES(?, ?) ON CONFLICT DO NOTHING`, epoch, now.Unix())
	return err
}

// MailboxPurged reports whether a finished purge removed mailbox. The record outlives
// ForgetRestored: tombstones and subject_orgs keep the ID from ever being reused.
func MailboxPurged(ctx context.Context, db *sql.DB, mailbox string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM purged_mailboxes WHERE mailbox = ?`, mailbox).Scan(&n)
	return n > 0, err
}

// PurgedMailboxes returns the set of mailbox IDs removed by finished purges.
func PurgedMailboxes(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT mailbox FROM purged_mailboxes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// RestoreRead reports whether RecordRestoreRead ran for epoch.
func RestoreRead(ctx context.Context, db *sql.DB, epoch string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM restore_reads WHERE epoch = ?`, epoch).Scan(&n)
	return n > 0, err
}

// PurgeCoverage maps every org-owned (O) and derived (D) store of the design's Store
// inventory (tableClass and fileClass in inventory_test.go) to the part of the purge's
// final check that proves it holds nothing of the snapshot (api purgeChecks). Per-user and
// per-mailbox databases and files are "directories": their directory is gone (on
// PostgreSQL also their schemas, "schemas"). "kept" is subject_orgs: opaque IDs that stop a
// subject ever joining another org.
var PurgeCoverage = map[string]string{
	"tenancy.shared_junk_moves":       "ingress",
	"tenancy.mailbox_report_grants":   "ingress",
	"mailbox.message_junk_fences":     "directories",
	"mailbox.message_junk_links":      "directories",
	"state.krotri_inflight_leases":    "root-state",
	"state.junk_sender_links":         "root-state",
	"state.junk_senders":              "root-state",
	"state.actor_daily_report_meters": "root-state",
	"state.spam_report_cancel_fences": "root-state",
	"state.spam_report_intents":       "root-state",
	"ingress.delivery_orgs":           "ingress", "ingress.copy_receipts": "ingress", "ingress.copy_junk": "ingress",
	"ingress.mail_blocks": "ingress", "ingress.mail_block_days": "ingress",
	"ingress.org_block_requests": "ingress", "ingress.org_block_audit": "ingress",
	"ingress.forward_destinations": "ingress", "ingress.forward_settings": "ingress", "ingress.forward_confirmation_admissions": "ingress",
	"ingress.forward_audit": "ingress", "ingress.forward_jobs": "ingress", "ingress.forward_attempts": "ingress", "ingress.forward_arrivals": "ingress", "ingress.forward_receipts": "ingress", "ingress.forward_redirect_arrivals": "ingress", "ingress.forward_redirect_grants": "ingress",
	"ingress.calendar_keys": "ingress", "ingress.calendar_parts": "ingress", "ingress.calendar_invitations": "ingress", "ingress.calendar_missed": "ingress",
	"state.agent_tokens": "root-state", "state.scheduled_sends": "root-state", "state.send_ledger": "root-state",
	"state.sessions": "root-state", "state.session_revocations": "root-state", "state.auth_challenges": "root-state",
	"state.import_jobs": "root-state", "state.ses_messages": "root-state", "state.ses_events": "root-state",
	"state.ses_suppressions": "root-state", "state.ses_pauses": "root-state", "state.direct_deliveries": "root-state", "state.domain_messages": "root-state", "state.ses_message_aliases": "root-state",
	"state.calendar_sealed_sends": "root-state", "state.calendar_open_invites": "root-state", "state.calendar_invite_counts": "root-state",
	"state.revoked_native_devices": "root-state",
	"state.processed":              "directories", "state.decisions": "directories", "state.notifications": "directories",
	"state.native_devices": "directories", "state.pull_notifications": "directories", "state.deferrals": "directories",
	"state.sorter_predictions": "directories", "state.sorter_corrections": "directories", "state.snoozes": "directories",
	"state.ooo_messages": "directories", "state.ooo_senders": "directories",
	"mailbox.identity": "directories", "mailbox.namespace": "directories", "mailbox.reference_generation": "directories",
	"mailbox.folders": "directories", "mailbox.labels": "directories", "mailbox.messages": "directories",
	"mailbox.shared_reads":          "shared_reads",
	"mailbox.incoming_replacements": "directories", "mailbox.imported": "directories", "mailbox.import_verdicts": "directories", "mailbox.receipts": "directories",
	"mailbox.usage": "directories", "mailbox.changes": "directories", "mailbox.outbox": "directories",
	"mailbox.outbox_deliveries": "directories", "mailbox.outbox_independent": "directories", "mailbox.outbox_feedback": "directories",
	"mailbox.bodies": "directories", "mailbox.body_tombstones": "directories", "mailbox.body_orphans": "directories",
	"ingress.routes": "ingress", "ingress.bindings": "ingress",
	"tenancy.import_leases": "ingress", "tenancy.retired_bindings": "ingress", "tenancy.mailbox_members": "ingress", "volumes.documents": "documents", "volumes.doc_keys": "doc_keys", "tenancy.mail_domains": "mail_domains", "tenancy.mail_domain_labels": "mail_domain_keys", "tenancy.mail_domain_keys": "mail_domain_keys", "volumes.accounts": "users.json",
	"native-authority.directory": "ledger", "native-authority.directory_primary_emails": "ledger",
	"native-authority.accounts": "ledger", "native-authority.mailboxes": "ledger", "native-authority.addresses": "ledger",
	"native-authority.address_history": "ledger", "native-authority.routes_pending": "ledger",
	"tenancy.user_orgs": "user_orgs", "tenancy.key_lookups": "user_orgs", "tenancy.subject_orgs": "kept",
	"users.json": "users.json", "quota-": "directories", "tuning.md": "directories",
	"carddav-auth.json": "directories", "carddav-client.json": "directories", "contacts.json": "directories",
	"groups.json": "directories", "rules.json": "directories", "send_as_aliases.json": "directories",
	"pgp-discovery.json": "directories", "pgp-discovery-suppressions.json": "directories",
	"kycalendar-invitations.json": "directories", "kycalendar-flags.json": "directories", "kycalendar-deferred.json": "directories",
	"incoming-encryption.json": "directories", "sealed-backlog-*.json": "directories", "stored-copies-*.json": "directories", "mailcache.json": "directories", "native-mailbox.json": "directories",
	"outbox-idle": "directories", "mailbox.db": "directories", "pickup": "pickup",
	// An upload lives only while its job runs; the purge cancels the job, whose own exit
	// removes the file, and deletes the import_jobs row.
	"imports": "root-state", "contact-photos": "directories",
}

func addPurgeMembers(ctx context.Context, tx *sql.Tx, scope PurgeScope, snap PurgeSnapshot) error {
	add := func(kind, issuer, id string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO org_purge_members(org_id, subject, kind, issuer, id) VALUES(?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, scope.Org, scope.Subject, kind, issuer, id)
		return err
	}
	for _, id := range snap.Users {
		if err := add("user", "", id); err != nil {
			return err
		}
	}
	for _, id := range snap.Mailboxes {
		if err := add("mailbox", "", id); err != nil {
			return err
		}
	}
	for _, s := range snap.Subjects {
		if err := add("subject", s.Issuer, s.Subject); err != nil {
			return err
		}
	}
	return nil
}

// ExtendPurge durably adds late members before repeating their purge steps.
// It refuses a completed scope, so a lost fence cannot silently amend history. The recorded
// step stays, so PurgeStep is 0 only while no pass got past the first.
func ExtendPurge(ctx context.Context, db *sql.DB, scope PurgeScope, snap PurgeSnapshot) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM org_purges WHERE org_id=? AND subject=? AND done_at IS NULL`, scope.Org, scope.Subject).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return ErrNoLivePurge
	}
	if err = addPurgeMembers(ctx, tx, scope, snap); err != nil {
		return err
	}
	return tx.Commit()
}
