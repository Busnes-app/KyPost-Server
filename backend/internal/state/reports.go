package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
)

type ReportError string

func (e ReportError) Error() string { return string(e) }

const (
	ReportDenied       ReportError = "report_forbidden"
	ReceiptExpired     ReportError = "receipt_expired"
	SharedJunk         ReportError = "shared_mailbox_junk_future_unsupported"
	GenerationMismatch ReportError = "generation_mismatch"
	CleanupPending     ReportError = "cancellation_cleanup_pending"
	ReactivationLimit  ReportError = "reactivation_limit_reached"
	JunkLimit          ReportError = "junk_sender_limit"
)

type ReportKey struct {
	Cell, Actor, Nonce, Mailbox, Owner string
	Message                            int64
}
type ReportRequest struct {
	ReportKey
	CopyID, Header, LocalDir, SecretDir string
	Multi                               bool
	Expected                            int64
	JunkFuture                          bool
}
type ReportMove struct {
	ReportKey
	Intent                 string
	SharedToken, Reference string
	Generation, LastActive int64
	Undo, Folder           bool
}
type ReportState struct {
	CancellationPending bool        `json:"cancellation_pending,omitempty"`
	Status              string      `json:"intent_status"`
	Generation          int64       `json:"intent_generation"`
	Next                *int64      `json:"next_expected_generation"`
	ARF                 string      `json:"arf_state"`
	Krotri              string      `json:"krotri_state"`
	Remaining           int         `json:"reactivation_remaining"`
	Move                string      `json:"move_state,omitempty"`
	Junk                string      `json:"junk_state,omitempty"`
	Work                *ReportMove `json:"-"`
}

type reportRow struct {
	ReportState
	intent, junkID, undo string
	last                 int64
	folder               bool
}

func randomReportID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func reportNow(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	if dbbackend.Postgres() {
		var t time.Time
		err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&t)
		return t, err
	}
	var t int64
	err := tx.QueryRowContext(ctx, "SELECT unixepoch()").Scan(&t)
	return time.Unix(t, 0), err
}

func reportLock(ctx context.Context, tx *sql.Tx, shared bool, parts ...string) error {
	if !dbbackend.Postgres() {
		return nil
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	q := "SELECT pg_advisory_xact_lock(?)"
	if shared {
		q = "SELECT pg_advisory_xact_lock_shared(?)"
	}
	_, err := tx.ExecContext(ctx, q, int64(binary.BigEndian.Uint64(h[:8])))
	return err
}
func (k ReportKey) lock(ctx context.Context, tx *sql.Tx) error {
	return reportLock(ctx, tx, false, "kypost-report-intent", k.Cell, k.Actor, k.Nonce)
}
func LockReportCapability(ctx context.Context, tx *sql.Tx, mailbox, actor string, shared bool) error {
	return reportLock(ctx, tx, shared, "kypost-report-capability", mailbox, actor)
}
func reportForUpdate() string {
	if dbbackend.Postgres() {
		return " FOR UPDATE"
	}
	return ""
}

func (s *Store) reportAccess(ctx context.Context, tx *sql.Tx, r ReportRequest) (authorized, shared bool, err error) {
	if !r.Multi {
		return r.Actor == r.Owner, false, nil
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(s.baseDir, "tenancy.db"))
	if err != nil {
		return false, false, err
	}
	return reportAccess(ctx, tx, dbbackend.QuoteIdent(schema)+".", r.ReportKey)
}

// LockSharedReport checks a delegate inside the tenancy transaction that
// records the authorized work. Root state qualifies these same tables.
func LockSharedReport(ctx context.Context, tx *sql.Tx, k ReportKey) error {
	if err := LockReportCapability(ctx, tx, k.Mailbox, k.Actor, true); err != nil {
		return err
	}
	allowed, _, err := reportAccess(ctx, tx, "", k)
	if err != nil {
		return err
	}
	if !allowed || k.Owner == k.Actor {
		return ReportDenied
	}
	return nil
}

func reportAccess(ctx context.Context, tx *sql.Tx, prefix string, r ReportKey) (authorized, shared bool, err error) {
	var raw string
	var grant bool
	err = tx.QueryRowContext(ctx, `SELECT coalesce((SELECT members FROM `+prefix+`mailbox_members WHERE mailbox=?),'[]'),
 EXISTS(SELECT 1 FROM `+prefix+`mailbox_report_grants g JOIN `+prefix+`user_orgs a ON a.user_id=g.actor
 JOIN `+prefix+`user_orgs o ON a.org_id=o.org_id WHERE g.mailbox=? AND g.actor=? AND o.user_id=?)`, r.Mailbox, r.Mailbox, r.Actor, r.Owner).Scan(&raw, &grant)
	if err != nil {
		return false, false, err
	}
	var members []string
	if err = json.Unmarshal([]byte(raw), &members); err != nil {
		return false, false, err
	}
	return r.Actor == r.Owner || grant && slices.Contains(members, r.Actor), len(members) > 0, nil
}

func (k ReportKey) load(ctx context.Context, tx *sql.Tx, canWrite bool) (reportRow, error) {
	row := reportRow{ReportState: ReportState{Status: "none", Remaining: 5, ARF: "skipped", Krotri: "skipped"}}
	var mailbox, owner string
	var message int64
	err := tx.QueryRowContext(ctx, `SELECT mailbox_id,message_id,receipt_owner_account_id,intent_id,intent_generation,last_active_generation,
 intent_status,5-reactivation_count,move_state,undo_move_state,undo_move_folder,coalesce(junk_sender_id,''),junk_state,arf_state,krotri_state
 FROM spam_report_intents WHERE cell_id=? AND actor_account_id=? AND nonce=?`, k.Cell, k.Actor, k.Nonce).Scan(&mailbox, &message, &owner, &row.intent, &row.Generation, &row.last, &row.Status, &row.Remaining, &row.Move, &row.undo, &row.folder, &row.junkID, &row.Junk, &row.ARF, &row.Krotri)
	if errors.Is(err, sql.ErrNoRows) {
		if !canWrite {
			return row, ReportDenied
		}
		err = tx.QueryRowContext(ctx, `SELECT mailbox_id,message_id,receipt_owner_account_id,fenced_generation,undo_move_state
  FROM spam_report_cancel_fences WHERE cell_id=? AND actor_account_id=? AND nonce=?`+reportForUpdate(), k.Cell, k.Actor, k.Nonce).Scan(&mailbox, &message, &owner, &row.Generation, &row.undo)
		if err == nil {
			row.Status, row.ARF, row.Move = "canceled", "canceled", "canceled"
		} else if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	}
	if err != nil {
		return row, err
	}
	if row.Status != "none" && (mailbox != k.Mailbox || message != k.Message || owner != k.Owner) {
		return row, ReportDenied
	}
	if canWrite {
		n := row.Generation
		if row.Status != "active" {
			row.Next = &n
		} else if row.ARF == "rate_limited" {
			n--
			row.Next = &n
		}
	}
	return row, nil
}

type ReportAction int

const (
	ReadReport ReportAction = iota
	SubmitReport
	CancelReport
)

// Report closes the root transaction before returning any mailbox work.
// Only the owner of an existing intent may withdraw without a current grant.
func (s *Store) Report(ctx context.Context, r ReportRequest, action ReportAction) (ReportState, error) {
	var empty ReportState
	var p receipt.Payload
	var err error
	if action != ReadReport {
		p, err = receipt.Inspect(r.Header)
		if err != nil {
			return empty, err
		}
		r.Nonce = base64.RawURLEncoding.EncodeToString(p.Nonce[:])
	}
	tx, err := s.db.BeginTx(pgdialect.ReportWrite(ctx), nil)
	if err != nil {
		return empty, err
	}
	defer func() { _ = tx.Rollback() }()
	if action != ReadReport && r.LocalDir == "" {
		if err = receipt.LockKey(ctx, tx, p.KeyID); err != nil {
			return empty, err
		}
	}
	if err = r.lock(ctx, tx); err != nil {
		return empty, err
	}
	if err = LockReportCapability(ctx, tx, r.Mailbox, r.Actor, true); err != nil {
		return empty, err
	}
	allowed, shared, err := s.reportAccess(ctx, tx, r)
	if err != nil {
		return empty, err
	}
	binding := receipt.Binding{Cell: r.Cell, MailboxID: r.Mailbox, CopyID: r.CopyID, OwnerID: r.Owner}
	if action == SubmitReport {
		if !allowed {
			return empty, ReportDenied
		}
		if _, err = receipt.Authenticate(ctx, tx, r.LocalDir, r.Header, binding); err != nil {
			return empty, err
		}
		if shared && r.JunkFuture {
			return empty, SharedJunk
		}
	}
	row, err := r.load(ctx, tx, allowed)
	if err != nil {
		return empty, err
	}
	if action == ReadReport {
		row.CancellationPending = row.undo == "pending" && row.intent != ""
		return row.ReportState, nil
	}
	if action == CancelReport && row.intent != "" {
		if p.Binding != binding {
			return empty, ReportDenied
		}
		return cancelIntent(ctx, tx, r.ReportKey, row, allowed)
	}
	if action == CancelReport {
		if _, err = receipt.Authenticate(ctx, tx, r.LocalDir, r.Header, binding); err != nil {
			return empty, err
		}
	} else {
		if r.Expected < row.Generation {
			return row.ReportState, nil
		}
		if r.Expected != row.Generation || row.Status == "active" {
			return empty, GenerationMismatch
		}
		if row.Status == "canceled" && row.undo != "done" {
			return empty, CleanupPending
		}
		if row.Remaining == 0 {
			return empty, ReactivationLimit
		}
	}
	now, err := reportNow(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !receipt.Fresh(p.Time, now) {
		return empty, ReceiptExpired
	}
	if action == CancelReport {
		expires := max(p.Time+31*86400, now.Unix()+86400)
		_, err = tx.ExecContext(ctx, `INSERT INTO spam_report_cancel_fences(cell_id,actor_account_id,nonce,mailbox_id,message_id,receipt_owner_account_id,fenced_generation,canceled_at,expires_at,undo_move_state) VALUES(?,?,?,?,?,?,1,?,?,'pending')
  ON CONFLICT(cell_id,actor_account_id,nonce) DO UPDATE SET fenced_generation=spam_report_cancel_fences.fenced_generation+1,
  canceled_at=excluded.canceled_at,undo_move_state='pending',move_next_attempt_at=0,expires_at=CASE WHEN excluded.expires_at>spam_report_cancel_fences.expires_at THEN excluded.expires_at ELSE spam_report_cancel_fences.expires_at END`, r.Cell, r.Actor, r.Nonce, r.Mailbox, r.Message, r.Owner, now.Unix(), expires)
		if err != nil {
			return empty, err
		}
		row.Generation++
		row.Status, row.Move, row.ARF = "canceled", "canceled", "canceled"
		row.Next = &row.Generation
		row.Work = &ReportMove{ReportKey: r.ReportKey, Generation: row.Generation, Undo: true, Folder: true}
		return row.ReportState, tx.Commit()
	}
	ok, err := reserveReport(ctx, tx, r)
	if err != nil {
		return empty, err
	}
	if !ok {
		row.Move = "pending"
		row.Work = &ReportMove{ReportKey: r.ReportKey, Generation: r.Expected, Folder: true}
		return row.ReportState, nil // deferred rollback, no durable intent
	}
	return s.commitReport(ctx, tx, r, row, p, now.Unix())
}

type reportDebit struct {
	Nonce          string
	Generation, At int64
}

func reserveReport(ctx context.Context, tx *sql.Tx, r ReportRequest) (bool, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO actor_daily_report_meters(cell_id,actor_account_id) VALUES(?,?) ON CONFLICT DO NOTHING`, r.Cell, r.Actor); err != nil {
		return false, err
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT debits FROM actor_daily_report_meters WHERE cell_id=? AND actor_account_id=?`+reportForUpdate(), r.Cell, r.Actor).Scan(&raw); err != nil {
		return false, err
	}
	now, err := reportNow(ctx, tx)
	if err != nil {
		return false, err
	}
	var list []reportDebit
	if err = json.Unmarshal([]byte(raw), &list); err != nil {
		return false, err
	}
	list = slices.DeleteFunc(list, func(d reportDebit) bool { return d.At <= now.Unix()-86400 })
	for _, d := range list {
		if d.Nonce == r.Nonce && d.Generation == r.Expected+1 {
			return true, nil
		}
	}
	if len(list) >= 50 {
		return false, nil
	}
	b, err := json.Marshal(append(list, reportDebit{r.Nonce, r.Expected + 1, now.Unix()}))
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE actor_daily_report_meters SET debits=? WHERE cell_id=? AND actor_account_id=?", string(b), r.Cell, r.Actor)
	return err == nil, err
}

func (s *Store) commitReport(ctx context.Context, tx *sql.Tx, r ReportRequest, row reportRow, p receipt.Payload, now int64) (ReportState, error) {
	var empty ReportState
	var err error
	row.Junk = "skipped"
	var parent any
	if r.JunkFuture && p.Sender != "" {
		parent, err = ensureSender(ctx, tx, r.Actor, p.Sender)
		if err != nil {
			return empty, err
		}
		row.Junk = "done"
	}
	if row.intent == "" {
		row.intent = randomReportID()
		if row.Generation > 0 {
			if _, err = tx.ExecContext(ctx, "DELETE FROM spam_report_cancel_fences WHERE cell_id=? AND actor_account_id=? AND nonce=?", r.Cell, r.Actor, r.Nonce); err != nil {
				return empty, err
			}
		}
	} else {
		row.Remaining--
	}
	row.Generation++
	row.Status, row.Move, row.Next = "active", "pending", nil
	if row.ARF != "in_flight" && row.ARF != "sent" && row.ARF != "unknown" {
		row.ARF = "skipped"
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO spam_report_intents(cell_id,actor_account_id,nonce,mailbox_id,message_id,receipt_owner_account_id,intent_id,
 intent_generation,last_active_generation,intent_status,move_state,junk_sender_id,junk_state,arf_state)
 VALUES(?,?,?,?,?,?,?,?,?,'active','pending',?,?,?)
 ON CONFLICT(cell_id,actor_account_id,nonce) DO UPDATE SET intent_generation=excluded.intent_generation,
 last_active_generation=excluded.last_active_generation,reactivation_count=spam_report_intents.reactivation_count+1,
 intent_status='active',move_state='pending',move_next_attempt_at=0,undo_move_state='none',undo_move_folder=0,
 junk_sender_id=excluded.junk_sender_id,junk_state=excluded.junk_state,arf_state=excluded.arf_state`,
		r.Cell, r.Actor, r.Nonce, r.Mailbox, r.Message, r.Owner, row.intent, row.Generation, row.Generation, parent, row.Junk, row.ARF)
	if err != nil {
		return empty, err
	}
	if parent != nil {
		if _, err = tx.ExecContext(ctx, "INSERT INTO junk_sender_links VALUES(?,?,?)", r.Actor, parent, row.intent); err != nil {
			return empty, err
		}
	}
	var delivery DirectDelivery
	if p.DeliveryID != "" && row.Krotri == "skipped" && r.Multi && r.LocalDir == "" {
		row.Krotri, delivery, err = s.queueComplaint(ctx, tx, r, row.intent, p, now)
		if err != nil {
			return empty, err
		}
	}
	row.Work = &ReportMove{ReportKey: r.ReportKey, Intent: row.intent, Generation: row.Generation, Folder: true}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	if delivery.UserID != "" {
		if _, _, err := s.EvaluateSESPause(ctx, delivery.UserID, delivery.OrgID, now); err != nil {
			slog.Error("complaint breaker evaluation deferred to send admission")
		}
	}
	return row.ReportState, nil
}

func cancelIntent(ctx context.Context, tx *sql.Tx, k ReportKey, row reportRow, allowed bool) (ReportState, error) {
	var empty ReportState
	if row.undo != "pending" {
		if row.junkID != "" {
			if err := unlinkSender(ctx, tx, k.Actor, row.junkID, row.intent); err != nil {
				return empty, err
			}
		}
		row.Generation++
		row.folder = allowed
		row.Status, row.Move = "canceled", "canceled"
		if allowed {
			row.Next = &row.Generation
		}
		if row.ARF == "rate_limited" {
			row.ARF = "canceled"
		}
		if row.Junk == "done" {
			row.Junk = "canceled"
		}
		_, err := tx.ExecContext(ctx, `UPDATE spam_report_intents SET intent_status='canceled',intent_generation=?,move_state='canceled',
  undo_move_state='pending',move_next_attempt_at=0,undo_move_folder=?,arf_state=?,junk_sender_id=NULL,
  junk_state=CASE WHEN junk_state='done' THEN 'canceled' ELSE junk_state END WHERE intent_id=?`, row.Generation, allowed, row.ARF, row.intent)
		if err != nil {
			return empty, err
		}
	}
	row.Work = &ReportMove{ReportKey: k, Intent: row.intent, Generation: row.Generation, LastActive: row.last, Undo: true, Folder: row.folder}
	return row.ReportState, tx.Commit()
}
