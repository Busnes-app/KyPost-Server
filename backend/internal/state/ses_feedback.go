package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// SES bounce and complaint feedback, in the install-wide state.db (design:
// docs/superpowers/specs/2026-11-28-ses-feedback-design.md). Times are Unix seconds.

const (
	sesWindow          = 30 * sendDay  // rates and the tables behind them
	sesBounceRetention = 365 * sendDay // a bounce suppression; complaints stay
	sesMinRecipients   = 50            // no rate applies below this volume
	sesPendingHold     = 3600          // an unmapped event waits this long for its message ID
)

// Event kinds. SESListed is a bounce SES sent nothing for (the address was on
// the account-level list): it suppresses but is not counted.
const (
	SESHard      = "hard"
	SESSoft      = "soft"
	SESComplaint = "complaint"
	SESListed    = "listed"
)

var (
	ErrSendPaused = errors.New("sending is paused for this account because too much of its mail bounced or was reported as spam; staff will review it, and receiving mail is not affected")
	// ErrComplaintSuppression refuses a user's own removal of a complaint entry.
	ErrComplaintSuppression = errors.New("only staff can remove an address that reported your mail as spam")
	ErrSuppressionNotFound  = errors.New("that address is not on the suppression list")
	ErrNotPaused            = errors.New("sending is not paused for this account")
)

// SuppressedError refuses a send to addresses on the account's suppression list.
type SuppressedError struct{ Addresses []string }

func (e *SuppressedError) Error() string {
	return "Not sent: these addresses bounced or reported your mail as spam, so they are on your suppression list: " +
		strings.Join(e.Addresses, ", ") + ". Remove an address from your suppression list once it is fixed."
}

// Suppression is one entry of an account's list.
type Suppression struct {
	Address string `json:"address"`
	Reason  string `json:"reason"` // "bounce" or "complaint"
	At      int64  `json:"at"`
}

// SendPause is one paused account.
type SendPause struct {
	UserID string `json:"userId"`
	At     int64  `json:"pausedAt"`
	Reason string `json:"reason"`
}

// RecordSESMessage maps a relay message ID to the account that sent it, then
// applies any feedback for that ID that arrived first (HoldSESEvent).
func (s *Store) RecordSESMessage(ctx context.Context, messageID, userID string, recipients int, now int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ses_messages WHERE at<=?`, now-sesWindow); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO ses_messages(message_id,user_id,at,recipients) VALUES(?,?,?,?) ON CONFLICT(message_id) DO NOTHING`,
		messageID, userID, now, recipients); err != nil {
		return err
	}
	return s.drainSESPending(ctx, messageID, userID, now)
}

// drainSESPending applies and drops the held events of a mapped message ID.
// RecordSESMessage and HoldSESEvent each write, then drain, so whichever runs
// second sees the other's row; RecordSESEvent's id makes a double drain harmless.
func (s *Store) drainSESPending(ctx context.Context, messageID, userID string, now int64) error {
	held, err := s.heldSESEvents(ctx, messageID, now)
	if err != nil {
		return err
	}
	return s.applyHeldSESEvents(ctx, userID, messageID, now, held)
}

type sesHeld struct{ id, kind, address string }

func (s *Store) heldSESEvents(ctx context.Context, messageID string, now int64) ([]sesHeld, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, address FROM ses_pending WHERE message_id=? AND at>?`, messageID, now-sesPendingHold)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sesHeld
	for rows.Next() {
		var h sesHeld
		if err := rows.Scan(&h.id, &h.kind, &h.address); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// applyHeldSESEvents records each held event, then drops that row only: a row
// held after the read is left for its own holder's drain, never deleted unseen.
func (s *Store) applyHeldSESEvents(ctx context.Context, userID, messageID string, now int64, held []sesHeld) error {
	for _, h := range held {
		if _, err := s.RecordSESEvent(ctx, h.id, userID, messageID, h.kind, h.address, now); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM ses_pending WHERE id=?`, h.id); err != nil {
			return err
		}
	}
	return nil
}

// HoldSESEvent keeps an event whose message ID is not (yet) mapped for an
// hour: the notification may have beaten RecordSESMessage, or another cell
// sent the message and the row simply expires.
func (s *Store) HoldSESEvent(ctx context.Context, id, messageID, kind, address string, now int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ses_pending WHERE at<=?`, now-sesPendingHold); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO ses_pending(id,message_id,kind,address,at) VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		id, messageID, kind, address, now); err != nil {
		return err
	}
	// The mapping may have been recorded (and drained) since the caller looked.
	userID, err := s.SESMessageAccount(ctx, messageID)
	if err != nil || userID == "" {
		return err
	}
	return s.drainSESPending(ctx, messageID, userID, now)
}

// SESMessageAccount is the account that sent messageID; "" if this install did not.
func (s *Store) SESMessageAccount(ctx context.Context, messageID string) (string, error) {
	var userID string
	err := s.db.QueryRowContext(ctx, `SELECT user_id FROM ses_messages WHERE message_id=?`, messageID).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return userID, err
}

// RecordSESEvent records one recipient's bounce or complaint once per id, and
// for a new hard bounce, listed bounce or complaint suppresses address for the
// account. A replayed id changes nothing, so it cannot restore a removed entry.
func (s *Store) RecordSESEvent(ctx context.Context, id, userID, messageID, kind, address string, now int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM ses_events WHERE user_id=? AND at<=?`, userID, now-sesWindow); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO ses_events(id,user_id,message_id,kind,at) VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, id, userID, messageID, kind, now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	reason := "bounce"
	if kind == SESComplaint {
		reason = "complaint"
	}
	if kind != SESSoft && address != "" {
		// A complaint is never downgraded to a bounce.
		if _, err := tx.ExecContext(ctx, `INSERT INTO ses_suppressions(user_id,address,reason,at) VALUES(?,?,?,?)
			ON CONFLICT(user_id,address) DO UPDATE SET at=excluded.at,
			reason=CASE WHEN ses_suppressions.reason='complaint' THEN 'complaint' ELSE excluded.reason END`,
			userID, strings.ToLower(address), reason, now); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// EvaluateSESPause pauses userID when, over the last 30 days and since the
// last lift, hard bounces exceed 2% or complaints 0.1% of at least 50
// recipients. It reports whether this call paused the account and why.
func (s *Store) EvaluateSESPause(ctx context.Context, userID string, now int64) (bool, string, error) {
	var lifts int64
	err := s.db.QueryRowContext(ctx, `SELECT lifts FROM ses_pauses WHERE user_id=?`, userID).Scan(&lifts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, "", err
	}
	since := now - sesWindow
	var sent, hard, complaints int
	// One statement, one snapshot: recipients and outcomes agree. Only messages
	// still counted (sent since the last lift, LiftSendPause) take part, and
	// feedback counts with its message, so a late complaint about pre-lift mail
	// stays out of the restarted rates.
	if err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT coalesce(sum(recipients),0) FROM ses_messages WHERE user_id=? AND counted=1 AND at>?),
		(SELECT coalesce(sum(CASE WHEN e.kind='hard' THEN 1 ELSE 0 END),0) FROM ses_events e JOIN ses_messages m ON m.message_id=e.message_id WHERE e.user_id=? AND m.user_id=? AND m.counted=1 AND m.at>?),
		(SELECT coalesce(sum(CASE WHEN e.kind='complaint' THEN 1 ELSE 0 END),0) FROM ses_events e JOIN ses_messages m ON m.message_id=e.message_id WHERE e.user_id=? AND m.user_id=? AND m.counted=1 AND m.at>?)`,
		userID, since, userID, userID, since, userID, userID, since).Scan(&sent, &hard, &complaints); err != nil {
		return false, "", err
	}
	if !SESPauseDue(sent, hard, complaints) {
		return false, "", nil
	}
	reason := fmt.Sprintf("%d hard bounces and %d complaints in %d recipients", hard, complaints, sent)
	paused, err := s.pauseSES(ctx, userID, lifts, now, reason)
	return paused, reason, err
}

// pauseSES pauses userID unless it is already paused or was lifted after the
// rates were read (lifts is the lift count they were read under), so a lift
// racing an evaluation is never undone by pre-lift totals.
func (s *Store) pauseSES(ctx context.Context, userID string, lifts, now int64, reason string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO ses_pauses(user_id,paused,at,lifted_at,lifts,reason,lifted_by) VALUES(?,1,?,0,0,?,'')
		ON CONFLICT(user_id) DO UPDATE SET paused=1, at=excluded.at, reason=excluded.reason
		WHERE ses_pauses.paused=0 AND ses_pauses.lifts=?`, userID, now, reason, lifts)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SESPauseDue is the rate rule: at least 50 recipients, and hard bounces
// above 2% or complaints above 0.1% of them.
func SESPauseDue(recipients, hard, complaints int) bool {
	return recipients >= sesMinRecipients && (hard*100 > 2*recipients || complaints*1000 > recipients)
}

// SendRefusal is ErrSendPaused for a paused account, a *SuppressedError naming
// every suppressed recipient, or nil. It applies the rate rule first, so an
// account whose earlier feedback crosses the threshold once later sends lift
// it past the minimum volume, or whose evaluation after a notification failed,
// is paused before it sends again.
func (s *Store) SendRefusal(ctx context.Context, userID string, recipients []string, now int64) error {
	if _, _, err := s.EvaluateSESPause(ctx, userID, now); err != nil {
		return err
	}
	var paused bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_pauses WHERE user_id=? AND paused=1)`, userID).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return ErrSendPaused
	}
	live, err := s.Suppressions(ctx, userID, now)
	if err != nil || len(live) == 0 {
		return err
	}
	listed := make(map[string]bool, len(live))
	for _, e := range live {
		listed[e.Address] = true
	}
	var hit []string
	for _, r := range recipients {
		if a := strings.ToLower(strings.TrimSpace(r)); listed[a] {
			listed[a] = false // name each address once
			hit = append(hit, a)
		}
	}
	if len(hit) > 0 {
		return &SuppressedError{Addresses: hit}
	}
	return nil
}

// Suppressions lists the account's live entries, oldest first.
func (s *Store) Suppressions(ctx context.Context, userID string, now int64) ([]Suppression, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT address, reason, at FROM ses_suppressions
		WHERE user_id=? AND (reason='complaint' OR at>?) ORDER BY at, address`, userID, now-sesBounceRetention)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Suppression{}
	for rows.Next() {
		var e Suppression
		if err := rows.Scan(&e.Address, &e.Reason, &e.At); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RemoveSuppression deletes one entry. Only staff may remove a complaint.
func (s *Store) RemoveSuppression(ctx context.Context, userID, address string, staff bool) error {
	q := `DELETE FROM ses_suppressions WHERE user_id=? AND address=?`
	if !staff {
		q += ` AND reason<>'complaint'`
	}
	address = strings.ToLower(strings.TrimSpace(address))
	res, err := s.db.ExecContext(ctx, q, userID, address)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	var complaint bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_suppressions WHERE user_id=? AND address=?)`, userID, address).Scan(&complaint); err != nil {
		return err
	}
	if complaint {
		return ErrComplaintSuppression
	}
	return ErrSuppressionNotFound
}

// SendPauses lists the paused accounts, oldest pause first.
func (s *Store) SendPauses(ctx context.Context) ([]SendPause, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, at, reason FROM ses_pauses WHERE paused=1 ORDER BY at, user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SendPause{}
	for rows.Next() {
		var p SendPause
		if err := rows.Scan(&p.UserID, &p.At, &p.Reason); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LiftSendPause unpauses userID. In the same transaction every message sent so
// far stops counting, so the rates restart with what follows, ordered by the
// database rather than by second-precision times.
func (s *Store) LiftSendPause(ctx context.Context, userID, by string, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE ses_pauses SET paused=0, lifted_at=?, lifted_by=?, lifts=lifts+1 WHERE user_id=? AND paused=1`, now, by, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err == nil {
			err = ErrNotPaused
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ses_messages SET counted=0 WHERE user_id=?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}
