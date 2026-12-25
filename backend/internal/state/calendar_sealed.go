package state

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// SealedSend is one KyCalendar sealed send (docs/calendar-sealed-send.md): the client's
// message ID, its user, the native outbox job carrying it (Mailbox "" for an IMAP send) and the
// payload's expiry, Unix seconds. It holds no content.
type SealedSend struct {
	MessageID, UserID, Mailbox, Job string
	ExpiresAt                       int64
}

// ClaimSealedSend records a sealed send before anything goes out and reports false when the
// message ID was already taken: a retry, answered as a duplicate.
func (s *Store) ClaimSealedSend(ctx context.Context, r SealedSend) (bool, error) {
	if r.MessageID == "" || r.UserID == "" || r.Job == "" || r.ExpiresAt <= 0 {
		return false, errInvalidKey
	}
	var got string
	err := s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `INSERT INTO calendar_sealed_sends (message_id, user_id, mailbox, job, expires_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (message_id) DO NOTHING RETURNING message_id`, r.MessageID, r.UserID, r.Mailbox, r.Job, r.ExpiresAt).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ReleaseSealedSend undoes this attempt's claim: it was refused before anything could go out.
func (s *Store) ReleaseSealedSend(ctx context.Context, messageID, job string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var mine bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM calendar_sealed_sends WHERE message_id = ? AND job = ?)`, messageID, job).Scan(&mine); err != nil || !mine {
		return err
	}
	if err := settleCalendarCount(ctx, tx, messageID, false, false, time.Now()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM calendar_sealed_sends WHERE message_id = ?`, messageID); err != nil {
		return err
	}
	return tx.Commit()
}

// ExpiredSealedSends lists up to limit sends whose payload expired at or before now, and the ends
// of version 2 that were kept long enough.
func (s *Store) ExpiredSealedSends(ctx context.Context, now int64, limit int) ([]CalendarSend, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, user_id, mailbox, job, expires_at, event, state, code, queued FROM calendar_sealed_sends WHERE expires_at <= ? ORDER BY expires_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CalendarSend
	for rows.Next() {
		var r CalendarSend
		if err := rows.Scan(&r.MessageID, &r.UserID, &r.Mailbox, &r.Job, &r.ExpiresAt, &r.Event, &r.State, &r.Code, &r.Queued); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ForgetSealedSend deletes a send's row once its job is gone.
func (s *Store) ForgetSealedSend(ctx context.Context, messageID string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `DELETE FROM calendar_sealed_sends WHERE message_id = ?`, messageID)
	return err
}

// Version 2 (docs/calendar-sealed-send-v2.md 3b and 7) uses the same table: a row stands from
// before its message is stored until 30 days after its end. While it stands the message ID is
// never sent again; from the end on it holds the state KyCalendar asks for and nothing else.

const (
	// sealedTakeover is when a claim without a stored message counts as a crash.
	sealedTakeover = 2 * time.Minute
	// sealedBusy is how long a message waits for an older one that is being sent. An attempt
	// that takes longer was broken off, and nobody will ever say how it ended.
	sealedBusy = 15 * time.Minute
	// SealedStateKept is how long an end can be asked for.
	SealedStateKept = 30 * 24 * time.Hour
)

// SealedClaim says what a message ID may do now.
type SealedClaim int

const (
	SealedFree   SealedClaim = iota // this attempt's: send it
	SealedStored                    // KyPost has the message
	SealedRuns                      // another attempt may still store it: ask again
)

// CalendarSend is a version 2 row. Event stands for sender, event and guest (a keyed hash).
type CalendarSend struct {
	SealedSend
	Event, State, Code string
	Queued             bool
	ClaimedAt          int64
}

// ClaimCalendarSend takes r's message ID for one attempt at now. A claim that was left without a
// stored message is taken over with its job ID, which it sets in r, so the outbox can't get two.
func (s *Store) ClaimCalendarSend(ctx context.Context, r *CalendarSend, now time.Time) (SealedClaim, error) {
	if r.MessageID == "" || r.UserID == "" || r.Job == "" || r.Event == "" || r.Mailbox == "" || r.ExpiresAt <= 0 {
		return SealedRuns, errInvalidKey
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SealedRuns, err
	}
	defer func() { _ = tx.Rollback() }()
	fresh, err := tx.ExecContext(ctx, `INSERT INTO calendar_sealed_sends (message_id, user_id, mailbox, job, expires_at, event, claimed_at) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (message_id) DO NOTHING`, r.MessageID, r.UserID, r.Mailbox, r.Job, r.ExpiresAt, r.Event, now.Unix())
	if err != nil {
		return SealedRuns, err
	}
	if n, err := fresh.RowsAffected(); err != nil || n == 1 {
		r.ClaimedAt = now.Unix()
		return SealedFree, errors.Join(err, tx.Commit())
	}
	old := CalendarSend{}
	if err := tx.QueryRowContext(ctx, `SELECT user_id, mailbox, job, event, state, queued, claimed_at FROM calendar_sealed_sends WHERE message_id = ?`, r.MessageID).
		Scan(&old.UserID, &old.Mailbox, &old.Job, &old.Event, &old.State, &old.Queued, &old.ClaimedAt); err != nil {
		return SealedRuns, err
	}
	switch {
	case old.State != "" || old.Queued || old.UserID != r.UserID || old.Event != r.Event || old.Mailbox != r.Mailbox:
		return SealedStored, nil
	case now.Unix()-old.ClaimedAt < int64(sealedTakeover/time.Second):
		return SealedRuns, nil
	}
	taken, err := tx.ExecContext(ctx, `UPDATE calendar_sealed_sends SET claimed_at = ? WHERE message_id = ? AND claimed_at = ? AND queued = 0 AND state = ''`, now.Unix(), r.MessageID, old.ClaimedAt)
	if err != nil {
		return SealedRuns, err
	}
	if n, err := taken.RowsAffected(); err != nil || n != 1 {
		return SealedRuns, err
	}
	r.Job, r.ClaimedAt = old.Job, now.Unix()
	return SealedFree, tx.Commit()
}

// MarkCalendarQueued notes that the outbox has r's job.
func (s *Store) MarkCalendarQueued(ctx context.Context, messageID, job string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET queued = 1 WHERE message_id = ? AND job = ?`, messageID, job)
	return err
}

// OlderCalendarSends lists the sends about r's event to the same guest that were claimed before r
// and haven't ended. wait: one of them may be stored any moment, so r has to come again.
func (s *Store) OlderCalendarSends(ctx context.Context, r CalendarSend, now time.Time) (older []CalendarSend, wait bool, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, job, queued, claimed_at, busy_since, code FROM calendar_sealed_sends
WHERE user_id = ? AND event = ? AND mailbox = ? AND state = '' AND message_id <> ? AND (claimed_at < ? OR claimed_at = ? AND message_id < ?)`,
		r.UserID, r.Event, r.Mailbox, r.MessageID, r.ClaimedAt, r.ClaimedAt, r.MessageID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		o := CalendarSend{SealedSend: SealedSend{UserID: r.UserID, Mailbox: r.Mailbox}, Event: r.Event}
		var busy int64
		if err := rows.Scan(&o.MessageID, &o.Job, &o.Queued, &o.ClaimedAt, &busy, &o.Code); err != nil {
			return nil, false, err
		}
		if !o.Queued && now.Unix()-o.ClaimedAt < int64(sealedTakeover/time.Second) {
			wait = true
		}
		if busy == 0 || now.Unix()-busy < int64(sealedBusy/time.Second) {
			older = append(older, o)
		}
	}
	return older, wait, rows.Err()
}

// NoteCalendarBusy notes since when newer messages wait for these to finish being sent.
func (s *Store) NoteCalendarBusy(ctx context.Context, older []CalendarSend, now time.Time) error {
	for _, o := range older {
		if _, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET busy_since = ? WHERE message_id = ? AND busy_since = 0`, now.Unix(), o.MessageID); err != nil {
			return err
		}
	}
	return nil
}

// NoteSealedSendEnd notes why job is about to end, before it does. It counts only once the
// outbox says that the job has ended.
func (s *Store) NoteSealedSendEnd(ctx context.Context, job, code string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET code = ? WHERE job = ? AND state = ''`, code, job)
	return err
}

// EndCalendarSend writes the end of a send and settles what it counted. Its job stays named until
// the outbox has let go of it.
func (s *Store) EndCalendarSend(ctx context.Context, messageID, end, code string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	handedOver := end == "handed_over"
	if err := settleCalendarCount(ctx, tx, messageID, handedOver || code == "uncertain", handedOver, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE calendar_sealed_sends SET state = ?, code = ?, event = '', busy_since = 0
WHERE message_id = ? AND state = ''`, end, code, messageID); err != nil {
		return err
	}
	return tx.Commit()
}

// KeepCalendarEnd forgets everything but a send's end and keeps that for SealedStateKept.
func (s *Store) KeepCalendarEnd(ctx context.Context, messageID string, now time.Time) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET mailbox = '', job = '', expires_at = ? WHERE message_id = ? AND state <> ''`,
		now.Add(SealedStateKept).Unix(), messageID)
	return err
}

// CalendarSends reads user's rows among ids. An ID without one is absent.
func (s *Store) CalendarSends(ctx context.Context, userID string, ids []string) (map[string]CalendarSend, error) {
	out := map[string]CalendarSend{}
	for _, id := range ids {
		r := CalendarSend{SealedSend: SealedSend{MessageID: id, UserID: userID}}
		err := s.db.QueryRowContext(ctx, `SELECT mailbox, job, expires_at, event, state, code, queued, claimed_at FROM calendar_sealed_sends WHERE message_id = ? AND user_id = ?`, id, userID).
			Scan(&r.Mailbox, &r.Job, &r.ExpiresAt, &r.Event, &r.State, &r.Code, &r.Queued, &r.ClaimedAt)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, nil
}
