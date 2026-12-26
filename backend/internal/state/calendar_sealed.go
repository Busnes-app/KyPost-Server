package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// SealedSend is the claim of one suite send: a KyCalendar sealed send (docs/calendar-sealed-send.md)
// under KyCalendarClaim, or a KyPulse alert under KyPulseClaim. It names the user, the
// native outbox job carrying it (Mailbox "" for an IMAP send) and the expiry, Unix seconds. Job
// is also the claim's token; "" says that an IMAP send was handed over. Generation counts how often
// the claim was taken up again, 0 for a new one. It holds no content.
type SealedSend struct {
	MessageID, UserID, Mailbox, Job string
	ExpiresAt, Generation           int64
}

const kypulseClaim, kycalendarClaim = "kypulse:", "kycalendar:"

// KyCalendarClaim is the MessageID of a sealed send's claim. It holds the user, so nobody learns
// from another person's message ID, or uses it up. A claim from before that has the bare message
// ID; the sweep ends it as it ends the others.
func KyCalendarClaim(userID, messageID string) string {
	return kycalendarClaim + userID + ":" + messageID
}

// KyPulseClaim is the MessageID of a KyPulse alert's claim.
func KyPulseClaim(userID, eventID string) string { return kypulseClaim + userID + ":" + eventID }

// KyPulse reports a claim of a KyPulse alert, whose outbox job doesn't end with it.
func (r SealedSend) KyPulse() bool { return strings.HasPrefix(r.MessageID, kypulseClaim) }

// ClaimSealedSend records a send before anything goes out. When the message ID was taken before,
// fresh is false and the earlier claim comes back, which alone doesn't say that it was sent.
func (s *Store) ClaimSealedSend(ctx context.Context, r SealedSend) (claim SealedSend, fresh bool, err error) {
	if r.MessageID == "" || r.UserID == "" || r.Job == "" || r.ExpiresAt <= 0 {
		return SealedSend{}, false, errInvalidKey
	}
	// Safe to repeat while PostgreSQL is away. An AtomicWrite commits by itself, without a mark
	// (pgdialect.Settled); the claim's random job serves as one.
	ask := func(statement func(context.Context) error) error { return statement(ctx) }
	if dbbackend.Postgres() {
		ask = pgdialect.Ask
	}
	err = ask(func(ctx context.Context) error {
		claim = r
		err := s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `INSERT INTO calendar_sealed_sends (message_id, user_id, mailbox, job, expires_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (message_id) DO NOTHING RETURNING job`, r.MessageID, r.UserID, r.Mailbox, r.Job, r.ExpiresAt).Scan(&claim.Job)
		if errors.Is(err, sql.ErrNoRows) {
			err = s.db.QueryRowContext(ctx, `SELECT user_id, mailbox, job, expires_at, generation FROM calendar_sealed_sends WHERE message_id = ?`, r.MessageID).
				Scan(&claim.UserID, &claim.Mailbox, &claim.Job, &claim.ExpiresAt, &claim.Generation)
		}
		return err
	})
	// The job is this attempt's own, so this is its claim, also when the answer was lost. With a
	// generation another request took it up meanwhile, under the same job, and goes on with it.
	return claim, err == nil && claim.Job == r.Job && claim.Generation == 0, err
}

// MoveSealedSend gives the claim read as r another job, "" once an IMAP send was handed over, and
// another expiry, and reports whether it was still as read. Of two that read the same claim, one
// goes on: a retry that takes it up keeps the sweep, which saw it expired, from deleting it. Each
// move raises the generation, so that holds when job and expiry stay the same.
func (s *Store) MoveSealedSend(ctx context.Context, r SealedSend, job string, expires int64) (moved bool, err error) {
	var got string
	err = s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET job = ?, expires_at = ?, generation = generation + 1 WHERE message_id = ? AND job = ? AND expires_at = ? AND generation = ? RETURNING job`,
		job, expires, r.MessageID, r.Job, r.ExpiresAt, r.Generation).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ReleaseCalendarSend undoes r's claim and its count: it was refused before anything could go out.
// A claim that another attempt took over meanwhile stays, with its count.
func (s *Store) ReleaseCalendarSend(ctx context.Context, r CalendarSend) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := settleCalendarCount(ctx, tx, r.MessageID, false, false, time.Now()); err != nil {
		return err
	}
	done, err := tx.ExecContext(ctx, `DELETE FROM calendar_sealed_sends WHERE message_id = ? AND job = ? AND claimed_at = ? AND queued = 0 AND state = ''`, r.MessageID, r.Job, r.ClaimedAt)
	if err != nil {
		return err
	}
	if n, err := done.RowsAffected(); err != nil || n == 0 {
		return err
	}
	return tx.Commit()
}

// ExpiredSealedSends lists up to limit sends whose payload expired at or before now, and the ends
// of version 2 that were kept long enough. It goes on behind after, the last one of the list before.
func (s *Store) ExpiredSealedSends(ctx context.Context, now int64, after SealedSend, limit int) ([]CalendarSend, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, user_id, mailbox, job, expires_at, generation, event, state, code, queued FROM calendar_sealed_sends
WHERE expires_at <= ? AND (expires_at > ? OR expires_at = ? AND message_id > ?) ORDER BY expires_at, message_id LIMIT ?`, now, after.ExpiresAt, after.ExpiresAt, after.MessageID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CalendarSend
	for rows.Next() {
		var r CalendarSend
		if err := rows.Scan(&r.MessageID, &r.UserID, &r.Mailbox, &r.Job, &r.ExpiresAt, &r.Generation, &r.Event, &r.State, &r.Code, &r.Queued); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ForgetSealedSend deletes the claim as it was read or made, unless it changed since: once its job
// is gone, or when this attempt was refused before anything could go out.
func (s *Store) ForgetSealedSend(ctx context.Context, r SealedSend) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `DELETE FROM calendar_sealed_sends WHERE message_id = ? AND job = ? AND expires_at = ? AND generation = ?`, r.MessageID, r.Job, r.ExpiresAt, r.Generation)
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
	// Stuck: it was being sent for longer than sealedBusy. It is waited for and replaced no more.
	Stuck bool
	// ClaimedAt is the attempt's lease alone. Arrival is the row's place among those about the same
	// event, which a takeover never changes.
	ClaimedAt, Arrival int64
}

// ClaimCalendarSend takes r's message ID for one attempt at now. A claim that was left without a
// stored message is taken over with its job ID, which it sets in r, so the outbox can't get two. Its
// place in the order and a note that a newer message replaced it (Code) come with it.
func (s *Store) ClaimCalendarSend(ctx context.Context, r *CalendarSend, now time.Time) (SealedClaim, error) {
	if r.MessageID == "" || r.UserID == "" || r.Job == "" || r.Event == "" || r.Mailbox == "" || r.ExpiresAt <= 0 {
		return SealedRuns, errInvalidKey
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SealedRuns, err
	}
	defer func() { _ = tx.Rollback() }()
	var arrival int64
	err = tx.QueryRowContext(ctx, `INSERT INTO calendar_sealed_sends (message_id, user_id, mailbox, job, expires_at, event, claimed_at, arrival) VALUES (?, ?, ?, ?, ?, ?, ?,
 (SELECT COALESCE(MAX(arrival), 0) + 1 FROM calendar_sealed_sends WHERE user_id = ? AND event = ? AND mailbox = ? AND state = ''))
ON CONFLICT (message_id) DO NOTHING RETURNING arrival`, r.MessageID, r.UserID, r.Mailbox, r.Job, r.ExpiresAt, r.Event, now.Unix(), r.UserID, r.Event, r.Mailbox).Scan(&arrival)
	if err == nil {
		r.ClaimedAt, r.Arrival = now.Unix(), arrival
		return SealedFree, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return SealedRuns, err
	}
	old := CalendarSend{}
	if err := tx.QueryRowContext(ctx, `SELECT user_id, mailbox, job, event, state, queued, claimed_at, arrival FROM calendar_sealed_sends WHERE message_id = ?`, r.MessageID).
		Scan(&old.UserID, &old.Mailbox, &old.Job, &old.Event, &old.State, &old.Queued, &old.ClaimedAt, &old.Arrival); err != nil {
		return SealedRuns, err
	}
	switch {
	case old.State != "" || old.Queued || old.UserID != r.UserID || old.Event != r.Event || old.Mailbox != r.Mailbox:
		return SealedStored, nil
	case now.Unix()-old.ClaimedAt < int64(sealedTakeover/time.Second):
		return SealedRuns, nil
	}
	err = tx.QueryRowContext(ctx, `UPDATE calendar_sealed_sends SET claimed_at = ? WHERE message_id = ? AND claimed_at = ? AND queued = 0 AND state = '' RETURNING code`, now.Unix(), r.MessageID, old.ClaimedAt).Scan(&old.Code)
	if errors.Is(err, sql.ErrNoRows) {
		return SealedRuns, nil
	}
	if err != nil {
		return SealedRuns, err
	}
	r.Job, r.Code, r.ClaimedAt, r.Arrival = old.Job, old.Code, now.Unix(), old.Arrival
	return SealedFree, tx.Commit()
}

// MarkCalendarQueued notes that the outbox has r's job.
func (s *Store) MarkCalendarQueued(ctx context.Context, messageID, job string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET queued = 1 WHERE message_id = ? AND job = ?`, messageID, job)
	return err
}

// LeaveCalendarSend ends the lease of an attempt that took r over and stored nothing. The row and
// its job ID stay: the earlier attempt may still store that job.
func (s *Store) LeaveCalendarSend(ctx context.Context, r CalendarSend) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET claimed_at = 0 WHERE message_id = ? AND job = ? AND claimed_at = ? AND queued = 0 AND state = ''`, r.MessageID, r.Job, r.ClaimedAt)
	return err
}

// NewerCalendarSendOpen reports whether a message that arrived after r about the same event isn't
// known to be stored yet.
func (s *Store) NewerCalendarSendOpen(ctx context.Context, r CalendarSend) (open bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM calendar_sealed_sends
WHERE user_id = ? AND event = ? AND mailbox = ? AND state = '' AND queued = 0 AND (arrival > ? OR arrival = ? AND message_id > ?))`,
		r.UserID, r.Event, r.Mailbox, r.Arrival, r.Arrival, r.MessageID).Scan(&open)
	return open, err
}

// OlderCalendarSends lists the sends about r's event to the same guest that arrived before r
// and haven't ended. wait: one of them may be stored any moment, so r has to come again.
func (s *Store) OlderCalendarSends(ctx context.Context, r CalendarSend, now time.Time) (older []CalendarSend, wait bool, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, job, queued, claimed_at, busy_since, code FROM calendar_sealed_sends
WHERE user_id = ? AND event = ? AND mailbox = ? AND state = '' AND message_id <> ? AND (arrival < ? OR arrival = ? AND message_id < ?)`,
		r.UserID, r.Event, r.Mailbox, r.MessageID, r.Arrival, r.Arrival, r.MessageID)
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
		o.Stuck = busy != 0 && now.Unix()-busy >= int64(sealedBusy/time.Second)
		older = append(older, o)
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

// NoteSuperseded notes that a newer message is about to replace o, as OlderCalendarSends read it,
// unless a reason is there. still is false when o ended or was taken over since.
func (s *Store) NoteSuperseded(ctx context.Context, o CalendarSend) (still bool, err error) {
	var job string
	err = s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET code = CASE WHEN code = '' THEN 'superseded' ELSE code END
WHERE message_id = ? AND job = ? AND state = '' AND (queued = 1 OR claimed_at = ?) RETURNING job`, o.MessageID, o.Job, o.ClaimedAt).Scan(&job)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// NoteExpiring notes, before the outbox ends job for good, that nobody will be able to tell later
// whether it went out. It counts only if what the outbox found can't be written down.
func (s *Store) NoteExpiring(ctx context.Context, job string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET code = 'uncertain' WHERE job = ? AND state = '' AND code = ''`, job)
	return err
}

// ClearSuperseded takes that note back: the newer message wasn't stored.
func (s *Store) ClearSuperseded(ctx context.Context, job string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET code = '' WHERE job = ? AND state = '' AND code = 'superseded'`, job)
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
