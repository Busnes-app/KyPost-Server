package state

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Scheduled send states. scheduled, sending and returning are pending; the rest
// are final and hold no sealed job.
//
//	scheduled --claim--> sending --> sent | queued | uncertain | scheduled (retry) | returning
//	scheduled --cancel--> returning --claim--> drafting --draft saved--> returned
//
// The two claims record the claimant, the process's replica instance ID on PostgreSQL ("" on
// SQLite), so interruption touches only rows a process that is no longer live left behind.
const (
	ScheduledWaiting   = "scheduled"
	ScheduledSending   = "sending"
	ScheduledReturning = "returning"
	ScheduledDrafting  = "drafting"
)

var ErrScheduledFull = errors.New("too many scheduled messages, or too much scheduled data; send or cancel one first")

// ScheduledSend is one row. Sealed is the job to add; a row that is read says only how long it is,
// 0 once it is final, and GetScheduledSend reads it.
type ScheduledSend struct {
	ID, UserID, Mailbox, Status, Reason string
	SendAt, CreatedAt, ReturningSince   int64
	NextAttempt                         int64 // set by ClaimScheduledSend only; 0 before the first retry
	Size                                int64
	Sealed, Summary                     []byte
}

func scheduledFinal(status string) bool {
	return status != ScheduledWaiting && status != ScheduledSending && status != ScheduledReturning && status != ScheduledDrafting
}

// AddScheduledSend inserts a waiting row unless the user already has limit
// pending rows or maxBytes of pending sealed data; the checks and the insert
// are one statement.
func (s *Store) AddScheduledSend(ctx context.Context, r ScheduledSend, limit int, maxBytes int64) error {
	created, err := s.ScheduledNow(ctx, time.Unix(r.CreatedAt, 0))
	if err != nil {
		return err
	}
	r.CreatedAt = created.Unix()
	ctx = pgdialect.Settled(pgdialect.ScopedWrite(ctx, pgdialect.ScheduledUser.Key(r.UserID)))
	if len(r.Sealed) > 1<<20 {
		ctx = pgdialect.LargeArgs(ctx)
	}
	res, err := s.db.ExecContext(ctx, dbbackend.SQL(`INSERT INTO scheduled_sends(id,user_id,mailbox,send_at,status,sealed,summary,created_at)
		SELECT ?1,?2,?3,?4,'scheduled',?5,?6,?7 FROM (SELECT count(*) AS n, coalesce(sum(length(sealed)),0) AS bytes
			FROM scheduled_sends WHERE user_id=?2 AND status IN ('scheduled','sending','returning'))
		WHERE n < ?8 AND bytes + coalesce(length(?5),0) <= ?9`,
		`INSERT INTO scheduled_sends(id,user_id,mailbox,send_at,status,sealed,summary,created_at)
		SELECT ?1::text,?2::text,?3::text,?4::bigint,'scheduled',?5::bytea,?6::bytea,?7::bigint FROM (SELECT count(*) AS n, coalesce(sum(length(sealed)),0) AS bytes
			FROM scheduled_sends WHERE user_id=?2 AND status IN ('scheduled','sending','returning')) q
		WHERE n < ?8 AND bytes + coalesce(length(?5::bytea),0) <= ?9`),
		r.ID, r.UserID, r.Mailbox, r.SendAt, r.Sealed, r.Summary, r.CreatedAt, limit, maxBytes)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrScheduledFull, err)
	}
	return nil
}

// scheduledTableMode only resolves the mount; state.db remains a SQL store.
func (s *Store) scheduledTableMode() bool {
	return vol.OpenDocument(filepath.Join(s.baseDir, "state.db")).IsTable()
}

// ScheduledNow reads the shared job clock in table mode. Ordinary installs keep
// the caller's clock, including existing deterministic scheduler checks.
func (s *Store) ScheduledNow(ctx context.Context, ordinary time.Time) (time.Time, error) {
	if !s.scheduledTableMode() {
		return ordinary, nil
	}
	var now int64
	if err := s.db.QueryRowContext(ctx, `SELECT unixepoch()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return time.Unix(now, 0), nil
}

// ClaimScheduledSend moves one due waiting row, whose sealed job is from..to bytes long, to
// sending. The single UPDATE is the exclusivity: across goroutines and processes only one caller
// gets a row. A user with such a row already sending is skipped, so one account's slow relay
// holds at most one worker; fresh rows go before retries.
func (s *Store) ClaimScheduledSend(ctx context.Context, now int64, claimant string, from, to int64) (ScheduledSend, bool, error) {
	r := ScheduledSend{Status: ScheduledSending}
	query := `UPDATE scheduled_sends SET status='sending', claimant=?2
		WHERE id=(SELECT id FROM scheduled_sends WHERE status='scheduled' AND send_at<=?1 AND next_attempt<=?1
			AND CAST(coalesce(length(sealed),0) AS bigint) BETWEEN ?3 AND ?4
			AND user_id NOT IN (SELECT user_id FROM scheduled_sends WHERE status='sending' AND CAST(coalesce(length(sealed),0) AS bigint) BETWEEN ?3 AND ?4) ORDER BY next_attempt, send_at LIMIT 1) AND status='scheduled'
		RETURNING id,user_id,mailbox,send_at,reason,coalesce(length(sealed),0),summary,created_at,next_attempt`
	args := []any{now, claimant, from, to}
	if s.scheduledTableMode() {
		query = strings.NewReplacer("<=?1", "<=unixepoch()", "?2", "?1", "?3", "?2", "?4", "?3").Replace(query)
		args = args[1:]
	}
	// Nothing is sent yet: a claim that is stored and looks failed would stay "sending", and hold
	// up the user's other rows, until this process ends.
	err := s.db.QueryRowContext(pgdialect.Settled(ctx), query, args...).
		Scan(&r.ID, &r.UserID, &r.Mailbox, &r.SendAt, &r.Reason, &r.Size, &r.Summary, &r.CreatedAt, &r.NextAttempt)
	if errors.Is(err, sql.ErrNoRows) {
		return ScheduledSend{}, false, nil
	}
	s.releaseScheduled(err, r.ID, claimant, ScheduledSending, ScheduledWaiting)
	return r, err == nil, err
}

// releaseScheduled moves row id from "from" back to "to" when the commit of claimant's claim failed
// with err and may be stored: nothing was done under it. id is "" if the claim took no row. The
// claimant names the process, not the claim, so the claim's mark makes sure that a later one is
// never touched.
func (s *Store) releaseScheduled(err error, id, claimant, from, to string) {
	var unsettled *pgdialect.Unsettled
	if id == "" || !errors.As(err, &unsettled) {
		return
	}
	dbbackend.Owe(func(ctx context.Context) error {
		if stored, err := unsettled.Stored(ctx); err != nil || !stored {
			return err
		}
		return s.txContext(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, pgdialect.ConsumeMark, unsettled.Mark)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n == 0 {
				return err // given back before, and that answer was lost
			}
			_, err = tx.ExecContext(ctx, `UPDATE scheduled_sends SET status=? WHERE id=? AND status=? AND claimant=?`, to, id, from, claimant)
			return err
		})
	})
}

// DelayScheduledSend anchors relative retry/draft delays to the committing
// database statement in table mode; ordinary timestamps retain their old clock.
func (s *Store) DelayScheduledSend(ctx context.Context, id, from, to, reason string, delay time.Duration, ordinary time.Time) (bool, error) {
	expression, next := "?", int64(0)
	if delay > 0 {
		if s.scheduledTableMode() {
			expression, next = "unixepoch()+?", int64(delay/time.Second)
		} else {
			next = ordinary.Add(delay).Unix()
		}
	}
	return s.moveScheduledSend(ctx, id, from, to, reason, expression, next)
}

func (s *Store) moveScheduledSend(ctx context.Context, id, from, to, reason, nextExpression string, nextAttempt int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scheduled_sends SET status=?, reason=?, next_attempt=`+nextExpression+`, sealed=CASE WHEN ? THEN NULL ELSE sealed END,
		returning_since=CASE WHEN ? THEN unixepoch() ELSE returning_since END WHERE id=? AND status=?`,
		to, reason, nextAttempt, scheduledFinal(to), to == ScheduledReturning && from != ScheduledReturning && from != ScheduledDrafting, id, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ClaimScheduledReturn takes a returning row for claimant before its draft is saved: of two
// sweepers racing one row, one saves the draft. A large one is also put off, for 15 minutes and
// then for as long as it has been returning: a server that dies while it saves the draft doesn't
// begin with the same one at once, and does so ever more rarely.
func (s *Store) ClaimScheduledReturn(ctx context.Context, id, claimant string) (bool, error) {
	var claimed string
	err := s.db.QueryRowContext(pgdialect.Settled(ctx), `UPDATE scheduled_sends SET status='drafting', claimant=?, next_attempt=CASE WHEN length(sealed)>1048576 THEN unixepoch()+
			CASE WHEN returning_since>0 AND unixepoch()-returning_since>900 THEN unixepoch()-returning_since ELSE 900 END ELSE next_attempt END
		WHERE id=? AND status='returning' RETURNING id`, claimant, id).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	s.releaseScheduled(err, claimed, claimant, ScheduledDrafting, ScheduledReturning)
	return err == nil, err
}

// InterruptScheduledSends handles rows a stopped process left mid-work: a send may have
// reached the relay, so it is marked uncertain and never retried; a draft save goes back to
// returning. live reports whether a claimant still runs; nil (SQLite, one process) treats
// every claimant as stopped, so run it only before this process claims anything.
func (s *Store) InterruptScheduledSends(ctx context.Context, live func(ctx context.Context, claimant string) (bool, error)) error {
	if live == nil {
		_, err := s.db.ExecContext(ctx, `UPDATE scheduled_sends SET status='uncertain', reason=?, sealed=NULL WHERE status='sending'`, ScheduledInterrupted)
		if err == nil {
			_, err = s.db.ExecContext(ctx, `UPDATE scheduled_sends SET status='returning' WHERE status='drafting'`)
		}
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT claimant FROM scheduled_sends WHERE status IN ('sending','drafting')`)
	if err != nil {
		return err
	}
	var claimants []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return err
		}
		claimants = append(claimants, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range claimants {
		if c != "" {
			alive, err := live(ctx, c)
			if err != nil {
				return err
			}
			if alive {
				continue
			}
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE scheduled_sends SET status='uncertain', reason=?, sealed=NULL WHERE status='sending' AND claimant=?`, ScheduledInterrupted, c); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE scheduled_sends SET status='returning' WHERE status='drafting' AND claimant=?`, c); err != nil {
			return err
		}
	}
	return nil
}

const ScheduledInterrupted = "the server stopped while sending; check with your recipients before sending again"

// ScheduledWake reads the next eligible time and whether recovery may be needed
// in one read. Claims still check the clock and status atomically when due.
func (s *Store) ScheduledWake(ctx context.Context, ordinary time.Time) (now int64, due sql.NullInt64, inFlight bool, err error) {
	clock := "?"
	args := []any{ordinary.Unix()}
	if s.scheduledTableMode() {
		clock, args = "unixepoch()", nil
	}
	err = s.db.QueryRowContext(ctx, `SELECT `+clock+`,
		(SELECT min(CASE WHEN status='returning' OR next_attempt > send_at THEN next_attempt ELSE send_at END)
		 FROM scheduled_sends WHERE status IN ('scheduled','returning')),
		EXISTS(SELECT 1 FROM scheduled_sends WHERE status IN ('sending','drafting'))`, args...).Scan(&now, &due, &inFlight)
	return
}

// HasScheduledWork reports whether any row is waiting to send or to return.
func (s *Store) HasScheduledWork(ctx context.Context) (bool, error) {
	var pending bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scheduled_sends WHERE status IN ('scheduled','returning'))`).Scan(&pending)
	return pending, err
}

// ScheduledReturns lists returning rows of from..to stored bytes whose draft is due to be saved,
// the earliest per user, so one account's unreachable mailbox cannot fill a sweep.
func (s *Store) ScheduledReturns(ctx context.Context, now, from, to int64) ([]ScheduledSend, error) {
	query := dbbackend.SQL(`SELECT id,user_id,mailbox,min(send_at),status,reason,coalesce(length(sealed),0),summary,created_at,returning_since
		FROM scheduled_sends WHERE status='returning' AND next_attempt<=? AND coalesce(length(sealed),0) BETWEEN ? AND ? GROUP BY user_id LIMIT 100`,
		// SQLite's min() with bare columns reads the earliest row of each group; DISTINCT ON is that.
		`SELECT DISTINCT ON (user_id) id,user_id,mailbox,send_at,status,reason,coalesce(length(sealed),0),summary,created_at,returning_since
		FROM scheduled_sends WHERE status='returning' AND next_attempt<=? AND CAST(coalesce(length(sealed),0) AS bigint) BETWEEN ? AND ? ORDER BY user_id, send_at, id LIMIT 100`)
	if s.scheduledTableMode() {
		return s.scheduledRows(ctx, strings.ReplaceAll(query, "next_attempt<=?", "next_attempt<=unixepoch()"), from, to)
	}
	return s.scheduledRows(ctx, query, now, from, to)
}

// ListScheduledSends returns one mailbox's rows, newest send time first.
func (s *Store) ListScheduledSends(ctx context.Context, userID, mailbox string) ([]ScheduledSend, error) {
	return s.scheduledRows(ctx, `SELECT id,user_id,mailbox,send_at,status,reason,coalesce(length(sealed),0),summary,created_at,returning_since FROM scheduled_sends WHERE user_id=? AND mailbox=? ORDER BY send_at DESC LIMIT 200`, userID, mailbox)
}

// GetScheduledSend reads one row, and then its sealed job in pieces, in order, for each of sealed.
func (s *Store) GetScheduledSend(ctx context.Context, id string, sealed ...func([]byte) error) (ScheduledSend, bool, error) {
	rows, err := s.scheduledRows(ctx, `SELECT id,user_id,mailbox,send_at,status,reason,coalesce(length(sealed),0),summary,created_at,returning_since FROM scheduled_sends WHERE id=?`, id)
	if err != nil || len(rows) == 0 {
		return ScheduledSend{}, false, err
	}
	const piece = 1 << 20
	for _, yield := range sealed {
		for at := int64(1); at <= rows[0].Size; at += piece {
			var p []byte
			if err := s.db.QueryRowContext(ctx, `SELECT substr(sealed,CAST(? AS integer),CAST(? AS integer)) FROM scheduled_sends WHERE id=?`, at, piece, id).Scan(&p); err != nil {
				return ScheduledSend{}, false, err
			}
			if err := yield(p); err != nil {
				return ScheduledSend{}, false, err
			}
		}
	}
	return rows[0], true, nil
}

// PruneScheduledSends drops final rows created before the cutoff.
func (s *Store) PruneScheduledSends(ctx context.Context, before int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scheduled_sends WHERE created_at<? AND status NOT IN ('scheduled','sending','returning','drafting')`, before)
	return err
}

func (s *Store) scheduledRows(ctx context.Context, query string, args ...any) ([]ScheduledSend, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScheduledSend
	for rows.Next() {
		var r ScheduledSend
		if err := rows.Scan(&r.ID, &r.UserID, &r.Mailbox, &r.SendAt, &r.Status, &r.Reason, &r.Size, &r.Summary, &r.CreatedAt, &r.ReturningSince); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ScheduledRestored is the reason restored waiting mail goes back to Drafts.
const ScheduledRestored = "restored from a backup; review it and send again"
