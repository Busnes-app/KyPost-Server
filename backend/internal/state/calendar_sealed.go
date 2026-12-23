package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// SealedSend is the claim of one suite send: a KyCalendar sealed send (docs/calendar-sealed-send.md)
// under the client's message ID, or a KyPulse alert under KyPulseClaim. It names the user, the
// native outbox job carrying it (Mailbox "" for an IMAP send) and the expiry, Unix seconds. Job
// is also the claim's token; "" says that an IMAP send was handed over. It holds no content.
type SealedSend struct {
	MessageID, UserID, Mailbox, Job string
	ExpiresAt                       int64
}

const kypulseClaim = "kypulse:"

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
			err = s.db.QueryRowContext(ctx, `SELECT user_id, mailbox, job, expires_at FROM calendar_sealed_sends WHERE message_id = ?`, r.MessageID).
				Scan(&claim.UserID, &claim.Mailbox, &claim.Job, &claim.ExpiresAt)
		}
		return err
	})
	return claim, err == nil && claim.Job == r.Job, err // the job is this attempt's own: its claim, also when the answer was lost
}

// MoveSealedSend gives a claim another job, "" once an IMAP send was handed over, and reports
// whether the claim was still job's. It is safe to repeat.
func (s *Store) MoveSealedSend(ctx context.Context, messageID, job, next string) (moved bool, err error) {
	var got string
	err = s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET job = ? WHERE message_id = ? AND job IN (?, ?) RETURNING job`, next, messageID, job, next).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// PostponeSealedSend keeps a claim until expires.
func (s *Store) PostponeSealedSend(ctx context.Context, messageID string, expires int64) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_sealed_sends SET expires_at = ? WHERE message_id = ?`, expires, messageID)
	return err
}

// ReleaseSealedSend undoes this attempt's claim: it was refused before anything could go out.
func (s *Store) ReleaseSealedSend(ctx context.Context, messageID, job string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `DELETE FROM calendar_sealed_sends WHERE message_id = ? AND job = ?`, messageID, job)
	return err
}

// ExpiredSealedSends lists up to limit sends whose payload expired at or before now.
func (s *Store) ExpiredSealedSends(ctx context.Context, now int64, limit int) ([]SealedSend, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, user_id, mailbox, job, expires_at FROM calendar_sealed_sends WHERE expires_at <= ? ORDER BY expires_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedSend
	for rows.Next() {
		var r SealedSend
		if err := rows.Scan(&r.MessageID, &r.UserID, &r.Mailbox, &r.Job, &r.ExpiresAt); err != nil {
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
