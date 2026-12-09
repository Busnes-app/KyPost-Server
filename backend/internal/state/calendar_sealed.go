package state

import (
	"context"
	"database/sql"
	"errors"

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
