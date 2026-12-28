package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
)

// A new table, not a rewrite of historical SES records. The foreign key makes
// retention and account erasure remove the recipient attribution atomically.
const directFeedbackSchema = `
CREATE TABLE IF NOT EXISTS direct_deliveries (
 message_id TEXT PRIMARY KEY REFERENCES ses_messages(message_id) ON DELETE CASCADE,
 mailbox_id TEXT NOT NULL, job_id TEXT NOT NULL, sequence INTEGER NOT NULL,
 recipient TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ses_message_aliases (
 message_id TEXT PRIMARY KEY,
 canonical_id TEXT NOT NULL REFERENCES ses_messages(message_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ses_message_aliases_canonical ON ses_message_aliases(canonical_id);
`

var ErrDirectFeedback = errors.New("direct feedback attribution unavailable or changed")

// DirectDelivery binds a server-generated token to immutable outbox authority.
// At is read from the ledger; callers cannot renew a token's retention on retry.
type DirectDelivery struct {
	ID, UserID, OrgID, Mailbox, Job, Recipient string
	Sequence                                   int
	At                                         int64
}

func (s *Store) RecordDirectAttempt(ctx context.Context, d DirectDelivery, now int64) error {
	if !directfeedback.ValidID(d.ID) || d.UserID == "" || d.Mailbox == "" || d.Job == "" || d.Recipient == "" || d.Sequence < 0 {
		return ErrDirectFeedback
	}
	clock, err := s.SendNow(ctx, time.Unix(now, 0))
	if err != nil {
		return err
	}
	now = clock.Unix()
	if err := s.SweepSES(ctx, now); err != nil {
		return err
	}
	id := DirectMessageID(d.ID)
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key(id)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO ses_messages(message_id,user_id,org_id,at,recipients) VALUES(?,?,?,?,0) ON CONFLICT(message_id) DO NOTHING`, id, d.UserID, d.OrgID, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO direct_deliveries(message_id,mailbox_id,job_id,sequence,recipient) VALUES(?,?,?,?,?) ON CONFLICT(message_id) DO NOTHING`, id, d.Mailbox, d.Job, d.Sequence, strings.ToLower(d.Recipient)); err != nil {
		return err
	}
	stored, err := directDelivery(ctx, tx, d.ID)
	if err != nil {
		return err
	}
	d.Recipient, d.At = strings.ToLower(d.Recipient), stored.At
	if stored != d {
		return ErrDirectFeedback
	}
	return tx.Commit()
}

// DirectMessageID is the message ID that a direct delivery's feedback is recorded under.
func DirectMessageID(id string) string { return "direct:" + id }

type directReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func directDelivery(ctx context.Context, db directReader, id string) (DirectDelivery, error) {
	d := DirectDelivery{ID: id}
	err := db.QueryRowContext(ctx, `SELECT m.user_id,m.org_id,m.at,d.mailbox_id,d.job_id,d.sequence,d.recipient
 FROM direct_deliveries d JOIN ses_messages m ON m.message_id=d.message_id WHERE d.message_id=?`, "direct:"+id).
		Scan(&d.UserID, &d.OrgID, &d.At, &d.Mailbox, &d.Job, &d.Sequence, &d.Recipient)
	return d, err
}

func (s *Store) DirectDelivery(ctx context.Context, id string) (DirectDelivery, error) {
	return directDelivery(ctx, s.db, id)
}

// AcceptDirectDelivery counts a recipient once, even across retries. A claim
// registered before DNS/TLS does not inflate the accepted-mail denominator.
func (s *Store) AcceptDirectDelivery(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE ses_messages SET recipients=1 WHERE message_id=? AND EXISTS(SELECT 1 FROM direct_deliveries WHERE message_id=?)`, "direct:"+id, "direct:"+id)
	return err
}

// RecordRelayDirectMessage maps an accepted relay message ID onto its already
// registered direct-delivery row so both relay and direct feedback share one
// canonical recipient-count row (recipients=1) without double counting.
func (s *Store) RecordRelayDirectMessage(ctx context.Context, messageID, directID string, now int64) error {
	if messageID == "" || strings.HasPrefix(messageID, "direct:") || !directfeedback.ValidID(directID) {
		return ErrDirectFeedback
	}
	clock, err := s.SendNow(ctx, time.Unix(now, 0))
	if err != nil {
		return err
	}
	now = clock.Unix()
	if err := s.SweepSES(ctx, now); err != nil {
		return err
	}
	canonicalID := "direct:" + directID
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key(messageID), pgdialect.SESMessage.Key(canonicalID)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	d, err := directDelivery(ctx, tx, directID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDirectFeedback
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_messages WHERE message_id=?)`, messageID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrDirectFeedback
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ses_messages SET recipients=1 WHERE message_id=?`, canonicalID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ses_message_aliases(message_id,canonical_id) VALUES(?,?) ON CONFLICT(message_id) DO NOTHING`, messageID, canonicalID); err != nil {
		return err
	}
	var stored string
	if err := tx.QueryRowContext(ctx, `SELECT canonical_id FROM ses_message_aliases WHERE message_id=?`, messageID).Scan(&stored); err != nil {
		return err
	}
	if stored != canonicalID {
		return ErrDirectFeedback
	}
	if err := drainSESPending(ctx, tx, messageID, canonicalID, d.UserID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ApplyDirectFeedback requires an authenticated report, not merely a valid ID.
// The report cannot supply an account/org or redirect the frozen recipient. A
// redacted ARF is attributable because every token names exactly one recipient.
func (s *Store) ApplyDirectFeedback(ctx context.Context, id, recipient, kind string, now int64) (DirectDelivery, error) {
	if !directfeedback.ValidID(id) || kind != SESHard && kind != SESComplaint {
		return DirectDelivery{}, ErrDirectFeedback
	}
	clock, err := s.SendNow(ctx, time.Unix(now, 0))
	if err != nil {
		return DirectDelivery{}, err
	}
	now = clock.Unix()
	messageID := "direct:" + id
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key(messageID)), nil)
	if err != nil {
		return DirectDelivery{}, err
	}
	defer func() { _ = tx.Rollback() }()
	d, err := directDelivery(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return DirectDelivery{}, nil
	}
	if err != nil {
		return DirectDelivery{}, err
	}
	if d.At <= now-sesWindow || recipient != "" && !strings.EqualFold(recipient, d.Recipient) || recipient == "" && kind != SESComplaint {
		return DirectDelivery{}, nil
	}
	if err := lockSESAccount(ctx, tx, d.UserID); err != nil {
		return DirectDelivery{}, err
	}
	// A verified downstream report is evidence of delivery even when the local
	// final DATA reply was lost. This never changes or retries the outbox claim.
	if _, err := tx.ExecContext(ctx, `UPDATE ses_messages SET recipients=1 WHERE message_id=?`, messageID); err != nil {
		return DirectDelivery{}, err
	}
	if _, err := recordSESEvent(ctx, tx, messageID+":"+kind, d.UserID, messageID, kind, d.Recipient, now); err != nil {
		return DirectDelivery{}, err
	}
	return d, tx.Commit()
}
