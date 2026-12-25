package mailbox

import (
	"context"
	"database/sql"
	"time"

	"github.com/jackc/pgx/v5"
)

// returnFile is returnTx on a mailbox of its own: SQLite, or a PostgreSQL schema.
type returnFile struct {
	s      *Store
	ctx    context.Context
	tx     *sql.Tx
	master []byte
}

func (r returnFile) read(id string) (OutboundJob, []OutboundStatus, int64, error) {
	return r.s.readOutbound(r.ctx, r.tx, r.master, id)
}

func (r returnFile) fail(id string, sequences []int, claim string) error {
	for _, sequence := range sequences {
		if _, err := r.tx.ExecContext(r.ctx, "UPDATE outbox_deliveries SET state='failed',next_attempt=?,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END,claim=CASE WHEN claim='' THEN ? ELSE claim END WHERE job=? AND sequence=?", toldFailed, claim, id, sequence); err != nil {
			return err
		}
	}
	return nil
}

func (r returnFile) reseal(id string, sealed []byte, freeSent bool) error {
	query := "UPDATE outbox SET ciphertext=? WHERE id=?"
	if freeSent {
		query = "UPDATE outbox SET ciphertext=?,sent_bytes=0,sent_reserved=0 WHERE id=?"
	}
	_, err := r.tx.ExecContext(r.ctx, query, sealed, id)
	return err
}

func (r returnFile) insert(folder string, raw, stored []byte, pending *pendingBody, digest string, _, draft bool, labels string) (message int64, err error) {
	headers, at, err := rawMetadata(raw)
	if err != nil {
		return 0, ErrOutbound
	}
	if err := r.tx.QueryRowContext(r.ctx, `INSERT INTO messages(folder,raw,digest,sender,subject,sent_to,cc,bcc,at_utc,seen,draft,labels) VALUES(?,?,?,?,?,?,?,?,?,0,?,?) RETURNING id`,
		folder, stored, digest, headers.Get("From"), headers.Get("Subject"), headers.Get("To"), headers.Get("Cc"), headers.Get("Bcc"), at.Format(time.RFC3339), draft, labels).Scan(&message); err != nil {
		return 0, err
	}
	if err := pending.name(r.ctx, r.tx, message); err != nil {
		return 0, err
	}
	return message, change(r.ctx, r.tx, message, folder, false)
}

func (r returnFile) compact(id string) error {
	r.s.compactOutbound(r.ctx, r.tx, r.master, id)
	return nil
}

func (r returnFile) used() (used int64, err error) {
	err = r.tx.QueryRowContext(r.ctx, "SELECT payload_bytes FROM usage WHERE id=1").Scan(&used)
	return used, err
}

// returnShared is returnTx on the shared layout.
type returnShared struct {
	s      *Store
	ctx    context.Context
	tx     pgx.Tx
	master []byte
}

func (r returnShared) read(id string) (OutboundJob, []OutboundStatus, int64, error) {
	return r.s.loadOutboundShared(r.ctx, r.tx, r.master, id)
}

func (r returnShared) fail(id string, sequences []int, claim string) error {
	_, err := r.tx.Exec(r.ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'failed', next_attempt = $6,
 attempts = CASE WHEN attempts = 0 THEN 1 ELSE attempts END, claim = CASE WHEN claim = '' THEN $4 ELSE claim END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = ANY($5)`, r.s.org(), r.s.mbx(), id, claim, sequences, toldFailed)
	return err
}

func (r returnShared) reseal(id string, sealed []byte, freeSent bool) error {
	_, err := r.tx.Exec(r.ctx, `UPDATE kypost_mail.outbox SET ciphertext = $4,
 sent_bytes = CASE WHEN $5 THEN 0 ELSE sent_bytes END, sent_reserved = CASE WHEN $5 THEN 0 ELSE sent_reserved END
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, r.s.org(), r.s.mbx(), id, sealed, freeSent)
	return err
}

func (r returnShared) insert(folder string, raw, stored []byte, pending *pendingBody, digest string, sealed, draft bool, labels string) (message int64, err error) {
	headers, at, err := rawMetadata(raw)
	if err != nil {
		return 0, ErrOutbound
	}
	message, err = r.s.insertMessageShared(r.ctx, r.tx, newMessage{folder: folder, raw: raw, stored: stored, pending: pending, isPGP: sealed || pgpBody(raw),
		digest: digest, draft: draft, headers: headers, subject: headers.Get("Subject"), at: at.Format(time.RFC3339), labels: labels})
	if err != nil {
		return 0, err
	}
	return message, r.s.changeShared(r.ctx, r.tx, message, folder, false)
}

func (r returnShared) compact(id string) error {
	return r.s.compactOutboundShared(r.ctx, r.tx, r.master, id)
}

func (r returnShared) used() (int64, error) {
	used, err := r.s.usageShared(r.ctx, r.tx)
	return used.Bytes, err
}

// unfinishedShared is unfinishedFile on the shared layout.
func (s *Store) unfinishedShared(ctx context.Context, now, claimed int64) (ids []string, err error) {
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET next_attempt = $3
 WHERE org_id = $1 AND mailbox_id = $2 AND state IN ('submitting', 'uncertain') AND next_attempt = 0`, s.org(), s.mbx(), now); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT o.id FROM kypost_mail.outbox AS o
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS d
  WHERE d.org_id = $1 AND d.mailbox_id = $2 AND d.job = o.id AND (d.state = 'quarantined'
   OR (d.state IN ('submitting', 'uncertain') AND d.next_attempt <= $3) OR (d.state = 'failed' AND o.sent_reserved = 1)))
 ORDER BY o.created_at, o.id`, s.org(), s.mbx(), claimed)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}
