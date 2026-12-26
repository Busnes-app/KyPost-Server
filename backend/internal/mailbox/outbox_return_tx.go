package mailbox

import (
	"context"
	"database/sql"
	"time"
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
