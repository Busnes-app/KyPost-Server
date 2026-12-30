package mailbox

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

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
	set := ""
	if freeSent {
		set = ", sent_bytes = 0, sent_reserved = 0"
	}
	return r.s.resealShared(r.ctx, r.tx, id, sealed, set)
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
   OR (d.state IN ('submitting', 'uncertain') AND d.next_attempt <= $3) OR (d.state = 'failed' AND d.claim NOT LIKE `+endedMarks+` AND (o.sent_reserved = 1 OR d.next_attempt = $4))))
 ORDER BY o.created_at, o.id`, s.org(), s.mbx(), claimed, owedFailed)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}

func (r returnShared) abandon(id, tail, claim string, claimed int64) (unsent, unfiled, mine bool, err error) {
	if err := r.tx.QueryRow(r.ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS d JOIN kypost_mail.outbox AS o ON o.org_id = d.org_id AND o.mailbox_id = d.mailbox_id AND o.id = d.job
  WHERE d.org_id = $1 AND d.mailbox_id = $2 AND d.job = $3 AND substr(d.claim, 9) = $4 AND (`+strings.Replace(owedWhere, "?", "$5", 1)+` OR d.claim LIKE `+startMarks+` AND EXISTS (
   SELECT 1 FROM kypost_mail.outbox_feedback AS f WHERE f.org_id = $1 AND f.mailbox_id = $2 AND f.job = $3 AND f.sequence = d.sequence))),
 EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND state <> 'accepted'),
 EXISTS (SELECT 1 FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND sent_reserved = 1)`, r.s.org(), r.s.mbx(), id, tail, claimed).Scan(&mine, &unsent, &unfiled); err != nil || !mine {
		return false, false, false, err
	}
	_, err = r.tx.Exec(r.ctx, `UPDATE kypost_mail.outbox_deliveries SET claim = $4, next_attempt = CASE WHEN state = 'accepted' THEN 0 ELSE $5 END, `+abandonSet+`
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND `+abandonStates+`$6)`, r.s.org(), r.s.mbx(), id, claim, toldFailed, claimed)
	return unsent, unfiled, mine, err
}

func (r returnShared) finishRow(id string, claimed int64) (*finishRow, int64, error) {
	var row finishRow
	var size int64
	err := r.tx.QueryRow(r.ctx, `SELECT d.sequence, d.claim, `+sharedNow+`, octet_length(o.ciphertext)
 FROM kypost_mail.outbox AS o JOIN kypost_mail.outbox_deliveries AS d ON d.org_id = o.org_id AND d.mailbox_id = o.mailbox_id AND d.job = o.id
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3 AND (`+strings.Replace(unfinishedWhere, "?", "$4", 1)+`)
 ORDER BY d.sequence LIMIT 1`, r.s.org(), r.s.mbx(), id, claimed).Scan(&row.sequence, &row.claim, &row.now, &size)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	return &row, size, err
}

func (r returnShared) reclaim(id, from, to string) error {
	_, err := r.tx.Exec(r.ctx, `UPDATE kypost_mail.outbox_deliveries SET claim = $5 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND claim = $4`, r.s.org(), r.s.mbx(), id, from, to)
	return err
}
