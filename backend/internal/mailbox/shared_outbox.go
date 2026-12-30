package mailbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// The native outbox on the shared layout. The checks are outbox.go's
// (sealOutbound, checkOutbound, outboundOutcome, outboundReceipt, sentCopy,
// expiryEnding); only the rows are read and written here, under the
// mailbox's capability and, for every write, its advisory lock. Times are
// the database's clock, as in table mode.

const sharedNow = `pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::bigint`

// loadOutboundShared is readOutbound on the shared layout.
func (s *Store) loadOutboundShared(ctx context.Context, tx pgx.Tx, master []byte, id string) (OutboundJob, []OutboundStatus, int64, error) {
	return s.loadOutbound(ctx, master, id, func() (outboxRow, error) { return s.outboxRowShared(ctx, tx, id) }, func(size int64, yield func([]byte) error) error {
		rows, err := tx.Query(ctx, `SELECT pg_catalog.substr(o.ciphertext, g.at, $5) FROM kypost_mail.outbox AS o, pg_catalog.generate_series(1, $4::integer, $5) AS g(at)
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3 ORDER BY g.at`, s.org(), s.mbx(), id, size, outboxPiece)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p pgtype.DriverBytes // the connection's own memory, until the next row
			if err := rows.Scan(&p); err != nil {
				return err
			}
			if err := yield(p); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}

func (s *Store) outboxRowShared(ctx context.Context, tx pgx.Tx, id string) (r outboxRow, err error) {
	var sentID *int64
	if tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(o.ciphertext) <= $4 THEN o.ciphertext ELSE pg_catalog.substr(o.ciphertext, 1, $5) END, octet_length(o.ciphertext),
 o.sent_bytes, o.sent_reserved, o.sent_id, m.digest,
 (SELECT count(*) FROM kypost_mail.outbox_independent AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.job = $3)
 FROM kypost_mail.outbox AS o
 LEFT JOIN kypost_mail.messages AS m ON m.org_id = o.org_id AND m.mailbox_id = o.mailbox_id AND m.id = o.sent_id AND m.mailbox_id = $2
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3`, s.org(), s.mbx(), id, largeOpen, envelopeHead).Scan(
		&r.raw, &r.size, &r.sentBytes, &r.sentReserved, &sentID, &r.sentDigest, &r.independent) != nil {
		return r, ErrOutbound
	}
	if sentID != nil {
		r.sentID = sql.NullInt64{Int64: *sentID, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT sequence, state, attempts, next_attempt, claim FROM kypost_mail.outbox_deliveries
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 ORDER BY sequence LIMIT 101`, s.org(), s.mbx(), id)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var d outboxDelivery
		if err := rows.Scan(&d.Sequence, &d.State, &d.Attempts, &d.NextAttempt, &d.claim); err != nil {
			return r, err
		}
		r.deliveries = append(r.deliveries, d)
	}
	if rows.Err() != nil {
		return r, ErrOutbound
	}
	return r, nil
}

// resealShared stores sealed for job id; set are further columns to change.
func (s *Store) resealShared(ctx context.Context, tx pgx.Tx, id string, sealed []byte, set string) error {
	return execLarge(ctx, tx, `UPDATE kypost_mail.outbox SET ciphertext = $4`+set+` WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
		s.org(), s.mbx(), id, sealed)
}

// execLarge runs sql, whose last parameter is large, without pgx's copy of it.
func execLarge(ctx context.Context, tx pgx.Tx, sql string, args ...any) error {
	params, formats := make([][]byte, len(args)), make([]int16, len(args))
	for i, a := range args {
		switch a := a.(type) {
		case []byte:
			params[i], formats[i] = a, pgx.BinaryFormatCode
		default:
			params[i] = fmt.Append(nil, a)
		}
	}
	return tx.Conn().PgConn().ExecParams(ctx, sql, params, nil, formats, nil).Read().Err
}

func (s *Store) readOutboundShared(ctx context.Context, master []byte, id string) (job OutboundJob, statuses []OutboundStatus, sent int64, err error) {
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, sent, err = s.loadOutboundShared(ctx, tx, master, id)
		return err
	})
	return job, statuses, sent, err
}

func (s *Store) queueOutboundShared(ctx context.Context, master []byte, id string, job OutboundJob, sealed []byte) error {
	replay := false
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3)`,
			s.org(), s.mbx(), id).Scan(&exists); err != nil {
			return err
		}
		if exists {
			prior, _, _, err := s.loadOutboundShared(ctx, tx, master, id)
			if err != nil {
				return err
			}
			if !sameOutbound(prior, job) {
				return ErrConflict
			}
			replay = true
			return nil
		}
		if err := s.supersedeOutboundShared(ctx, tx, master, job.Supersedes); err != nil {
			return err
		}
		used, err := s.usageShared(ctx, tx)
		if err != nil {
			return err
		}
		reserved, sentBytes, err := s.outboundFits(ctx, used, job, sealed)
		if err != nil {
			return err
		}
		if err := execLarge(ctx, tx, `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, sent_bytes, sent_reserved, ciphertext)
 VALUES ($1, $2, $3, $4, $5, $6)`, s.org(), s.mbx(), id, sentBytes, reserved, sealed); err != nil {
			return err
		}
		if job.Independent {
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.outbox_independent (org_id, mailbox_id, job) VALUES ($1, $2, $3)`,
				s.org(), s.mbx(), id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state)
 SELECT $1, $2, $3, g, 'queued' FROM pg_catalog.generate_series(0, $4::bigint - 1) AS g`, s.org(), s.mbx(), id, len(job.Deliveries))
		return err
	})
	if err == nil && !replay {
		s.notifyPoolCommit(ctx)
	}
	return err
}

func (s *Store) outboundProgressShared(ctx context.Context, id string) (progress string, open bool, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, outboundProgress(sharedNow)+"kypost_mail.outbox_deliveries WHERE org_id = $1 AND mailbox_id = $2 AND job = $3", s.org(), s.mbx(), id).Scan(&progress, &open)
	})
	return progress, open, err
}

func (s *Store) claimOutboundShared(ctx context.Context, master []byte, id string, sequence int, generation string) (OutboundDelivery, string, error) {
	var delivery OutboundDelivery
	var claim string
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, _, err := s.loadOutboundShared(ctx, tx, master, id)
		if errors.Is(err, imapadapter.ErrOpenBusy) {
			return err
		}
		if err != nil || sequence < 0 || sequence >= len(statuses) || job.RelayGeneration != generation || job.intent != nil {
			return ErrOutbound
		}
		if status := statuses[sequence]; (status.State != "queued" && status.State != "retryable") || status.Attempts >= 6 {
			return ErrOutbound
		}
		var own string
		if claim, own, err = newClaim(ctx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'submitting', claim = $5, `+claimAttempts+`, next_attempt = `+sharedNow+`
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND (next_attempt <= `+sharedNow+` OR substr(claim, 9) = $6)`, s.org(), s.mbx(), id, sequence, claim, own)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrOutbound
		}
		delivery = job.Deliveries[sequence]
		return nil
	})
	return delivery, claim, err
}

func (s *Store) releaseOutboundShared(ctx context.Context, id string, sequence int, claim string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET `+releaseSet+`, next_attempt = `+sharedNow+` + `+releasePause+`
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND claim = $5 AND state = 'submitting'`, s.org(), s.mbx(), id, sequence, claim)
		return err
	})
}

func (s *Store) deferOutboundShared(ctx context.Context, id string, seconds int64) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET next_attempt = `+sharedNow+` + $4::bigint
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND state IN ('queued', 'retryable') AND next_attempt < `+sharedNow+` + $4::bigint`, s.org(), s.mbx(), id, seconds)
		return err
	})
}

func (s *Store) completeOutboundShared(ctx context.Context, master []byte, id string, sequence int, claim string, submission error, feedbackID string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var state, token string
		var attempts int
		err := tx.QueryRow(ctx, `SELECT state, claim, attempts FROM kypost_mail.outbox_deliveries
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4`, s.org(), s.mbx(), id, sequence).Scan(&state, &token, &attempts)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err != nil || state != "submitting" || token != claim || attempts < 1 || attempts > 6 {
			return ErrOutbound
		}
		outcome, delay := outboundOutcome(submission, attempts)
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries
 SET state = $5, next_attempt = CASE $5 WHEN 'retryable' THEN `+sharedNow+` + $6 WHEN 'uncertain' THEN next_attempt ELSE 0 END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4`, s.org(), s.mbx(), id, sequence, outcome, delay); err != nil {
			return err
		}
		if outcome == "accepted" && feedbackID != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.outbox_feedback (org_id, mailbox_id, job, sequence, id) VALUES ($1, $2, $3, $4, $5)`,
				s.org(), s.mbx(), id, sequence, feedbackID); err != nil {
				return err
			}
		}
		if outcome == "accepted" || outcome == "failed" {
			return s.compactOutboundShared(ctx, tx, master, id)
		}
		return nil
	})
}

// compactOutboundShared is compactOutbound on the shared layout. A job that
// is not finished stays whole; only a database error, which aborts the
// transaction anyway, is returned.
func (s *Store) compactOutboundShared(ctx context.Context, tx pgx.Tx, master []byte, id string) error {
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox_feedback WHERE org_id = $1 AND mailbox_id = $2 AND job = $3)`,
		s.org(), s.mbx(), id).Scan(&pending); err != nil || pending {
		return err
	}
	job, statuses, sent, err := s.loadOutboundShared(ctx, tx, master, id)
	if err != nil || job.intent != nil {
		return nil
	}
	if sealed := s.outboundReceipt(master, id, job, statuses, sent); sealed != nil {
		if owesRefusal(job, statuses) {
			_, err = tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET next_attempt = $4
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND state = 'failed' AND next_attempt = 0`, s.org(), s.mbx(), id, owedFailed)
			return err
		}
		err = s.resealShared(ctx, tx, id, sealed, "")
	}
	return err
}

func (s *Store) fileOutboundSentShared(ctx context.Context, master []byte, id string) (int64, error) {
	var sent int64
	told := false
	ready, err := s.prepareSent(ctx, master, id)
	if err != nil {
		return 0, err
	}
	defer ready.release(ctx, s) // the key hold too: after the commit, which comes after the callback
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, filed, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil {
			return err
		}
		if sent = filed; sent > 0 {
			return nil
		}
		if job.Ended.reserves() == 1 {
			told = true
			return s.fileCopyNoticeShared(ctx, tx, master, id, job, statuses)
		}
		_, at, err := sentCopy(job, statuses)
		if err != nil {
			return err
		}
		used, err := s.usageShared(ctx, tx)
		if err != nil {
			return err
		}
		if err := ready.matches(job, used.Bytes, s.limits.PayloadBytes); err != nil {
			return err
		}
		headers, _, err := rawMetadata(ready.raw)
		if err != nil {
			return ErrOutbound
		}
		if sent, err = s.insertMessageShared(ctx, tx, newMessage{folder: "Sent", raw: ready.raw, stored: ready.stored, pending: ready.pending,
			isPGP: ready.sealed || pgpBody(ready.raw), digest: hashIncoming(job.Sent), headers: headers, subject: headers.Get("Subject"), at: at.Format(time.RFC3339), seen: true}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox SET sent_id = $4, sent_bytes = 0, sent_reserved = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), id, sent); err != nil {
			return err
		}
		if err := s.changeShared(ctx, tx, sent, "Sent", false); err != nil {
			return err
		}
		if err := s.compactOutboundShared(ctx, tx, master, id); err != nil {
			return err
		}
		return committing(ready.pending)
	})
	if err != nil {
		return 0, err
	}
	if told || sent > 0 && ready != nil && ready.extra() > 0 {
		s.notifyPoolCommit(ctx) // as in FileOutboundSent and fileCopyNotice
	}
	if told {
		return 0, ErrOwnCopyNotKept
	}
	return sent, nil
}

func (s *Store) sentHeldShared(ctx context.Context, id string) (held, used, created int64, err error) {
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT sent_bytes, created_at FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
			s.org(), s.mbx(), id).Scan(&held, &created); err != nil {
			return err
		}
		u, err := s.usageShared(ctx, tx)
		used = u.Bytes
		return err
	})
	return held, used, created, err
}

// fileCopyNoticeShared is fileCopyNotice on the shared layout, inside the caller's
// transaction.
func (s *Store) fileCopyNoticeShared(ctx context.Context, tx pgx.Tx, master []byte, id string, job OutboundJob, statuses []OutboundStatus) error {
	raw := job.Ended.notice(time.Now())
	used, err := s.usageShared(ctx, tx)
	if err != nil {
		return err
	}
	if err := s.noticeFits(ctx, used.Bytes, raw); err != nil {
		return err
	}
	headers, at, err := rawMetadata(raw)
	if err != nil {
		return ErrOutbound
	}
	message, err := s.insertMessageShared(ctx, tx, newMessage{folder: "INBOX", raw: raw, stored: raw, digest: hashIncoming(raw),
		headers: headers, subject: headers.Get("Subject"), at: at.Format(time.RFC3339), labels: noticeLabels(0)})
	if err != nil {
		return err
	}
	if err := s.changeShared(ctx, tx, message, "INBOX", false); err != nil {
		return err
	}
	sealed, err := s.settledJob(master, id, job, statuses)
	if err != nil {
		return err
	}
	return s.resealShared(ctx, tx, id, sealed, ", sent_reserved = 0")
}

// endOwnCopyShared is endOwnCopy on the shared layout.
func (s *Store) endOwnCopyShared(ctx context.Context, master []byte, id string, noRoom bool) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		job, _, sent, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil || sent > 0 || len(job.Sent) == 0 {
			return err
		}
		sealed, err := s.endedJob(master, id, job, noRoom)
		if err != nil {
			return err
		}
		if err := s.resealShared(ctx, tx, id, sealed, ", sent_bytes = 0"); err != nil {
			return err
		}
		return s.compactOutboundShared(ctx, tx, master, id)
	})
}

func (s *Store) queuedOutboundShared(ctx context.Context) ([]string, error) {
	ids := []string{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT job FROM kypost_mail.outbox_deliveries
 WHERE org_id = $1 AND mailbox_id = $2 AND state IN ('queued', 'retryable') ORDER BY job`, s.org(), s.mbx())
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}

func (s *Store) quarantineOutboundShared(ctx context.Context, id string, sequence int) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET `+quarantineSet+`
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND state IN ('queued', 'retryable', 'quarantined')`,
			s.org(), s.mbx(), id, sequence)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrOutbound
		}
		return err
	})
}

func (s *Store) hasOutboundShared(ctx context.Context, id string) (exists bool, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3)`,
			s.org(), s.mbx(), id).Scan(&exists)
	})
	return exists, err
}

// supersedeOutboundShared is supersedeOutbound on the shared layout.
func (s *Store) supersedeOutboundShared(ctx context.Context, tx pgx.Tx, master []byte, ids []string) error {
	for _, id := range ids {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3)`,
			s.org(), s.mbx(), id).Scan(&exists); err != nil {
			return err
		} else if !exists {
			continue
		}
		_, statuses, _, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil {
			return err
		}
		if submitting(statuses) {
			return ErrOutboundBusy
		}
		claim, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'failed', next_attempt = 0,
 attempts = CASE WHEN attempts = 0 THEN 1 ELSE attempts END, claim = CASE WHEN claim = '' THEN $4 ELSE claim END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND state IN ('queued', 'retryable', 'quarantined')`, s.org(), s.mbx(), id, claim); err != nil {
			return err
		}
		if err := s.compactOutboundShared(ctx, tx, master, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) expireOutboundShared(ctx context.Context, master []byte, id string, now time.Time) (end string, done bool, err error) {
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3)`,
			s.org(), s.mbx(), id).Scan(&exists); err != nil || !exists {
			done = err == nil
			return err
		}
		job, statuses, _, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil {
			return err
		}
		end = deliveryEnd(statuses)
		if job.intent != nil {
			done = true
			return nil
		}
		ending, wait, err := expiryEnding(job, statuses, now)
		if err != nil || wait {
			return err
		}
		claim, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'failed', next_attempt = 0,
 attempts = CASE WHEN attempts = 0 THEN 1 ELSE attempts END, claim = CASE WHEN claim = '' THEN $4 ELSE claim END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND state IN (`+ending+`)`, s.org(), s.mbx(), id, claim); err != nil {
			return err
		}
		if err := s.compactOutboundShared(ctx, tx, master, id); err != nil {
			return err
		}
		job, _, _, err = s.loadOutboundShared(ctx, tx, master, id)
		done = err == nil && job.intent != nil
		return err
	})
	return end, done, err
}

// sharedPendingOutbound is pendingOutboundSQL on the shared layout.
const sharedPendingOutbound = `SELECT DISTINCT o.id, o.created_at FROM kypost_mail.outbox AS o
 JOIN kypost_mail.outbox_deliveries AS d ON d.org_id = o.org_id AND d.mailbox_id = o.mailbox_id AND d.job = o.id
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND d.mailbox_id = $2 AND (
   (d.state IN ('queued', 'retryable') AND d.next_attempt <= ` + sharedNow + ` AND (
     EXISTS (SELECT 1 FROM kypost_mail.outbox_independent AS i WHERE i.org_id = o.org_id AND i.mailbox_id = o.mailbox_id AND i.job = o.id)
     OR d.sequence = 0
     OR EXISTS (SELECT 1 FROM kypost_mail.outbox_deliveries AS p
                WHERE p.org_id = o.org_id AND p.mailbox_id = o.mailbox_id AND p.job = o.id AND p.sequence = 0 AND p.state = 'accepted')))
   OR (d.state = 'accepted' AND d.claim NOT LIKE ` + endedMarks + ` AND (o.sent_reserved = 1 OR EXISTS (SELECT 1 FROM kypost_mail.outbox_feedback AS f
                WHERE f.org_id = d.org_id AND f.mailbox_id = d.mailbox_id AND f.job = d.job AND f.sequence = d.sequence))))
 ORDER BY o.created_at, o.id LIMIT $3`

func (s *Store) pendingOutboundShared(ctx context.Context, limit int) ([]string, error) {
	result := []string{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, sharedPendingOutbound, s.org(), s.mbx(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var at int64
			if err := rows.Scan(&id, &at); err != nil {
				return err
			}
			if !outboundID(id) || at <= 0 {
				return ErrOutbound
			}
			result = append(result, id)
		}
		return rows.Err()
	})
	return result, err
}

func (s *Store) pendingOutboundFeedbackShared(ctx context.Context, id string) ([]OutboundFeedback, error) {
	var result []OutboundFeedback
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT f.sequence, f.id, d.state FROM kypost_mail.outbox_feedback AS f
 LEFT JOIN kypost_mail.outbox_deliveries AS d ON d.org_id = f.org_id AND d.mailbox_id = f.mailbox_id AND d.job = f.job AND d.sequence = f.sequence
 WHERE f.org_id = $1 AND f.mailbox_id = $2 AND f.job = $3 ORDER BY f.sequence LIMIT 101`, s.org(), s.mbx(), id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f OutboundFeedback
			var state *string
			if err := rows.Scan(&f.Sequence, &f.ID, &state); err != nil {
				return err
			}
			if f.Sequence < 0 || f.Sequence >= 100 || !directfeedback.ValidID(f.ID) || state == nil || *state != "accepted" || len(result) >= 100 {
				return ErrOutbound
			}
			result = append(result, f)
		}
		return rows.Err()
	})
	return result, err
}

func (s *Store) acknowledgeOutboundFeedbackShared(ctx context.Context, master []byte, id string, sequence int, feedbackID string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM kypost_mail.outbox_feedback WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND id = $5`,
			s.org(), s.mbx(), id, sequence, feedbackID); err != nil {
			return err
		}
		return s.compactOutboundShared(ctx, tx, master, id)
	})
}

func (s *Store) startOutboundShared(ctx context.Context, id string, alone bool) (OutboundStart, error) {
	var start OutboundStart
	const due = ` WHERE d.org_id = $1 AND d.mailbox_id = $2 AND d.job = $3 AND d.next_attempt <= ` + sharedNow + ` AND (d.state IN ('queued', 'retryable')
  OR (d.state = 'accepted' AND d.claim NOT LIKE ` + endedMarks + ` AND (
   EXISTS (SELECT 1 FROM kypost_mail.outbox AS o WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3 AND o.sent_reserved = 1)
   OR EXISTS (SELECT 1 FROM kypost_mail.outbox_feedback AS f WHERE f.org_id = $1 AND f.mailbox_id = $2 AND f.job = $3 AND f.sequence = d.sequence))))`
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.sequence, d.claim, (SELECT octet_length(o.ciphertext) FROM kypost_mail.outbox AS o WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3)
 FROM kypost_mail.outbox_deliveries AS d`+due, s.org(), s.mbx(), id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sequence int
			var claim string
			if err := rows.Scan(&sequence, &claim, &start.Size); err != nil {
				return err
			}
			start.started(sequence, claim)
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		if ok, err := start.mark(alone); !ok {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries AS d SET `+startSet(start.Stops+1, "$4::text")+`, next_attempt = `+sharedNow+` + $5::bigint`+due,
			s.org(), s.mbx(), id, start.tail, int64(startHold/time.Second))
		return err
	})
	return start, err
}

func (s *Store) stopOutboundShared(ctx context.Context, id string, start OutboundStart) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET `+stopSet(start.Stops)+`, next_attempt = CASE WHEN state = 'accepted' THEN 0 ELSE `+sharedNow+` END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND substr(claim, 9) = $4 AND `+startStates, s.org(), s.mbx(), id, start.tail)
		return err
	})
}
