package mailbox

import (
	"context"
	"database/sql"
	"time"

	"github.com/jackc/pgx/v5"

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
	key, err := s.outboundKey(master, id)
	if err != nil {
		return OutboundJob{}, nil, 0, err
	}
	var r outboxRow
	var sentID *int64
	if tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(o.ciphertext) <= $4 THEN o.ciphertext END, octet_length(o.ciphertext),
 o.sent_bytes, o.sent_reserved, o.sent_id, m.digest,
 (SELECT count(*) FROM kypost_mail.outbox_independent AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.job = $3)
 FROM kypost_mail.outbox AS o
 LEFT JOIN kypost_mail.messages AS m ON m.org_id = o.org_id AND m.mailbox_id = o.mailbox_id AND m.id = o.sent_id AND m.mailbox_id = $2
 WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.id = $3`, s.org(), s.mbx(), id, maxOutboundBytes).Scan(
		&r.raw, &r.size, &r.sentBytes, &r.sentReserved, &sentID, &r.sentDigest, &r.independent) != nil {
		return OutboundJob{}, nil, 0, ErrOutbound
	}
	if sentID != nil {
		r.sentID = sql.NullInt64{Int64: *sentID, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT sequence, state, attempts, next_attempt, claim FROM kypost_mail.outbox_deliveries
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 ORDER BY sequence LIMIT 101`, s.org(), s.mbx(), id)
	if err != nil {
		return OutboundJob{}, nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var d outboxDelivery
		if err := rows.Scan(&d.Sequence, &d.State, &d.Attempts, &d.NextAttempt, &d.claim); err != nil {
			return OutboundJob{}, nil, 0, err
		}
		r.deliveries = append(r.deliveries, d)
	}
	if rows.Err() != nil {
		return OutboundJob{}, nil, 0, ErrOutbound
	}
	return s.checkOutbound(key, r)
}

func (s *Store) readOutboundShared(ctx context.Context, master []byte, id string) (job OutboundJob, statuses []OutboundStatus, sent int64, err error) {
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, sent, err = s.loadOutboundShared(ctx, tx, master, id)
		return err
	})
	return job, statuses, sent, err
}

func (s *Store) queueOutboundShared(ctx context.Context, master []byte, id string, job OutboundJob, plain, sealed []byte) error {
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
			if !sameOutbound(prior, plain) {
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
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved)
 VALUES ($1, $2, $3, $4, $5, $6)`, s.org(), s.mbx(), id, sealed, sentBytes, reserved); err != nil {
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
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, outboundProgress(sharedNow)+"kypost_mail.outbox_deliveries WHERE org_id = $1 AND mailbox_id = $2 AND job = $3", s.org(), s.mbx(), id).Scan(&progress, &open)
	})
	return progress, open, err
}

func (s *Store) claimOutboundShared(ctx context.Context, master []byte, id string, sequence int, generation string) (OutboundDelivery, string, error) {
	var delivery OutboundDelivery
	var claim string
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, _, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil || sequence < 0 || sequence >= len(statuses) || job.RelayGeneration != generation || job.intent != nil {
			return ErrOutbound
		}
		if status := statuses[sequence]; (status.State != "queued" && status.State != "retryable") || status.Attempts >= 6 {
			return ErrOutbound
		}
		if claim, err = fsutil.NewUUIDv4(); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'submitting', claim = $5, attempts = attempts + 1, next_attempt = `+sharedNow+`
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND next_attempt <= `+sharedNow, s.org(), s.mbx(), id, sequence, claim)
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

func (s *Store) completeOutboundShared(ctx context.Context, master []byte, id string, sequence int, claim string, submission error, feedbackID string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var state, token string
		var attempts int
		if err := tx.QueryRow(ctx, `SELECT state, claim, attempts FROM kypost_mail.outbox_deliveries
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4`, s.org(), s.mbx(), id, sequence).Scan(&state, &token, &attempts); err != nil ||
			state != "submitting" || token != claim || attempts < 1 || attempts > 6 {
			return ErrOutbound
		}
		outcome, delay := outboundOutcome(submission, attempts)
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries
 SET state = $5, next_attempt = CASE WHEN $5 = 'retryable' THEN `+sharedNow+` + $6 ELSE 0 END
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
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.outbox SET ciphertext = $4 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
			s.org(), s.mbx(), id, sealed)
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
	_, err = tx.Exec(ctx, `UPDATE kypost_mail.outbox SET ciphertext = $4, sent_reserved = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), id, sealed)
	return err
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
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox SET ciphertext = $4, sent_bytes = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), id, sealed); err != nil {
			return err
		}
		return s.compactOutboundShared(ctx, tx, master, id)
	})
}

func (s *Store) queuedOutboundShared(ctx context.Context) ([]string, error) {
	ids := []string{}
	err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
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
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'quarantined', next_attempt = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = $4 AND state IN ('queued', 'retryable', 'quarantined')`,
			s.org(), s.mbx(), id, sequence)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrOutbound
		}
		return err
	})
}

// returnOutboundShared is ReturnOutbound's transaction on the shared layout.
func (s *Store) returnOutboundShared(ctx context.Context, master []byte, id string, refused []int, draft *readySent, lost bool, notice ReturnNotice) error {
	done := false
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		job, statuses, sent, err := s.loadOutboundShared(ctx, tx, master, id)
		if err != nil {
			return err
		}
		ended, others := returned(job, statuses, sent, refused)
		if len(ended) == 0 {
			return nil
		}
		claim, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox_deliveries SET state = 'failed', next_attempt = 0,
 attempts = CASE WHEN attempts = 0 THEN 1 ELSE attempts END, claim = CASE WHEN claim = '' THEN $4 ELSE claim END
 WHERE org_id = $1 AND mailbox_id = $2 AND job = $3 AND sequence = ANY($5)`, s.org(), s.mbx(), id, claim, ended); err != nil {
			return err
		}
		insert := func(m newMessage) (int64, error) {
			headers, at, err := rawMetadata(m.raw)
			if err != nil {
				return 0, ErrOutbound
			}
			m.headers, m.subject, m.at = headers, headers.Get("Subject"), at.Format(time.RFC3339)
			message, err := s.insertMessageShared(ctx, tx, m)
			if err != nil {
				return 0, err
			}
			return message, s.changeShared(ctx, tx, message, m.folder, false)
		}
		var pending *pendingBody
		var draftID int64
		kept := !others && len(job.Sent) > 0
		if kept {
			used, err := s.usageShared(ctx, tx)
			if err != nil {
				return err
			}
			sealed, err := s.withoutSent(master, id, job, draft, lost, used.Bytes)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE kypost_mail.outbox SET ciphertext = $4, sent_bytes = 0, sent_reserved = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), id, sealed); err != nil {
				return err
			}
			if !lost {
				pending = draft.pending
				if draftID, err = insert(newMessage{folder: "Drafts", raw: draft.raw, stored: draft.stored, pending: pending,
					isPGP: draft.sealed || pgpBody(draft.raw), digest: hashIncoming(job.Sent), draft: true}); err != nil {
					return err
				}
			}
		}
		if raw := notice(job, ended, others, kept && !lost); raw != nil {
			if _, err := insert(newMessage{folder: "INBOX", raw: raw, stored: raw, digest: hashIncoming(raw), labels: noticeLabels(draftID)}); err != nil {
				return err
			}
		}
		if err := s.compactOutboundShared(ctx, tx, master, id); err != nil {
			return err
		}
		done = true
		return committing(pending)
	})
	if err == nil && done {
		s.notifyPoolCommit(ctx)
	}
	return err
}

func (s *Store) hasOutboundShared(ctx context.Context, id string) (exists bool, err error) {
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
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
   OR (d.state = 'accepted' AND (o.sent_reserved = 1 OR EXISTS (SELECT 1 FROM kypost_mail.outbox_feedback AS f
                WHERE f.org_id = d.org_id AND f.mailbox_id = d.mailbox_id AND f.job = d.job AND f.sequence = d.sequence))))
 ORDER BY o.created_at, o.id LIMIT $3`

func (s *Store) pendingOutboundShared(ctx context.Context, limit int) ([]string, error) {
	result := []string{}
	err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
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
	err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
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
