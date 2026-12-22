package state

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Pending new-mail notifications (KyPost database redesign Part B, spec §3.2
// item 3). On the shared layout a message's decision and its notification
// are one transaction: RecordProcessedDecisionNotifying writes both, the
// notification leased to the writer for NotificationLease, and the writer
// deletes it (DonePendingNotification) once every channel has been tried. A
// worker that dies in between leaves the row; when its lease runs out the
// next pass over that mailbox claims it (ClaimPendingNotifications) and
// sends it again. Nothing is lost. The native channel goes first and is
// marked (MarkPendingNativeSent), so a resend after a later death repeats
// only the web push, whose same tag replaces the shown notification without
// alerting again (renotify is off). Only a death between the native relay's
// accept and that mark repeats a native push; it carries the same messageId,
// on which the Android app keys its notification (replaced, not added, though
// it may alert again) and its history (deduplicated), as the pull queue entry
// does.
// Today's layout keeps no pending rows: it records the decision alone.

// PendingNotification is what one new-mail notification shows.
type PendingNotification struct {
	MessageID, Sender, Subject, Label string
	PGP                               bool
	Keywords                          []string
	Attempts                          int  // claims so far, the first send included
	NativeSent                        bool // the native channel was already tried
}

// NotificationLease is how long a claimed notification is left to its
// sender before another worker may send it: longer than both fanouts
// (processor.pushFanoutBudget each).
const NotificationLease = 5 * time.Minute

const sharedEpochNow = `pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT`

// RecordProcessedDecisionNotifying is RecordProcessedDecisionUnder that, on
// the shared layout, also leaves n (when not nil) pending in the same
// transaction, leased to the caller. A notification already pending for the
// message is kept.
func (s *Store) RecordProcessedDecisionNotifying(l *Lease, d Decision, n *PendingNotification) error {
	if s.shared == nil {
		return s.RecordProcessedDecisionUnder(l, d)
	}
	return s.recordNotifyingShared(l, &d, n, d.MessageID)
}

// AddDecisionNotifying is AddDecisionUnder (the message stays unretired)
// with n pending in the same transaction, as RecordProcessedDecisionNotifying.
func (s *Store) AddDecisionNotifying(l *Lease, d Decision, n *PendingNotification) error {
	if s.shared == nil {
		return s.AddDecisionUnder(l, d)
	}
	return s.recordNotifyingShared(l, &d, n)
}

func (s *Store) insertPendingNotificationShared(ctx context.Context, tx pgx.Tx, n PendingNotification) error {
	keywords, err := json.Marshal(append([]string{}, n.Keywords...))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO kypost_user_state.pending_notifications (org_id, scope_id, message_id, sender, subject, pgp, label, keywords, lease_until)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, `+sharedEpochNow+` + $9) ON CONFLICT (org_id, scope_id, message_id) DO NOTHING`,
		s.org(), s.sid(), n.MessageID, n.Sender, n.Subject, n.PGP, n.Label, string(keywords), int64(NotificationLease/time.Second))
	return err
}

// ClaimPendingNotifications claims up to limit pending notifications whose
// lease has run out, renewing it and counting the attempt, oldest lease
// first. Today's layout has none. A database error is returned, never an
// empty claim.
func (s *Store) ClaimPendingNotifications(limit int) ([]PendingNotification, error) {
	if s.shared == nil {
		return nil, nil
	}
	var out []PendingNotification
	err := s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE kypost_user_state.pending_notifications AS p
 SET lease_until = `+sharedEpochNow+` + $3, attempts = p.attempts + 1
 FROM (SELECT message_id FROM kypost_user_state.pending_notifications
       WHERE org_id = $1 AND scope_id = $2 AND lease_until <= `+sharedEpochNow+`
       ORDER BY lease_until, message_id LIMIT $4 FOR UPDATE SKIP LOCKED) AS due
 WHERE p.org_id = $1 AND p.scope_id = $2 AND p.message_id = due.message_id
 RETURNING p.message_id, p.sender, p.subject, p.pgp, p.label, p.keywords, p.attempts, p.native_sent`,
			s.org(), s.sid(), int64(NotificationLease/time.Second), limit)
		if err != nil {
			return err
		}
		var n PendingNotification
		var keywords string
		_, err = pgx.ForEachRow(rows, []any{&n.MessageID, &n.Sender, &n.Subject, &n.PGP, &n.Label, &keywords, &n.Attempts, &n.NativeSent}, func() error {
			n.Keywords = nil
			if err := json.Unmarshal([]byte(keywords), &n.Keywords); err != nil {
				return err
			}
			out = append(out, n)
			return nil
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MarkPendingNativeSent records that messageID's native push was tried, so a
// resend skips it. Today's layout has none.
func (s *Store) MarkPendingNativeSent(messageID string) error {
	if s.shared == nil {
		return nil
	}
	_, err := s.exec(`UPDATE kypost_user_state.pending_notifications SET native_sent = TRUE WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`, messageID)
	return err
}

// PendingNotificationsHeld reports whether any notification of this scope is
// still pending, leased or not. A pass that ends with one is not clean: the
// mailbox stays unsettled and is passed again until the lease runs out and the
// notification is resent, instead of waiting for the safety net. Today's
// layout has none. A database error is returned, never "none".
func (s *Store) PendingNotificationsHeld() (bool, error) {
	if s.shared == nil {
		return false, nil
	}
	var held bool
	err := s.row(`SELECT EXISTS (SELECT 1 FROM kypost_user_state.pending_notifications WHERE org_id = $1 AND scope_id = $2)`, nil, &held)
	return held, err
}

// DonePendingNotification removes messageID's pending notification once it
// has been sent (or given up on). Today's layout has none.
func (s *Store) DonePendingNotification(messageID string) error {
	if s.shared == nil {
		return nil
	}
	_, err := s.exec(`DELETE FROM kypost_user_state.pending_notifications WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`, messageID)
	return err
}
