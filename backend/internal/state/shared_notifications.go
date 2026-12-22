package state

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Pending new-mail notifications (KyPost database redesign Part B, spec §3.2
// item 3). On the shared layout a message's decision and its notification
// are one transaction: RecordProcessedDecisionNotifying writes both, the
// notification claimed by the writer (a token of its own) and leased to it for
// NotificationLease. The sender checks the claim before each channel
// (HoldPendingNotification) and ends it (SettlePendingNotification) with the
// destinations still open: none deletes the row, any keeps it for a later
// attempt. Every write needs the claim, so a sender that paused past its lease
// cannot touch its successor's claim. A worker that dies leaves the row; once
// its lease runs out the next pass over that mailbox claims it
// (ClaimPendingNotifications) and sends to the destinations still open. The
// row stores no content: a resend reads it from the message. Today's layout
// keeps no pending rows: it records the decision alone.

// PendingNotification is one new-mail notification.
type PendingNotification struct {
	MessageID, Label string
	Keywords         []string
	// Sender, Subject and PGP are what the first send shows. They are not
	// stored: a resend reads them from the message.
	Sender, Subject string
	PGP             bool
	Attempts        int           // sends so far, this one included
	Age             time.Duration // since it was recorded, by the database clock
	// Since is set on a repeat: when it was recorded, on this host's clock and
	// a minute early, since another host's clock may have dated its pull entry.
	Since time.Time
	// Claim is this holder's token; empty when the row was already pending
	// (someone else's), so this holder must not send it.
	Claim string
	// OpenWeb (processor.WebPushKey) and OpenNative (device IDs) are the
	// destinations still to reach; nil is every current one.
	OpenWeb, OpenNative []string
}

// NotificationLease is how long a claimed notification is left to its
// sender before another worker may claim it: longer than either fanout
// (processor.pushFanoutBudget; the two run side by side).
const NotificationLease = 5 * time.Minute

const sharedEpochNow = `pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.statement_timestamp()))::BIGINT`

func newClaim() string { return rand.Text() }

// RecordProcessedDecisionNotifying is RecordProcessedDecisionUnder that, on
// the shared layout, also leaves n (when not nil) pending in the same
// transaction, claimed by the caller (n.Claim). A notification already
// pending for the message is kept, and n.Claim is left empty.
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

func (s *Store) insertPendingNotificationShared(ctx context.Context, tx pgx.Tx, n *PendingNotification) error {
	keywords, err := json.Marshal(append([]string{}, n.Keywords...))
	if err != nil {
		return err
	}
	claim := newClaim()
	err = tx.QueryRow(ctx, `INSERT INTO kypost_user_state.pending_notifications (org_id, scope_id, message_id, label, keywords, lease_until, claim)
 VALUES ($1, $2, $3, $4, $5, `+sharedEpochNow+` + $6, $7) ON CONFLICT (org_id, scope_id, message_id) DO NOTHING RETURNING claim`,
		s.org(), s.sid(), n.MessageID, n.Label, string(keywords), int64(NotificationLease/time.Second), claim).Scan(&n.Claim)
	if errors.Is(err, pgx.ErrNoRows) {
		n.Claim = ""
		return nil
	}
	n.Attempts = 1
	return err
}

// ClaimPendingNotifications claims up to limit pending notifications whose
// lease has run out, under one new claim, renewing the lease and counting the
// attempt, oldest lease first. Today's layout has none. A database error is
// returned, never an empty claim.
func (s *Store) ClaimPendingNotifications(limit int) ([]PendingNotification, error) {
	if s.shared == nil {
		return nil, nil
	}
	claim := newClaim()
	var out []PendingNotification
	err := s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `UPDATE kypost_user_state.pending_notifications AS p
 SET lease_until = `+sharedEpochNow+` + $3, attempts = p.attempts + 1, claim = $5
 FROM (SELECT message_id FROM kypost_user_state.pending_notifications
       WHERE org_id = $1 AND scope_id = $2 AND lease_until <= `+sharedEpochNow+`
       ORDER BY lease_until, message_id LIMIT $4 FOR UPDATE SKIP LOCKED) AS due
 WHERE p.org_id = $1 AND p.scope_id = $2 AND p.message_id = due.message_id
 RETURNING p.message_id, p.label, p.keywords, p.attempts, `+sharedEpochNow+` - p.created_at, p.open_web, p.open_native`,
			s.org(), s.sid(), int64(NotificationLease/time.Second), limit, claim)
		if err != nil {
			return err
		}
		var n PendingNotification
		var keywords string
		var age int64
		_, err = pgx.ForEachRow(rows, []any{&n.MessageID, &n.Label, &keywords, &n.Attempts, &age, &n.OpenWeb, &n.OpenNative}, func() error {
			n.Keywords = nil
			if err := json.Unmarshal([]byte(keywords), &n.Keywords); err != nil {
				return err
			}
			n.Age, n.Claim = time.Duration(age)*time.Second, claim
			n.Since = time.Now().Add(-n.Age - time.Minute)
			out = append(out, n)
			n.OpenWeb, n.OpenNative = nil, nil
			return nil
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HoldPendingNotification renews n's lease if n.Claim still holds it. False
// means another worker has claimed it since: stop sending. Today's layout
// always holds.
func (s *Store) HoldPendingNotification(n *PendingNotification) (bool, error) {
	if s.shared == nil {
		return true, nil
	}
	held, err := s.exec(`UPDATE kypost_user_state.pending_notifications SET lease_until = `+sharedEpochNow+` + $5
 WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND claim = $4`, n.MessageID, n.Claim, int64(NotificationLease/time.Second))
	return held == 1, err
}

// SettlePendingNotification ends a send of n under n.Claim: with no
// destination left in openWeb or openNative (both non-nil and empty) the row
// is deleted, else it keeps them and may be claimed again after retryIn.
// False means the claim was lost and nothing was written. Today's layout has
// none.
func (s *Store) SettlePendingNotification(n *PendingNotification, openWeb, openNative []string, retryIn time.Duration) (bool, error) {
	if s.shared == nil {
		return true, nil
	}
	if openWeb != nil && len(openWeb) == 0 && openNative != nil && len(openNative) == 0 {
		gone, err := s.exec(`DELETE FROM kypost_user_state.pending_notifications WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND claim = $4`, n.MessageID, n.Claim)
		return gone == 1, err
	}
	kept, err := s.exec(`UPDATE kypost_user_state.pending_notifications SET open_web = $5, open_native = $6, lease_until = `+sharedEpochNow+` + $7
 WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND claim = $4`, n.MessageID, n.Claim, openWeb, openNative, int64(retryIn/time.Second))
	return kept == 1, err
}

// PendingNotificationsHeld reports whether any notification of this scope is
// still pending, leased or not. A pass that ends with one is not clean: the
// mailbox stays unsettled and is passed again until the notification is
// resent or given up. Today's layout has none. A database error is returned,
// never "none".
func (s *Store) PendingNotificationsHeld() (bool, error) {
	if s.shared == nil {
		return false, nil
	}
	var held bool
	err := s.row(`SELECT EXISTS (SELECT 1 FROM kypost_user_state.pending_notifications WHERE org_id = $1 AND scope_id = $2)`, nil, &held)
	return held, err
}
