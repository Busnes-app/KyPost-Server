package processor

import (
	"errors"
	"strconv"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// New-mail notifications that survive a worker dying between a message's
// decision and its push (KyPost database redesign Part B, spec §3.2 item 3).
// On the shared layout the decision and the pending notification commit
// together (state.RecordProcessedDecisionNotifying), the notification is
// sent (native first, marked, then web), then deleted; a pass over the
// mailbox first resends whatever a dead worker left once its lease ran out,
// skipping a native push already tried. How a resend is recognised:
// state/shared_notifications.go. On today's layout nothing is kept pending
// and behaviour is unchanged.

// errNotificationsHeld ends a shared-layout pass that leaves a notification
// pending (a dead worker's, still leased, or one whose removal failed). The
// work is done; the mailbox must stay unsettled, so the wake loop passes it
// again after its backoff and resends the notification once its lease runs
// out, rather than leaving it to the safety net. The cutover's mailbox pass
// (PR 5) reports it as not clean, without logging it as a failure.
var errNotificationsHeld = errors.New("a new-mail notification is still pending")

// passEnd is a mailbox pass's final error: the ledger's, else
// errNotificationsHeld while a notification is still pending, else nil. A
// database error checking is returned, never read as "none pending".
func passEnd(store *state.Store, ledgerErr error) error {
	if ledgerErr != nil {
		return ledgerErr
	}
	held, err := store.PendingNotificationsHeld()
	if err != nil {
		return err
	}
	if held {
		return errNotificationsHeld
	}
	return nil
}

// maxNotificationAttempts bounds the resends of one notification: one whose
// sending keeps killing its worker is dropped, logged, after this many.
const maxNotificationAttempts = 5

// pendingClaimBatch bounds the notifications one pass resends.
const pendingClaimBatch = 50

// pendingFor is msg's notification. On the shared layout it is nil when the
// user's notification settings send nothing for it, so no pending row is
// written; today's layout always tries the channels, which log the skip.
func pendingFor(uc userCtx, msg imapadapter.Message, label string, keywords []string) *state.PendingNotification {
	if uc.store.Shared() && !shouldSendNotification(uc.settings, label, keywords) {
		return nil
	}
	return &state.PendingNotification{MessageID: msg.ID, Sender: msg.Sender, Subject: msg.Subject, PGP: msg.PGPEncrypted, Label: label, Keywords: keywords}
}

// recordNotifying is uc.record followed by the message's new-mail
// notification, the two durable together on the shared layout.
func (p *Poller) recordNotifying(uc userCtx, d state.Decision, msg imapadapter.Message, label string, keywords []string) error {
	n := pendingFor(uc, msg, label, keywords)
	if err := uc.store.RecordProcessedDecisionNotifying(uc.claim, d, n); err != nil {
		return err
	}
	p.sendPending(uc, n)
	return nil
}

// sendPending tries both channels for n, the native one first and marked,
// then drops it from the pending set. A failed mark or drop leaves it to be
// sent again after its lease, as the same notification. A nil n sends nothing.
func (p *Poller) sendPending(uc userCtx, n *state.PendingNotification) {
	if n == nil {
		return
	}
	msg := imapadapter.Message{ID: n.MessageID, Sender: n.Sender, Subject: n.Subject, PGPEncrypted: n.PGP, Keywords: n.Keywords}
	if !n.NativeSent {
		p.maybeSendNativePushNotification(uc, msg, n.Label, n.Keywords)
		if err := uc.store.MarkPendingNativeSent(n.MessageID); err != nil {
			p.log.Error("native push sent but not marked; a resend after the lease repeats it, as the same notification", "user_id", uc.id, "message_id", n.MessageID, "error", err.Error())
		}
	}
	p.maybeSendPushNotification(uc, msg, n.Label, n.Keywords)
	if err := uc.store.DonePendingNotification(n.MessageID); err != nil {
		p.log.Error("sent notification still marked pending; it is sent again, as the same notification, after its lease", "user_id", uc.id, "message_id", n.MessageID, "error", err.Error())
	}
}

// resumePendingNotifications resends the notifications of this mailbox that
// a dead worker left pending. A database error fails the pass, so the
// mailbox stays unsettled and is retried; it is never read as "none".
func (p *Poller) resumePendingNotifications(uc userCtx) error {
	pending, err := uc.store.ClaimPendingNotifications(pendingClaimBatch)
	if err != nil {
		p.log.Error("pending notifications unreadable; the mailbox pass is retried", "user_id", uc.id, "error", err.Error())
		return err
	}
	for _, n := range pending {
		if n.Attempts > maxNotificationAttempts {
			p.log.Error("notification dropped after repeated failed sends", "user_id", uc.id, "message_id", n.MessageID, "attempts", strconv.Itoa(n.Attempts))
			if err := uc.store.DonePendingNotification(n.MessageID); err != nil {
				return err
			}
			continue
		}
		p.sendPending(uc, &n)
	}
	return nil
}
