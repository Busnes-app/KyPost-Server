package processor

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// New-mail notifications that survive a failed send or a worker dying
// between a message's decision and its push (KyPost database redesign Part B,
// spec §3.2 item 3). On the shared layout the decision and the pending
// notification commit together (state.RecordProcessedDecisionNotifying), then
// the web and native channels are sent side by side, each to the destinations
// still open, checking before every destination that the claim still holds. Every
// destination ends delivered, gone (removed by the push helpers), or still
// open; open ones are tried again after notificationRetry, until none is left
// or the notification is notificationMaxAge old. A pass over the mailbox first
// claims what is due, drops what is no longer timely or whose message was
// read, moved or expunged, and resends the rest with content read from the
// message. On today's layout nothing is kept pending: web, then native, once,
// as before.

// errNotificationsHeld ends a shared-layout pass that leaves a notification
// pending (waiting for a retry, a dead worker's, or one whose settle failed).
// The work is done; the mailbox must stay unsettled, so the wake loop passes
// it again after its backoff and resends the notification when it is due,
// rather than leaving it to the safety net. The cutover's mailbox pass (PR 5)
// reports it as not clean, without logging it as a failure.
var errNotificationsHeld = errors.New("a new-mail notification is still pending")

// passEnd is a mailbox pass's final error: the ledger's, else (shared layout)
// filedErr, else errNotificationsHeld while a notification is still pending,
// else nil. A database error checking is returned, never read as "none
// pending". Today's layout ignores filedErr, as before: it only logs it.
func passEnd(store *state.Store, ledgerErr, filedErr error) error {
	if ledgerErr != nil {
		return ledgerErr
	}
	if store.Shared() && filedErr != nil {
		return filedErr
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

const (
	// notificationMaxAge is when a new-mail notification stops being useful:
	// one with destinations still open is dropped, logged, at its first
	// attempt or retry that would end later.
	notificationMaxAge = 2 * time.Hour
	// notificationRetryMax caps the pause between attempts.
	notificationRetryMax = 30 * time.Minute
	// pendingClaimBatch bounds the notifications one pass resends.
	pendingClaimBatch = 50
)

// notificationRetry is the pause after attempt number attempts (1 is the
// first send): 1 min doubling to notificationRetryMax, so a relay outage of an
// hour costs about 7 attempts, and notificationMaxAge allows about 8 in all.
func notificationRetry(attempts int) time.Duration {
	return min(time.Minute<<min(max(attempts-1, 0), 10), notificationRetryMax)
}

// pendingFor is msg's notification on the shared layout: nil when the user's
// notification settings send nothing for it, so no pending row is written.
// Today's layout keeps none.
func pendingFor(uc userCtx, msg imapadapter.Message, label string, keywords []string) *state.PendingNotification {
	if !uc.store.Shared() || !shouldSendNotification(uc.settings, label, keywords) {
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
	p.notify(uc, n, msg, label, keywords)
	return nil
}

// notify sends msg's new-mail notification once its decision was recorded
// with n. Today's layout: web, then native, as before Part B. Shared layout:
// only under n's claim, which an already pending notification (someone
// else's) or a failed write leaves empty.
func (p *Poller) notify(uc userCtx, n *state.PendingNotification, msg imapadapter.Message, label string, keywords []string) {
	if !uc.store.Shared() {
		p.maybeSendPushNotification(uc, msg, label, keywords)
		p.maybeSendNativePushNotification(uc, msg, label, keywords)
		return
	}
	if n != nil && n.Claim != "" {
		p.sendPending(uc, n, msg)
	}
}

// sendPending sends n (showing msg) on both channels side by side, each to
// its destinations still open and only while n's claim holds (checked, and its
// lease renewed, before each one), then settles it: deleted when nothing is
// left, else kept for notificationRetry. Once the claim is lost it stops and
// writes nothing: the new holder sends it. What no check can close is a
// destination reached but not yet settled when the worker dies: it is sent
// again, and its receiver recognises the repeat by the tag or messageId.
func (p *Poller) sendPending(uc userCtx, n *state.PendingNotification, msg imapadapter.Message) {
	var lost atomic.Bool
	keep := func() bool {
		held, err := uc.store.HoldPendingNotification(n)
		if err != nil {
			p.log.Error("cannot check a notification's claim; its remaining destinations wait for the next attempt", "user_id", uc.id, "message_id", n.MessageID, "error", err.Error())
			return false
		}
		if !held {
			lost.Store(true)
		}
		return held
	}
	channel := func(open []string, send func(pushTo) []string) []string {
		if open != nil && len(open) == 0 || !keep() {
			return open
		}
		return send(pushTo{only: open, keep: keep, since: n.Since})
	}
	var openWeb, openNative []string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		openWeb = channel(n.OpenWeb, func(to pushTo) []string { return p.webPushTo(uc, msg, n.Label, n.Keywords, to) })
	}()
	go func() {
		defer wg.Done()
		openNative = channel(n.OpenNative, func(to pushTo) []string { return p.nativePushTo(uc, msg, n.Label, n.Keywords, to) })
	}()
	wg.Wait()
	if lost.Load() {
		p.log.Warn("notification claimed by another worker during its send; left to that worker", "user_id", uc.id, "message_id", n.MessageID)
		return
	}
	retry := notificationRetry(n.Attempts)
	if left := openWeb == nil || len(openWeb) > 0 || openNative == nil || len(openNative) > 0; left && n.Age+retry > notificationMaxAge {
		p.log.Error("notification dropped: destinations still unreached when it stopped being timely", "user_id", uc.id, "message_id", n.MessageID, "attempts", strconv.Itoa(n.Attempts))
		openWeb, openNative = []string{}, []string{}
	}
	held, err := uc.store.SettlePendingNotification(n, openWeb, openNative, retry)
	switch {
	case err != nil:
		p.log.Error("notification sent but not settled; its destinations are tried again after its lease", "user_id", uc.id, "message_id", n.MessageID, "error", err.Error())
	case !held:
		p.log.Warn("notification claimed by another worker during its send; left to that worker", "user_id", uc.id, "message_id", n.MessageID)
	}
}

// notifyReader is the native mailbox's read of what a resent notification
// shows (mailbox.Client.NotifyMessage).
type notifyReader interface {
	NotifyMessage(ctx context.Context, id string) (imapadapter.Message, bool, error)
}

// resumePendingNotifications resends this mailbox's due notifications: a
// retry, or one a dead worker left. One that is too old, or whose message was
// read, left INBOX, is gone or no longer matches the user's notification
// settings, is dropped. A database error fails the pass, so the mailbox stays
// unsettled and is retried; it is never read as "none".
func (p *Poller) resumePendingNotifications(ctx context.Context, uc userCtx) error {
	pending, err := uc.store.ClaimPendingNotifications(pendingClaimBatch)
	if err != nil {
		p.log.Error("pending notifications unreadable; the mailbox pass is retried", "user_id", uc.id, "error", err.Error())
		return err
	}
	reader, _ := uc.mail.(notifyReader)
	for i := range pending {
		n := &pending[i]
		var msg imapadapter.Message
		due := n.Age < notificationMaxAge && reader != nil && shouldSendNotification(uc.settings, n.Label, n.Keywords)
		if due {
			if msg, due, err = reader.NotifyMessage(ctx, n.MessageID); err != nil {
				return err
			}
			if p.orgGate != nil { // hosted mail shows no subject, as its first send (recordImportVerdict)
				msg.Subject, msg.PGPEncrypted = pgpmail.OuterPlaceholderSubject, true
			}
		}
		if !due {
			if n.Age >= notificationMaxAge {
				p.log.Error("notification dropped: destinations still unreached when it stopped being timely", "user_id", uc.id, "message_id", n.MessageID, "attempts", strconv.Itoa(n.Attempts))
			}
			if _, err := uc.store.SettlePendingNotification(n, []string{}, []string{}, 0); err != nil {
				return err
			}
			continue
		}
		p.sendPending(uc, n, msg)
	}
	return nil
}
