package sso

import (
	"context"
	"errors"
	"strconv"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// How often the server may stop while it works on a queued message: then the message goes back to
// its sender, and if that doesn't work either, it is left where it is and they are told.
const (
	stopsToReturn  = 3
	stopsToAbandon = 5
)

// recoverFor is how long one Recover begins new deliveries: the rest is due again at once, well
// before anyone else may take the message (mailbox.StartOutbound).
const recoverFor = 5 * time.Minute

// largeRecoveries lets this process work on one message at a time that is large, or that the
// server stopped on before: so small mail goes on, and a message that stops the server doesn't
// take others down the same path. One more may wait, the rest stay due.
var largeRecoveries = struct{ places, turn chan struct{} }{make(chan struct{}, 2), make(chan struct{}, 1)}

func largeRecovery(ctx context.Context) (done func(), err error) {
	select {
	case largeRecoveries.places <- struct{}{}:
	default:
		return nil, imapadapter.ErrOpenBusy
	}
	select {
	case largeRecoveries.turn <- struct{}{}:
		return func() { <-largeRecoveries.turn; <-largeRecoveries.places }, nil
	case <-ctx.Done():
		<-largeRecoveries.places
		return nil, ctx.Err()
	}
}

// aloneWithRoom waits for the turn and the memory of a job of this stored size. A job that ends
// unread needs neither.
func aloneWithRoom(ctx context.Context, size int64) (leave func(), err error) {
	if leave, err = largeRecovery(ctx); err != nil {
		return nil, err
	}
	if err = mailbox.SendingRoom(ctx, size); err != nil {
		leave()
		return nil, err
	}
	return leave, nil
}

// Recover attempts only due, definitely unsent work. A primary must be accepted
// before follow-ons; ambiguous/crashed attempts never authorize an automatic retry.
// imapadapter.ErrOpenBusy says that the message waits for its turn or for memory; it is still due.
func (s NativeOutbound) Recover(ctx context.Context, mailboxID, id string) error {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	start, err := box.StartOutbound(ctx, id, false)
	unread := false
	if err == nil && start.Alone {
		// Before the note: a server that stops while the message waits says nothing about it.
		if unread = start.Stops >= stopsToAbandon; !unread {
			leave, busy := aloneWithRoom(ctx, start.Size)
			if busy != nil {
				return busy
			}
			defer leave()
		}
		start, err = box.StartOutbound(ctx, id, true)
	}
	if start.Stops > 0 && s.Logger != nil {
		s.Logger.Warn("the server stopped while it worked on this queued message", "correlation_id", id, "count", strconv.Itoa(start.Stops))
	}
	stop := s.stopRecovery(mailboxID, id, start)
	defer stop()
	if err != nil || len(start.Due) == 0 {
		return err
	}
	if start.Stops >= stopsToAbandon {
		return s.abandon(ctx, box, mailboxID, id, start)
	}
	if unread {
		return imapadapter.ErrOpenBusy // somebody got through it meanwhile: next time with memory
	}
	return s.recoverStarted(mailbox.InStart(ctx, start), mailboxID, id, recovery{start, stop})
}

// recovery is what Recover has started, and what ends it.
type recovery struct {
	start mailbox.OutboundStart
	stop  func()
}

func (s NativeOutbound) recoverStarted(ctx context.Context, mailboxID, id string, run recovery) error {
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	job, statuses, sent, err := box.ReadOutbound(ctx, key, id)
	var accountingErr error
	if err == nil {
		accountingErr = s.reconcileOutboundFeedback(ctx, box, key, id)
	}
	_ = box.Close()
	if err != nil {
		return err
	}
	if len(statuses) == 0 {
		return mailbox.ErrOutbound
	}
	if run.start.Stops >= stopsToReturn {
		if ended, err := s.returnCrashed(ctx, mailboxID, id, job, statuses); ended || err != nil {
			return errors.Join(accountingErr, err)
		}
	}
	accepted := statuses[0].State == "accepted"
	if job.Independent {
		for _, status := range statuses {
			accepted = accepted || status.State == "accepted"
		}
	}
	filingErr := accountingErr
	if accepted && len(job.Sent) > 0 && sent == 0 || job.NoticeOwed() {
		filingErr = errors.Join(filingErr, s.FileSent(ctx, mailboxID, id))
	}
	job.Sent, job.Deliveries = nil, nil // a delivery that waits for memory reads them again
	refused, err := s.recoverDeliveries(ctx, mailboxID, id, job, statuses, run)
	if len(refused) > 0 {
		err = errors.Join(err, s.returnUnsealed(ctx, mailboxID, id, refused))
	}
	return errors.Join(filingErr, err)
}

// returnCrashed gives back what of job isn't sent yet. ended is false when there is no such thing.
func (s NativeOutbound) returnCrashed(ctx context.Context, mailboxID, id string, job mailbox.OutboundJob, statuses []mailbox.OutboundStatus) (ended bool, err error) {
	refused := map[int]returnReason{}
	for _, status := range statuses {
		if status.State == "queued" || status.State == "retryable" {
			refused[status.Sequence] = returnedCrashed
		}
	}
	if len(refused) == 0 {
		return false, nil
	}
	if job.Calendar != "" {
		if job.ExpiresAt <= s.now().Unix() {
			return true, nil // its sweeper ends it (api StartSealedSendSweeper)
		}
		// The reason first: once the delivery has ended, nobody could tell it.
		if err := s.SendLedger.NoteSealedSendEnd(ctx, id, CalendarEnd(job.Calendar, nil)); err != nil {
			return true, err
		}
	}
	return true, s.returnUnsealed(ctx, mailboxID, id, refused)
}

// abandon ends a message that not even returnCrashed gets through, without reading it, and tells
// its sender. The message stays stored. One that was sent and is in Sent needs no word.
func (s NativeOutbound) abandon(ctx context.Context, box *mailbox.Store, mailboxID, id string, start mailbox.OutboundStart) error {
	if err := RequireNativeRestoreReleased(s.StateRoot); err != nil {
		return err
	}
	a, _, err := s.sender(NewLifecycleStore(s.ConfigDir), mailboxID)
	if err != nil {
		return err
	}
	queued, err := box.OutboundQueuedAt(ctx, id)
	if err != nil {
		return err
	}
	// What was accepted is counted first: nobody looks at it afterwards. Without the key the
	// message isn't read for that.
	if err := s.reconcileOutboundFeedback(ctx, box, nil, id); err != nil {
		return err
	}
	if s.SendLedger != nil { // nothing happens unless it is a calendar message
		if err := s.SendLedger.NoteSealedSendEnd(ctx, id, CalendarEnd("", nil)); err != nil {
			return err
		}
	}
	told := false
	err = box.AbandonOutbound(ctx, id, start, s.now(), func(unsent bool) []byte {
		told = true
		sent := "a message you sent on " + queued.UTC().Format("2 January 2006, 15:04 MST")
		subject := "A message you sent isn't in Sent"
		body := "This server stopped working each time it tried to put a copy of " + sent + " in Sent, so it doesn't try again. The message itself was sent."
		if unsent {
			subject = "A message may not have arrived"
			body = "This server stopped working each time it handled " + sent + ", so it doesn't try again. Not everyone it was meant for is known to have it: ask them before you send it again. Your mailbox may have no copy of it."
		}
		return ownNotice(a.Address, subject, body+"\r\n\r\nThe server still keeps the message. Whoever runs the server can find it by this number: "+id+"\r\n", s.now())
	})
	if err == nil && told && s.Logger != nil {
		s.Logger.Error("the server stopped each time it worked on a queued message; it is kept, and its sender knows", "correlation_id", id)
	}
	return err
}

// stopRecovery is what ends start. It can be owed for long, so it holds no mail; called again it
// changes nothing.
func (s NativeOutbound) stopRecovery(mailboxID, id string, start mailbox.OutboundStart) func() {
	stopped := false
	return func() {
		if stopped {
			return
		}
		stopped = true
		s.oweOutbox(mailboxID, func(ctx context.Context, box *mailbox.Store) error { return box.StopOutbound(ctx, id, start) })
	}
}

// oweOutbox runs fn on the mailbox until it succeeds.
func (s NativeOutbound) oweOutbox(mailboxID string, fn func(context.Context, *mailbox.Store) error) {
	dbbackend.Owe(func(ctx context.Context) error {
		box, _, err := s.openStorage(mailboxID)
		if errors.Is(err, ErrNativeProvisioning) && !Temporary(err) {
			return nil // the mailbox is gone
		}
		if err != nil {
			return err
		}
		defer box.Close()
		return fn(ctx, box)
	})
}
