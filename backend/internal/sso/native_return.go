package sso

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// returnReason is why a queued delivery ends without being sent.
type returnReason int

const (
	returnedUnsealed    returnReason = iota // the hosted send rule no longer allows it
	returnedUnread                          // its recipients' keys couldn't be read for too long
	returnedStopped                         // this server stopped it for good (quarantined)
	returnedRefused                         // the recipients' servers refused it
	returnedUnconfirmed                     // nobody confirmed it: it may have arrived
	returnedDomain                          // the organisation's own domain couldn't send for too long
	returnedDomainGone                      // that domain isn't the organisation's any more
	returnedCrashed                         // the server stopped too often while it worked on it
)

// logged names each reason in the log.
var logged = [...]string{returnedUnsealed: "encryption_required", returnedUnread: "keys_unreadable", returnedStopped: "stopped", returnedRefused: "refused", returnedUnconfirmed: "unconfirmed", returnedDomain: "domain_waited", returnedDomainGone: "domain_gone", returnedCrashed: "server_stopped"}

// Mail whose recipients' keys can't be read ends keysUnreadLimit after it was queued: the
// owner's rule is that an outage of a day costs nobody a message, and nothing waits for ever
// unheard of. keysUnreadAtLeast keeps one failed reading from ending mail that is older for
// another reason; it is counted in this process, so a restart gives such mail that hour again.
const (
	keysUnreadLimit   = 24 * time.Hour
	keysUnreadAtLeast = time.Hour
)

// customerDomainWait is how long queued mail waits for its organisation's own domain.
const customerDomainWait = 5 * 24 * time.Hour

// unreadKeys are the deliveries whose last reading of keys failed: since when, and when last.
var unreadKeys = struct {
	sync.Mutex
	at map[string][2]time.Time
}{at: map[string][2]time.Time{}}

func unreadKey(mailboxID, id string, sequence int) string {
	return mailboxID + "/" + id + "/" + strconv.Itoa(sequence)
}

// noteKeys keeps the answer of a reading of keys. A delivery not read for a day is forgotten:
// it ended for another reason.
func noteKeys(mailboxID, id string, sequence int, failed bool, now time.Time) {
	unreadKeys.Lock()
	defer unreadKeys.Unlock()
	key := unreadKey(mailboxID, id, sequence)
	if !failed {
		delete(unreadKeys.at, key)
		return
	}
	maps.DeleteFunc(unreadKeys.at, func(_ string, at [2]time.Time) bool { return now.Sub(at[1]) > 24*time.Hour })
	at, ok := unreadKeys.at[key]
	if !ok {
		at[0] = now
	}
	at[1] = now
	unreadKeys.at[key] = at
}

// keysOverdue reports whether a delivery whose keys can't be read has waited long enough.
func (s NativeOutbound) keysOverdue(ctx context.Context, mailboxID, id string, sequence int) bool {
	unreadKeys.Lock()
	at, ok := unreadKeys.at[unreadKey(mailboxID, id, sequence)]
	unreadKeys.Unlock()
	if !ok || at[1].Sub(at[0]) < keysUnreadAtLeast {
		return false
	}
	return s.queuedFor(ctx, mailboxID, id, at[1]) >= keysUnreadLimit
}

// queuedFor is how long a message had been queued at now, 0 when nobody can tell.
func (s NativeOutbound) queuedFor(ctx context.Context, mailboxID, id string, now time.Time) time.Duration {
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return 0
	}
	defer box.Close()
	queued, err := box.OutboundQueuedAt(ctx, id)
	if err != nil {
		return 0
	}
	return now.Sub(queued)
}

// returnUnsealed ends the refused deliveries of a stored message and tells the sender who
// didn't get it and why (mailbox.Store.ReturnOutbound). Anything that fails is tried again on
// the next pass, with a new answer of the rule.
func (s NativeOutbound) returnUnsealed(ctx context.Context, mailboxID, id string, refused map[int]returnReason) error {
	if err := RequireNativeRestoreReleased(s.StateRoot); err != nil {
		return err
	}
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	return s.returnJob(ctx, box, key, id, refused)
}

// returnJob gives a message back that won't be sent, or won't be confirmed any more.
func (s NativeOutbound) returnJob(ctx context.Context, box *mailbox.Store, key []byte, id string, refused map[int]returnReason) error {
	var missed map[returnReason][]string
	told := false
	err := box.ReturnOutbound(ctx, key, id, slices.Collect(maps.Keys(refused)), s.now(), func(job mailbox.OutboundJob, r mailbox.Returned) []byte {
		missed, told = missedBy(job, r, refused), true
		if job.AutoReply || job.System || job.Calendar != "" {
			missed = nil
			return nil // nobody wrote it, or KyCalendar tells them, so nobody waits to hear of it
		}
		return returnNotice(job, missed, r, s.now())
	})
	if err != nil || s.Logger == nil {
		return err
	}
	if told && len(missed) == 0 {
		s.Logger.Info("queued automatic or calendar mail ended unsent", "correlation_id", id)
	}
	s.logReturned(id, missed)
	return nil
}

func (s NativeOutbound) logReturned(id string, missed map[returnReason][]string) {
	for why, recipients := range missed {
		s.Logger.Info("queued mail returned to its sender", "correlation_id", id, "reason", logged[why], "count", strconv.Itoa(len(recipients)))
	}
}

// missedBy sorts the recipients who aren't known to have the message by why.
func missedBy(job mailbox.OutboundJob, r mailbox.Returned, refused map[int]returnReason) map[returnReason][]string {
	missed := map[returnReason][]string{}
	for _, sequence := range slices.Sorted(maps.Keys(r.Was)) {
		why, ok := refused[sequence]
		switch {
		case ok:
		case r.Was[sequence] == "quarantined":
			why = returnedStopped
		case r.Was[sequence] == "failed", r.Was[sequence] == "refused":
			why = returnedRefused
		case r.Was[sequence] == "submitting", r.Was[sequence] == "uncertain":
			why = returnedUnconfirmed
		case len(refused) > 0:
			why = refused[0] // it waited for the first delivery
		default: // so did this, but the first ended by itself
			why = returnedStopped
			if r.Was[0] == "failed" {
				why = returnedRefused
			}
		}
		missed[why] = append(missed[why], job.Deliveries[sequence].Recipients...)
	}
	return missed
}

// aFew is how many messages of one pass are told about one by one; more share a notice.
const aFew = 3

// Finish ends mailboxID's messages that no attempt will end: those this server stopped, those
// everybody refused, those somebody has and another's server refused, and those nobody confirmed
// for a day. Their sender hears of it, and a
// message nobody is known to have goes back to Drafts. It sends nothing. After a restore it
// waits for the release, like every sending; for an account that is disabled or held until it no
// longer is.
func (s NativeOutbound) Finish(ctx context.Context, mailboxID string) error {
	if err := RequireNativeRestoreReleased(s.StateRoot); err != nil {
		return err
	}
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	owner, err := NewLifecycleStore(s.ConfigDir).NativeMailboxUser(ctx, mailboxID)
	if err != nil {
		return err
	}
	if u, err := s.Accounts.Get(owner); err != nil || !u.Active || s.held(ctx, u) {
		return err
	}
	ids, err := box.UnfinishedOutbound(ctx, s.now())
	if err != nil {
		return err
	}
	// Large messages, and those the server stopped on, come last, one at a time.
	list := false
	for group := range slices.Chunk(ids, mailbox.MaxListed) {
		if list, err = s.tellFinished(ctx, box, key, mailboxID, group, list); err != nil {
			return err
		}
	}
	var alone []string
	var failed error
	for _, id := range ids {
		if ctx.Err() != nil {
			return errors.Join(failed, ctx.Err())
		}
		large, err := s.finishSmall(ctx, box, key, mailboxID, id)
		if large {
			alone = append(alone, id)
		}
		failed = errors.Join(failed, err)
	}
	for _, id := range alone {
		if ctx.Err() != nil {
			return errors.Join(failed, ctx.Err())
		}
		failed = errors.Join(failed, s.finishAlone(ctx, box, key, mailboxID, id))
	}
	return failed
}

// tellFinished tells the sender about the small messages of ids with one notice, if they are more
// than aFew, or if list says that such a notice came before. Only these are noted as started: they
// are read together.
func (s NativeOutbound) tellFinished(ctx context.Context, box *mailbox.Store, key []byte, mailboxID string, ids []string, list bool) (bool, error) {
	if !list && len(ids) <= aFew {
		return false, nil
	}
	var small []string
	started := map[string]mailbox.OutboundStart{}
	read := false
	defer func() {
		for id, start := range started {
			s.stopFinish(mailboxID, id, start, read)
		}
	}()
	for _, id := range ids {
		start, err := box.StartFinish(ctx, id, s.now(), false)
		started[id] = start // even after an error the note may be stored
		if err != nil {
			return list, err
		}
		if len(start.Due) > 0 {
			small = append(small, id)
		}
	}
	list = list || len(small) > aFew
	for more := list && len(small) > 0; more; {
		var err error
		if more, err = box.TellUnsent(ctx, key, small, s.now(), func(jobs []mailbox.OutboundJob, r []mailbox.Returned) []byte {
			return returnList(jobs, r, s.now())
		}); err != nil {
			return list, err
		}
	}
	read = true
	return list, nil
}

// finishSmall is Finish for one message. alone says that it is for finishAlone.
func (s NativeOutbound) finishSmall(ctx context.Context, box *mailbox.Store, key []byte, mailboxID, id string) (alone bool, err error) {
	start, err := box.StartFinish(ctx, id, s.now(), false)
	survived := false
	defer func() { s.stopFinish(mailboxID, id, start, survived) }()
	if err != nil || len(start.Due) == 0 {
		return start.Alone, err
	}
	err = s.returnJob(ctx, box, key, id, nil)
	survived = err == nil
	return false, err
}

// finishAlone is Finish for a message that is large or that the server stopped on: it waits for
// its turn and its memory first, like Recover, and after stopsToReturn stops it ends unread.
func (s NativeOutbound) finishAlone(ctx context.Context, box *mailbox.Store, key []byte, mailboxID, id string) error {
	ctx, done := mailbox.Sending(ctx)
	defer done()
	start, err := box.StartFinish(ctx, id, s.now(), false)
	survived := false
	defer func() { s.stopFinish(mailboxID, id, start, survived) }()
	if err != nil || !start.Alone {
		return err // another process works on it, or did: the next pass looks again
	}
	unread := start.Stops >= stopsToReturn
	if !unread {
		leave, err := aloneWithRoom(ctx, start.Size)
		if err != nil {
			return err
		}
		defer leave()
	}
	start, err = box.StartFinish(ctx, id, s.now(), true)
	if err != nil || len(start.Due) == 0 {
		return err
	}
	if start.Stops > 0 && s.Logger != nil {
		s.Logger.Warn("the server stopped while it finished this message", "correlation_id", id, "count", strconv.Itoa(start.Stops))
	}
	if start.Stops >= stopsToReturn {
		return s.abandon(ctx, box, mailboxID, id, start)
	}
	if unread {
		return imapadapter.ErrOpenBusy // somebody got through it meanwhile: next time with memory
	}
	err = s.returnJob(ctx, box, key, id, nil)
	survived = err == nil
	return err
}

// stopFinish ends start, as stopRecovery does.
func (s NativeOutbound) stopFinish(mailboxID, id string, start mailbox.OutboundStart, survived bool) {
	if len(start.Due) == 0 {
		return
	}
	s.oweOutbox(mailboxID, func(ctx context.Context, box *mailbox.Store) error { return box.StopFinish(ctx, id, start, survived) })
}

// held reports whether u's mail waits: the account is paused, or its organisation isn't served.
func (s NativeOutbound) held(ctx context.Context, u users.User) bool {
	return u.Paused || u.OrgID != "" && (s.Orgs == nil || s.Orgs.Serve(ctx, u.OrgID) != nil)
}

func (s NativeOutbound) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// reasons is what the sender reads about the recipients of each reason.
var reasons = [...]string{
	returnedUnsealed:    "These people get mail from people on this server only encrypted to the key they use now. The message waited to be sent, and it isn't encrypted to that key:",
	returnedUnread:      "The encryption keys of these people couldn't be read for a day, because of a fault on this server. That doesn't mean that they have none:",
	returnedStopped:     "This server stopped the message to these people, because something about your account, your address or the server changed after you sent it. If the server was restored from a backup, they may have it already:",
	returnedRefused:     "The mail servers of these people refused the message:",
	returnedUnconfirmed: "Nobody confirmed in time that these people got the message. It may have arrived. Ask them before you send it again:",
	returnedDomain:      "Your organisation's own mail domain couldn't send for five days, so the message didn't go to these people. Ask who manages the domain, or send it from your other address:",
	returnedDomainGone:  "The address you sent this from is on a mail domain that isn't your organisation's any more, so the message didn't go to these people:",
	returnedCrashed:     "This server stopped working several times while it handled the message, so it doesn't try again. These people didn't get it:",
}

// sentAt is the date of the sender's own copy, as " of 2 January 2006, 15:04 -0700", or "".
func sentAt(job mailbox.OutboundJob) string {
	if m, err := mail.ReadMessage(bytes.NewReader(job.Sent)); err == nil {
		if at, err := m.Header.Date(); err == nil {
			return " of " + at.Format("2 January 2006, 15:04 -0700")
		}
	}
	return ""
}

// notDraft says why a message can't be in Drafts, and what helps.
const notDraft = "Your mailbox has no room for it, or your encryption key can't be used. Free some space, or set up or restore your key in Settings, Security: then it goes to Drafts by itself."

// returnNotice tells the sender who isn't known to have the message, and where it is now.
func returnNotice(job mailbox.OutboundJob, missed map[returnReason][]string, r mailbox.Returned, now time.Time) []byte {
	later := job.Told > 0 && r.Kept.IsZero() // the reasons were in the first notice
	unsure := len(missed[returnedUnconfirmed])+len(missed[returnedStopped]) > 0 || later
	subject, nobody := "A message wasn't sent", "Nobody got it. "
	if unsure {
		subject, nobody = "A message may not have arrived", "Nobody is known to have it. "
	}
	next := nobody + "Your mailbox has no copy of it. If it came from your calendar, send it again there."
	switch {
	case r.Others && len(job.Sent) == 0:
		next = "This changes nothing for the other recipients. Your mailbox has no copy of it."
	case r.Others:
		next = "This changes nothing for the other recipients. Once one of them has it, your copy is in Sent: open it there to send it to the people above again."
	case r.Cut && r.TooLarge:
		next = nobody + "It's too large to be kept encrypted in your mailbox as a whole. What fits is in Drafts, and what is missing is named there. Send it in smaller parts."
	case r.Cut:
		next = nobody + "It's back in Drafts, but your mailbox had no room for all of it: what is missing is named there."
	case r.Draft:
		next = nobody + "It's back in Drafts: open it and send it again. Compose says so if someone can't be written to yet."
	case !r.Kept.IsZero():
		next = nobody + "It can't be put in Drafts yet. " + notDraft + " It's kept at least until " + r.Kept.Format("2 January 2006") + " and then deleted."
	case r.Gone && r.TooLarge:
		next = nobody + "It's too large to be kept encrypted in your mailbox, so it's deleted now. Send it again in smaller parts."
	case r.Gone:
		next = nobody + "It couldn't be put in Drafts for thirty days, so it's deleted now."
	}
	switch {
	case r.Others:
		subject = "A message didn't go to everyone"
	case later && r.Draft:
		subject = "A message is back in Drafts"
	case r.Gone:
		subject = "A message that may not have arrived is deleted"
	}
	body := "Your message" + sentAt(job) + " was not sent to everyone it was meant for.\r\n\r\n"
	if unsure {
		body = "Your message" + sentAt(job) + " isn't known to have reached everyone it was meant for.\r\n\r\n"
	}
	if later {
		body = "Your message" + sentAt(job) + " was meant for:\r\n\r\n" + strings.Join(missed[returnedRefused], "\r\n") + "\r\n\r\n"
		missed = nil
	}
	for why, text := range reasons {
		if recipients := missed[returnReason(why)]; len(recipients) > 0 {
			body += text + "\r\n\r\n" + strings.Join(recipients, "\r\n") + "\r\n\r\n"
		}
	}
	return ownNotice(job.From, subject, body+next+"\r\n", now)
}

// returnList is returnNotice for many messages at once, all of one mailbox.
func returnList(jobs []mailbox.OutboundJob, r []mailbox.Returned, now time.Time) []byte {
	body := strconv.Itoa(len(jobs)) + " messages you sent aren't known to have reached everyone. Some may have arrived all the same: ask before you send one again.\r\n\r\n" +
		"Those that nobody is known to have go to Drafts within a few hours. If one can't: " + notDraft + " It's kept at least until " + now.Add(mailbox.UnsentKeepFor).Format("2 January 2006") + " and then deleted.\r\n"
	short := [...]string{returnedStopped: "stopped by this server", returnedRefused: "refused", returnedUnconfirmed: "not confirmed"}
	for i, job := range jobs {
		body += "\r\nYour message" + sentAt(job) + ":\r\n"
		missed := missedBy(job, r[i], nil)
		for why, text := range short {
			for _, recipient := range missed[returnReason(why)] {
				body += recipient + " (" + text + ")\r\n"
			}
		}
		if r[i].Others {
			body += "This changes nothing for its other recipients.\r\n"
		}
	}
	return ownNotice(jobs[0].From, "Messages that may not have arrived", body, now)
}

func ownNotice(from, subject, body string, now time.Time) []byte {
	return mailmsg.Message{From: brand.Name() + " <" + from + ">", To: []string{from}, Subject: subject, Body: body, Date: now.UTC()}.Build()
}
