package sso

import (
	"bytes"
	"context"
	"maps"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// returnReason is why a queued delivery ends without being sent.
type returnReason int

const (
	returnedUnsealed returnReason = iota // the hosted send rule no longer allows it
	returnedUnread                       // its recipients' keys couldn't be read for too long
)

// Mail whose recipients' keys can't be read ends keysUnreadLimit after it was queued: the
// owner's rule is that an outage of a day costs nobody a message, and nothing waits for ever
// unheard of. keysUnreadAtLeast keeps one failed reading from ending mail that is older for
// another reason; it is counted in this process, so a restart gives such mail that hour again.
const (
	keysUnreadLimit   = 24 * time.Hour
	keysUnreadAtLeast = time.Hour
)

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
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return false
	}
	defer box.Close()
	queued, err := box.OutboundQueuedAt(ctx, id)
	return err == nil && at[1].Sub(queued) >= keysUnreadLimit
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
	missed := map[returnReason][]string{}
	err = box.ReturnOutbound(ctx, key, id, slices.Collect(maps.Keys(refused)), func(job mailbox.OutboundJob, ended []int, others, draft bool) []byte {
		clear(missed)
		if job.AutoReply || job.Calendar != "" {
			return nil // nobody wrote it, or KyCalendar tells them, so nobody waits to hear of it
		}
		for _, sequence := range ended {
			why, ok := refused[sequence]
			if !ok {
				why = refused[0] // it waited for the first delivery
			}
			missed[why] = append(missed[why], job.Deliveries[sequence].Recipients...)
		}
		return returnNotice(job, missed, others, draft, s.now())
	})
	if err != nil || s.Logger == nil {
		return err
	}
	if len(missed) == 0 {
		s.Logger.Info("queued automatic reply or calendar mail ended unsent", "correlation_id", id)
	}
	for why, recipients := range missed {
		s.Logger.Info("queued mail returned to its sender", "correlation_id", id, "reason", map[returnReason]string{returnedUnsealed: "encryption_required", returnedUnread: "keys_unreadable"}[why], "count", strconv.Itoa(len(recipients)))
	}
	return nil
}

func (s NativeOutbound) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// returnNotice tells the sender who didn't get the message, and where it is now.
func returnNotice(job mailbox.OutboundJob, missed map[returnReason][]string, others, draft bool, now time.Time) []byte {
	when := ""
	if m, err := mail.ReadMessage(bytes.NewReader(job.Sent)); err == nil {
		if at, err := m.Header.Date(); err == nil {
			when = " of " + at.Format("2 January 2006, 15:04 -0700")
		}
	}
	subject, next := "A message wasn't sent", "Nobody got it. Your mailbox has no copy of it. If it came from your calendar, send it again there."
	if draft {
		next = "Nobody got it. It's back in Drafts: open it and send it again. Compose says so if someone can't be written to yet."
	}
	if others {
		subject = "A message didn't go to everyone"
		next = "This changes nothing for the other recipients. Once one of them has it, your copy is in Sent: open it there to send it to the people above again."
	}
	if others && len(job.Sent) == 0 {
		next = "This changes nothing for the other recipients. Your mailbox has no copy of it."
	}
	body := "Your message" + when + " was not sent to everyone it was meant for.\r\n\r\n"
	for why, text := range []string{
		returnedUnsealed: "These people get mail from people on this server only encrypted to the key they use now. The message waited to be sent, and it isn't encrypted to that key:",
		returnedUnread:   "The encryption keys of these people couldn't be read for a day, because of a fault on this server. That doesn't mean that they have none:",
	} {
		if recipients := missed[returnReason(why)]; len(recipients) > 0 {
			body += text + "\r\n\r\n" + strings.Join(recipients, "\r\n") + "\r\n\r\n"
		}
	}
	body += next + "\r\n"
	return mailmsg.Message{From: brand.Name() + " <" + job.From + ">", To: []string{job.From}, Subject: subject, Body: body, Date: now.UTC()}.Build()
}
