package sso

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// returnGateway is the receipt gateway of the notices below: one for each refusal, however
// often or by how many workers it is tried.
const returnGateway = "native-return"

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

var keysUnreadSince sync.Map // mailbox/job/sequence -> time.Time

// keysOverdue notes whether a delivery's keys could be read just now, and reports whether
// it has waited for them long enough.
func (s NativeOutbound) keysOverdue(ctx context.Context, mailboxID, id string, sequence int, unread bool) bool {
	key := mailboxID + "/" + id + "/" + strconv.Itoa(sequence)
	if !unread {
		keysUnreadSince.Delete(key)
		return false
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	since, _ := keysUnreadSince.LoadOrStore(key, now)
	if now.Sub(since.(time.Time)) < keysUnreadAtLeast {
		return false
	}
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		return false
	}
	defer box.Close()
	queued, err := box.OutboundQueuedAt(ctx, id)
	return err == nil && now.Sub(queued) >= keysUnreadLimit
}

// returnUnsealed ends the refused deliveries of a stored message and tells the sender who
// didn't get it and why. If nobody did or still may, the
// sender's own copy goes back to Drafts, as a scheduled message does. The deliveries end last:
// anything that fails before, a full mailbox too, is tried again on the next pass.
func (s NativeOutbound) returnUnsealed(ctx context.Context, mailboxID, id string, refused map[int]returnReason) error {
	box, key, err := s.openStorage(mailboxID)
	if err != nil {
		return err
	}
	defer box.Close()
	job, statuses, sent, err := box.ReadOutbound(ctx, key, id)
	if err != nil {
		return err
	}
	waiting := func(st mailbox.OutboundStatus) bool { return st.State == "queued" || st.State == "retryable" }
	var ended []int
	missed := map[returnReason][]string{}
	others := sent > 0 // someone else got the message, or still may
	for i, st := range statuses {
		why, ends := refused[st.Sequence]
		if !ends && !job.Independent {
			// The rest of a message that isn't sent one by one waits for its first delivery.
			why, ends = refused[0]
		}
		if ends && waiting(st) {
			ended = append(ended, st.Sequence)
			missed[why] = append(missed[why], job.Deliveries[i].Recipients...)
		} else if st.State != "failed" && st.State != "quarantined" {
			others = true
		}
	}
	if len(ended) == 0 {
		return nil
	}
	receipt := mailbox.Receipt{Gateway: returnGateway, Delivery: id + ":" + strconv.Itoa(ended[0]), Folder: "INBOX",
		Recipients: []mailbox.Recipient{{Address: job.From, Generation: max(job.FromGeneration, 1)}}}
	told, err := box.HasReceipt(ctx, receipt.Gateway, receipt.Delivery)
	if err != nil {
		return err
	}
	if !told {
		if !others && len(job.Sent) > 0 {
			if err := box.ReturnDraft(ctx, job.Sent); err != nil {
				return err
			}
		}
		notice := returnNotice(job, missed, others, time.Now())
		// ErrConflict: another worker's notice, from another second, was first.
		if _, err := box.Import(ctx, receipt, bytes.NewReader(notice)); err != nil && !errors.Is(err, mailbox.ErrConflict) {
			return err
		}
	}
	for _, sequence := range ended {
		err = errors.Join(err, box.QuarantineOutbound(ctx, id, sequence))
		keysUnreadSince.Delete(mailboxID + "/" + id + "/" + strconv.Itoa(sequence))
	}
	for why, recipients := range missed {
		if s.Logger != nil {
			s.Logger.Info("queued mail returned to its sender", "correlation_id", id, "reason", map[returnReason]string{returnedUnsealed: "encryption_required", returnedUnread: "keys_unreadable"}[why], "count", strconv.Itoa(len(recipients)))
		}
	}
	return err
}

// returnNotice tells the sender who didn't get the message, and where it is now.
func returnNotice(job mailbox.OutboundJob, missed map[returnReason][]string, others bool, now time.Time) []byte {
	when := ""
	if m, err := mail.ReadMessage(bytes.NewReader(job.Sent)); err == nil {
		if at, err := m.Header.Date(); err == nil {
			when = " of " + at.Format("2 January 2006, 15:04 -0700")
		}
	}
	subject, next := "A message wasn't sent", "Nobody got it. It's back in Drafts: open it and send it again. Compose says so if someone can't be written to yet."
	if others {
		subject = "A message didn't go to everyone"
		next = "This changes nothing for the other recipients. Once one of them has it, your copy is in Sent: open it there to send it to the people above again."
	}
	if len(job.Sent) == 0 {
		next = "Your mailbox has no copy of it. If it came from your calendar, send it again there."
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
