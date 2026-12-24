package sso

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// returnGateway is the receipt gateway of the notices below: one for each refusal, however
// often or by how many workers it is tried.
const returnGateway = "native-return"

// returnUnsealed ends the refused deliveries of a stored message, which the hosted send rule
// no longer allows, and tells the sender who didn't get it. If nobody did or still may, the
// sender's own copy goes back to Drafts, as a scheduled message does. The deliveries end last:
// anything that fails before, a full mailbox too, is tried again on the next pass.
func (s NativeOutbound) returnUnsealed(ctx context.Context, mailboxID, id string, refused []int) error {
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
	var missed []string
	others := sent > 0 // someone else got the message, or still may
	for i, st := range statuses {
		// The rest of a message that isn't sent one by one waits for its first delivery.
		if waiting(st) && (slices.Contains(refused, st.Sequence) || !job.Independent && slices.Contains(refused, 0)) {
			ended = append(ended, st.Sequence)
			missed = append(missed, job.Deliveries[i].Recipients...)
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
	}
	if s.Logger != nil {
		s.Logger.Info("queued mail returned to its sender", "correlation_id", id, "reason", "encryption_required", "count", strconv.Itoa(len(missed)))
	}
	return err
}

// returnNotice tells the sender who didn't get the message, and where it is now.
func returnNotice(job mailbox.OutboundJob, missed []string, others bool, now time.Time) []byte {
	when := ""
	if m, err := mail.ReadMessage(bytes.NewReader(job.Sent)); err == nil {
		if at, err := m.Header.Date(); err == nil {
			when = " of " + at.Format("2 January 2006, 15:04 -0700")
		}
	}
	subject, next := "A message wasn't sent", "Nobody got it. It's back in Drafts: open it and send it again. Compose says so if someone can't be written to yet."
	switch {
	case others:
		subject = "A message didn't go to everyone"
		next = "This doesn't change anything for the other recipients. To send it to the people above too, open it in Sent and send it to them again."
	}
	if len(job.Sent) == 0 {
		next = "Your mailbox has no copy of it. If it came from your calendar, send it again there."
	}
	body := "Your message" + when + " was not sent to:\r\n\r\n" + strings.Join(missed, "\r\n") + "\r\n\r\n" +
		"They get mail from people on this server only encrypted to the key they use now. The message waited to be sent, and it isn't encrypted to that key.\r\n\r\n" + next + "\r\n"
	return mailmsg.Message{From: brand.Name() + " <" + job.From + ">", To: []string{job.From}, Subject: subject, Body: body, Date: now.UTC()}.Build()
}
