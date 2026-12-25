package mailbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// ReturnNotice writes the message that tells the account which deliveries of job ended, or
// nil if there is nothing to tell: then an unfiled Sent copy just ends too (OutboundJob.AutoReply).
// others: someone else got the message, or still may. draft: the account's copy is in Drafts.
type ReturnNotice func(job OutboundJob, ended []int, others, draft bool) []byte

// ReturnOutbound ends the refused deliveries that no submission holds and tells the account, in
// one transaction: they are failed, the notice is in the Inbox and, if nobody else got or still
// may get the message, its Sent copy has moved to Drafts. So nothing ends untold, nothing told
// is sent later, and of two workers one finds nothing left to end. A copy that can't be kept
// sealed is given up with that notice. The notice asks for no room: it is small, and the job
// gives up more. Nothing left to end is no error.
func (s *Store) ReturnOutbound(ctx context.Context, master []byte, id string, refused []int, notice ReturnNotice) error {
	job, statuses, sent, err := s.ReadOutbound(ctx, master, id)
	if err != nil {
		return err
	}
	var draft *readySent
	lost := false
	if _, others := returned(job, statuses, sent, refused); !others && len(job.Sent) > 0 && !job.AutoReply {
		draft, err = s.prepareCopy(ctx, id, job)
		if lost = errors.Is(err, ErrOwnCopyUnsealable) || errors.Is(err, ErrSealTooLarge); err != nil && !lost {
			return err
		}
	}
	lost = lost || job.AutoReply
	defer draft.release(ctx, s)
	if s.shared != nil {
		return s.returnOutboundShared(ctx, master, id, refused, draft, lost, notice)
	}
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if job, statuses, sent, err = s.readOutbound(ctx, tx, master, id); err != nil {
		return err
	}
	ended, others := returned(job, statuses, sent, refused)
	if len(ended) == 0 {
		return nil
	}
	claim, err := fsutil.NewUUIDv4() // no submission holds it; a failed delivery carries one
	if err != nil {
		return err
	}
	for _, sequence := range ended {
		if _, err := tx.ExecContext(ctx, "UPDATE outbox_deliveries SET state='failed',next_attempt=0,attempts=CASE WHEN attempts=0 THEN 1 ELSE attempts END,claim=CASE WHEN claim='' THEN ? ELSE claim END WHERE job=? AND sequence=?", claim, id, sequence); err != nil {
			return err
		}
	}
	insert := func(folder string, raw, stored []byte, pending *pendingBody, digest string, draft bool, labels string) (message int64, err error) {
		headers, at, err := rawMetadata(raw)
		if err != nil {
			return 0, ErrOutbound
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO messages(folder,raw,digest,sender,subject,sent_to,cc,bcc,at_utc,seen,draft,labels) VALUES(?,?,?,?,?,?,?,?,?,0,?,?) RETURNING id`,
			folder, stored, digest, headers.Get("From"), headers.Get("Subject"), headers.Get("To"), headers.Get("Cc"), headers.Get("Bcc"), at.Format(time.RFC3339), draft, labels).Scan(&message); err != nil {
			return 0, err
		}
		if err := pending.name(ctx, tx, message); err != nil {
			return 0, err
		}
		return message, change(ctx, tx, message, folder, false)
	}
	var pending *pendingBody
	var draftID int64
	kept := !others && len(job.Sent) > 0
	if kept {
		var used int64
		if err := tx.QueryRowContext(ctx, "SELECT payload_bytes FROM usage WHERE id=1").Scan(&used); err != nil {
			return err
		}
		sealed, err := s.withoutSent(master, id, job, draft, lost, used)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE outbox SET ciphertext=?,sent_bytes=0,sent_reserved=0 WHERE id=?", sealed, id); err != nil {
			return err
		}
		if !lost {
			pending = draft.pending
			if draftID, err = insert("Drafts", draft.raw, draft.stored, pending, hashIncoming(job.Sent), true, "[]"); err != nil {
				return err
			}
		}
	}
	if raw := notice(job, ended, others, kept && !lost); raw != nil {
		if _, err := insert("INBOX", raw, raw, nil, hashIncoming(raw), false, noticeLabels(draftID)); err != nil {
			return err
		}
	}
	s.compactOutbound(ctx, tx, master, id)
	if err := commitBody(tx, pending); err != nil {
		return err
	}
	s.notifyPoolCommit(ctx)
	return nil
}

// noticeLabels marks a notice about sent mail, so that it shows in the tab that opens first
// (imapadapter.SentMailNotice). Only what stores such a notice may write it.
func noticeLabels(draftID int64) string {
	if draftID != 0 {
		return `["` + imapadapter.ReturnedKeyword + "." + strconv.FormatInt(draftID, 10) + `"]`
	}
	return `["` + imapadapter.NoticeKeyword + `"]`
}

// returned lists which refused deliveries can still end, and whether anyone else got the
// message or still may. The rest of a message that isn't sent one by one waits for its first
// delivery and ends with it.
func returned(job OutboundJob, statuses []OutboundStatus, sent int64, refused []int) (ended []int, others bool) {
	others = sent > 0
	for _, st := range statuses {
		if (st.State == "queued" || st.State == "retryable") && (slices.Contains(refused, st.Sequence) || !job.Independent && slices.Contains(refused, 0)) {
			ended = append(ended, st.Sequence)
		} else if st.State != "failed" && st.State != "quarantined" {
			others = true
		}
	}
	return ended, others
}

// withoutSent is job sealed again after its Sent copy went to Drafts as draft or, lost, was
// given up. It refuses a copy made from another state of the job; the next pass makes a new one.
func (s *Store) withoutSent(master []byte, id string, job OutboundJob, draft *readySent, lost bool, used int64) ([]byte, error) {
	if !lost {
		if err := draft.matches(job, used, s.limits.PayloadBytes); err != nil {
			return nil, err
		}
	}
	queued, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	intent := sha256.Sum256(queued)
	job.Sent, job.Ended = nil, &endedCopy{Intent: intent[:], Told: true}
	_, sealed, err := s.sealOutbound(master, id, job)
	return sealed, err
}
