package mailbox

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// unconfirmedLimit is how long after an attempt nobody confirmed the account is told: the
// submission itself has minutes, so only a crash or a lost answer lasts that long.
const unconfirmedLimit = 24 * time.Hour

// UnsentKeepFor is how long at least a message that nobody got stays in the outbox, after its
// account was told, while it can't be kept in Drafts. It exists nowhere else, so the days are
// counted (countDay).
const (
	UnsentKeepFor = unsentKeepDays * oneDay

	unsentKeepDays = 30
	oneDay         = 24 * time.Hour
)

// Returned is what ReturnOutbound did with a message.
type Returned struct {
	// Was holds the state each unsent delivery had: queued or retryable (the caller's refusal,
	// or its first delivery ended), quarantined, submitting or uncertain (nobody confirmed it),
	// failed (refused before, and told now because nobody got the message) or refused (the same,
	// and somebody else has it). Of a message that
	// was kept in the outbox (OutboundJob.Told) it names all, as failed.
	Was map[int]string
	// Others: someone else got the message, or still may. Draft: the account's copy is in
	// Drafts; Cut: without its largest files, for want of room. Kept: until when at least the
	// outbox keeps the message, because it can't be in Drafts yet. Gone: it was kept that long, or
	// TooLarge. TooLarge: not even an empty mailbox could keep all of it encrypted.
	Others, Draft, Cut, Gone, TooLarge bool
	Kept                               time.Time
}

// ReturnNotice writes the message that tells the account what became of job, or nil if there is
// nothing to tell: then an unfiled Sent copy just ends too (OutboundJob.AutoReply).
type ReturnNotice func(job OutboundJob, r Returned) []byte

// returnTx is one write transaction of a return on either layout.
type returnTx interface {
	read(id string) (OutboundJob, []OutboundStatus, int64, error)
	fail(id string, sequences []int, claim string) error
	reseal(id string, sealed []byte, freeSent bool) error
	insert(folder string, raw, stored []byte, pending *pendingBody, digest string, sealed, draft bool, labels string) (message int64, err error)
	compact(id string) error
	used() (int64, error)
	abandon(id, tail, claim string, claimed int64) (unsent, unfiled, mine bool, err error)
	finishRow(id string, claimed int64) (*finishRow, int64, error)
	reclaim(id string, sequence int, from, to string) error
}

// ReturnOutbound ends the deliveries of a message that won't be sent and tells the account, in
// one transaction: the refused ones that no submission holds, those the server stopped, and
// those nobody confirmed for unconfirmedLimit. They are failed, the notice is in the Inbox and,
// if nobody is known to have the message or still may get it, its Sent copy has moved to Drafts.
// So nothing ends untold, nothing told is sent later, and of two workers one finds nothing left
// to end. A copy that can't be in Drafts, whole and sealed as the account's rule says, stays in
// the outbox for UnsentKeepFor at least; each later call tries again. One that never can ends at
// once, with what fits of it in Drafts. The notice asks for no room: it is
// small, and the job gives up more. Nothing left to do is no error.
func (s *Store) ReturnOutbound(ctx context.Context, master []byte, id string, refused []int, now time.Time, notice ReturnNotice) error {
	return SendingPass(ctx, func(ctx context.Context) error { return s.returnOutbound(ctx, master, id, refused, now, notice) })
}

func (s *Store) returnOutbound(ctx context.Context, master []byte, id string, refused []int, now time.Time, notice ReturnNotice) error {
	job, statuses, sent, err := s.ReadOutbound(ctx, master, id)
	if err != nil {
		return err
	}
	var draft *readySent
	never := false
	if _, others := returned(job, statuses, sent, refused, now); !others && len(job.Sent) > 0 && !job.unwritten() {
		if draft, err = s.prepareCopy(ctx, id, job); err != nil && !errors.Is(err, ErrOwnCopyUnsealable) && !errors.Is(err, ErrSealTooLarge) {
			return err
		}
		never = draft != nil && draft.never || errors.Is(err, errNeverWhole)
	}
	defer draft.release(ctx, s)
	return s.returnTx(ctx, master, func(tx returnTx) (*pendingBody, error) {
		job, statuses, sent, err := tx.read(id)
		if err != nil {
			return nil, err
		}
		was, others := returned(job, statuses, sent, refused, now)
		r := Returned{Was: was, Others: others}
		ending := endsNow(was)
		if others || len(job.Sent) == 0 {
			if len(ending) == 0 {
				return nil, errNothingToReturn
			}
			return nil, s.endUnsent(tx, id, ending, notice(job, r), 0)
		}
		first := job.Told == 0
		if whole := draft != nil && !draft.cut; !job.unwritten() && !whole && !never {
			if counted := job.countDay(now); job.Days < unsentKeepDays {
				s.pauseOwnCopy(id)
				if !counted {
					return nil, errNothingToReturn
				}
				sealed, err := s.sealOutbound(master, id, job)
				if err != nil {
					return nil, err
				}
				if err := tx.reseal(id, sealed, false); err != nil || !first {
					return nil, err
				}
				r.Kept = now.Add(UnsentKeepFor)
				return nil, s.endUnsent(tx, id, ending, notice(job, r), 0)
			}
		}
		r.Draft, r.Cut, r.Gone, r.TooLarge = draft != nil, draft != nil && draft.cut, draft == nil, never
		used, err := tx.used()
		if err != nil {
			return nil, err
		}
		sealed, err := s.withoutSent(master, id, job, draft, used)
		if err != nil {
			return nil, err
		}
		if err := tx.reseal(id, sealed, true); err != nil {
			return nil, err
		}
		var pending *pendingBody
		var draftID int64
		if draft != nil {
			pending = draft.pending
			if draftID, err = tx.insert("Drafts", draft.raw, draft.stored, pending, hashIncoming(job.Sent), draft.sealed, true, "[]"); err != nil {
				return nil, err
			}
		}
		var raw []byte
		if !job.Listed || r.Cut || r.Gone { // else TellUnsent said that it comes to Drafts
			raw = notice(job, r)
		}
		return pending, s.endUnsent(tx, id, ending, raw, draftID)
	})
}

// UnsentList writes the one message about several jobs; r[i] belongs to jobs[i].
type UnsentList func(jobs []OutboundJob, r []Returned) []byte

// MaxListed and maxListedBytes bound what one TellUnsent ends and seals again.
const (
	MaxListed      = 50
	maxListedBytes = 64 << 20
)

// TellUnsent ends what ReturnOutbound would in several messages and tells the account with one
// notice, so an outage or a restore doesn't fill the Inbox. ReturnOutbound then moves those that
// nobody has to Drafts, one by one and without a notice of their own; a stop in between loses
// nothing. It answers whether anything is left to tell.
func (s *Store) TellUnsent(ctx context.Context, master []byte, ids []string, now time.Time, notice UnsentList) (more bool, err error) {
	err = SendingPass(ctx, func(ctx context.Context) error {
		more, err = s.tellUnsent(ctx, master, ids, now, notice)
		return err
	})
	return more, err
}

func (s *Store) tellUnsent(ctx context.Context, master []byte, ids []string, now time.Time, notice UnsentList) (more bool, err error) {
	err = s.returnTx(ctx, master, func(tx returnTx) (*pendingBody, error) {
		var jobs []OutboundJob
		var results []Returned
		last, size := "", 0
		more = false
		for _, id := range ids {
			job, statuses, sent, err := tx.read(id)
			if err != nil {
				return nil, err
			}
			was, others := returned(job, statuses, sent, nil, now)
			ending := endsNow(was)
			leaves := !others && len(job.Sent) > 0
			if job.unwritten() || job.Told > 0 || !leaves && len(ending) == 0 {
				continue
			}
			if size += len(job.Sent); len(jobs) == MaxListed || len(jobs) > 0 && size > maxListedBytes {
				more = true
				break
			}
			if leaves {
				job.Told, job.Listed = now.Unix(), true
				sealed, err := s.sealOutbound(master, id, job)
				if err != nil {
					return nil, err
				}
				if err := tx.reseal(id, sealed, false); err != nil {
					return nil, err
				}
			}
			if last != "" { // the last one ends with the notice
				if err := s.endUnsent(tx, last, endsNow(results[len(results)-1].Was), nil, 0); err != nil {
					return nil, err
				}
			}
			last = id
			job.Sent = bytes.Clone(rawHeader(job.Sent)) // all the notice reads
			for i := range job.Deliveries {
				job.Deliveries[i].Raw = nil
			}
			jobs, results = append(jobs, job), append(results, Returned{Was: was, Others: others})
		}
		if last == "" {
			return nil, errNothingToReturn
		}
		return nil, s.endUnsent(tx, last, endsNow(results[len(results)-1].Was), notice(jobs, results), 0)
	})
	return more, err
}

// errNothingToReturn rolls a return back that has nothing to do.
var errNothingToReturn = errors.New("nothing to return")

// endUnsent fails ending, stores the notice, if any, and compacts the job. draftID is the draft
// the notice is about, or 0.
func (s *Store) endUnsent(tx returnTx, id string, ending []int, notice []byte, draftID int64) error {
	if len(ending) > 0 {
		claim, err := fsutil.NewUUIDv4() // no submission holds it; a failed delivery carries one
		if err != nil {
			return err
		}
		if err := tx.fail(id, ending, claim); err != nil {
			return err
		}
	}
	if notice != nil {
		if _, err := tx.insert("INBOX", notice, notice, nil, hashIncoming(notice), false, false, noticeLabels(draftID)); err != nil {
			return err
		}
	}
	return tx.compact(id)
}

// noticeLabels marks a notice about sent mail, so that it shows in the tab that opens first
// (imapadapter.SentMailNotice). Only what stores such a notice may write it.
func noticeLabels(draftID int64) string {
	if draftID != 0 {
		return `["` + imapadapter.ReturnedKeyword + "." + strconv.FormatInt(draftID, 10) + `"]`
	}
	return `["` + imapadapter.NoticeKeyword + `"]`
}

// returned lists the state of each delivery that can end now, and whether anyone else got the
// message or still may. The rest of a message that isn't sent one by one waits for its first
// delivery and ends with it. Whoever was refused while somebody has the message is named once
// nothing waits any more, so that one notice names them all. A job with an expiry of its own is
// left to ExpireOutbound.
func returned(job OutboundJob, statuses []OutboundStatus, sent int64, refused []int, now time.Time) (was map[int]string, others bool) {
	was, others = map[int]string{}, sent > 0
	if job.intent != nil || job.ExpiresAt != 0 && !job.AutoReply && len(refused) == 0 {
		return was, true
	}
	failed, told := map[int]string{}, map[int]bool{}
	waits := false
	for _, st := range statuses {
		switch st.State {
		case "accepted":
			others = true
		case "failed":
			failed[st.Sequence] = st.State
			told[st.Sequence] = st.NextAttempt == toldFailed && job.Told == 0
		case "quarantined":
			was[st.Sequence] = st.State
		case "submitting", "uncertain":
			if st.NextAttempt > 0 && st.NextAttempt <= now.Add(-unconfirmedLimit).Unix() { // the time of its claim
				was[st.Sequence] = st.State
			} else {
				waits = true
			}
		default:
			first := was[0] != "" || failed[0] != ""
			if slices.Contains(refused, st.Sequence) || !job.Independent && st.Sequence > 0 && first {
				was[st.Sequence] = st.State
			} else {
				waits = true
			}
		}
	}
	if !waits && owesRefusal(job, statuses) {
		for sequence := range failed {
			if !told[sequence] {
				was[sequence] = "refused"
			}
		}
	}
	others = others || waits
	if !others && len(job.Sent) > 0 { // told now that nobody got it
		for sequence, state := range failed {
			if !told[sequence] {
				was[sequence] = state
			}
		}
	}
	return was, others
}

// endsNow lists the deliveries of was that aren't failed yet.
func endsNow(was map[int]string) []int {
	var ending []int
	for sequence, state := range was {
		if state != "failed" {
			ending = append(ending, sequence)
		}
	}
	slices.Sort(ending)
	return ending
}

// toldFailed is the next_attempt of a failed delivery whose recipients the account was told of,
// so that they aren't named again when the rest ends; owedFailed is that of one it must still
// hear of, though the job is finished. Nothing else reads it for a failed one.
const (
	toldFailed = 1
	owedFailed = 2
)

// owesRefusal reports whether the person who wrote job must still hear that a recipient's server
// refused it although somebody has it. Automatic and calendar mail owes nobody a word.
func owesRefusal(job OutboundJob, statuses []OutboundStatus) bool {
	var accepted, untold bool
	for _, st := range statuses {
		accepted = accepted || st.State == "accepted"
		untold = untold || st.State == "failed" && st.NextAttempt != toldFailed
	}
	return accepted && untold && !job.unwritten() && job.Calendar == "" && job.ExpiresAt == 0
}

// unwritten reports mail that no person wrote: it ends without a draft and without a word.
func (j OutboundJob) unwritten() bool { return j.AutoReply || j.System }

// countDay notes a day that a told message was kept, and reports whether j changed. One call
// counts one day at most, and only a full one after the last: neither a clock that jumps nor a
// long time without calls ends a message whose account had no time to do something about it.
// The first call, and one after the clock went back, only note the time.
func (j *OutboundJob) countDay(now time.Time) bool {
	if since := now.Unix() - j.Told; j.Told > 0 && since >= 0 {
		if since < int64(oneDay/time.Second) {
			return false
		}
		j.Days++
	}
	j.Told = now.Unix()
	return true
}

// asQueued is j without what was noted on it since, for the digest of its intent.
func (j OutboundJob) asQueued() OutboundJob {
	j.Told, j.Days, j.Listed = 0, 0, false
	return j
}

// withoutSent is job sealed again after its Sent copy went to Drafts as draft or, nil, was
// given up. It refuses a copy made from another state of the job; the next pass makes a new one.
func (s *Store) withoutSent(master []byte, id string, job OutboundJob, draft *readySent, used int64) ([]byte, error) {
	if draft != nil {
		if err := draft.matches(job, used, s.limits.PayloadBytes); err != nil {
			return nil, err
		}
	}
	job = job.asQueued()
	intent, err := intentDigest(job)
	if err != nil {
		return nil, err
	}
	job.Sent, job.Ended = nil, &endedCopy{Intent: intent, Told: true}
	return s.sealOutbound(master, id, job)
}

// returnTx runs fn in one write transaction and commits what it names.
func (s *Store) returnTx(ctx context.Context, master []byte, fn func(returnTx) (*pendingBody, error)) error {
	var err error
	if s.shared != nil {
		err = s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
			pending, err := fn(returnShared{s, ctx, tx, master})
			if err != nil {
				return err
			}
			return committing(pending)
		})
	} else {
		err = s.returnFile(ctx, master, fn)
	}
	if errors.Is(err, errNothingToReturn) {
		return nil
	}
	if err == nil {
		s.notifyPoolCommit(ctx)
	}
	return err
}

func (s *Store) returnFile(ctx context.Context, master []byte, fn func(returnTx) (*pendingBody, error)) error {
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	pending, err := fn(returnFile{s, ctx, tx, master})
	if err != nil {
		return err
	}
	return commitBody(tx, pending)
}

// UnfinishedOutbound lists, oldest first, the jobs ReturnOutbound may have something to do for
// though no attempt is due: a stopped delivery, one nobody confirmed for unconfirmedLimit, or a
// message everybody refused, or that somebody has while the refusal of another isn't told. A
// delivery claimed by a version that didn't note the time gets
// the full limit from now. A message that waits for its next try at Drafts is left out.
func (s *Store) UnfinishedOutbound(ctx context.Context, now time.Time) ([]string, error) {
	var ids []string
	var err error
	claimed := now.Add(-unconfirmedLimit).Unix()
	if s.shared != nil {
		ids, err = s.unfinishedShared(ctx, now.Unix(), claimed)
	} else {
		ids, err = s.unfinishedFile(ctx, now.Unix(), claimed)
	}
	return slices.DeleteFunc(ids, func(id string) bool { return !ownCopyDue(s.namespace, id) }), err
}

// unfinishedWhere picks them; d is the delivery, o its job.
const unfinishedWhere = `d.state='quarantined' OR (d.state IN ('submitting','uncertain') AND d.next_attempt<=?) OR (d.state='failed' AND d.claim NOT LIKE ` + endedMarks + ` AND (o.sent_reserved=1 OR d.next_attempt=2))` // owedFailed

func (s *Store) unfinishedFile(ctx context.Context, now, claimed int64) ([]string, error) {
	const unnoted = " FROM outbox_deliveries WHERE state IN ('submitting','uncertain') AND next_attempt=0"
	var old bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1"+unnoted+")").Scan(&old); err != nil {
		return nil, err
	}
	if old {
		if _, err := s.db.ExecContext(ctx, "UPDATE outbox_deliveries SET next_attempt=? WHERE state IN ('submitting','uncertain') AND next_attempt=0", now); err != nil {
			return nil, err
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT DISTINCT o.id,o.created_at FROM outbox o JOIN outbox_deliveries d ON d.job=o.id WHERE "+unfinishedWhere+" ORDER BY o.created_at,o.id", claimed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
