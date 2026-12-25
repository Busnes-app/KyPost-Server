package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// returnJob goes to three people one by one; sent is its own copy, or "".
func returnJob(sent string) OutboundJob {
	job := outboxTestJob()
	raw := job.Deliveries[0].Raw
	job.Independent, job.Deliveries, job.Sent = true, nil, nil
	for i := range 3 {
		job.Deliveries = append(job.Deliveries, OutboundDelivery{Recipients: []string{fmt.Sprintf("r%d@here.test", i)}, Raw: raw})
	}
	if sent != "" {
		job.Sent = []byte("From: alice@example.test\r\nTo: r0@here.test\r\nSubject: own copy\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\n" + sent + "\r\n")
	}
	return job
}

func returnNoticeForTest(job OutboundJob, ended []int, others, draft bool) []byte {
	return fmt.Appendf(nil, "From: alice@example.test\r\nTo: alice@example.test\r\nSubject: ended %v others %v draft %v\r\nDate: Tue, 22 Dec 2026 11:00:00 +0000\r\n\r\nx\r\n", ended, others, draft)
}

// CheckReturnedMail: what ends is told in the same step, whatever crashes or runs beside it.
// open gives a fresh mailbox with two workers on it, usage checks its accounting.
func CheckReturnedMail(t *testing.T, open func(t *testing.T) (a, b *Store, usage func())) {
	ctx := context.Background()
	start := func(t *testing.T, job OutboundJob) (*Store, *Store, func(want ...string)) {
		a, b, usage := open(t)
		must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
		return a, b, func(want ...string) {
			t.Helper()
			var got []string
			_, statuses, _, err := b.ReadOutbound(ctx, outboxMaster, outboxTestID)
			must(t, err)
			for _, st := range statuses {
				got = append(got, st.State)
			}
			var draftID int64
			for _, folder := range []string{"Drafts", "INBOX"} {
				messages, err := b.List(ctx, folder, 0, 10)
				must(t, err)
				for i := len(messages) - 1; i >= 0; i-- {
					got = append(got, folder+": "+messages[i].Subject)
					// The notice carries the server's mark, and says so when the message is in Drafts.
					mark := ""
					if folder == "INBOX" {
						mark = "$KyPostNotice"
						if strings.HasSuffix(messages[i].Subject, "draft true") {
							mark = fmt.Sprintf("$KyPostReturned.%d", draftID)
						}
					} else {
						draftID = messages[i].ID
					}
					if labels := strings.Join(messages[i].Labels, ","); labels != mark {
						t.Errorf("%s: %s is marked %q", folder, messages[i].Subject, labels)
					}
				}
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			usage()
		}
	}
	const draft = "Drafts: own copy"
	all := []int{0, 1, 2}

	t.Run("how far it got", func(t *testing.T) {
		job := returnJob("")
		job.Deliveries = job.Deliveries[:1]
		job.Independent = false
		a, b, _ := start(t, job)
		progress := func(want string, wantOpen bool) {
			t.Helper()
			if got, open, err := b.OutboundProgress(ctx, outboxTestID); err != nil || got != want || open != wantOpen {
				t.Errorf("%q, open %v (%v), want %q, %v", got, open, err, want, wantOpen)
			}
		}
		progress("queued", true)
		if got, open, err := b.OutboundProgress(ctx, "99999999-9999-4999-8999-999999999999"); err != nil || got != "" || open {
			t.Errorf("a job that isn't there: %q %v %v", got, open, err)
		}
		_, claim, err := a.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
		must(t, err)
		progress("submitting", true)
		// Its server stopped: nobody will try again, and nobody knows whether it went out.
		ageSubmission(t, a)
		progress("uncertain", false)
		must(t, a.ReleaseOutbound(ctx, outboxTestID, 0, claim))
		progress("queued", true)
		must(t, a.QuarantineOutbound(ctx, outboxTestID, 0)) // as every waiting job after a restore
		progress("uncertain", false)
	})
	t.Run("a crash before the end changes nothing", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		dying, kill := context.WithCancel(ctx)
		err := a.ReturnOutbound(dying, outboxMaster, outboxTestID, all, func(job OutboundJob, ended []int, others, draft bool) []byte {
			kill() // everything is written but the notice; nothing is committed
			return returnNoticeForTest(job, ended, others, draft)
		})
		if err == nil {
			t.Fatal("a killed worker reports success")
		}
		state("queued", "queued", "queued")
		if pending, err := b.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
			t.Fatalf("the next pass doesn't find it: %v %v", pending, err)
		}
		must(t, b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
		must(t, b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest)) // nothing is left to end
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
		// The job gave up its content, and the same message is still recognised.
		job, _, _, err := a.ReadOutbound(ctx, outboxMaster, outboxTestID)
		if err != nil || len(job.Sent) != 0 || len(job.Deliveries[0].Raw) != 0 {
			t.Errorf("kept %d and %d bytes, %v", len(job.Sent), len(job.Deliveries[0].Raw), err)
		}
		must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("text")))
	})

	// The second worker acts while the first is in the middle of its transaction.
	during := func(t *testing.T, a *Store, refused []int, act func() error) error {
		t.Helper()
		second := make(chan error, 1)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, refused, func(job OutboundJob, ended []int, others, draft bool) []byte {
			go func() { second <- act() }()
			select {
			case err := <-second:
				t.Errorf("the second worker didn't wait: %v", err)
				second <- err
			case <-time.After(200 * time.Millisecond):
			}
			return returnNoticeForTest(job, ended, others, draft)
		}))
		return <-second
	}
	t.Run("a second worker can't send it any more", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		if err := during(t, a, all, func() error {
			_, _, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, 1, outboxGeneration)
			return err
		}); !errors.Is(err, ErrOutbound) {
			t.Errorf("claimed: %v", err)
		}
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	t.Run("two workers tell each person once", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		must(t, during(t, a, []int{0}, func() error {
			err := b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest)
			if errors.Is(err, ErrOutbound) { // it had prepared for another state: the next pass
				err = b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest)
			}
			return err
		}))
		state("failed", "failed", "failed", draft, "INBOX: ended [0] others true draft false", "INBOX: ended [1 2] others false draft true")
	})
	t.Run("what is being sent goes on", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, 1, outboxGeneration)
		must(t, err)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
		state("failed", "submitting", "failed", "INBOX: ended [0 2] others true draft false")
		must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, 1, claim, nil))
		if _, err := b.FileOutboundSent(ctx, outboxMaster, outboxTestID); err != nil {
			t.Errorf("the Sent copy: %v", err)
		}
	})
	t.Run("a message not sent one by one ends as a whole", func(t *testing.T) {
		job := returnJob("text")
		job.Independent = false
		a, _, state := start(t, job)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, []int{0}, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	t.Run("without a copy", func(t *testing.T) {
		a, _, state := start(t, returnJob(""))
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
		state("failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false")
	})
	t.Run("an automatic reply ends untold", func(t *testing.T) {
		job := returnJob("the reply")
		job.AutoReply = true
		a, _, state := start(t, job)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, func(OutboundJob, []int, bool, bool) []byte { return nil }))
		state("failed", "failed", "failed")
		if job, _, _, err := a.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || len(job.Sent) != 0 || len(job.Deliveries[0].Raw) != 0 {
			t.Errorf("kept %d and %d bytes, %v", len(job.Sent), len(job.Deliveries[0].Raw), err)
		}
	})
	t.Run("no room anywhere", func(t *testing.T) {
		a, _, state := start(t, returnJob(strings.Repeat("a line of the message\r\n", 400)))
		SetPoolCheck(func(context.Context, Owner, int64) error { return ErrPoolFull })
		t.Cleanup(func() { SetPoolCheck(nil) })
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	for name, refusal := range map[string]error{"the own key can't be used": ErrOwnCopyUnsealable, "too large once sealed": ErrSealTooLarge} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
				if IsOwnCopy(ctx) {
					return nil, nil, nil, refusal
				}
				return raw, nil, func() {}, nil
			}))
			a, _, state := start(t, returnJob("text"))
			must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
			state("failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false")
		})
	}
	t.Run("the draft is sealed", func(t *testing.T) {
		t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
			return append([]byte("Subject: sealed\r\n\r\n"), bytes.Repeat([]byte("z"), len(raw))...), nil, func() {}, nil
		}))
		a, b, state := start(t, returnJob("readable text"))
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, returnNoticeForTest))
		state("failed", "failed", "failed", "Drafts: sealed", "INBOX: ended [0 1 2] others false draft true")
		drafts, err := b.List(ctx, "Drafts", 0, 1)
		must(t, err)
		if raw, err := b.Raw(ctx, "Drafts", drafts[0].ID); err != nil || bytes.Contains(raw, []byte("readable")) || !drafts[0].Draft {
			t.Errorf("the draft: %q %v %+v", raw, err, drafts[0])
		}
	})
}

func TestReturnedMail(t *testing.T) {
	CheckReturnedMail(t, func(t *testing.T) (*Store, *Store, func()) {
		dir := filepath.Join(t.TempDir(), "mailbox")
		a, b := openTest(t, dir, testOwner, testLimits), openTest(t, dir, testOwner, testLimits)
		return a, b, func() {
			t.Helper()
			var records, used, wantRecords, want int64
			must(t, b.db.QueryRow(`SELECT records,payload_bytes,
 (SELECT count(*) FROM messages)+(SELECT count(*)+coalesce(sum(sent_reserved),0) FROM outbox)+(SELECT count(*) FROM outbox_deliveries),
 (SELECT coalesce(sum(length(raw)),0) FROM messages)+(SELECT coalesce(sum(length(ciphertext)+sent_bytes),0) FROM outbox) FROM usage WHERE id=1`).Scan(&records, &used, &wantRecords, &want))
			if records != wantRecords || used != want {
				t.Errorf("usage %d records, %d bytes; the rows say %d, %d", records, used, wantRecords, want)
			}
		}
	})
}
