package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/textproto"
	"path/filepath"
	"slices"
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

func returnNoticeForTest(job OutboundJob, r Returned) []byte {
	what := fmt.Sprintf("ended %v others %v draft %v", slices.Sorted(maps.Keys(r.Was)), r.Others, r.Draft)
	if !r.Kept.IsZero() {
		what += " kept"
	}
	if r.Gone {
		what += " gone"
	}
	if r.Cut {
		what += " cut"
	}
	if r.TooLarge {
		what += " too large"
	}
	return fmt.Appendf(nil, "From: alice@example.test\r\nTo: alice@example.test\r\nSubject: %s\r\nDate: Tue, 22 Dec 2026 11:00:00 +0000\r\n\r\nx\r\n", what)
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
						if strings.Contains(messages[i].Subject, "draft true") {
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
	now := time.Now()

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
		err := a.ReturnOutbound(dying, outboxMaster, outboxTestID, all, now, func(job OutboundJob, r Returned) []byte {
			kill() // everything is written but the notice; nothing is committed
			return returnNoticeForTest(job, r)
		})
		if err == nil {
			t.Fatal("a killed worker reports success")
		}
		state("queued", "queued", "queued")
		if pending, err := b.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
			t.Fatalf("the next pass doesn't find it: %v %v", pending, err)
		}
		must(t, b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
		must(t, b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest)) // nothing is left to end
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
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, refused, now, func(job OutboundJob, r Returned) []byte {
			go func() { second <- act() }()
			select {
			case err := <-second:
				t.Errorf("the second worker didn't wait: %v", err)
				second <- err
			case <-time.After(200 * time.Millisecond):
			}
			return returnNoticeForTest(job, r)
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
			err := b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest)
			if errors.Is(err, ErrOutbound) { // it had prepared for another state: the next pass
				err = b.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest)
			}
			return err
		}))
		state("failed", "failed", "failed", draft, "INBOX: ended [0] others true draft false", "INBOX: ended [1 2] others false draft true")
	})
	t.Run("what is being sent goes on", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, 1, outboxGeneration)
		must(t, err)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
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
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, []int{0}, now, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	t.Run("without a copy", func(t *testing.T) {
		a, _, state := start(t, returnJob(""))
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
		state("failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false")
	})
	t.Run("an automatic reply ends untold", func(t *testing.T) {
		job := returnJob("the reply")
		job.AutoReply = true
		a, _, state := start(t, job)
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, func(OutboundJob, Returned) []byte { return nil }))
		state("failed", "failed", "failed")
		if job, _, _, err := a.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || len(job.Sent) != 0 || len(job.Deliveries[0].Raw) != 0 {
			t.Errorf("kept %d and %d bytes, %v", len(job.Sent), len(job.Deliveries[0].Raw), err)
		}
	})
	t.Run("no room anywhere", func(t *testing.T) {
		a, _, state := start(t, returnJob(strings.Repeat("a line of the message\r\n", 400)))
		SetPoolCheck(func(context.Context, Owner, int64) error { return ErrPoolFull })
		t.Cleanup(func() { SetPoolCheck(nil) })
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	// A copy that never fits ends at once, also one that an older version kept and tried again
	// each hour: that left the same rows as a key that can't be used.
	for name, fits := range map[string]int{"never fits": 0, "never fits whole": 2000} {
		for _, kept := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, kept before %v", name, kept), func(t *testing.T) {
				usable, limit := !kept, int64(0)
				t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
					if IsOwnCopy(ctx) && !usable {
						return nil, nil, nil, ErrOwnCopyUnsealable
					}
					if IsOwnCopy(ctx) && fits == 0 {
						return nil, nil, nil, ErrSealTooLarge
					}
					if IsOwnCopy(ctx) && len(raw) > fits {
						return make([]byte, limit+1), nil, func() {}, nil
					}
					return raw, nil, func() {}, nil
				}))
				a, b, state := start(t, returnJob(strings.Repeat("a line of the message\r\n", 400)))
				limit = a.limits.MessageBytes
				for sequence := range 3 {
					_, claim, err := a.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
					must(t, err)
					must(t, a.CompleteOutbound(ctx, outboxMaster, outboxTestID, sequence, claim, &textproto.Error{Code: 552, Msg: "too large"}))
				}
				want, notices := []string{"failed", "failed", "failed"}, []string(nil)
				if kept {
					must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now, returnNoticeForTest))
					notices = append(notices, "INBOX: ended [0 1 2] others false draft false kept")
					state(append(want, notices...)...)
					usable = true
				}
				if fits > 0 {
					want, notices = append(want, draft), append(notices, "INBOX: ended [0 1 2] others false draft true cut too large")
				} else {
					notices = append(notices, "INBOX: ended [0 1 2] others false draft false gone too large")
				}
				for range 2 {
					must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now.Add(time.Hour), returnNoticeForTest))
					state(append(want, notices...)...)
				}
				if job, _, _, err := b.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || len(job.Sent) != 0 || len(job.Deliveries[0].Raw) != 0 {
					t.Errorf("kept %d and %d bytes, %v", len(job.Sent), len(job.Deliveries[0].Raw), err)
				}
				if ids, err := b.UnfinishedOutbound(ctx, now.Add(365*oneDay)); err != nil || len(ids) != 0 {
					t.Errorf("a pass reads it again: %v %v", ids, err)
				}
			})
		}
	}
	for name, refusal := range map[string]error{"the own key can't be used": ErrOwnCopyUnsealable, "the own key is never usable again": ErrOwnCopyUnsealable} {
		t.Run(name, func(t *testing.T) {
			usable := false
			t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
				if IsOwnCopy(ctx) && !usable {
					return nil, nil, nil, refusal
				}
				return raw, nil, func() {}, nil
			}))
			a, _, state := start(t, returnJob("text"))
			must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
			kept := []string{"failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false kept"}
			state(kept...)
			must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now.Add(UnsentKeepFor-time.Hour), returnNoticeForTest))
			state(kept...) // told once
			must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("text")))
			if ids, err := a.UnfinishedOutbound(ctx, now); err != nil || len(ids) != 0 {
				t.Errorf("tried again at once: %v %v", ids, err)
			}
			ownCopyRetries.Delete(a.namespace + "/" + outboxTestID)
			if ids, err := a.UnfinishedOutbound(ctx, now); err != nil || len(ids) != 1 {
				t.Errorf("never tried again: %v %v", ids, err)
			}
			if name == "the own key is never usable again" {
				for day := range unsentKeepDays {
					state(kept...)
					must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now.Add(time.Duration(day+1)*oneDay), returnNoticeForTest))
				}
				state(append(kept, "INBOX: ended [0 1 2] others false draft false gone")...)
			} else {
				usable = true
				must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now.Add(time.Hour), returnNoticeForTest))
				state(append([]string{"failed", "failed", "failed", draft}, "INBOX: ended [0 1 2] others false draft false kept", "INBOX: ended [0 1 2] others false draft true")...)
			}
			if job, _, _, err := a.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || len(job.Sent) != 0 || len(job.Deliveries[0].Raw) != 0 {
				t.Errorf("kept %d and %d bytes, %v", len(job.Sent), len(job.Deliveries[0].Raw), err)
			}
			must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("text")))
		})
	}
	for _, listed := range []bool{false, true} {
		t.Run(fmt.Sprintf("only counted days delete it, listed %v", listed), func(t *testing.T) {
			t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
				if IsOwnCopy(ctx) {
					return nil, nil, nil, ErrOwnCopyUnsealable
				}
				return raw, nil, func() {}, nil
			}))
			a, b, state := start(t, returnJob("text"))
			kept := []string{"failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false kept"}
			if listed {
				for sequence := range 3 {
					must(t, a.QuarantineOutbound(ctx, outboxTestID, sequence))
				}
				_, err := a.TellUnsent(ctx, outboxMaster, []string{outboxTestID}, now, func(jobs []OutboundJob, r []Returned) []byte { return returnNoticeForTest(jobs[0], r[0]) })
				must(t, err)
				kept[3] = "INBOX: ended [0 1 2] others false draft false"
			} else {
				must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
			}
			at := now
			pass := func(later time.Duration, days int) {
				t.Helper()
				at = at.Add(later)
				must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, at, returnNoticeForTest))
				state(kept...)
				if job, _, _, err := b.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || job.Days != days {
					t.Errorf("%d days counted, want %d (%v)", job.Days, days, err)
				}
			}
			pass(31*oneDay, 1) // the clock jumps, or nobody looked for a month
			pass(time.Hour, 1)
			pass(-31*oneDay, 1) // and back
			pass(23*time.Hour, 1)
			pass(time.Hour, 2)
			pass(31*oneDay, 3)
			pass(-40*oneDay, 3)
			for day := 4; day < unsentKeepDays; day++ {
				pass(oneDay, day)
			}
			pass(23*time.Hour, unsentKeepDays-1)
			must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, at.Add(time.Hour), returnNoticeForTest))
			state(append(kept, "INBOX: ended [0 1 2] others false draft false gone")...)
			must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("text")))
		})
	}
	finish := func(t *testing.T, s *Store, now time.Time) {
		t.Helper()
		ids, err := s.UnfinishedOutbound(ctx, now)
		must(t, err)
		for _, id := range ids {
			must(t, s.ReturnOutbound(ctx, outboxMaster, id, nil, now, returnNoticeForTest))
		}
	}
	refusal := &textproto.Error{Code: 550, Msg: "no"}
	t.Run("nobody confirmed it for a day", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		var claims []string
		for sequence := range 3 {
			_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
			must(t, err)
			claims = append(claims, claim)
		}
		must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claims[0], errors.New("the line went dead")))
		must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, 1, claims[1], refusal))
		finish(t, a, now.Add(unconfirmedLimit-time.Hour))
		state("uncertain", "failed", "submitting")
		late := now.Add(unconfirmedLimit + time.Hour)
		finish(t, a, late)
		ended := []string{"failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true"}
		state(ended...)
		// The answer that comes after all changes nothing.
		if err := b.CompleteOutbound(ctx, outboxMaster, outboxTestID, 2, claims[2], nil); !errors.Is(err, ErrOutbound) {
			t.Errorf("a late confirmation: %v", err)
		}
		must(t, b.ReleaseOutbound(ctx, outboxTestID, 2, claims[2]))
		finish(t, a, late)
		state(ended...)
	})
	t.Run("deferred", func(t *testing.T) {
		a, b, _ := start(t, returnJob("text"))
		for sequence, answer := range []error{nil, &textproto.Error{Code: 451, Msg: "later"}} {
			_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
			must(t, err)
			must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, sequence, claim, answer))
		}
		pauses := func(want ...int64) {
			t.Helper()
			_, statuses, _, err := a.ReadOutbound(ctx, outboxMaster, outboxTestID)
			must(t, err)
			for i, st := range statuses {
				left := st.NextAttempt
				if left != 0 {
					left -= time.Now().Unix()
				}
				if left > want[i]+2 || left < want[i]-20 || st.Attempts != []int{1, 1, 0}[i] {
					t.Errorf("%d: %+v, due in %d s, want %d", i, st, left, want[i])
				}
			}
		}
		must(t, a.DeferOutbound(ctx, outboxTestID, 4*time.Minute))
		pauses(0, 240, 240)
		must(t, b.DeferOutbound(ctx, outboxTestID, 30*time.Second)) // never earlier
		pauses(0, 240, 240)
		if _, _, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, 2, outboxGeneration); !errors.Is(err, ErrOutbound) {
			t.Errorf("claimed too early: %v", err)
		}
		if err := a.DeferOutbound(ctx, outboxTestID, 0); !errors.Is(err, ErrOutbound) {
			t.Errorf("no pause: %v", err)
		}
	})
	t.Run("somebody has it", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		for sequence, answer := range []error{nil, errors.New("the line went dead"), refusal} {
			_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
			must(t, err)
			must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, sequence, claim, answer))
		}
		finish(t, a, now) // the refusal waits for the other, so that one notice names both
		state("accepted", "uncertain", "failed")
		finish(t, a, now.Add(unconfirmedLimit+time.Hour))
		state("accepted", "failed", "failed", "INBOX: ended [1 2] others true draft false")
		if _, err := b.FileOutboundSent(ctx, outboxMaster, outboxTestID); err != nil {
			t.Errorf("the Sent copy: %v", err)
		}
	})
	answer := func(t *testing.T, s *Store, answers ...error) {
		t.Helper()
		for sequence, answer := range answers {
			_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
			must(t, err)
			must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, sequence, claim, answer))
		}
	}
	// settled reports whether the job has given up its text and recipients and is left alone.
	settled := func(t *testing.T, s *Store) bool {
		t.Helper()
		job, _, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
		must(t, err)
		ids, err := s.UnfinishedOutbound(ctx, now)
		must(t, err)
		if whole := job.intent == nil; whole != (len(ids) == 1) {
			t.Errorf("whole %v, but the next pass finds %v", whole, ids)
		}
		return job.intent != nil
	}
	for name, sent := range map[string]string{"one refused, somebody has it": "text", "the same without a copy": ""} {
		t.Run(name, func(t *testing.T) {
			a, b, state := start(t, returnJob(sent))
			answer(t, b, nil, refusal, nil)
			if sent != "" {
				_, err := b.FileOutboundSent(ctx, outboxMaster, outboxTestID)
				must(t, err)
			}
			state("accepted", "failed", "accepted")
			if settled(t, a) {
				t.Fatal("its recipients are gone, and nobody was told")
			}
			dying, kill := context.WithCancel(ctx)
			if err := a.ReturnOutbound(dying, outboxMaster, outboxTestID, nil, now, func(job OutboundJob, r Returned) []byte {
				kill()
				return returnNoticeForTest(job, r)
			}); err == nil || settled(t, b) {
				t.Fatal("a killed worker:", err)
			}
			state("accepted", "failed", "accepted")
			must(t, during(t, a, nil, func() error {
				return b.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now, returnNoticeForTest)
			}))
			finish(t, b, now)
			state("accepted", "failed", "accepted", "INBOX: ended [1] others true draft false")
			if !settled(t, a) {
				t.Error("told, and still whole")
			}
			must(t, a.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob(sent)))
		})
	}
	for name, change := range map[string]func(*OutboundJob){
		"an automatic reply": func(j *OutboundJob) { j.AutoReply = true },
		"system mail":        func(j *OutboundJob) { j.System = true },
		"calendar mail":      func(j *OutboundJob) { j.Calendar = "someone" },
		"mail with an end":   func(j *OutboundJob) { j.ExpiresAt = now.Add(time.Hour).Unix() },
	} {
		t.Run("one refused of "+name, func(t *testing.T) {
			job := returnJob("")
			change(&job)
			a, b, state := start(t, job)
			answer(t, b, nil, refusal, nil)
			if !settled(t, a) {
				t.Error("it stays whole")
			}
			finish(t, a, now)
			state("accepted", "failed", "accepted")
		})
	}
	t.Run("stopped, and refused by the first of a whole message", func(t *testing.T) {
		job := returnJob("text")
		job.Independent = false
		a, b, state := start(t, job)
		_, claim, err := b.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
		must(t, err)
		must(t, b.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, refusal))
		must(t, b.QuarantineOutbound(ctx, outboxTestID, 1))
		finish(t, a, now)
		state("failed", "failed", "failed", draft, "INBOX: ended [0 1 2] others false draft true")
	})
	t.Run("many share a notice", func(t *testing.T) {
		a, b, state := start(t, returnJob("text"))
		ids := []string{outboxTestID}
		for i := range 3 {
			ids = append(ids, fmt.Sprintf("%08d-0000-4000-8000-000000000000", i))
			job := returnJob("text")
			if i == 2 {
				job.Sent = nil
			}
			must(t, a.QueueOutbound(ctx, outboxMaster, ids[i+1], job))
		}
		for _, id := range ids {
			for sequence := range 3 {
				must(t, b.QuarantineOutbound(ctx, id, sequence))
			}
		}
		listed := 0
		list := func(jobs []OutboundJob, r []Returned) []byte {
			listed += len(jobs)
			return returnNoticeForTest(jobs[0], r[0])
		}
		more, err := a.TellUnsent(ctx, outboxMaster, ids, now, list)
		if err != nil || more || listed != 4 {
			t.Errorf("told %d, more %v, %v", listed, more, err)
		}
		// A stop here loses nothing: they are told and still whole.
		state("failed", "failed", "failed", "INBOX: ended [0 1 2] others false draft false")
		if more, err := b.TellUnsent(ctx, outboxMaster, ids, now, list); err != nil || more || listed != 4 {
			t.Errorf("told again: %d, %v, %v", listed, more, err)
		}
		finish(t, b, now)
		state("failed", "failed", "failed", draft, draft, draft, "INBOX: ended [0 1 2] others false draft false")
	})
	t.Run("the draft is sealed", func(t *testing.T) {
		t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
			return append([]byte("Subject: sealed\r\n\r\n"), bytes.Repeat([]byte("z"), len(raw))...), nil, func() {}, nil
		}))
		a, b, state := start(t, returnJob("readable text"))
		must(t, a.ReturnOutbound(ctx, outboxMaster, outboxTestID, all, now, returnNoticeForTest))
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

// An older version drops the recipients of a refusal as soon as the job is finished. Nobody can be
// named then, and the job stays as it is.
func TestRefusalDroppedByAnOlderVersion(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("")))
	for sequence, answer := range []error{&textproto.Error{Code: 550, Msg: "no"}, nil, nil} {
		_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, sequence, outboxGeneration)
		must(t, err)
		must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, sequence, claim, answer))
		if sequence == 0 { // so that the job is made smaller as before
			_, err := s.db.Exec("UPDATE outbox_deliveries SET next_attempt=? WHERE state='failed'", toldFailed)
			must(t, err)
		}
	}
	_, err := s.db.Exec("UPDATE outbox_deliveries SET next_attempt=0")
	must(t, err)
	if job, _, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID); err != nil || job.intent == nil {
		t.Fatal("still whole", err)
	}
	if ids, err := s.UnfinishedOutbound(ctx, now); err != nil || len(ids) != 0 {
		t.Error("found:", ids, err)
	}
	must(t, s.ReturnOutbound(ctx, outboxMaster, outboxTestID, nil, now, func(OutboundJob, Returned) []byte {
		t.Error("told without a name")
		return nil
	}))
}

// A delivery claimed before the time was noted gets the full limit from its first look.
func TestUnfinishedOldClaim(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, returnJob("text")))
	if _, err := s.db.Exec("UPDATE outbox_deliveries SET state='uncertain',attempts=1,claim=?", outboxGeneration); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		at   time.Duration
		want int
	}{{0, 0}, {unconfirmedLimit - time.Hour, 0}, {unconfirmedLimit + time.Hour, 1}} {
		if ids, err := s.UnfinishedOutbound(ctx, now.Add(step.at)); err != nil || len(ids) != step.want {
			t.Errorf("after %v: %v %v", step.at, ids, err)
		}
	}
}
