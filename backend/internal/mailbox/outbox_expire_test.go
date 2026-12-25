package mailbox

import (
	"context"
	"errors"
	"net/textproto"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// A job with ExpiresAt and no Sent copy (KyCalendar's sealed send) is ended and compacted at
// its expiry whatever state its delivery is in: nothing readable stays, even while held.
func TestNativeOutboxExpiresSealedJobs(t *testing.T) {
	ctx := context.Background()
	at := time.Now().Add(time.Hour)
	sealed := outboxTestJob()
	sealed.Sent = nil
	sealed.ExpiresAt = at.Unix()
	for _, state := range []string{"queued", "quarantined", "retryable", "uncertain", "submitting", "accepted"} {
		t.Run(state, func(t *testing.T) {
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, sealed))
			whole := outboxCiphertext(t, s, outboxTestID)
			switch state {
			case "quarantined":
				must(t, s.QuarantineOutbound(ctx, outboxTestID, 0))
			case "retryable", "uncertain", "submitting", "accepted":
				_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
				must(t, err)
				var submission error = &textproto.Error{Code: 451, Msg: "later"}
				switch state {
				case "uncertain":
					submission = mailmsg.ErrSMTPAcceptanceUncertain
				case "accepted":
					submission = nil
				}
				if state != "submitting" {
					must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, submission))
				}
			}
			if _, done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(-time.Second)); state != "accepted" && (done || !errors.Is(err, ErrOutbound)) {
				t.Fatal("expired before ExpiresAt", done, err)
			}
			end, done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at)
			must(t, err)
			if state == "submitting" {
				// An in-flight claim gets its grace, then is ended too.
				if done || outboxCiphertext(t, s, outboxTestID) != whole {
					t.Fatal("ended a submission inside its grace")
				}
				end, done, err = s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(submittingGrace))
				must(t, err)
			}
			if want := map[string]string{"uncertain": "uncertain", "submitting": "uncertain", "accepted": "accepted"}[state]; end != want {
				t.Fatalf("it had ended as %q, want %q", end, want)
			}
			if !done || outboxCiphertext(t, s, outboxTestID) >= whole {
				t.Fatal("expired job not compacted", done)
			}
			job, statuses, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
			must(t, err)
			if job.Deliveries[0].Raw != nil || job.Deliveries[0].Recipients != nil || len(statuses) != 1 ||
				(statuses[0].State != "failed" && statuses[0].State != "accepted") {
				t.Fatalf("expired job still readable: %+v %+v", job, statuses)
			}
			outboxUsage(t, s)
			if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
				t.Fatal("expired job still scheduled", pending, err)
			}
			if _, done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at); !done || err != nil {
				t.Fatal("second expiry", done, err)
			}
		})
	}
	t.Run("never expires other jobs", func(t *testing.T) {
		for name, job := range map[string]OutboundJob{"no expiry": func() OutboundJob { j := sealed; j.ExpiresAt = 0; return j }(), "with Sent": func() OutboundJob { j := outboxTestJob(); j.ExpiresAt = at.Unix(); return j }()} {
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
			whole := outboxCiphertext(t, s, outboxTestID)
			if _, done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(48*time.Hour)); done || !errors.Is(err, ErrOutbound) || outboxCiphertext(t, s, outboxTestID) != whole {
				t.Fatal(name, "expired", done, err)
			}
		}
	})
	t.Run("absent job", func(t *testing.T) {
		s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
		if _, done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at); !done || err != nil {
			t.Fatal("absent job", done, err)
		}
	})
}

// A newer calendar message ends the older one in the transaction that stores it: an unsent one
// ends, one that is being sent stops the newer one, and whatever stops the newer one leaves the
// older as it was.
func TestNativeOutboxSupersedes(t *testing.T) {
	ctx := context.Background()
	const newID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	for state, want := range map[string]string{"queued": "failed", "retryable": "failed", "submitting": "submitting", "accepted": "accepted", "uncertain": "uncertain", "gone": ""} {
		t.Run(state, func(t *testing.T) {
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			job := outboxTestJob()
			job.Sent, job.ExpiresAt, job.Calendar = nil, time.Now().Add(time.Hour).Unix(), "outside"
			if state != "gone" {
				must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
			}
			if state != "queued" && state != "gone" {
				_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
				must(t, err)
				switch state {
				case "retryable":
					must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, &textproto.Error{Code: 451, Msg: "later"}))
				case "uncertain":
					must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, mailmsg.ErrSMTPAcceptanceUncertain))
				case "accepted":
					must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
				}
			}
			now := func() string {
				_, statuses, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
				if state == "gone" {
					return ""
				}
				must(t, err)
				return statuses[0].State
			}
			before := now()
			newer := job
			newer.Supersedes = []string{outboxTestID}
			tooLarge := newer
			tooLarge.Sent = make([]byte, testLimits.MessageBytes+1)
			if err := s.QueueOutbound(ctx, outboxMaster, newID, tooLarge); err == nil || now() != before {
				t.Fatal("a refused message ended the older one", err, now())
			}
			err := s.QueueOutbound(ctx, outboxMaster, newID, newer)
			stored, existsErr := s.HasOutbound(ctx, newID)
			must(t, existsErr)
			if busy := state == "submitting"; errors.Is(err, ErrOutboundBusy) != busy || stored == busy || !busy && err != nil {
				t.Fatal(stored, err)
			}
			if got := now(); got != want {
				t.Fatalf("the older one is %q, want %q", got, want)
			}
		})
	}
}
