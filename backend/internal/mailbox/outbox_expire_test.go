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
			if done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(-time.Second)); state != "accepted" && (done || !errors.Is(err, ErrOutbound)) {
				t.Fatal("expired before ExpiresAt", done, err)
			}
			done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at)
			must(t, err)
			if state == "submitting" {
				// An in-flight claim gets its grace, then is ended too.
				if done || outboxCiphertext(t, s, outboxTestID) != whole {
					t.Fatal("ended a submission inside its grace")
				}
				done, err = s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(submittingGrace))
				must(t, err)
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
			if done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at); !done || err != nil {
				t.Fatal("second expiry", done, err)
			}
		})
	}
	t.Run("never expires other jobs", func(t *testing.T) {
		for name, job := range map[string]OutboundJob{"no expiry": func() OutboundJob { j := sealed; j.ExpiresAt = 0; return j }(), "with Sent": func() OutboundJob { j := outboxTestJob(); j.ExpiresAt = at.Unix(); return j }()} {
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
			whole := outboxCiphertext(t, s, outboxTestID)
			if done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at.Add(48*time.Hour)); done || !errors.Is(err, ErrOutbound) || outboxCiphertext(t, s, outboxTestID) != whole {
				t.Fatal(name, "expired", done, err)
			}
		}
	})
	t.Run("absent job", func(t *testing.T) {
		s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
		if done, err := s.ExpireOutbound(ctx, outboxMaster, outboxTestID, at); !done || err != nil {
			t.Fatal("absent job", done, err)
		}
	})
}
