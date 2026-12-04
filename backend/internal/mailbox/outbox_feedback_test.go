package mailbox

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

func TestNativeOutboxAccountingIsDurableLocalWork(t *testing.T) {
	for _, sent := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-sent", true: "sent-filed"}[sent], func(t *testing.T) {
			ctx := context.Background()
			dir := filepath.Join(t.TempDir(), "mailbox")
			s := openTest(t, dir, testOwner, testLimits)
			job := independentJob()
			job.Deliveries = job.Deliveries[:1]
			if !sent {
				job.Sent = nil
			}
			must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
			_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
			must(t, err)
			id := strings.Repeat("a", 48)
			must(t, s.CompleteTrackedOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil, id))
			if sent {
				_, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
				must(t, err)
			}
			must(t, s.Close())
			s = openTest(t, dir, testOwner, testLimits)
			pending, err := s.PendingOutbound(ctx, 10)
			must(t, err)
			hint, err := HasPendingOutbound(ctx, dir)
			must(t, err)
			if len(pending) != 1 || pending[0] != outboxTestID || !hint {
				t.Fatal("accepted accounting was not discovered", pending, hint)
			}
			stored, statuses, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
			must(t, err)
			if stored.intent != nil || statuses[0].State != "accepted" {
				t.Fatal("accounting compacted early or changed SMTP state", statuses)
			}
			relay := mailmsg.DomainRelay{Mode: "direct", Generation: outboxGeneration, Domains: []string{"example.test"}, Issuer: testOwner.Issuer, Host: "mail.example.test"}
			_, err = ValidateOutboundSnapshot(ctx, snapshotFile(t, filepath.Join(dir, "mailbox.db")), outboxMaster, relay)
			must(t, err)
			_, err = s.db.ExecContext(ctx, "UPDATE outbox_feedback SET id='invalid'")
			must(t, err)
			if _, err := ValidateOutboundSnapshot(ctx, snapshotFile(t, filepath.Join(dir, "mailbox.db")), outboxMaster, relay); err == nil {
				t.Fatal("snapshot accepted corrupt accounting metadata")
			}
			_, err = s.db.ExecContext(ctx, "UPDATE outbox_feedback SET id=?", id)
			must(t, err)
			if _, _, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration); err == nil {
				t.Fatal("accounting work authorized SMTP retry")
			}
			must(t, s.AcknowledgeOutboundFeedback(ctx, outboxMaster, outboxTestID, 0, strings.Repeat("b", 48)))
			feedback, err := s.PendingOutboundFeedback(ctx, outboxTestID)
			must(t, err)
			if len(feedback) != 1 || feedback[0].ID != id {
				t.Fatal("wrong acknowledgment erased work", feedback)
			}
			must(t, s.AcknowledgeOutboundFeedback(ctx, outboxMaster, outboxTestID, 0, id))
			must(t, s.AcknowledgeOutboundFeedback(ctx, outboxMaster, outboxTestID, 0, id))
			pending, err = s.PendingOutbound(ctx, 10)
			must(t, err)
			stored, _, _, err = s.ReadOutbound(ctx, outboxMaster, outboxTestID)
			must(t, err)
			if len(pending) != 0 || stored.intent == nil {
				t.Fatal("accounted job was not settled and compacted", pending)
			}
			oldSnapshot := snapshotFile(t, filepath.Join(dir, "mailbox.db"))
			oldDB, err := sql.Open("sqlite", oldSnapshot)
			must(t, err)
			_, err = oldDB.ExecContext(ctx, "DROP TABLE outbox_feedback")
			must(t, err)
			must(t, oldDB.Close())
			_, err = ValidateOutboundSnapshot(ctx, oldSnapshot, outboxMaster, relay)
			must(t, err)
		})
	}
}
