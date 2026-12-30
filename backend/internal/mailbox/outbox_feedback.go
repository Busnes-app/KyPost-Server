package mailbox

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
)

const outboxFeedbackSchema = `
CREATE TABLE IF NOT EXISTS outbox_feedback (
 job TEXT NOT NULL, sequence INTEGER NOT NULL, id TEXT NOT NULL,
 PRIMARY KEY(job,sequence),
 FOREIGN KEY(job,sequence) REFERENCES outbox_deliveries(job,sequence) ON DELETE CASCADE
);
`

// CompleteTrackedOutbound commits accounting work with confirmed acceptance.
// Accounting failure must not turn accepted SMTP into a new network attempt.
func (s *Store) CompleteTrackedOutbound(ctx context.Context, master []byte, id string, sequence int, claim string, submission error, feedbackID string) error {
	if !directfeedback.ValidID(feedbackID) {
		return ErrOutbound
	}
	return s.completeOutbound(ctx, master, id, sequence, claim, submission, feedbackID)
}

type OutboundFeedback struct {
	Sequence int
	ID       string
}

func (s *Store) PendingOutboundFeedback(ctx context.Context, id string) ([]OutboundFeedback, error) {
	if s.shared != nil {
		return s.pendingOutboundFeedbackShared(ctx, id)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT f.sequence,f.id,d.state FROM outbox_feedback f
 LEFT JOIN outbox_deliveries d ON d.job=f.job AND d.sequence=f.sequence WHERE f.job=? ORDER BY f.sequence LIMIT 101`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []OutboundFeedback
	for rows.Next() {
		var f OutboundFeedback
		var state sql.NullString
		if err := rows.Scan(&f.Sequence, &f.ID, &state); err != nil {
			return nil, err
		}
		if f.Sequence < 0 || f.Sequence >= 100 || !directfeedback.ValidID(f.ID) || state.String != "accepted" || len(result) >= 100 {
			return nil, ErrOutbound
		}
		result = append(result, f)
	}
	return result, rows.Err()
}

// AcknowledgeOutboundFeedback follows the shared ledger's idempotent commit.
// A crash before this deletion leaves accounting work, never an SMTP claim.
// With a nil master the job isn't read, so a finished one stays whole.
func (s *Store) AcknowledgeOutboundFeedback(ctx context.Context, master []byte, id string, sequence int, feedbackID string) error {
	ctx, done := Sending(ctx)
	defer done()
	if s.shared != nil {
		return s.acknowledgeOutboundFeedbackShared(ctx, master, id, sequence, feedbackID)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM outbox_feedback WHERE job=? AND sequence=? AND id=?`, id, sequence, feedbackID); err != nil {
		return err
	}
	s.compactOutbound(ctx, tx, master, id)
	return tx.Commit()
}
