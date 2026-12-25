package mailbox

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// ageSubmission makes the running attempt at outboxTestID older than any attempt can get.
func ageSubmission(t *testing.T, s *Store) {
	t.Helper()
	older := fmt.Sprintf(" SET next_attempt = next_attempt - %d", int(submittingGrace/time.Second)+1)
	if s.shared == nil {
		_, err := s.db.Exec("UPDATE outbox_deliveries" + older)
		must(t, err)
		return
	}
	must(t, s.tx(t.Context(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE kypost_mail.outbox_deliveries"+older+" WHERE org_id = $1 AND mailbox_id = $2 AND job = $3", s.org(), s.mbx(), outboxTestID)
		return err
	}))
}
