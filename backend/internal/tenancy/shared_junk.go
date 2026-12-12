package tenancy

import (
	"context"
	"crypto/rand"
	"database/sql"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// AuthorizeSharedJunk commits the batch before any mailbox writer runs.
// A later revocation cannot retract committed work. The reference and
// change watermark fence each authorization to the observed copy.
func AuthorizeSharedJunk(ctx context.Context, db *sql.DB, k state.ReportKey, moves []state.ReportMove) error {
	tx, err := db.BeginTx(pgdialect.ReportWrite(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = state.LockSharedReport(ctx, tx, k); err != nil {
		return err
	}
	for i := range moves {
		m := &moves[i]
		m.Actor, m.Owner, m.Mailbox = k.Actor, k.Owner, k.Mailbox
		m.SharedToken = rand.Text()
		_, err = tx.ExecContext(ctx, `INSERT INTO shared_junk_moves(token,mailbox,actor,owner_id,message_id,reference_generation,revision,undo,next_attempt_at)
 VALUES(?,?,?,?,?,?,?,?,unixepoch()+120)`, m.SharedToken, m.Mailbox, m.Actor, m.Owner, m.Message, m.Reference, m.Generation, m.Undo)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func PendingSharedJunk(ctx context.Context, db *sql.DB) ([]state.ReportMove, error) {
	rows, err := db.QueryContext(ctx, `SELECT token,mailbox,actor,owner_id,message_id,reference_generation,revision,undo
 FROM shared_junk_moves WHERE next_attempt_at<=unixepoch() ORDER BY next_attempt_at,token LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []state.ReportMove
	for rows.Next() {
		var m state.ReportMove
		if err = rows.Scan(&m.SharedToken, &m.Mailbox, &m.Actor, &m.Owner, &m.Message, &m.Reference, &m.Generation, &m.Undo); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func FinishSharedJunk(ctx context.Context, db *sql.DB, m state.ReportMove, retry bool) error {
	q := "DELETE FROM shared_junk_moves"
	if retry {
		q = "UPDATE shared_junk_moves SET next_attempt_at=unixepoch()+120"
	}
	_, err := db.ExecContext(ctx, q+" WHERE token=? AND reference_generation=? AND revision=?", m.SharedToken, m.Reference, m.Generation)
	return err
}
