package state

import (
	"context"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

func (s *Store) FinishReportMove(ctx context.Context, m ReportMove, result string) error {
	var err error
	switch {
	case !m.Undo && m.Intent == "":
		return nil
	case !m.Undo:
		_, err = s.db.ExecContext(ctx, "UPDATE spam_report_intents SET move_state=? WHERE intent_id=? AND intent_generation=? AND move_state='pending'", result, m.Intent, m.Generation)
	case m.Intent != "":
		_, err = s.db.ExecContext(ctx, "UPDATE spam_report_intents SET undo_move_state='done',undo_move_folder=0 WHERE intent_id=? AND intent_generation=? AND undo_move_state='pending'", m.Intent, m.Generation)
	default:
		_, err = s.db.ExecContext(ctx, `UPDATE spam_report_cancel_fences SET undo_move_state='done' WHERE cell_id=? AND actor_account_id=? AND nonce=? AND fenced_generation=? AND undo_move_state='pending'`, m.Cell, m.Actor, m.Nonce, m.Generation)
	}
	return err
}

func (s *Store) PendingReportMoves(ctx context.Context) ([]ReportMove, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cell_id,actor_account_id,nonce,mailbox_id,receipt_owner_account_id,message_id,
 intent_id,intent_generation,last_active_generation,undo_move_state,undo_move_folder
 FROM spam_report_intents WHERE (intent_status='active' AND move_state='pending') OR undo_move_state='pending'
 UNION ALL SELECT cell_id,actor_account_id,nonce,mailbox_id,receipt_owner_account_id,message_id,
 '',fenced_generation,0,undo_move_state,1 FROM spam_report_cancel_fences WHERE undo_move_state='pending' LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportMove
	for rows.Next() {
		var m ReportMove
		var undo string
		if err = rows.Scan(&m.Cell, &m.Actor, &m.Nonce, &m.Mailbox, &m.Owner, &m.Message, &m.Intent, &m.Generation, &m.LastActive, &undo, &m.Folder); err != nil {
			return nil, err
		}
		m.Undo = undo == "pending"
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) PruneReportFences(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "SELECT cell_id,actor_account_id,nonce FROM spam_report_cancel_fences WHERE undo_move_state='done' AND expires_at<unixepoch() LIMIT 100")
	if err != nil {
		return err
	}
	defer rows.Close()
	var keys []ReportKey
	for rows.Next() {
		var k ReportKey
		if err = rows.Scan(&k.Cell, &k.Actor, &k.Nonce); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, k := range keys {
		if err = s.pruneReportFence(ctx, k); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) pruneReportFence(ctx context.Context, k ReportKey) error {
	tx, err := s.db.BeginTx(pgdialect.ReportWrite(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = k.lock(ctx, tx); err != nil {
		return err
	}
	now, err := reportNow(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM spam_report_cancel_fences WHERE cell_id=? AND actor_account_id=? AND nonce=? AND expires_at<? AND undo_move_state='done'", k.Cell, k.Actor, k.Nonce, now.Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}
