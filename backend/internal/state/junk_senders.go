package state

import (
	"context"
	"database/sql"
	"errors"
)

type JunkSender struct {
	ID     string `json:"id"`
	Sender string `json:"sender"`
}

func (s *Store) JunkSenders(ctx context.Context, actor string) ([]JunkSender, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,sender FROM junk_senders WHERE actor_account_id=? ORDER BY sender", actor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JunkSender{}
	for rows.Next() {
		var item JunkSender
		if err = rows.Scan(&item.ID, &item.Sender); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
func (s *Store) JunkSenderMatches(ctx context.Context, actor, sender string) (bool, error) {
	var match bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM junk_senders WHERE actor_account_id=? AND sender=?)", actor, sender).Scan(&match)
	return match, err
}

func ensureSender(ctx context.Context, tx *sql.Tx, actor, sender string) (string, error) {
	// The actor meter row also serializes distinct-address admission.
	var id string
	err := tx.QueryRowContext(ctx, `INSERT INTO junk_senders VALUES(?,?,?)
 ON CONFLICT(actor_account_id,sender) DO UPDATE SET sender=excluded.sender RETURNING id`, actor, sender, randomReportID()).Scan(&id)
	if err != nil {
		return "", err
	}
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM junk_senders WHERE actor_account_id=?", actor).Scan(&n); err != nil {
		return "", err
	}
	if n > 500 {
		return "", JunkLimit
	}
	return id, nil
}
func unlinkSender(ctx context.Context, tx *sql.Tx, actor, id, intent string) error {
	var locked string
	err := tx.QueryRowContext(ctx, "SELECT id FROM junk_senders WHERE actor_account_id=? AND id=?"+reportForUpdate(), actor, id).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if intent == "" {
		_, err = tx.ExecContext(ctx, `UPDATE spam_report_intents SET junk_state='removed_by_user',junk_sender_id=NULL
  WHERE actor_account_id=? AND junk_sender_id=?`, actor, id)
		if err == nil {
			_, err = tx.ExecContext(ctx, "DELETE FROM junk_sender_links WHERE junk_sender_id=?", id)
		}
	} else {
		_, err = tx.ExecContext(ctx, "DELETE FROM junk_sender_links WHERE junk_sender_id=? AND intent_id=?", id, intent)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM junk_senders WHERE id=? AND NOT EXISTS(SELECT 1 FROM junk_sender_links WHERE junk_sender_id=?)", id, id)
	return err
}
func (s *Store) DeleteJunkSender(ctx context.Context, actor, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = unlinkSender(ctx, tx, actor, id, ""); err != nil {
		return err
	}
	return tx.Commit()
}
