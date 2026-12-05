package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// RecordSpamStrike reuses the feedback event ledger and staff-lifted account pause.
// A job counts once. The lift generation prevents old strikes re-pausing an account.
func (s *Store) RecordSpamStrike(ctx context.Context, userID, jobID string, threshold int, now time.Time) error {
	if threshold < 1 || userID == "" || jobID == "" {
		return ErrSendPaused
	}
	now, err := s.SendNow(ctx, now)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESAccount.Key(userID)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var lifts int64
	err = tx.QueryRowContext(ctx, `SELECT lifts FROM ses_pauses WHERE user_id=?`, userID).Scan(&lifts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	hash := sha256.Sum256([]byte(userID + "\x00" + jobID))
	generation := "scan:" + strconv.FormatInt(lifts, 10)
	if _, err = tx.ExecContext(ctx, `DELETE FROM ses_events WHERE user_id=? AND kind='spam_scan' AND at<=?`, userID, now.Unix()-sesWindow); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ses_events(id,user_id,message_id,kind,address,at) VALUES(?,?,?,'spam_scan','',?) ON CONFLICT(id) DO NOTHING`, "scan:"+hex.EncodeToString(hash[:]), userID, generation, now.Unix()); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM ses_events WHERE user_id=? AND kind='spam_scan' AND message_id=? AND at>?`, userID, generation, now.Unix()-sesWindow).Scan(&count); err != nil {
		return err
	}
	if count >= threshold {
		if _, err = tx.ExecContext(ctx, `INSERT INTO ses_pauses(user_id,paused,at,lifted_at,lifts,reason,lifted_by) VALUES(?,1,?,0,0,'outbound spam safety strikes','') ON CONFLICT(user_id) DO UPDATE SET paused=1,at=excluded.at,reason=excluded.reason WHERE ses_pauses.paused=0 AND ses_pauses.lifts=?`, userID, now.Unix(), lifts); err != nil {
			return err
		}
	}
	return tx.Commit()
}
