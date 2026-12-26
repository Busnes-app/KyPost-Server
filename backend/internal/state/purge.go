package state

import (
	"context"
	"strings"
	"time"
)

// The root store's tables keyed by an account's user_id (tenancy design, Store inventory,
// class D): the org purge deletes, then counts, their rows.
var (
	purgeDeletes = []string{
		`DELETE FROM junk_sender_links WHERE actor_account_id=?`,
		`DELETE FROM junk_senders WHERE actor_account_id=?`,
		`DELETE FROM actor_daily_report_meters WHERE actor_account_id=?`,
		`DELETE FROM spam_report_cancel_fences WHERE actor_account_id=?`,
		`DELETE FROM spam_report_cancel_fences WHERE receipt_owner_account_id=?`,
		`DELETE FROM spam_report_intents WHERE actor_account_id=?`,
		`DELETE FROM spam_report_intents WHERE receipt_owner_account_id=?`,
		`DELETE FROM agent_tokens WHERE user_id = ?`, `DELETE FROM scheduled_sends WHERE user_id = ?`,
		`DELETE FROM send_ledger WHERE user_id = ?`, `DELETE FROM sessions WHERE user_id = ?`,
		`DELETE FROM session_revocations WHERE user_id = ?`, `DELETE FROM auth_challenges WHERE user_id = ?`,
		`DELETE FROM import_jobs WHERE user_id = ?`, `DELETE FROM ses_messages WHERE user_id = ?`,
		`DELETE FROM ses_events WHERE user_id = ?`, `DELETE FROM ses_suppressions WHERE user_id = ?`,
		`DELETE FROM ses_pauses WHERE user_id = ?`, `DELETE FROM calendar_sealed_sends WHERE user_id = ?`,
		`DELETE FROM calendar_open_invites WHERE user_id = ?`, `DELETE FROM calendar_invite_counts WHERE user_id = ?`,
		`DELETE FROM revoked_native_devices WHERE user_id = ?`}
	purgeCount = `SELECT (SELECT count(*) FROM junk_sender_links WHERE actor_account_id=?)
 + (SELECT count(*) FROM junk_senders WHERE actor_account_id=?)
 + (SELECT count(*) FROM actor_daily_report_meters WHERE actor_account_id=?)
 + (SELECT count(*) FROM spam_report_cancel_fences WHERE actor_account_id=? OR receipt_owner_account_id=?)
 + (SELECT count(*) FROM spam_report_intents WHERE actor_account_id=? OR receipt_owner_account_id=?)
 + (SELECT count(*) FROM agent_tokens WHERE user_id = ?)
 + (SELECT count(*) FROM scheduled_sends WHERE user_id = ?)
 + (SELECT count(*) FROM send_ledger WHERE user_id = ?)
 + (SELECT count(*) FROM sessions WHERE user_id = ?)
 + (SELECT count(*) FROM session_revocations WHERE user_id = ?)
 + (SELECT count(*) FROM auth_challenges WHERE user_id = ?)
 + (SELECT count(*) FROM import_jobs WHERE user_id = ?)
 + (SELECT count(*) FROM ses_messages WHERE user_id = ?)
 + (SELECT count(*) FROM ses_events WHERE user_id = ?)
 + (SELECT count(*) FROM ses_suppressions WHERE user_id = ?)
 + (SELECT count(*) FROM ses_pauses WHERE user_id = ?)
 + (SELECT count(*) FROM calendar_sealed_sends WHERE user_id = ?)
 + (SELECT count(*) FROM calendar_open_invites WHERE user_id = ?)
 + (SELECT count(*) FROM calendar_invite_counts WHERE user_id = ?)
 + (SELECT count(*) FROM revoked_native_devices WHERE user_id = ?)`
)

// PurgeUsers deletes every root-store row of the accounts, in one transaction, and keeps of
// each tombstone only what names nobody (keepErasedDevices). Multi-tenant only (the org purge).
func (s *Store) PurgeUsers(ctx context.Context, ids []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, id := range ids {
		if err := keepErasedDevices(ctx, tx, id, time.Now()); err != nil {
			return err
		}
		for _, q := range purgeDeletes {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		if domains := domainPausesOf(id); domains != "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM ses_pauses WHERE user_id LIKE ?`, domains); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// DeleteUserScheduledSends drops the account's scheduled sends without sending them.
func (s *Store) DeleteUserScheduledSends(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scheduled_sends WHERE user_id = ?`, userID)
	return err
}

// UserRows counts the accounts' rows in the tables PurgeUsers deletes from.
func (s *Store) UserRows(ctx context.Context, ids []string) (int, error) {
	total := 0
	for _, id := range ids {
		var n int
		args := make([]any, strings.Count(purgeCount, "?"))
		for i := range args {
			args[i] = id
		}
		if err := s.db.QueryRowContext(ctx, purgeCount, args...).Scan(&n); err != nil {
			return 0, err
		}
		total += n
		if domains := domainPausesOf(id); domains != "" {
			if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM ses_pauses WHERE user_id LIKE ?`, domains).Scan(&n); err != nil {
				return 0, err
			}
			total += n
		}
	}
	return total, nil
}
