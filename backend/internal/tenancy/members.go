package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

// MaxMailboxMembers bounds a shared mailbox's members besides its owner. Every seal reads
// each member's key under its own short hold, one after another (shared-mailbox fan-out
// design), so the bound caps the work per message, never the hold pool.
const MaxMailboxMembers = 20

// ErrTooManyMembers refuses a member list over MaxMailboxMembers.
var ErrTooManyMembers = errors.New("a shared mailbox has at most 20 members besides its owner")

// MailboxMembers lists mailbox's members besides its owner, sorted.
func MailboxMembers(ctx context.Context, db *sql.DB, mailbox string) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT user_id FROM mailbox_members WHERE mailbox = ? ORDER BY user_id`, mailbox)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetMailboxMembers replaces mailbox's members in one transaction. The caller has checked
// each is an account of the owner's org.
func SetMailboxMembers(ctx context.Context, db *sql.DB, mailbox string, members []string) error {
	members = slices.Compact(slices.Sorted(slices.Values(members)))
	if len(members) > MaxMailboxMembers {
		return ErrTooManyMembers
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mailbox_members WHERE mailbox = ?`, mailbox); err != nil {
		return err
	}
	for _, id := range members {
		if _, err := tx.ExecContext(ctx, `INSERT INTO mailbox_members(mailbox, user_id) VALUES(?, ?)`, mailbox, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
