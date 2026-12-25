package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// MaxMailboxMembers bounds a shared mailbox's members besides its owner. Every seal reads
// each member's key under its own short hold, one after another (shared-mailbox fan-out
// design), so the bound caps the work per message, never the hold pool.
const MaxMailboxMembers = 20

// ErrTooManyMembers refuses a member list over MaxMailboxMembers.
var ErrTooManyMembers = errors.New("a shared mailbox has at most 20 members besides its owner")

// MailboxMembers lists mailbox's members besides its owner, sorted. After a hand-over the
// list also holds the former owner, one more than the bound, and still names the new owner:
// a caller that needs the others only leaves the owner out.
func MailboxMembers(ctx context.Context, db *sql.DB, mailbox string) ([]string, error) {
	var list string
	err := db.QueryRowContext(ctx, `SELECT members FROM mailbox_members WHERE mailbox = ?`, mailbox).Scan(&list)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return memberList(list)
}

// MembersListed reports whether anybody ever saved a member list for mailbox, an empty one
// included.
func MembersListed(ctx context.Context, db *sql.DB, mailbox string) (listed bool, err error) {
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mailbox_members WHERE mailbox = ?)`, mailbox).Scan(&listed)
	return listed, err
}

// HandOverMembers reads what a hand-over asks of this store, in one statement: the member
// lists of mailboxes, those without one missing, and who of orgs is being or was erased, each
// as {org, subject}, with "" for a whole org.
func HandOverMembers(ctx context.Context, db *sql.DB, mailboxes, orgs []string) (lists map[string][]string, erased map[[2]string]bool, err error) {
	in := func(ids []string) (string, []any) {
		args := []any{""} // no list and no org has it, and IN () is no SQL
		for _, id := range ids {
			args = append(args, id)
		}
		return strings.TrimSuffix(strings.Repeat("?,", len(args)), ","), args
	}
	boxes, args := in(mailboxes)
	from, more := in(orgs)
	rows, err := db.QueryContext(ctx, `SELECT mailbox, members, '', '' FROM mailbox_members WHERE mailbox IN (`+boxes+`)
		UNION ALL SELECT '', '', org_id, subject FROM org_purges WHERE org_id IN (`+from+`)`, append(args, more...)...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	lists, erased = map[string][]string{}, map[[2]string]bool{}
	for rows.Next() {
		var box, list, org, subject string
		if err := rows.Scan(&box, &list, &org, &subject); err != nil {
			return nil, nil, err
		}
		if box == "" {
			erased[[2]string{org, subject}] = true
		} else if lists[box], err = memberList(list); err != nil {
			return nil, nil, err
		}
	}
	return lists, erased, rows.Err()
}

func memberList(list string) (out []string, err error) {
	if err := json.Unmarshal([]byte(list), &out); err != nil || len(out) > MaxMailboxMembers+1 {
		return nil, errors.New("tenancy: a shared mailbox's member list is damaged")
	}
	return out, nil
}

// MailBlockOwner resolves the install's org and shared-mailbox policy scope.
func MailBlockOwner(db *sql.DB) func(context.Context, string, string, string) (string, bool, error) {
	if db == nil {
		return nil
	}
	return func(ctx context.Context, issuer, subject, mailbox string) (string, bool, error) {
		org, err := SubjectOrg(ctx, db, issuer, subject)
		if err != nil {
			return "", false, err
		}
		members, err := MailboxMembers(ctx, db, mailbox)
		return org, len(members) != 0, err
	}
}

// SetMailboxMembers replaces mailbox's members. The list is one row, so a replacement is a
// single statement: concurrent replacements leave one of them, never a mix. The caller has
// checked each is an account of the owner's org.
func SetMailboxMembers(ctx context.Context, db *sql.DB, mailbox string, members []string) error {
	if members = slices.Compact(slices.Sorted(slices.Values(members))); len(members) > MaxMailboxMembers {
		return ErrTooManyMembers
	}
	return setMailboxMembers(ctx, db, mailbox, members)
}

// KeepFormerOwner makes a mailbox's owner a member before the mailbox passes to somebody
// else. The new owner stays in the list, so an interrupted hand-over chooses them again.
// The list grows by one only: the next owner to leave is in it already.
func KeepFormerOwner(ctx context.Context, db *sql.DB, mailbox, owner string) error {
	members, err := MailboxMembers(ctx, db, mailbox)
	if err != nil || slices.Contains(members, owner) {
		return err
	}
	return setMailboxMembers(ctx, db, mailbox, slices.Sorted(slices.Values(append(members, owner))))
}

// DropMember takes an erased account, and the owner a hand-over left there, out of
// mailbox's member list.
func DropMember(ctx context.Context, db *sql.DB, mailbox, member, owner string) error {
	members, err := MailboxMembers(ctx, db, mailbox)
	if err != nil {
		return err
	}
	return setMailboxMembers(ctx, db, mailbox, slices.DeleteFunc(members, func(id string) bool { return id == member || id == owner }))
}

func setMailboxMembers(ctx context.Context, db *sql.DB, mailbox string, members []string) error {
	list, err := json.Marshal(members)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var prior string
	err = tx.QueryRowContext(ctx, "SELECT members FROM mailbox_members WHERE mailbox=?", mailbox).Scan(&prior)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var old []string
	if prior != "" {
		if err = json.Unmarshal([]byte(prior), &old); err != nil {
			return err
		}
	}
	for _, actor := range old {
		if !slices.Contains(members, actor) {
			if err = state.LockReportCapability(ctx, tx, mailbox, actor, false); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO mailbox_members(mailbox, members) VALUES(?, ?) ON CONFLICT(mailbox) DO UPDATE SET members = excluded.members`, mailbox, string(list))
	if err != nil {
		return err
	}
	return tx.Commit()
}

// SharedMailboxCandidates locates lists that could contain userID. Callers must perform
// exact membership and org admission before using a result.
func SharedMailboxCandidates(ctx context.Context, db *sql.DB, userID string) ([]string, error) {
	match, err := json.Marshal(userID)
	if err != nil {
		return nil, err
	}
	// ponytail: scan the small lists; normalize to an indexed reverse lookup if measured.
	rows, err := db.QueryContext(ctx, "SELECT mailbox FROM mailbox_members WHERE members LIKE ? ORDER BY mailbox", "%"+string(match)+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var mailbox string
		if err := rows.Scan(&mailbox); err != nil {
			return nil, err
		}
		out = append(out, mailbox)
	}
	return out, rows.Err()
}

// SetReportGrant is independent from read membership. Dropping either
// authority excludes concurrent report writers until this commit.
func SetReportGrant(ctx context.Context, db *sql.DB, mailbox, actor string, grant bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = state.LockReportCapability(ctx, tx, mailbox, actor, false); err != nil {
		return err
	}
	q := "DELETE FROM mailbox_report_grants WHERE mailbox=? AND actor=?"
	if grant {
		q = "INSERT INTO mailbox_report_grants VALUES(?,?) ON CONFLICT DO NOTHING"
	}
	if _, err = tx.ExecContext(ctx, q, mailbox, actor); err != nil {
		return err
	}
	return tx.Commit()
}
func HasReportGrant(ctx context.Context, db *sql.DB, mailbox, actor string) (bool, error) {
	var v bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mailbox_report_grants WHERE mailbox=? AND actor=?)", mailbox, actor).Scan(&v)
	return v, err
}

// ReportActorOrg resolves a committed move's actor without granting access
// or requiring continued membership for pending withdrawals.
func ReportActorOrg(ctx context.Context, db *sql.DB, actor string) (string, error) {
	return lookup(ctx, db, "SELECT org_id FROM user_orgs WHERE user_id=?", actor)
}
