package ingress

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// The org purge's receiving steps (tenancy design, "Purge (`deleted`)" step 2). Multi-tenant
// only.

// PurgeMailboxes deletes the mailboxes' routes and bindings, purgeMailboxesAtOnce to a
// transaction, so arrivals go on in between. A delivery bound only to these mailboxes is
// archived as discarded, so its bytes go and an exact replay is still recognised
// (ScrubArchived later drops its recipients); a delivery shared with another mailbox loses
// only these bindings.
func (s *Store) PurgeMailboxes(ctx context.Context, mailboxes []string) error {
	purged := make(map[string]bool, len(mailboxes))
	for _, m := range mailboxes {
		purged[m] = true
	}
	for some := range slices.Chunk(mailboxes, purgeMailboxesAtOnce) {
		if err := s.purgeMailboxes(ctx, some, purged); err != nil {
			return err
		}
	}
	s.scrub(ctx)
	return nil
}

const purgeMailboxesAtOnce = 100

func (s *Store) purgeMailboxes(ctx context.Context, mailboxes []string, purged map[string]bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	type key struct{ gateway, id string }
	bound := map[key][]string{}
	for _, m := range mailboxes {
		rows, err := tx.QueryContext(ctx, "SELECT b.gateway,b.id,a.mailbox FROM bindings b JOIN bindings a ON a.gateway=b.gateway AND a.id=b.id WHERE b.mailbox=?", m)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k key
			var other string
			if err := rows.Scan(&k.gateway, &k.id, &other); err != nil {
				rows.Close()
				return err
			}
			bound[k] = append(bound[k], other)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
	}
	for k, owners := range bound {
		if !slices.ContainsFunc(owners, func(m string) bool { return !purged[m] }) {
			if err := archive(ctx, tx, s.postgres, "INSERT", "discarded", "gateway=? AND id=?", k.gateway, k.id); err != nil {
				return err
			}
		}
	}
	for _, m := range mailboxes {
		if _, err := tx.ExecContext(ctx, "DELETE FROM bindings WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM delivery_orgs WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sealed WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM copy_receipts WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM routes WHERE mailbox=?", m); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ScrubArchived removes every recipient gone reports from the tombstones' recipient lists
// (purge step 4, after the addresses are tombstoned). The tombstone itself stays. Each page
// commits on its own, and only one with something to remove takes the writer lock: arrivals
// go on, and a repeat finds the finished pages clean.
// ponytail: reads every tombstone per purge; an index by recipient is the upgrade if
// purges get slow.
func (s *Store) ScrubArchived(ctx context.Context, gone func(address string) bool) error {
	dirty := func(r archivedRecipients) bool { return keep(r.recipients, gone) != r.recipients }
	return s.archivedPages(ctx, func(after archivedRecipients, page []archivedRecipients) error {
		if !slices.ContainsFunc(page, dirty) {
			return nil
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		// Again under the writer lock: another purge may have changed the same rows.
		last := page[len(page)-1]
		page, err = readArchived(ctx, tx, "(gateway,id)>(?,?) AND (gateway,id)<=(?,?)", after.gateway, after.id, last.gateway, last.id)
		if err != nil {
			return err
		}
		for changed := range slices.Chunk(slices.DeleteFunc(page, func(r archivedRecipients) bool { return !dirty(r) }), archivedPage) {
			args := make([]any, 0, 3*len(changed))
			for _, r := range changed {
				args = append(args, r.gateway, r.id, keep(r.recipients, gone))
			}
			if _, err := tx.ExecContext(ctx, "UPDATE archived SET recipients=v.column3 FROM (VALUES (?,?,?)"+strings.Repeat(",(?,?,?)", len(changed)-1)+") AS v WHERE archived.gateway=v.column1 AND archived.id=v.column2", args...); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// PurgeLeft counts the mailboxes' routes, bindings, sealed copies, receipt bindings and delivery orgs, and archived recipients gone reports.
func (s *Store) PurgeLeft(ctx context.Context, mailboxes []string, gone func(address string) bool) (int, error) {
	total := 0
	for _, m := range mailboxes {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM bindings WHERE mailbox=?) + (SELECT count(*) FROM routes WHERE mailbox=?) + (SELECT count(*) FROM delivery_orgs WHERE mailbox=?) + (SELECT count(*) FROM sealed WHERE mailbox=?) + (SELECT count(*) FROM copy_receipts WHERE mailbox=?)", m, m, m, m, m).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	err := s.archivedPages(ctx, func(_ archivedRecipients, page []archivedRecipients) error {
		for _, r := range page {
			total += len(splitRecipients(r.recipients)) - len(splitRecipients(keep(r.recipients, gone)))
		}
		return nil
	})
	return total, err
}

// archivedPage is how many tombstones a purge reads in one statement, and changes in one
// transaction.
const archivedPage = 1000

type archivedRecipients struct{ gateway, id, recipients string }

// archivedPages calls fn with every tombstone, a page at a time and after which row it
// begins, with no transaction or statement open meanwhile.
func (s *Store) archivedPages(ctx context.Context, fn func(after archivedRecipients, page []archivedRecipients) error) error {
	for after := (archivedRecipients{}); ; {
		page, err := readArchived(ctx, s.db, "(gateway,id)>(?,?) ORDER BY gateway,id LIMIT "+strconv.Itoa(archivedPage), after.gateway, after.id)
		if err != nil || len(page) == 0 {
			return err
		}
		if err := fn(after, page); err != nil {
			return err
		}
		after = page[len(page)-1]
	}
}

func readArchived(ctx context.Context, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, where string, args ...any) ([]archivedRecipients, error) {
	rows, err := db.QueryContext(ctx, "SELECT gateway,id,recipients FROM archived WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]archivedRecipients, 0, archivedPage)
	for rows.Next() {
		var r archivedRecipients
		if err := rows.Scan(&r.gateway, &r.id, &r.recipients); err != nil {
			return nil, err
		}
		page = append(page, r)
	}
	return page, rows.Err()
}

func splitRecipients(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func keep(recipients string, gone func(string) bool) string {
	return strings.Join(slices.DeleteFunc(splitRecipients(recipients), gone), "\n")
}
