package mailbox

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// The tenant-wide discovery queries of the shared_v2 layout (KyPost database
// redesign PR 3c, spec §2.3 #1–#4): each is one call of an audited system
// function on a connection holding no capability, returning only the
// identifiers of mailboxes that have work, so a sweep visits O(changed)
// mailboxes instead of reading every mailbox's store. The per-mailbox work
// then runs under that mailbox's own capability. No runtime path calls them
// until the cutover.

// MailboxRef names one shared_v2 mailbox.
type MailboxRef struct{ Org, Mailbox string }

// PendingOutbox is a mailbox with outbox work: Due has a delivery whose next
// attempt is due, Active one being submitted or a Sent copy still reserved.
type PendingOutbox struct {
	MailboxRef
	Due, Active bool
}

// DirtyMailbox is a mailbox whose poller-visible state changed at Seq.
type DirtyMailbox struct {
	MailboxRef
	Seq int64
}

// OrgUsageShared is each org's stored usage summed over its active mailboxes
// (sys_org_usage_totals); an org with none is absent.
func OrgUsageShared(ctx context.Context, orgs []string) (map[string]Usage, error) {
	out := make(map[string]Usage, len(orgs))
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, total_records, total_payload_bytes FROM kypost_mail.sys_org_usage_totals($1)`, orgs)
		if err != nil {
			return err
		}
		var org string
		var u Usage
		_, err = pgx.ForEachRow(rows, []any{&org, &u.Records, &u.Bytes}, func() error {
			out[org] = u
			return nil
		})
		return err
	})
	return out, err
}

// PendingOutboxShared lists up to limit mailboxes with outbox work at now
// after the keyset after, ordered by org and mailbox
// (sys_pending_outbox_mailboxes). The zero MailboxRef starts at the first;
// the last one returned is the next page's after.
func PendingOutboxShared(ctx context.Context, now time.Time, after MailboxRef, limit int) ([]PendingOutbox, error) {
	var out []PendingOutbox
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id, has_due, has_active FROM kypost_mail.sys_pending_outbox_mailboxes($1, $2, $3, $4)`, now.Unix(), after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		var p PendingOutbox
		_, err = pgx.ForEachRow(rows, []any{&p.Org, &p.Mailbox, &p.Due, &p.Active}, func() error {
			out = append(out, p)
			return nil
		})
		return err
	})
	return out, err
}

// UnsettledMailboxesShared lists up to limit mailboxes whose dirty_seq is
// above their settled_seq (sys_unsettled_mailboxes), oldest first, after the
// keyset after (its Seq, then org and mailbox; the zero value starts at the
// first). Each Seq is what SettleDirtyShared may settle at once a pass that
// began after this read is clean. An error is an error, never an empty list.
func UnsettledMailboxesShared(ctx context.Context, after DirtyMailbox, limit int) ([]DirtyMailbox, error) {
	var out []DirtyMailbox
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id, dirty_seq FROM kypost_mail.sys_unsettled_mailboxes($1, $2, $3, $4)`,
			after.Seq, after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		var d DirtyMailbox
		_, err = pgx.ForEachRow(rows, []any{&d.Org, &d.Mailbox, &d.Seq}, func() error {
			out = append(out, d)
			return nil
		})
		return err
	})
	return out, err
}

// SettleDirtyShared records that a clean pass over d.MailboxRef saw every
// change up to d.Seq, under the mailbox's own capability. settled_seq only
// grows and never passes dirty_seq, so a slower worker cannot undo a newer
// one's settle and a write after the read keeps the mailbox due.
func SettleDirtyShared(ctx context.Context, d DirtyMailbox) error {
	return dbbackend.ScopedTx(ctx, mailboxScope(d.Org, d.Mailbox), dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.mailbox_dirty SET settled_seq = GREATEST(settled_seq, LEAST($3, dirty_seq))
 WHERE org_id = $1 AND mailbox_id = $2`, d.Org, d.Mailbox, d.Seq)
		return err
	})
}

// DueBodyTombstonesShared lists up to limit mailboxes with an object-body
// tombstone written before the body retention window, after the keyset
// after, ordered by org and mailbox (sys_due_body_tombstones). The zero
// MailboxRef starts at the first; the last one returned is the next page's
// after.
func DueBodyTombstonesShared(ctx context.Context, now time.Time, after MailboxRef, limit int) ([]MailboxRef, error) {
	var out []MailboxRef
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id FROM kypost_mail.sys_due_body_tombstones($1, $2, $3, $4)`, now.Add(-BodyRetention).Unix(), after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		var m MailboxRef
		_, err = pgx.ForEachRow(rows, []any{&m.Org, &m.Mailbox}, func() error {
			out = append(out, m)
			return nil
		})
		return err
	})
	return out, err
}

// MissingBodiesShared lists up to limit mailboxes with a body whose read
// failed (sys_missing_bodies), paged as DueBodyTombstonesShared.
func MissingBodiesShared(ctx context.Context, after MailboxRef, limit int) ([]MailboxRef, error) {
	var out []MailboxRef
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id FROM kypost_mail.sys_missing_bodies($1, $2, $3)`, after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (m MailboxRef, err error) {
			return m, row.Scan(&m.Org, &m.Mailbox)
		})
		return err
	})
	return out, err
}

// UnfinishedOutboxShared lists up to limit mailboxes whose UnfinishedOutbound has something at
// now (sys_unfinished_outbox_mailboxes), paged as DueBodyTombstonesShared.
func UnfinishedOutboxShared(ctx context.Context, now time.Time, after MailboxRef, limit int) (out []MailboxRef, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id FROM kypost_mail.sys_unfinished_outbox_mailboxes($1, $2, $3, $4)`, now.Add(-unconfirmedLimit).Unix(), after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (m MailboxRef, err error) {
			return m, row.Scan(&m.Org, &m.Mailbox)
		})
		return err
	})
	return out, err
}

// lossRowShared is lossRow on the shared layout.
func (s *Store) lossRowShared(ctx context.Context, id int64) (lossRow, error) {
	var r lossRow
	err := s.readShared(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT object, size, sha256, missing_since, missing_tries, extract(epoch FROM statement_timestamp())::bigint
 FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`, s.org(), s.mbx(), id).Scan(&r.body.object, &r.body.size, &r.body.sum, &r.since, &r.tries, &r.now)
	})
	return r, err
}

func (s *Store) olderBodiesShared(ctx context.Context, id int64, n int) (out []storedBody, err error) {
	err = s.readShared(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT message_id, object, size, sha256 FROM kypost_mail.bodies
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id < $3 AND missing_tries = 0 ORDER BY message_id DESC LIMIT $4`, s.org(), s.mbx(), id, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (b storedBody, err error) {
			return b, row.Scan(&b.id, &b.object, &b.size, &b.sum)
		})
		return err
	})
	return out, err
}

func (s *Store) firstLossShared(ctx context.Context, objects []string, now int64) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.bodies SET missing_since = $3, missing_tries = 1
 WHERE org_id = $1 AND mailbox_id = $2 AND missing_tries = 0 AND object = ANY ($4)`, s.org(), s.mbx(), now, objects)
		return err
	})
}

func (s *Store) countLossShared(ctx context.Context, id int64, r lossRow, tries int64) (counted bool, err error) {
	err = s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.bodies SET missing_since = $4, missing_tries = $7
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND object = $5 AND missing_tries = $6`, s.org(), s.mbx(), id, r.since, r.body.object, r.tries, tries)
		counted = tag.RowsAffected() == 1
		return err
	})
	return counted, err
}

func (s *Store) missingBodiesShared(ctx context.Context) (out []missingBody, err error) {
	err = s.readShared(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT message_id, object, size, sha256, missing_tries FROM kypost_mail.bodies
 WHERE org_id = $1 AND mailbox_id = $2 AND missing_tries > 0 ORDER BY message_id`, s.org(), s.mbx())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (b missingBody, err error) {
			return b, row.Scan(&b.id, &b.object, &b.size, &b.sum, &b.tries)
		})
		return err
	})
	return out, err
}

// clearLossShared also makes the mailbox due: the poller has yet to encrypt a message it
// stepped over while the body was lost. That takes the mailbox lock (tx).
func (s *Store) clearLossShared(ctx context.Context, b missingBody) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE kypost_mail.bodies SET missing_since = 0, missing_tries = 0
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND object = $4 AND size = $5 AND sha256 = $6`, s.org(), s.mbx(), b.id, b.object, b.size, b.sum)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.mailbox_dirty SET dirty_seq = GREATEST(dirty_seq + 1, nextval('kypost_mail.mailbox_dirty_seq'))
 WHERE org_id = $1 AND mailbox_id = $2`, s.org(), s.mbx())
		return err
	})
}
