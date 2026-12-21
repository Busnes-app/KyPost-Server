package mailbox

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// retireBatch bounds one sys_retire_mailbox_rows call (and so its locks).
const retireBatch = 500

// RetireExpunged removes this mailbox's rows past BodyRetention through
// kypost_mail.sys_retire_mailbox_rows: expunged message rows with every
// remaining personal field, and finished outbox jobs. The function derives
// the mailbox from the transaction's verified capability alone. The legacy
// layout keeps both (its record quota counts tombstones): a no-op there.
func (s *Store) RetireExpunged(ctx context.Context) (messages, jobs int64, err error) {
	if s.shared == nil {
		return 0, 0, nil
	}
	for {
		var m, j int64
		if err := s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT messages, jobs FROM kypost_mail.sys_retire_mailbox_rows($1)`, retireBatch).Scan(&m, &j)
		}); err != nil {
			return messages, jobs, err
		}
		messages, jobs = messages+m, jobs+j
		if m < retireBatch && j < retireBatch {
			return messages, jobs, nil
		}
	}
}

// sweepSnapshotShared is loadSweepSnapshot on the shared layout, with the
// database's clock, in one read-only transaction.
func (s *Store) sweepSnapshotShared(ctx context.Context) (now int64, live map[string]struct{}, tombstones, orphans map[string]int64, err error) {
	live, tombstones, orphans = map[string]struct{}{}, map[string]int64{}, map[string]int64{}
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT `+sharedNow).Scan(&now); err != nil {
			return err
		}
		for _, q := range []struct {
			sql string
			m   map[string]int64
		}{
			{`SELECT object, 0 FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2`, nil},
			{`SELECT object, at FROM kypost_mail.body_tombstones WHERE org_id = $1 AND mailbox_id = $2`, tombstones},
			{`SELECT object, seen_at FROM kypost_mail.body_orphans WHERE org_id = $1 AND mailbox_id = $2`, orphans},
		} {
			rows, err := tx.Query(ctx, q.sql, s.org(), s.mbx())
			if err != nil {
				return err
			}
			var object string
			var at int64
			_, err = pgx.ForEachRow(rows, []any{&object, &at}, func() error {
				if q.m == nil {
					live[object] = struct{}{}
				} else {
					q.m[object] = at
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return now, live, tombstones, orphans, err
}

// judgeShared is judge on the shared layout.
func (s *Store) judgeShared(ctx context.Context, object string, now, cutoff int64) (drop bool, err error) {
	err = s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		var named bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2 AND object = $3)`,
			s.org(), s.mbx(), object).Scan(&named); err != nil {
			return err
		}
		if named { // named again, after a restore: its clock starts only when next unnamed
			_, err := tx.Exec(ctx, `DELETE FROM kypost_mail.body_orphans WHERE org_id = $1 AND mailbox_id = $2 AND object = $3`, s.org(), s.mbx(), object)
			return err
		}
		var at int64
		err := tx.QueryRow(ctx, `SELECT at FROM kypost_mail.body_tombstones WHERE org_id = $1 AND mailbox_id = $2 AND object = $3`,
			s.org(), s.mbx(), object).Scan(&at)
		if err == nil {
			drop = at <= cutoff
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT seen_at FROM kypost_mail.body_orphans WHERE org_id = $1 AND mailbox_id = $2 AND object = $3`,
			s.org(), s.mbx(), object).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.body_orphans (org_id, mailbox_id, object, seen_at) VALUES ($1, $2, $3, $4)`,
				s.org(), s.mbx(), object, now)
			return err
		}
		drop = err == nil && at <= cutoff
		return err
	})
	return drop, err
}

// forgetObjectShared drops a removed object's tombstone and orphan marker.
func (s *Store) forgetObjectShared(ctx context.Context, object string) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		for _, table := range []string{"kypost_mail.body_tombstones", "kypost_mail.body_orphans"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id = $1 AND mailbox_id = $2 AND object = $3`, s.org(), s.mbx(), object); err != nil {
				return err
			}
		}
		return nil
	})
}
