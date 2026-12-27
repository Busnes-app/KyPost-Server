package mailbox

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// The restore fences and checks of reference_generation.go on the shared_v2 layout: one
// statement over every mailbox instead of a visit of each. The fence and the report run as
// the superuser of fence-restored-database (dbbackend.RunAsOperator); any other role sees no
// row without a mailbox's capability.

// RestoredMailboxesShared reads every mailbox that was not purged, by its ID.
func RestoredMailboxesShared(ctx context.Context) (map[string]Restored, error) {
	out := map[string]Restored{}
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT mailbox_id, ref_gen_token, waiting FROM kypost_mail.sys_restored_mailboxes()`)
		if err != nil {
			return err
		}
		var id string
		var m Restored
		_, err = pgx.ForEachRow(rows, []any{&id, &m.Generation, &m.Pending}, func() error { out[id] = m; return nil })
		return err
	})
	return out, err
}

// FenceRestoredShared is FenceRestored for every mailbox, in one transaction. sources is each
// published mailbox's, by its ID: another one than the restored rows give refuses the run.
func FenceRestoredShared(ctx context.Context, sources map[string]string) error {
	return dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT mailbox_id, issuer, subject, namespace_token FROM kypost_mail.mailboxes WHERE status <> 'purged'`)
		if err != nil {
			return err
		}
		var o Owner
		var namespace string
		if _, err := pgx.ForEachRow(rows, []any{&o.Mailbox, &o.Issuer, &o.Subject, &namespace}, func() error {
			if source := sources[o.Mailbox]; source != "" && (namespace == "" || MailSource(o, namespace) != source) {
				return ErrPreparation
			}
			return nil
		}); err != nil {
			return err
		}
		for _, q := range []string{
			`UPDATE kypost_mail.outbox_deliveries SET state = 'quarantined', next_attempt = 0 WHERE state IN ('queued', 'retryable')`,
			`DELETE FROM kypost_mail.body_orphans`,
			`UPDATE kypost_mail.body_tombstones SET at = ` + sharedNow,
			`UPDATE kypost_mail.mailboxes SET ref_gen_token = gen_random_uuid()::text`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

// RestoredReport is what fence-restored-database reports of the mailboxes: how many there
// are, how much of their mail is stopped or was being sent, and how many bodies the bucket no
// longer holds.
type RestoredReport struct {
	Mailboxes, Stopped, Uncertain int
	Missing                       map[string]int
	MissingTotal                  int
	NotChecked                    int
}

// ReportRestoredShared reads it and changes nothing. A mailbox whose bodies fail with skip is
// counted in NotChecked.
func ReportRestoredShared(ctx context.Context, skip error) (r RestoredReport, err error) {
	r.Missing = map[string]int{}
	named := map[Owner]map[string]bool{}
	if err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes WHERE status <> 'purged'),
 count(*) FILTER (WHERE state IN ('queued', 'retryable', 'quarantined')), count(*) FILTER (WHERE state IN ('submitting', 'uncertain'))
 FROM kypost_mail.outbox_deliveries`).Scan(&r.Mailboxes, &r.Stopped, &r.Uncertain); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT b.issuer, b.subject, b.mailbox_id, o.object FROM kypost_mail.bodies AS o
 JOIN kypost_mail.mailboxes AS b USING (org_id, mailbox_id) WHERE b.status <> 'purged'`)
		if err != nil {
			return err
		}
		var o Owner
		var object string
		_, err = pgx.ForEachRow(rows, []any{&o.Issuer, &o.Subject, &o.Mailbox, &object}, func() error {
			if named[o] == nil {
				named[o] = map[string]bool{}
			}
			named[o][object] = true
			return nil
		})
		return err
	}); err != nil {
		return r, err
	}
	for o, objects := range named {
		missing, err := missingBodies(ctx, o, objects)
		switch {
		case errors.Is(err, skip):
			r.NotChecked++
		case err != nil:
			return r, err
		case missing != 0:
			r.Missing[o.Mailbox] = missing
			r.MissingTotal += missing
		}
	}
	return r, nil
}
