package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// FenceRestored runs ForgetRestored on a restore's staged SQLite tenancy.db, before any
// Postgres import. No staged tenancy.db (every single-tenant capsule) changes nothing.
func FenceRestored(stateDir string) (err error) {
	path, err := filepath.Abs(filepath.Join(stateDir, File))
	if err != nil {
		return err
	}
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if err := prepareSQLite(db); err != nil {
		return err
	}
	if err := migrateSQLiteExternalSend(db); err != nil {
		return err
	}
	return forgetRestored(context.Background(), db, false)
}

// ForgetRestored drops, in one transaction, what this database can no longer vouch for
// after a restore. The orgs cache (other cells' orgs, send domains and the poll
// watermarks too) is emptied, so every org is unserved until a poll after the restore, and
// customers' mail domains wait for theirs. Finished purges
// are forgotten, so each deleted org and erased subject is purged again once KyIdentity
// lists it; live purges keep their snapshot and resume. Shared mailboxes lose their members
// and live gateway pins go, because a removal after the backup is not in it: RestoredLosses
// lists both first. A storage grant goes too, and report numbers move past any KyIdentity
// has seen, or it would ignore every report until they caught up. Tombstones, revoked pins
// and the other tables are kept.
func ForgetRestored(ctx context.Context, db *sql.DB) error {
	return forgetRestored(ctx, db, dbbackend.Postgres())
}

func forgetRestored(ctx context.Context, db *sql.DB, pg bool) error {
	unlock, lock := `DROP TRIGGER receiving_gateways_kept`, gatewaysKept
	if pg {
		unlock, lock = `ALTER TABLE receiving_gateways DISABLE TRIGGER receiving_gateways_final`, `ALTER TABLE receiving_gateways ENABLE TRIGGER receiving_gateways_final`
	}
	now := time.Now()
	// The shared_v2 layout keeps them: its purges are signed and permanent, and what one erased
	// is erased in this same database.
	finished := `DELETE FROM org_purges WHERE done_at IS NOT NULL`
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if shared {
		finished += ` AND auth_order_hash IS NULL`
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM orgs`, nil},
		{`DELETE FROM foreign_orgs`, nil},
		{`DELETE FROM org_poll`, nil},
		{`DELETE FROM send_domains`, nil},
		// A binding grants nothing until KyIdentity lists it again, but its scope is not in the
		// feed, and the ledger's addresses on the domain are found by it.
		{`UPDATE mail_domains SET state = 'pending', revision = 0, proof_name = '', proof = '', lapsed_at = 0, release_at = 0`, nil},
		{`DELETE FROM mail_domain_poll`, nil},
		// DNS may hold a newer key than the backup, or none: nothing signs or is written until
		// the two are compared. The time says that a record may still be on its way. Staff may
		// have stopped a domain's sending since the backup, so they release each one.
		{`UPDATE mail_domain_labels SET held = CASE held WHEN '' THEN 'restored' ELSE held END, told = 0, cleared_at = 0, checked_at = 0, proof_ok_at = 0, proof_missed_at = 0, put_at = ?,
 dmarc_at = 0, dmarc_ok_at = 0`, []any{now.Unix()}},
		{`INSERT INTO mail_domain_holds(domain) SELECT DISTINCT d.domain FROM mail_domain_labels l JOIN mail_domains d ON d.id = l.binding_id WHERE true ON CONFLICT(domain) DO NOTHING`, nil},
		{`UPDATE mail_domain_keys SET ok_at = 0, seen_at = 0, ready_at = 0`, nil},
		{finished, nil},
		{`DELETE FROM restore_reads`, nil},
		{`DELETE FROM import_leases`, nil},
		{`DELETE FROM mailbox_members`, nil},
		{`DELETE FROM mailbox_report_grants`, nil},
		{unlock, nil},
		{`DELETE FROM receiving_gateways WHERE revoked_at IS NULL AND retired_at IS NULL AND expires_at > ?`, []any{now.Unix()}},
		{lock, nil},
		{`UPDATE org_storage SET seq = CASE WHEN seq < ? THEN ? ELSE seq END, ceiling_bytes = 0, expires_at = 0`, []any{now.UnixMilli(), now.UnixMilli()}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RestoredLosses is the access ForgetRestored removes. It is as old as the backup, so people
// confirm each entry as valid today before they add it again.
type RestoredLosses struct {
	SharedMailboxes []RestoredMembers `json:"sharedMailboxes"`
	Gateways        []RestoredGateway `json:"gateways"`
}

// RestoredMembers is one shared mailbox: its organisation, its members' account IDs and the
// accounts that may report its junk, member or not.
type RestoredMembers struct {
	Org       string   `json:"org"`
	Mailbox   string   `json:"mailbox"`
	Members   []string `json:"members"`
	Reporters []string `json:"reporters,omitempty"`
}

// RestoredGateway is one live pin of a receiving host.
type RestoredGateway struct {
	ID      string    `json:"id"`
	SPKI    string    `json:"spkiSha256"`
	Expires time.Time `json:"expires"`
}

// ReadRestoredLosses lists them, before ForgetRestored removes them. orgOf names a mailbox's
// organisation from its owner ("" when the ledger has no such mailbox): members and
// reporters are stored apart, so a mailbox can have either alone.
func ReadRestoredLosses(ctx context.Context, db *sql.DB, now time.Time, orgOf func(mailbox string) (string, error)) (RestoredLosses, error) {
	out := RestoredLosses{SharedMailboxes: []RestoredMembers{}, Gateways: []RestoredGateway{}}
	shared := map[string]*RestoredMembers{}
	of := func(mailbox string) *RestoredMembers {
		if shared[mailbox] == nil {
			shared[mailbox] = &RestoredMembers{Mailbox: mailbox, Members: []string{}}
		}
		return shared[mailbox]
	}
	if err := scan(ctx, db, `SELECT mailbox, actor FROM mailbox_report_grants ORDER BY mailbox, actor`, func(row *sql.Rows) error {
		var mailbox, actor string
		err := row.Scan(&mailbox, &actor)
		of(mailbox).Reporters = append(of(mailbox).Reporters, actor)
		return err
	}); err != nil {
		return out, err
	}
	if err := scan(ctx, db, `SELECT mailbox, members FROM mailbox_members`, func(row *sql.Rows) error {
		var mailbox, list string
		if err := row.Scan(&mailbox, &list); err != nil {
			return err
		}
		var members []string
		if json.Unmarshal([]byte(list), &members) != nil {
			return errors.New("tenancy: a shared mailbox's member list is damaged")
		}
		if len(members) != 0 {
			of(mailbox).Members = members
		}
		return nil
	}); err != nil {
		return out, err
	}
	for _, mailbox := range slices.Sorted(maps.Keys(shared)) {
		org, err := orgOf(mailbox)
		if err != nil {
			return out, err
		}
		shared[mailbox].Org = org
		out.SharedMailboxes = append(out.SharedMailboxes, *shared[mailbox])
	}
	return out, scan(ctx, db, `SELECT id, spki_sha256, expires_at FROM receiving_gateways WHERE revoked_at IS NULL AND retired_at IS NULL AND expires_at > ? ORDER BY id, spki_sha256`, func(row *sql.Rows) error {
		var g RestoredGateway
		var expires int64
		err := row.Scan(&g.ID, &g.SPKI, &expires)
		g.Expires = time.Unix(expires, 0).UTC()
		out.Gateways = append(out.Gateways, g)
		return err
	}, now.Unix())
}

func scan(ctx context.Context, db *sql.DB, query string, each func(*sql.Rows) error, args ...any) error {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
