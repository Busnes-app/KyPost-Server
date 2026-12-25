package ingress

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The calendar parts of arriving mail (docs/calendar-sealed-send.md section 4, multi mode only).
// The receiving process writes a sealed part in the transaction that stores the mailbox's copy; the
// main process hands it to KyCalendar and deletes it. No table holds an address, a domain, an event
// ID or a method in the open: senders and invitations are keyed hashes.
const calendarPartsSchema = `
CREATE TABLE IF NOT EXISTS calendar_keys (
  owner TEXT PRIMARY KEY, org TEXT NOT NULL, wanted BIGINT NOT NULL, checked BIGINT NOT NULL,
  cell TEXT NOT NULL, account TEXT NOT NULL, version BIGINT NOT NULL, inbox_key BLOB NOT NULL, key_hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS calendar_keys_wanted ON calendar_keys(checked) WHERE wanted<>0;
CREATE TABLE IF NOT EXISTS calendar_parts (
  id TEXT PRIMARY KEY, org TEXT NOT NULL, owner TEXT NOT NULL, sender TEXT NOT NULL, domain TEXT NOT NULL,
  size BIGINT NOT NULL, attempts BIGINT NOT NULL, next_at BIGINT NOT NULL, expires BIGINT NOT NULL, sealed BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS calendar_parts_owner ON calendar_parts(owner);
CREATE INDEX IF NOT EXISTS calendar_parts_org ON calendar_parts(org);
CREATE INDEX IF NOT EXISTS calendar_parts_next ON calendar_parts(next_at);
CREATE INDEX IF NOT EXISTS calendar_parts_expires ON calendar_parts(expires);
CREATE TABLE IF NOT EXISTS calendar_invitations (
  owner TEXT NOT NULL, tag TEXT NOT NULL, seen BIGINT NOT NULL, PRIMARY KEY(owner,tag));
CREATE INDEX IF NOT EXISTS calendar_invitations_owner ON calendar_invitations(owner,seen);
CREATE INDEX IF NOT EXISTS calendar_invitations_seen ON calendar_invitations(seen);
CREATE TABLE IF NOT EXISTS calendar_missed (
  owner TEXT NOT NULL, day BIGINT NOT NULL, code TEXT NOT NULL, n BIGINT NOT NULL, PRIMARY KEY(owner,day,code));
CREATE INDEX IF NOT EXISTS calendar_missed_day ON calendar_missed(day);
ALTER TABLE sealed ADD COLUMN calendar_looked BIGINT NOT NULL DEFAULT 0;`

var pgCalendarPartsSchema = strings.NewReplacer("BLOB", "BYTEA", "ADD COLUMN", "ADD COLUMN IF NOT EXISTS").Replace(calendarPartsSchema)

func migrateCalendarParts(db *sql.DB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='calendar_missed'`,
		`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='calendar_missed'`,
		calendarPartsSchema, pgCalendarPartsSchema)
}

var calendarOwnerTables = [...]string{"calendar_keys", "calendar_parts", "calendar_invitations", "calendar_missed"}

// Bounds while parts wait (contract 4c), and of the record of invitations (4.6).
const (
	CalendarPartRetention = 30 * 24 * time.Hour
	maxCalendarParts      = 200
	maxCalendarBytes      = 8 << 20
	// maxCalendarTotal keeps waiting parts of all people from using up the room for mail.
	maxCalendarTotal = 256 << 20
	// maxCalendarOrg keeps one organisation from using up the room for the others' parts.
	maxCalendarOrg         = 16 << 20
	maxCalendarPerSender   = 10
	maxCalendarPerDomain   = 100
	maxCalendarInvitations = 2000
	// maxCalendarInvitationsTotal is for all people of the server together.
	maxCalendarInvitationsTotal = 1000000
	// maxCalendarInvitationsOrg keeps one organisation from using up the others' room.
	maxCalendarInvitationsOrg = 100000
	calendarInvitationKept    = 400 * 24 * time.Hour
	// CalendarKeyEvery is how often KyCalendar is asked for one account's key at most.
	CalendarKeyEvery = 15 * time.Minute
)

// CalendarPart is what the search of an arriving mail found for one mailbox's owner. Without an ID
// it brings no part.
type CalendarPart struct {
	ID, Org, Owner string
	// Ask only notes that the owner's calendar key is missing; nothing else is set.
	Ask bool
	// Looked says that the search came to its end for an owner whose key is known, whatever it
	// found. The copy carries that to the mailbox (mailbox.Receipt.CalendarLooked).
	Looked bool
	// Sender and Domain are keyed hashes of the sender's address and domain.
	Sender, Domain string
	// Invitation is the keyed hash "this person got this invitation", "" for any other mail.
	Invitation string
	// Sealed is everything else, under the organisation's data key.
	Sealed []byte
}

// CalendarKey is an account's calendar key as KyCalendar answered it. Hash "" means none.
type CalendarKey struct {
	Owner, Org, Cell, Account string
	Version                   uint64
	Key                       []byte
	Hash                      string
}

// CalendarKeyOf returns owner's calendar key, or one without a Hash when none is known.
func (s *Store) CalendarKeyOf(ctx context.Context, owner string) (CalendarKey, error) {
	k := CalendarKey{Owner: owner}
	var version int64
	err := s.db.QueryRowContext(ctx, `SELECT org,cell,account,version,inbox_key,key_hash FROM calendar_keys WHERE owner=?`, owner).
		Scan(&k.Org, &k.Cell, &k.Account, &version, &k.Key, &k.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return k, nil
	}
	k.Version = uint64(version)
	return k, err
}

// WantCalendarKey asks the main process to fetch owner's key, at the latest CalendarKeyEvery after
// the last time.
func (s *Store) WantCalendarKey(ctx context.Context, owner, org string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), wantCalendarKey, owner, org, []byte{})
	return err
}

// calendar_keys.wanted: 0 no, 1 ask for the key, 2 being asked. A wish that comes while KyCalendar is
// asked stays for the next time: the answer may be older than the wish.
const wantCalendarKey = `INSERT INTO calendar_keys(owner,org,wanted,checked,cell,account,version,inbox_key,key_hash)
 VALUES(?,?,1,0,'','',0,?,'') ON CONFLICT(owner) DO UPDATE SET wanted=1 WHERE calendar_keys.wanted<>1`

// ClaimCalendarKeys returns up to limit accounts whose key is to be asked for now, and marks them
// asked, so that no other process asks too.
func (s *Store) ClaimCalendarKeys(ctx context.Context, now time.Time, limit int) ([]string, error) {
	due := now.Add(-CalendarKeyEvery).Unix()
	owners, err := s.calendarIDs(ctx, `SELECT owner FROM calendar_keys WHERE wanted<>0 AND checked<=? ORDER BY checked LIMIT ?`, due, limit)
	if err != nil {
		return nil, err
	}
	var mine []string
	for _, owner := range owners {
		ok, err := s.calendarClaim(ctx, `UPDATE calendar_keys SET wanted=2,checked=? WHERE owner=? AND wanted<>0 AND checked<=?`, now.Unix(), owner, due)
		if err != nil {
			return mine, err
		}
		if ok {
			mine = append(mine, owner)
		}
	}
	return mine, nil
}

// SetCalendarKey stores what KyCalendar answered; a key without a Hash is "none for now". A key that
// nobody waits for any more isn't stored: KyCalendar was switched off while it was asked for.
func (s *Store) SetCalendarKey(ctx context.Context, k CalendarKey) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_keys SET wanted=CASE WHEN wanted=2 THEN 0 ELSE wanted END,
 cell=?,account=?,version=?,inbox_key=?,key_hash=? WHERE owner=? AND (wanted<>0 OR ?=0)`,
		k.Cell, k.Account, int64(k.Version), append([]byte{}, k.Key...), k.Hash, k.Owner, len(k.Hash))
	return err
}

// ForgetCalendarKeys has every key asked for again before anything more is sealed: one from before a
// restore may be older than its owner's account.
func ForgetCalendarKeys(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE calendar_keys SET wanted=1,checked=0,cell='',account='',version=0,inbox_key=?,key_hash=''`, []byte{})
	return err
}

// saveCalendarPart stores part beside the mailbox's copy. Whatever fails here takes back only the
// part, and the note that the mail was searched: the mail is accepted as always.
func (s *Store) saveCalendarPart(ctx context.Context, tx *sql.Tx, gateway, id string, part *CalendarPart) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT calendar_part`); err != nil {
		return err
	}
	err := s.addCalendarPart(ctx, tx, part)
	if err == nil && part.Looked {
		_, err = tx.ExecContext(ctx, `UPDATE sealed SET calendar_looked=1 WHERE gateway=? AND id=? AND mailbox=?`, gateway, id, part.Owner)
	}
	if err != nil {
		if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT calendar_part`); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
	}
	_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT calendar_part`)
	return err
}

func (s *Store) addCalendarPart(ctx context.Context, tx *sql.Tx, part *CalendarPart) error {
	if part.Ask {
		_, err := tx.ExecContext(ctx, wantCalendarKey, part.Owner, part.Org, []byte{})
		return err
	}
	if part.ID == "" {
		return nil
	}
	now := time.Now()
	if part.Invitation != "" {
		full, err := s.calendarInvitationsFull(ctx, tx, part.Org, now)
		if err != nil {
			return err
		}
		// Full, only what is known already is kept longer.
		record := `INSERT INTO calendar_invitations(owner,tag,seen) VALUES(?,?,?) ON CONFLICT(owner,tag) DO UPDATE SET seen=excluded.seen`
		args := []any{part.Owner, part.Invitation, now.Unix()}
		if full {
			record, args = `UPDATE calendar_invitations SET seen=? WHERE owner=? AND tag=?`, []any{now.Unix(), part.Owner, part.Invitation}
		}
		if _, err := tx.ExecContext(ctx, record, args...); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM calendar_invitations WHERE owner=? AND (seen<? OR tag NOT IN
 (SELECT tag FROM calendar_invitations WHERE owner=? ORDER BY seen DESC,tag LIMIT ?))`,
			part.Owner, now.Add(-calendarInvitationKept).Unix(), part.Owner, maxCalendarInvitations); err != nil {
			return err
		}
	}
	var n, size, fromSender, fromDomain, org, total int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(SUM(size),0),COALESCE(SUM(CASE WHEN sender=? THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN domain=? THEN 1 ELSE 0 END),0),
 (SELECT COALESCE(SUM(size),0) FROM calendar_parts WHERE org=?),(SELECT COALESCE(SUM(size),0) FROM calendar_parts)
 FROM calendar_parts WHERE owner=?`, part.Sender, part.Domain, part.Org, part.Owner).
		Scan(&n, &size, &fromSender, &fromDomain, &org, &total); err != nil {
		return err
	}
	add := int64(len(part.Sealed))
	if n >= maxCalendarParts || size+add > maxCalendarBytes || fromSender >= maxCalendarPerSender || fromDomain >= maxCalendarPerDomain ||
		org+add > maxCalendarOrg || total+add > maxCalendarTotal {
		return missCalendarPart(ctx, tx, part.Owner, "queue_full", now)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO calendar_parts(id,org,owner,sender,domain,size,attempts,next_at,expires,sealed) VALUES(?,?,?,?,?,?,0,?,?,?)`,
		part.ID, part.Org, part.Owner, part.Sender, part.Domain, len(part.Sealed), now.Unix(), now.Add(CalendarPartRetention).Unix(), part.Sealed)
	return err
}

// calendarInvitationsFull reports whether the server, or org, holds as many invitations as it may. It
// counts them once a minute and what this process adds in between.
func (s *Store) calendarInvitationsFull(ctx context.Context, tx *sql.Tx, org string, now time.Time) (bool, error) {
	s.invitationsMu.Lock()
	defer s.invitationsMu.Unlock()
	if age := now.Sub(s.invitationsAt); age < 0 || age >= time.Minute {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM calendar_invitations`).Scan(&s.invitations); err != nil {
			return false, err
		}
		s.invitationsAt, s.invitationsOf = now, map[string]int64{}
		if s.invitations >= maxCalendarInvitationsTotal {
			slog.Error("the server remembers as many calendar invitations as it may; new ones aren't recorded, and answers to them can't be sent",
				"task_id", "calendar-parts", "held", s.invitations, "limit", maxCalendarInvitationsTotal)
		}
	}
	if s.invitations >= maxCalendarInvitationsTotal {
		return true, nil
	}
	held, counted := s.invitationsOf[org]
	if !counted {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM calendar_keys k JOIN calendar_invitations i ON i.owner=k.owner WHERE k.org=?`, org).Scan(&held); err != nil {
			return false, err
		}
		s.invitationsOf[org] = held
	}
	if held >= maxCalendarInvitationsOrg {
		return true, nil
	}
	s.invitations++
	s.invitationsOf[org]++
	return false, nil
}

// missCalendarPart counts a part that never reached the calendar, for 30 days.
func missCalendarPart(ctx context.Context, tx *sql.Tx, owner, code string, now time.Time) error {
	day := now.Unix() / 86400
	if _, err := tx.ExecContext(ctx, `DELETE FROM calendar_missed WHERE owner=? AND day<?`, owner, day-30); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO calendar_missed(owner,day,code,n) VALUES(?,?,?,1) ON CONFLICT(owner,day,code) DO UPDATE SET n=calendar_missed.n+1`, owner, day, code)
	return err
}

// WaitingPart is a part the caller may hand over now.
type WaitingPart struct {
	ID, Org, Owner string
	Attempts       int
	Sealed         []byte
}

// CalendarPause is the pause before the next attempt: 1 minute, doubling up to 1 hour.
func CalendarPause(attempts int) time.Duration {
	return min(time.Minute<<min(max(attempts, 0), 10), time.Hour)
}

// ClaimCalendarPart returns the part that has been due longest, or nil, and puts off its next
// attempt, so that no other process hands it over meanwhile and a crash only delays it.
func (s *Store) ClaimCalendarPart(ctx context.Context, now time.Time) (*WaitingPart, error) {
	var p WaitingPart
	var next int64
	err := s.db.QueryRowContext(ctx, `SELECT id,org,owner,attempts,next_at,sealed FROM calendar_parts WHERE next_at<=? ORDER BY next_at,expires,id LIMIT 1`, now.Unix()).
		Scan(&p.ID, &p.Org, &p.Owner, &p.Attempts, &next, &p.Sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	mine, err := s.calendarClaim(ctx, `UPDATE calendar_parts SET attempts=attempts+1,next_at=? WHERE id=? AND next_at=? AND attempts=?`,
		now.Add(CalendarPause(p.Attempts)).Unix(), p.ID, next, p.Attempts)
	if err != nil || !mine {
		return nil, err
	}
	return &p, nil
}

// calendarPortion is how many rows one statement of the clean-up takes, so that none holds up mail.
const calendarPortion = 1000

// PruneCalendar ends the parts that waited too long, counting each, and drops old counts and
// invitations, all in portions until nothing is due. It returns the IDs of the ended parts.
func (s *Store) PruneCalendar(ctx context.Context, now time.Time) (ended []string, err error) {
	for _, old := range []struct {
		sql    string
		before int64
	}{
		{`DELETE FROM calendar_invitations WHERE (owner,tag) IN (SELECT owner,tag FROM calendar_invitations WHERE seen<? ORDER BY seen LIMIT ?)`,
			now.Add(-calendarInvitationKept).Unix()},
		{`DELETE FROM calendar_missed WHERE (owner,day,code) IN (SELECT owner,day,code FROM calendar_missed WHERE day<? ORDER BY day LIMIT ?)`,
			now.Unix()/86400 - 30},
	} {
		for {
			res, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), old.sql, old.before, calendarPortion)
			if err != nil {
				return nil, err
			}
			if n, err := res.RowsAffected(); err != nil {
				return nil, err
			} else if n < calendarPortion {
				break
			}
		}
	}
	for {
		ids, err := s.calendarIDs(ctx, `SELECT id FROM calendar_parts WHERE expires<=? ORDER BY expires LIMIT ?`, now.Unix(), calendarPortion)
		if err != nil {
			return ended, err
		}
		for _, id := range ids {
			p := WaitingPart{ID: id}
			err := s.db.QueryRowContext(ctx, `SELECT owner FROM calendar_parts WHERE id=?`, id).Scan(&p.Owner)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err == nil {
				err = s.FinishCalendarPart(ctx, p, "expired")
			}
			if err != nil {
				return ended, err
			}
			ended = append(ended, id)
		}
		if len(ids) < calendarPortion {
			return ended, nil
		}
	}
}

// FinishCalendarPart deletes a part that KyCalendar is done with. missed is the code under which it
// counts as not handed over, "" when it was.
func (s *Store) FinishCalendarPart(ctx context.Context, p WaitingPart, missed string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	done, err := tx.ExecContext(ctx, `DELETE FROM calendar_parts WHERE id=?`, p.ID)
	if err != nil {
		return err
	}
	if n, err := done.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if missed != "" {
		if err := missCalendarPart(ctx, tx, p.Owner, missed, time.Now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ForgetCalendar deletes everything held for the owners' calendars, once they are deleted.
func (s *Store) ForgetCalendar(ctx context.Context, owners ...string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, owner := range owners {
		for _, table := range calendarOwnerTables {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE owner=?", owner); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// CalendarRows counts what is still held for the owners, for the purge's final check.
func (s *Store) CalendarRows(ctx context.Context, owners []string) (int, error) {
	total := 0
	for _, owner := range owners {
		for _, table := range calendarOwnerTables {
			var n int
			if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE owner=?", owner).Scan(&n); err != nil {
				return 0, err
			}
			total += n
		}
	}
	return total, nil
}

func (s *Store) calendarIDs(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) calendarClaim(ctx context.Context, update string, args ...any) (bool, error) {
	res, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), update, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// HasInvitation reports whether owner got the invitation that tag stands for.
func (s *Store) HasInvitation(ctx context.Context, owner, tag string, now time.Time) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM calendar_invitations WHERE owner=? AND tag=? AND seen>?)`,
		owner, tag, now.Add(-calendarInvitationKept).Unix()).Scan(&found)
	return found, err
}

// MissedCalendarParts counts owner's parts of the last 30 days that weren't handed over.
func (s *Store) MissedCalendarParts(ctx context.Context, owner string) (n int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(n),0) FROM calendar_missed WHERE owner=?`, owner).Scan(&n)
	return n, err
}
