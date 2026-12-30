package state

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The limits of calendar mail to guests outside Krotri (docs/calendar-sealed-send-v2.md 3c). A
// guest's invitation is open from the first message that is stored for it until its cancellation
// was handed over or its event is over. Both tables hold keyed hashes instead of events and
// addresses, and no content.
//
// A new invitation, and a cancellation nobody expects any more, count when they are stored, so
// that a list of guests can't pass together. A change counts when it has left: one that a newer
// one replaced was never seen by the guest. For the day of a person and of an organization the ones
// that still wait count too, so that they can't leave together past it. What ends without leaving is
// taken back. A cancellation that goes out in place of an invitation that hasn't left takes over its
// count.

const (
	calendarNewPerPerson        = 25
	calendarNewPerPersonAddress = 3
	calendarNewPerOrg           = 100
	calendarNewPerOrgAddress    = 5
	calendarNewPerAddress       = 20
	calendarOpenPerPerson       = 100
	calendarOpenPerAddress      = 10
	calendarChangesPerDay       = 3
	calendarChangesPerLife      = 10
	calendarChangesPerPerson    = 100
	calendarChangesPerOrg       = 200
	calendarLatePerPerson       = 25
	calendarLatePerAddress      = 5
)

// Refusals of CountCalendarSend. ErrInviteLimit comes with a wait.
var (
	ErrInviteLimit    = errors.New("too many invitations to guests outside Krotri today")
	ErrTooManyOpen    = errors.New("too many open invitations to guests outside Krotri")
	ErrTooManyChanges = errors.New("this invitation was changed too often")
	ErrAddressLimit   = errors.New("this address can't be invited now")
)

// What a calendar message is to its guest.
const (
	CalendarNew    = "new"    // the first one that reaches the guest
	CalendarChange = "change" // of an open invitation
	CalendarCancel = "cancel" // of an open invitation
	CalendarLate   = "late"   // a cancellation without an open invitation
	CalendarAnswer = "answer" // to an organizer
)

// CalendarCount is a message to be counted. Address stands for the guest (a keyed hash).
type CalendarCount struct {
	MessageID, UserID, Org, Event, Address, Method string
	Repeats                                        bool
	Ends                                           time.Time // when the invitation ends by itself
}

// CountCalendarSend counts a claimed message and says what it is to its guest, or why it can't go.
// A message that is already counted gets its answer again.
func (s *Store) CountCalendarSend(ctx context.Context, c CalendarCount, now time.Time) (kind string, wait time.Duration, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback() }()
	day := now.Unix() - sendDay
	for _, old := range []struct {
		sql string
		at  int64
	}{{`DELETE FROM calendar_invite_counts WHERE at <= ?`, day}, {`DELETE FROM calendar_open_invites WHERE ends <= ?`, now.Unix()}} {
		if _, err := tx.ExecContext(ctx, old.sql, old.at); err != nil {
			return "", 0, err
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM calendar_sealed_sends WHERE message_id = ? AND event = ?`, c.MessageID, c.Event).Scan(&kind); err != nil {
		return "", 0, err
	}
	if kind != "" {
		return kind, 0, nil
	}
	var left bool // a message about the invitation reached the guest, or may have
	var changes int
	err = tx.QueryRowContext(ctx, `SELECT reached, changes FROM calendar_open_invites WHERE event = ?`, c.Event).Scan(&left, &changes)
	open := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", 0, err
	}

	// within refuses with full once n messages of a kind were counted in 24 hours.
	within := func(n int, full error, where string, args ...any) error {
		var count int
		var oldest int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(min(at), 0) FROM calendar_invite_counts WHERE at > ? AND `+where, append([]any{day}, args...)...).Scan(&count, &oldest); err != nil {
			return err
		}
		if count < n {
			return nil
		}
		if errors.Is(full, ErrInviteLimit) {
			wait = max(wait, time.Duration(max(oldest-day, 1))*time.Second)
		}
		return full
	}
	// changed holds the changes of a person or an organization: those that left, and those that may
	// still leave. This message replaces a waiting one about the same invitation, unless that one is
	// just being sent.
	changed := func(n int, column, value string) error {
		var count int
		var oldest int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(min(at), 0) FROM (
 SELECT at FROM calendar_invite_counts WHERE at > ? AND kind = 'change' AND `+column+` = ?
 UNION ALL SELECT s.expires_at - ? FROM calendar_open_invites o JOIN calendar_sealed_sends s ON s.user_id = o.user_id AND s.event = o.event
 WHERE o.`+column+` = ? AND s.kind = 'change' AND s.state = '' AND (s.event <> ? OR s.busy_since > 0)) c`, day, value, sendDay, value, c.Event).Scan(&count, &oldest); err != nil || count < n {
			return err
		}
		wait = max(wait, time.Duration(min(max(oldest-day, 1), sendDay))*time.Second)
		return ErrInviteLimit
	}
	atOnce := func(n int, where string, args ...any) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM calendar_open_invites WHERE `+where, args...).Scan(&count); err != nil || count < n {
			return err
		}
		return ErrTooManyOpen
	}
	// aNew holds what the organization and everybody together may send to somebody who has no open
	// invitation: new ones, and cancellations.
	aNew := func() error {
		if err := within(calendarNewPerAddress, ErrAddressLimit, `kind IN ('new', 'late') AND address = ?`, c.Address); err != nil {
			return err
		}
		return errors.Join(within(calendarNewPerOrg, ErrInviteLimit, `kind IN ('new', 'late') AND org = ?`, c.Org),
			within(calendarNewPerOrgAddress, ErrInviteLimit, `kind IN ('new', 'late') AND org = ? AND address = ?`, c.Org, c.Address))
	}
	counted := ""
	switch {
	case c.Method == "REPLY":
		kind = CalendarAnswer
	case c.Method == "CANCEL" && open:
		if kind = CalendarCancel; !left {
			counted = CalendarNew // it may be the first the guest gets
		}
	case c.Method == "CANCEL":
		kind, counted = CalendarLate, CalendarLate
		err = errors.Join(aNew(), within(calendarLatePerPerson, ErrInviteLimit, `kind = 'late' AND user_id = ?`, c.UserID),
			within(calendarLatePerAddress, ErrInviteLimit, `kind = 'late' AND user_id = ? AND address = ?`, c.UserID, c.Address))
	case open && left:
		kind = CalendarChange
		if err = errors.Join(within(calendarChangesPerDay, ErrInviteLimit, `kind = 'change' AND event = ?`, c.Event),
			changed(calendarChangesPerPerson, "user_id", c.UserID), changed(calendarChangesPerOrg, "org", c.Org)); changes >= calendarChangesPerLife {
			err, wait = ErrTooManyChanges, 0
		}
	case open: // it replaces the first one, which hasn't left and is counted
		kind, counted = CalendarNew, CalendarNew
	default:
		kind, counted = CalendarNew, CalendarNew
		for _, check := range []func() error{
			func() error { return atOnce(calendarOpenPerPerson, `user_id = ?`, c.UserID) },
			func() error {
				return atOnce(calendarOpenPerAddress, `user_id = ? AND address = ?`, c.UserID, c.Address)
			},
			func() error {
				return errors.Join(aNew(), within(calendarNewPerPerson, ErrInviteLimit, `kind = 'new' AND user_id = ?`, c.UserID),
					within(calendarNewPerPersonAddress, ErrInviteLimit, `kind = 'new' AND user_id = ? AND address = ?`, c.UserID, c.Address))
			},
		} {
			if err = check(); err != nil {
				break
			}
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", wait, err
	}
	if counted != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO calendar_invite_counts (id, kind, event, user_id, org, address, at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			c.MessageID, counted, c.Event, c.UserID, c.Org, c.Address, now.Unix()); err != nil {
			return "", 0, err
		}
	}
	if c.Method == "REQUEST" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO calendar_open_invites (event, user_id, org, address, repeats, ends, reached, changes) VALUES (?, ?, ?, ?, ?, ?, 0, 0)
ON CONFLICT (event) DO UPDATE SET repeats = excluded.repeats, ends = excluded.ends`,
			c.Event, c.UserID, c.Org, c.Address, asInt(c.Repeats), c.Ends.Unix()); err != nil {
			return "", 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE calendar_sealed_sends SET kind = ? WHERE message_id = ?`, kind, c.MessageID); err != nil {
		return "", 0, err
	}
	return kind, 0, tx.Commit()
}

func asInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// settleCalendarCount brings the counts in line with how a message ended: left when it reached the
// guest or may have, over when it surely did and was a cancellation.
func settleCalendarCount(ctx context.Context, tx *sql.Tx, messageID string, left, handedOver bool, now time.Time) error {
	var event, user, kind string
	err := tx.QueryRowContext(ctx, `SELECT event, user_id, kind FROM calendar_sealed_sends WHERE message_id = ? AND state = ''`, messageID).Scan(&event, &user, &kind)
	if errors.Is(err, sql.ErrNoRows) || err == nil && kind == "" {
		return nil
	}
	if err != nil {
		return err
	}
	run := func(query string, args ...any) {
		if err == nil {
			_, err = tx.ExecContext(ctx, query, args...)
		}
	}
	switch {
	case !left:
		run(`DELETE FROM calendar_invite_counts WHERE id = ?`, messageID)
		// Nothing about the invitation has left, and nothing waits any more: there is none.
		run(`DELETE FROM calendar_open_invites WHERE event = ? AND reached = 0 AND NOT EXISTS
 (SELECT 1 FROM calendar_sealed_sends s WHERE s.user_id = ? AND s.event = ? AND s.state = '' AND s.message_id <> ?)`, event, user, event, messageID)
	case kind == CalendarNew:
		run(`UPDATE calendar_open_invites SET reached = 1 WHERE event = ?`, event)
		// It keeps its count, so a cancellation that came meanwhile is free.
		run(`DELETE FROM calendar_invite_counts WHERE event = ? AND id IN (SELECT message_id FROM calendar_sealed_sends WHERE user_id = ? AND event = ? AND kind = 'cancel')`, event, user, event)
	case kind == CalendarChange:
		run(`UPDATE calendar_open_invites SET changes = changes + 1 WHERE event = ?`, event)
		run(`INSERT INTO calendar_invite_counts (id, kind, event, user_id, org, address, at)
 SELECT ?, 'change', event, user_id, org, address, CAST(? AS BIGINT) FROM calendar_open_invites WHERE event = ? ON CONFLICT (id) DO NOTHING`, messageID, now.Unix(), event)
	case kind == CalendarCancel && handedOver:
		run(`DELETE FROM calendar_open_invites WHERE event = ?`, event)
	case kind == CalendarCancel:
		run(`UPDATE calendar_open_invites SET reached = 1 WHERE event = ?`, event)
	}
	return err
}

// ProlongCalendarInvite keeps a repeating event's open invitation until ends: the guest wrote
// about it.
func (s *Store) ProlongCalendarInvite(ctx context.Context, event string, ends time.Time) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE calendar_open_invites SET ends = ? WHERE event = ? AND repeats = 1 AND ends < ?`, ends.Unix(), event, ends.Unix())
	return err
}

// CalendarInviteReached reports whether an open invitation to event left, or messageID was already
// taken, which is then a repeat. An ended send no longer names its event.
func (s *Store) CalendarInviteReached(ctx context.Context, messageID, event string, now time.Time) (reached bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM calendar_open_invites WHERE event = ? AND reached = 1 AND ends > ?)
 OR EXISTS(SELECT 1 FROM calendar_sealed_sends WHERE message_id = ? AND (event = ? OR state <> ''))`, event, now.Unix(), messageID, event).Scan(&reached)
	return reached, err
}

// CalendarInvitesLeft is how many new guests user can invite now.
func (s *Store) CalendarInvitesLeft(ctx context.Context, user, org string, now time.Time) (int, error) {
	var mine, ours, open int
	day := now.Unix() - sendDay
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM calendar_invite_counts WHERE kind = 'new' AND user_id = ? AND at > ?),
 (SELECT count(*) FROM calendar_invite_counts WHERE kind IN ('new', 'late') AND org = ? AND at > ?),
 (SELECT count(*) FROM calendar_open_invites WHERE user_id = ? AND ends > ?)`, user, day, org, day, user, now.Unix()).Scan(&mine, &ours, &open)
	return max(0, min(calendarNewPerPerson-mine, calendarNewPerOrg-ours, calendarOpenPerPerson-open)), err
}

// WaitingCalendarSends lists up to limit of user's stored messages whose end isn't known yet.
func (s *Store) WaitingCalendarSends(ctx context.Context, user string, limit int) ([]CalendarSend, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, mailbox, job, expires_at, event, code FROM calendar_sealed_sends
WHERE user_id = ? AND event <> '' AND state = '' AND queued = 1 ORDER BY claimed_at LIMIT ?`, user, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CalendarSend
	for rows.Next() {
		r := CalendarSend{SealedSend: SealedSend{UserID: user}, Queued: true}
		if err := rows.Scan(&r.MessageID, &r.Mailbox, &r.Job, &r.ExpiresAt, &r.Event, &r.Code); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
