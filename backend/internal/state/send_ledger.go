package state

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

const (
	sendHour = int64(time.Hour / time.Second)
	sendDay  = int64(24 * time.Hour / time.Second)
)

var (
	ErrSendQuota    = errors.New("sending quota reached")
	ErrSendTooLarge = errors.New("this message has more recipients than the daily sending quota allows")
)

// Admission IDs of calendar mail to guests outside Krotri (docs/calendar-sealed-send-v2.md 3c). A
// guest list is many messages at once, so no hourly limit counts them, in either direction. A
// change or cancellation of an open invitation isn't charged at all (sendadmit).
const (
	CalendarSendID     = "native:calendar:"
	CalendarFreeSendID = "native:calendar-free:"

	notCalendar = `id NOT LIKE 'native:calendar:%'`
)

// SendAdmissionError preserves the ordinary API refusal after native admission
// moves to the immutable job boundary. Its cause still supports errors.Is/As.
type SendAdmissionError struct {
	Cause error
	Wait  time.Duration
}

func (e *SendAdmissionError) Error() string { return e.Cause.Error() }
func (e *SendAdmissionError) Unwrap() error { return e.Cause }

// SendNow is the clock send admission uses: the database's on PostgreSQL,
// which every replica shares (KyPost H9), else ordinary, the caller's.
func (s *Store) SendNow(ctx context.Context, ordinary time.Time) (time.Time, error) {
	if !dbbackend.Postgres() {
		return ordinary, nil
	}
	var now int64
	if err := s.db.QueryRowContext(ctx, `SELECT CAST(extract(epoch FROM clock_timestamp()) AS bigint)`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return time.Unix(now, 0), nil
}

// OrgSendLimit is an org's ceiling over its members' charges (sender included).
// PostgreSQL reads the membership table in the charge statement's snapshot.
// SQLite takes the caller's Members, as before. Neither source means no org ceiling.
type OrgSendLimit struct {
	OrgID, MembershipSchema           string
	Members                           []string
	MessagesPerHour, RecipientsPerDay int
	// Outside-recipient accounting shares the same atomic charge. Its ceilings
	// apply only when outside recipients are present; zero then refuses sending.
	ExternalRecipients                                int
	ExternalMessagesPerHour, ExternalRecipientsPerDay int
	// NewDomain is the customer's new domain the message comes from: its outside recipients
	// also count against NewDomainRecipientsPerDay, in the same transaction. "" has no cap.
	NewDomain string
}

// AdmitSend charges one message with recipients to userID unless that takes
// the user past messagesPerHour messages in the last hour or recipientsPerDay
// recipients in the last day; the check and the insert are one statement, so
// concurrent senders in any process cannot both squeeze in. A send already
// charged under id is admitted again without counting twice. A refusal says
// how long until the send would fit.
func (s *Store) AdmitSend(ctx context.Context, id, userID string, recipients, messagesPerHour, recipientsPerDay int, now int64) (time.Duration, error) {
	return s.AdmitOrgSend(ctx, id, userID, recipients, messagesPerHour, recipientsPerDay, OrgSendLimit{}, now)
}

// AdmitOrgSend is AdmitSend with org's ceiling checked in the same statement
// (KyPost H9): the account and its org are charged together or not at all.
// Concurrent admissions see previous charges before taking their snapshot:
// SQLite has one writer; PostgreSQL locks the canonical org (or the schema
// for non-hosted sends).
func (s *Store) AdmitOrgSend(ctx context.Context, id, userID string, recipients, messagesPerHour, recipientsPerDay int, org OrgSendLimit, now int64) (time.Duration, error) {
	var db interface {
		rowQuerier
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	} = s.db
	var tx *sql.Tx
	nativeRetry := org.OrgID != "" && strings.HasPrefix(id, "native:")
	if org.NewDomain != "" && org.OrgID == "" {
		return 0, errors.New("a new domain's mail needs its organisation")
	}
	if org.OrgID != "" && (dbbackend.Postgres() || nativeRetry || org.NewDomain != "") {
		var err error
		write := ctx
		if dbbackend.Postgres() {
			write = pgdialect.ScopedWrite(pgdialect.WithOrg(ctx, org.OrgID), pgdialect.SendOrg.Key(org.OrgID))
		}
		tx, err = s.db.BeginTx(write, nil)
		if err != nil {
			return 0, err
		}
		defer func() { _ = tx.Rollback() }()
		db = tx
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM send_ledger WHERE user_id=? AND at<=?`, userID, now-sendDay); err != nil {
		return 0, err
	}
	refreshed := false
	if nativeRetry {
		var owner string
		var priorRecipients int
		err := tx.QueryRowContext(ctx, `SELECT user_id,recipients FROM send_ledger WHERE id=? AND at<=?`, id, now-sendHour).Scan(&owner, &priorRecipients)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if err == nil {
			if owner != userID || priorRecipients != recipients {
				return 0, errors.New("sending quota message ID changed")
			}
			// Hourly admission follows actual retries, not when a held job was queued.
			if _, err := tx.ExecContext(ctx, `DELETE FROM send_ledger WHERE id=?`, id); err != nil {
				return 0, err
			}
			refreshed = true
		}
	}
	if strings.HasPrefix(id, CalendarSendID) {
		messagesPerHour, org.MessagesPerHour, org.ExternalMessagesPerHour = math.MaxInt32, math.MaxInt32, math.MaxInt32
	}
	args := []any{id, userID, now, recipients, messagesPerHour, recipientsPerDay, sendHour, sendDay}
	orgFrom, orgWhere, orgFromPG := "", "", ""
	hasOrgLimit := len(org.Members) > 0 || org.MembershipSchema != ""
	if hasOrgLimit {
		args = append(args, org.MessagesPerHour, org.RecipientsPerDay)
		in, members := org.membersSQL("?2", len(args))
		args = append(args, members...)
		orgFrom = `, (SELECT coalesce(sum(at>?3-?7 AND ` + notCalendar + `),0) AS n, coalesce(sum(recipients),0) AS r FROM send_ledger WHERE at>?3-?8 AND user_id IN (` + in + `)) o`
		orgFromPG = `, (SELECT coalesce(sum((at>?3::bigint-?7::bigint AND ` + notCalendar + `)::int),0) AS n, coalesce(sum(recipients),0) AS r FROM send_ledger WHERE at>?3::bigint-?8::bigint AND user_id IN (` + in + `)) o`
		orgWhere = ` AND o.n < ?9 AND o.r + ?4 <= ?10`
	}
	externalParam := "?" + strconv.Itoa(len(args)+1)
	args = append(args, org.ExternalRecipients)
	externalWhere := ""
	outsideLimited := org.ExternalRecipients > 0
	if outsideLimited {
		hourParam, dayParam := "?"+strconv.Itoa(len(args)+1), "?"+strconv.Itoa(len(args)+2)
		args = append(args, org.ExternalMessagesPerHour, org.ExternalRecipientsPerDay)
		externalWhere = " AND q.external_n < " + hourParam + " AND q.external_r + " + externalParam + " <= " + dayParam
	}
	res, err := db.ExecContext(ctx, dbbackend.SQL(`INSERT INTO send_ledger(id,user_id,at,recipients,external_recipients)
		SELECT ?1,?2,?3,?4,`+externalParam+` FROM (SELECT coalesce(sum(at>?3-?7 AND `+notCalendar+`),0) AS n, coalesce(sum(recipients),0) AS r,
   coalesce(sum(CASE WHEN external_recipients>0 AND at>?3-?7 AND `+notCalendar+` THEN 1 ELSE 0 END),0) AS external_n, coalesce(sum(external_recipients),0) AS external_r
			FROM send_ledger WHERE user_id=?2 AND at>?3-?8) q`+orgFrom+`
		WHERE q.n < ?5 AND q.r + ?4 <= ?6`+orgWhere+externalWhere+` AND NOT EXISTS (SELECT 1 FROM send_ledger WHERE id=?1)`,
		`INSERT INTO send_ledger(id,user_id,at,recipients,external_recipients)
		SELECT ?1::text,?2::text,?3::bigint,?4::bigint,`+externalParam+`::bigint FROM (SELECT coalesce(sum((at>?3::bigint-?7::bigint AND `+notCalendar+`)::int),0) AS n, coalesce(sum(recipients),0) AS r,
   coalesce(sum(CASE WHEN external_recipients>0 AND at>?3::bigint-?7::bigint AND `+notCalendar+` THEN 1 ELSE 0 END),0) AS external_n, coalesce(sum(external_recipients),0) AS external_r
			FROM send_ledger WHERE user_id=?2 AND at>?3::bigint-?8::bigint) q`+orgFromPG+`
		WHERE q.n < ?5 AND q.r + ?4::bigint <= ?6`+orgWhere+externalWhere+` AND NOT EXISTS (SELECT 1 FROM send_ledger WHERE id=?1)`),
		args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if refreshed && n != 1 {
		return time.Hour, ErrSendQuota
	}
	admitted := n == 1
	if !admitted {
		if admitted, err = chargedSend(ctx, db, id, userID, recipients, messagesPerHour, recipientsPerDay, org, now); err != nil {
			if errors.Is(err, ErrSendQuota) {
				return time.Hour, err
			}
			return 0, err
		}
	}
	if admitted && org.NewDomain != "" && org.ExternalRecipients > 0 {
		// Only a message its member may send now counts for the domain; a full domain undoes both.
		if wait, err := chargeNewDomain(ctx, tx, id, org.NewDomain, org.ExternalRecipients, now); err != nil {
			return wait, err
		}
	}
	if tx != nil {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	if admitted {
		return 0, nil
	}
	if recipients > recipientsPerDay || hasOrgLimit && recipients > org.RecipientsPerDay || outsideLimited && org.ExternalRecipients > org.ExternalRecipientsPerDay {
		return 0, ErrSendTooLarge
	}
	if messagesPerHour <= 0 {
		return time.Hour, ErrSendQuota
	}
	wait, err := s.sendQuotaWait(ctx, userID, recipients, messagesPerHour, recipientsPerDay, now, false)
	if err != nil {
		return 0, err
	}
	if outsideLimited {
		externalWait, err := s.sendQuotaWait(ctx, userID, org.ExternalRecipients, org.ExternalMessagesPerHour, org.ExternalRecipientsPerDay, now, true)
		if err != nil {
			return 0, err
		}
		wait = max(wait, externalWait)
	}
	if hasOrgLimit && wait <= time.Second {
		wait = time.Hour // the org's ceiling refused it; ponytail: its exact wait is not computed
	}
	return wait, ErrSendQuota
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// chargedSend reports whether id is already charged as this same message, and is an
// ErrSendQuota if that charge no longer fits today's limits. It changes nothing.
func chargedSend(ctx context.Context, db rowQuerier, id, userID string, recipients, messagesPerHour, recipientsPerDay int, org OrgSendLimit, now int64) (bool, error) {
	var chargedUser string
	var chargedRecipients, chargedExternal int
	err := db.QueryRowContext(ctx, `SELECT user_id,recipients,external_recipients FROM send_ledger WHERE id=?`, id).Scan(&chargedUser, &chargedRecipients, &chargedExternal)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if org.OrgID != "" {
		if chargedUser != userID || chargedRecipients != recipients {
			return false, errors.New("sending quota message ID changed")
		}
		// A changed domain policy cannot turn an old internal charge into free
		// outside mail. Wait for its prior window to expire and charge it afresh.
		if chargedExternal < org.ExternalRecipients {
			return false, ErrSendQuota
		}
		m, r, err := orgSendUsage(ctx, db, OrgSendLimit{Members: []string{userID}}, "", now)
		if err != nil {
			return false, err
		}
		if m > messagesPerHour || r > recipientsPerDay {
			return false, ErrSendQuota
		}
		if org.ExternalRecipients > 0 {
			var outsideMessages, outsideRecipients int
			if err := db.QueryRowContext(ctx, `SELECT coalesce(sum(CASE WHEN external_recipients>0 AND at>? AND `+notCalendar+` THEN 1 ELSE 0 END),0),coalesce(sum(external_recipients),0) FROM send_ledger WHERE user_id=? AND at>?`, now-sendHour, userID, now-sendDay).Scan(&outsideMessages, &outsideRecipients); err != nil {
				return false, err
			}
			if outsideMessages > org.ExternalMessagesPerHour || outsideRecipients > org.ExternalRecipientsPerDay {
				return false, ErrSendQuota
			}
		}
	}
	if len(org.Members) > 0 || org.MembershipSchema != "" {
		m, r, err := orgSendUsage(ctx, db, org, userID, now)
		if err != nil {
			return false, err
		}
		if m > org.MessagesPerHour || r > org.RecipientsPerDay {
			return false, ErrSendQuota
		}
	}
	return true, nil
}

// sendQuotaWait finds when enough earlier sends age out of both windows.
func (s *Store) sendQuotaWait(ctx context.Context, userID string, recipients, messagesPerHour, recipientsPerDay int, now int64, external bool) (time.Duration, error) {
	column, predicate := "recipients", ""
	if external {
		column, predicate = "external_recipients", " AND external_recipients > 0"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, `+column+`, CASE WHEN `+notCalendar+` THEN 1 ELSE 0 END FROM send_ledger WHERE user_id=? AND at>?`+predicate+` ORDER BY at`, userID, now-sendDay)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type sent struct {
		at         int64
		recipients int
	}
	var day []sent
	var hour []int64
	total, until := 0, now
	for rows.Next() {
		var r sent
		var hourly bool
		if err := rows.Scan(&r.at, &r.recipients, &hourly); err != nil {
			return 0, err
		}
		day = append(day, r)
		total += r.recipients
		if hourly && r.at > now-sendHour {
			hour = append(hour, r.at)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if over := len(hour) - messagesPerHour; over >= 0 {
		until = max(until, hour[over]+sendHour)
	}
	excess := total + recipients - recipientsPerDay
	for _, r := range day {
		if excess <= 0 {
			break
		}
		excess -= r.recipients
		until = max(until, r.at+sendDay)
	}
	return time.Duration(max(until-now, 1)) * time.Second, nil
}

// OrgSendUsage sums the charges of an org's members, as AdmitSend counts one user's:
// messages in the last hour and recipients in the last day (tenancy design, "Abuse
// limits per org"). It reads the shared ledger, so it holds across replicas.
func (s *Store) OrgSendUsage(ctx context.Context, members []string, now int64) (messages, recipients int, err error) {
	if len(members) == 0 {
		return 0, 0, nil
	}
	return orgSendUsage(ctx, s.db, OrgSendLimit{Members: members}, "", now)
}

func orgSendUsage(ctx context.Context, db rowQuerier, org OrgSendLimit, sender string, now int64) (messages, recipients int, err error) {
	args := []any{now - sendHour, now - sendDay}
	if org.MembershipSchema != "" {
		args = append(args, sender)
	}
	in, members := org.membersSQL("?3", len(args))
	args = append(args, members...)
	err = db.QueryRowContext(ctx, `SELECT coalesce(sum(CASE WHEN at > ?1 AND `+notCalendar+` THEN 1 ELSE 0 END),0), coalesce(sum(recipients),0)
		FROM send_ledger WHERE at > ?2 AND user_id IN (`+in+`)`, args...).Scan(&messages, &recipients)
	return messages, recipients, err
}

func (org OrgSendLimit) membersSQL(senderParam string, offset int) (string, []any) {
	if org.MembershipSchema != "" {
		return `SELECT user_id FROM ` + dbbackend.QuoteIdent(org.MembershipSchema) + `.user_orgs WHERE org_id=?` +
			strconv.Itoa(offset+1) + ` UNION ALL SELECT ` + senderParam + `::text`, []any{org.OrgID}
	}
	var in strings.Builder
	args := make([]any, 0, len(org.Members))
	for i, m := range org.Members {
		if i > 0 {
			in.WriteByte(',')
		}
		in.WriteByte('?')
		in.WriteString(strconv.Itoa(offset + i + 1))
		args = append(args, m)
	}
	return in.String(), args
}

// SendCharged reports whether id is already in the ledger.
func (s *Store) SendCharged(ctx context.Context, id string) (bool, error) {
	var charged bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM send_ledger WHERE id=?)`, id).Scan(&charged)
	return charged, err
}
