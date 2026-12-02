package state

import (
	"context"
	"database/sql"
	"errors"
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
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	} = s.db
	var tx *sql.Tx
	if org.OrgID != "" && dbbackend.Postgres() {
		var err error
		write := pgdialect.ScopedWrite(pgdialect.WithOrg(ctx, org.OrgID), pgdialect.SendOrg.Key(org.OrgID))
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
	args := []any{id, userID, now, recipients, messagesPerHour, recipientsPerDay, sendHour, sendDay}
	orgFrom, orgWhere, orgFromPG := "", "", ""
	hasOrgLimit := len(org.Members) > 0 || org.MembershipSchema != ""
	if hasOrgLimit {
		args = append(args, org.MessagesPerHour, org.RecipientsPerDay)
		in, members := org.membersSQL("?2", len(args))
		args = append(args, members...)
		orgFrom = `, (SELECT coalesce(sum(at>?3-?7),0) AS n, coalesce(sum(recipients),0) AS r FROM send_ledger WHERE at>?3-?8 AND user_id IN (` + in + `)) o`
		orgFromPG = `, (SELECT coalesce(sum((at>?3::bigint-?7::bigint)::int),0) AS n, coalesce(sum(recipients),0) AS r FROM send_ledger WHERE at>?3::bigint-?8::bigint AND user_id IN (` + in + `)) o`
		orgWhere = ` AND o.n < ?9 AND o.r + ?4 <= ?10`
	}
	res, err := db.ExecContext(ctx, dbbackend.SQL(`INSERT INTO send_ledger(id,user_id,at,recipients)
		SELECT ?1,?2,?3,?4 FROM (SELECT coalesce(sum(at>?3-?7),0) AS n, coalesce(sum(recipients),0) AS r
			FROM send_ledger WHERE user_id=?2 AND at>?3-?8) q`+orgFrom+`
		WHERE q.n < ?5 AND q.r + ?4 <= ?6`+orgWhere+` AND NOT EXISTS (SELECT 1 FROM send_ledger WHERE id=?1)`,
		`INSERT INTO send_ledger(id,user_id,at,recipients)
		SELECT ?1::text,?2::text,?3::bigint,?4::bigint FROM (SELECT coalesce(sum((at>?3::bigint-?7::bigint)::int),0) AS n, coalesce(sum(recipients),0) AS r
			FROM send_ledger WHERE user_id=?2 AND at>?3::bigint-?8::bigint) q`+orgFromPG+`
		WHERE q.n < ?5 AND q.r + ?4::bigint <= ?6`+orgWhere+` AND NOT EXISTS (SELECT 1 FROM send_ledger WHERE id=?1)`),
		args...)
	if err != nil {
		return 0, err
	}
	if tx != nil {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return 0, err
	}
	var charged bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM send_ledger WHERE id=?)`, id).Scan(&charged); err != nil {
		return 0, err
	}
	if charged {
		// A retry keeps its charge, but not past an org cap lowered since.
		if !hasOrgLimit {
			return 0, nil
		}
		m, r, err := s.orgSendUsage(ctx, org, userID, now)
		if err == nil && (m > org.MessagesPerHour || r > org.RecipientsPerDay) {
			return time.Hour, ErrSendQuota
		}
		return 0, err
	}
	if recipients > recipientsPerDay || hasOrgLimit && recipients > org.RecipientsPerDay {
		return 0, ErrSendTooLarge
	}
	if messagesPerHour <= 0 {
		return time.Hour, ErrSendQuota
	}
	wait, err := s.sendQuotaWait(ctx, userID, recipients, messagesPerHour, recipientsPerDay, now)
	if err != nil {
		return 0, err
	}
	if hasOrgLimit && wait <= time.Second {
		wait = time.Hour // the org's ceiling refused it; ponytail: its exact wait is not computed
	}
	return wait, ErrSendQuota
}

// sendQuotaWait finds when enough earlier sends age out of both windows.
func (s *Store) sendQuotaWait(ctx context.Context, userID string, recipients, messagesPerHour, recipientsPerDay int, now int64) (time.Duration, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, recipients FROM send_ledger WHERE user_id=? AND at>? ORDER BY at`, userID, now-sendDay)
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
		if err := rows.Scan(&r.at, &r.recipients); err != nil {
			return 0, err
		}
		day = append(day, r)
		total += r.recipients
		if r.at > now-sendHour {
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

// ClaimSend records id under userID once and reports whether this call made
// the claim, so one delivery happens once across processes and restarts.
// Claims count toward no quota and last a day; ReleaseSend drops one whose
// send definitely did not happen.
func (s *Store) ClaimSend(ctx context.Context, id, userID string, now int64) (bool, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM send_ledger WHERE user_id=? AND at<=?`, userID, now-sendDay); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO send_ledger(id,user_id,at,recipients) VALUES(?,?,?,0) ON CONFLICT(id) DO NOTHING`, id, userID, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseSend forgets a claim, so a retry of its send is processed again.
func (s *Store) ReleaseSend(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM send_ledger WHERE id=?`, id)
	return err
}

// OrgSendUsage sums the charges of an org's members, as AdmitSend counts one user's:
// messages in the last hour and recipients in the last day (tenancy design, "Abuse
// limits per org"). It reads the shared ledger, so it holds across replicas.
func (s *Store) OrgSendUsage(ctx context.Context, members []string, now int64) (messages, recipients int, err error) {
	if len(members) == 0 {
		return 0, 0, nil
	}
	return s.orgSendUsage(ctx, OrgSendLimit{Members: members}, "", now)
}

func (s *Store) orgSendUsage(ctx context.Context, org OrgSendLimit, sender string, now int64) (messages, recipients int, err error) {
	args := []any{now - sendHour, now - sendDay}
	if org.MembershipSchema != "" {
		args = append(args, sender)
	}
	in, members := org.membersSQL("?3", len(args))
	args = append(args, members...)
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(sum(CASE WHEN at > ?1 THEN 1 ELSE 0 END),0), coalesce(sum(recipients),0)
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
