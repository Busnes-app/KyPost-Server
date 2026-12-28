package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// SES bounce and complaint feedback, in the install-wide state.db (design:
// docs/superpowers/specs/2026-11-28-ses-feedback-design.md). Times are Unix seconds.

const (
	sesWindow          = 30 * sendDay  // rates and the tables behind them
	sesBounceRetention = 365 * sendDay // a bounce suppression; complaints stay
	sesPendingHold     = 3600          // an unmapped event waits this long for its message ID
	sesCellEvalEvery   = 60            // SendRefusal re-reads the cell's rates at most this often
	sesSweepEvery      = 60            // SweepSES runs at most this often per process
	sesCellKey         = "cell"        // ses_pauses key of the cell breaker
	sesOrgKey          = "org:"        // ses_pauses key prefix of an org breaker
)

// sesRule is one breaker: no rate applies below min recipients; it trips above
// hardPct hard bounces, or above complaintPerMille complaints once at least
// two distinct recipients complained (owner D4: one complainant never pauses).
type sesRule struct{ min, hardPct, complaintPerMille int }

var (
	sesAccountRule = sesRule{50, 2, 1}
	sesOrgRule     = sesRule{50, 2, 1}
	// The cell breaker protects the shared SES reputation below SES's own
	// review levels (5% bounces, 0.1% complaints) once accounts and orgs have
	// had their chance: 4% or 0.3% of at least 1,000 recipients.
	sesCellRule = sesRule{1000, 4, 3}
)

// sesScope is the messages one breaker counts: cond filters ses_messages m.
type sesScope struct {
	key, cond string
	args      []any
	rule      sesRule
}

func accountScope(userID string) sesScope {
	return sesScope{userID, `m.user_id=? AND m.counted=1`, []any{userID}, sesAccountRule}
}
func orgScope(orgID string) sesScope {
	return sesScope{sesOrgKey + orgID, `m.org_id=? AND m.org_counted=1`, []any{orgID}, sesOrgRule}
}

var cellScope = sesScope{sesCellKey, `m.cell_counted=1`, nil, sesCellRule}

// Event kinds. SESListed is a bounce SES sent nothing for (the address was on
// the account-level list): it suppresses but is not counted.
const (
	SESHard      = "hard"
	SESSoft      = "soft"
	SESComplaint = "complaint"
	// SESComplaintUnattributed suppresses a possible complainant without counting it.
	SESComplaintUnattributed = "complaint_unattributed"
	SESListed                = "listed"
)

var (
	ErrSendPaused = errors.New("sending is paused for this account because too much of its mail bounced or was reported as spam; staff will review it, and receiving mail is not affected")
	// ErrComplaintSuppression refuses a user's own removal of a complaint entry.
	ErrComplaintSuppression = errors.New("only staff can remove an address that reported your mail as spam")
	ErrSuppressionNotFound  = errors.New("that address is not on the suppression list")
	ErrNotPaused            = errors.New("sending is not paused for this account")
)

// SuppressedError refuses a send to addresses on the account's suppression list.
type SuppressedError struct{ Addresses []string }

func (e *SuppressedError) Error() string {
	return "Not sent: these addresses bounced or reported your mail as spam, so they are on your suppression list: " +
		strings.Join(e.Addresses, ", ") + ". Remove an address from your suppression list once it is fixed."
}

// Suppression is one entry of an account's list.
type Suppression struct {
	Address string `json:"address"`
	Reason  string `json:"reason"` // "bounce" or "complaint"
	At      int64  `json:"at"`
}

// SendPause is one paused account, org, customer domain or cell. Scope is "account"
// (UserID set), "org" (OrgID set), "domain" (Domain set) or "cell".
type SendPause struct {
	Scope  string `json:"scope"`
	UserID string `json:"userId,omitempty"`
	OrgID  string `json:"orgId,omitempty"`
	Domain string `json:"domain,omitempty"`
	At     int64  `json:"pausedAt"`
	Reason string `json:"reason"`
}

// RecordSESMessage maps a relay message ID to the account (and its org, "" in
// single-tenant mode) that sent it, then applies any feedback for that ID that
// arrived first (HoldSESEvent).
func (s *Store) RecordSESMessage(ctx context.Context, messageID, userID, orgID string, recipients int, now int64) error {
	return s.RecordDomainMessage(ctx, messageID, userID, orgID, "", recipients, now)
}

// RecordDomainMessage is RecordSESMessage for a message from the customer domain named ("" for
// none). It counts for that domain's breaker from the same transaction on, so no crash leaves a
// message that counts for the account alone, and a lift comes before both or after both.
func (s *Store) RecordDomainMessage(ctx context.Context, messageID, userID, orgID, domain string, recipients int, now int64) error {
	if err := s.SweepSES(ctx, now); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key(messageID)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	canonicalID, existingUser, _, err := resolveSESMessage(ctx, tx, messageID)
	if err != nil {
		return err
	}
	if canonicalID == "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ses_messages(message_id,user_id,org_id,at,recipients) VALUES(?,?,?,?,?) ON CONFLICT(message_id) DO NOTHING`,
			messageID, userID, orgID, now, recipients); err != nil {
			return err
		}
		// Use the stored owner, even when a retry found an existing mapping.
		if err := tx.QueryRowContext(ctx, `SELECT user_id FROM ses_messages WHERE message_id=?`, messageID).Scan(&userID); err != nil {
			return err
		}
		canonicalID = messageID
	} else {
		userID = existingUser
	}
	if domain != "" {
		if err := bindDomain(ctx, tx, canonicalID, domain); err != nil {
			return err
		}
	}
	if err := drainSESPending(ctx, tx, messageID, canonicalID, userID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SweepSES enforces every SES table's retention for all accounts, quiet ones
// included: messages and events after 30 days, bounce entries after 365, held
// events after an hour, new domains' counts after a day. Each is an indexed
// range delete, run at most once a minute per process by the elected API
// sweeper or when recording a send.
func (s *Store) SweepSES(ctx context.Context, now int64) error {
	last := s.sesSwept.Load()
	if now-last < sesSweepEvery || !s.sesSwept.CompareAndSwap(last, now) {
		return nil
	}
	// Sends are counted by the store's clock. A count is over when that one and this process's
	// both say so: a jump of either ends none.
	counted, err := s.SendNow(ctx, time.Unix(now, 0))
	if err != nil {
		s.sesSwept.Store(last)
		return err
	}
	for _, d := range []struct {
		q     string
		until int64
	}{
		{`DELETE FROM ses_messages WHERE at<=?`, now - sesWindow},
		{`DELETE FROM ses_events WHERE at<=?`, now - sesWindow},
		{`DELETE FROM ses_suppressions WHERE at<=? AND reason<>'complaint'`, now - sesBounceRetention},
		{`DELETE FROM ses_pending WHERE at<=?`, now - sesPendingHold},
		{`DELETE FROM domain_send_ledger WHERE at<=?`, min(counted.Unix(), now) - sendDay},
	} {
		if _, err := s.db.ExecContext(ctx, d.q, d.until); err != nil {
			s.sesSwept.Store(last) // retry on the next pass
			return err
		}
	}
	return nil
}

func resolveSESMessage(ctx context.Context, db directReader, messageID string) (canonicalID, userID, orgID string, err error) {
	err = db.QueryRowContext(ctx, `SELECT message_id, user_id, org_id FROM ses_messages WHERE message_id=?`, messageID).Scan(&canonicalID, &userID, &orgID)
	if !errors.Is(err, sql.ErrNoRows) {
		return canonicalID, userID, orgID, err
	}
	err = db.QueryRowContext(ctx, `SELECT m.message_id, m.user_id, m.org_id
		FROM ses_message_aliases a JOIN ses_messages m ON m.message_id=a.canonical_id
		WHERE a.message_id=?`, messageID).Scan(&canonicalID, &userID, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", nil
	}
	return canonicalID, userID, orgID, err
}

func canonicalDirectEventID(id, canonicalID, kind string) string {
	if strings.HasPrefix(canonicalID, "direct:") && (kind == SESHard || kind == SESComplaint) {
		return canonicalID + ":" + kind
	}
	return id
}

// drainSESPending runs in the mapping's write transaction, serialized against
// HoldSESEvent on both SQLite and PostgreSQL. The mapping, suppressions and
// pending deletes commit together, or all roll back.
func drainSESPending(ctx context.Context, tx *sql.Tx, pendingMessageID, canonicalMessageID, userID string, now int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, address FROM ses_pending WHERE message_id=? AND at>?`, pendingMessageID, now-sesPendingHold)
	if err != nil {
		return err
	}
	defer rows.Close()
	type heldEvent struct{ id, kind, address string }
	var held []heldEvent
	for rows.Next() {
		var h heldEvent
		if err := rows.Scan(&h.id, &h.kind, &h.address); err != nil {
			return err
		}
		held = append(held, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(held) > 0 {
		if err := lockSESAccount(ctx, tx, userID); err != nil {
			return err
		}
	}
	for _, h := range held {
		eventID := canonicalDirectEventID(h.id, canonicalMessageID, h.kind)
		if _, err := recordSESEvent(ctx, tx, eventID, userID, canonicalMessageID, h.kind, h.address, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ses_pending WHERE id=?`, h.id); err != nil {
			return err
		}
	}
	return nil
}

// HoldSESEvent reports whether feedback was held pending a mapping (true) or
// applied to the owner (false). Check inside the write transaction: a mapping
// may have been recorded since the caller's read.
func (s *Store) HoldSESEvent(ctx context.Context, id, messageID, kind, address string, now int64) (bool, error) {
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key(messageID)), nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	canonicalID, userID, _, err := resolveSESMessage(ctx, tx, messageID)
	if err != nil {
		return false, err
	}
	if canonicalID == "" {
		// Renew an expired copy only if SNS sends the event again.
		if _, err := tx.ExecContext(ctx, `INSERT INTO ses_pending(id,message_id,kind,address,at) VALUES(?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET at=excluded.at WHERE ses_pending.at<=?`,
			id, messageID, kind, address, now, now-sesPendingHold); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	if err := lockSESAccount(ctx, tx, userID); err != nil {
		return false, err
	}
	eventID := canonicalDirectEventID(id, canonicalID, kind)
	if _, err := recordSESEvent(ctx, tx, eventID, userID, canonicalID, kind, address, now); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// SESMessageAccount is the account and org that sent messageID; "" if this install did not.
func (s *Store) SESMessageAccount(ctx context.Context, messageID string) (userID, orgID string, err error) {
	_, userID, orgID, err = resolveSESMessage(ctx, s.db, messageID)
	return userID, orgID, err
}

// RecordSESEvent records one recipient's bounce or complaint once per id, and
// for a new hard bounce, listed bounce or complaint suppresses address for the
// account. A replayed id changes nothing, so it cannot restore a removed entry.
func (s *Store) RecordSESEvent(ctx context.Context, id, userID, messageID, kind, address string, now int64) (bool, error) {
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESAccount.Key(userID)), nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var canonicalID string
	err = tx.QueryRowContext(ctx, `SELECT canonical_id FROM ses_message_aliases WHERE message_id=?`, messageID).Scan(&canonicalID)
	if err == nil && canonicalID != "" {
		messageID = canonicalID
		id = canonicalDirectEventID(id, canonicalID, kind)
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	added, err := recordSESEvent(ctx, tx, id, userID, messageID, kind, address, now)
	if err != nil {
		return false, err
	}
	return added, tx.Commit()
}

func lockSESAccount(ctx context.Context, tx *sql.Tx, userID string) error {
	if !dbbackend.Postgres() {
		return nil
	}
	return pgdialect.LockWriteKey(ctx, tx, pgdialect.SESAccount.Key(userID))
}

func recordSESEvent(ctx context.Context, tx *sql.Tx, id, userID, messageID, kind, address string, now int64) (bool, error) {
	return recordPrincipalEvent(ctx, tx, id, userID, messageID, kind, address, strings.ToLower(address), now)
}

func recordPrincipalEvent(ctx context.Context, tx *sql.Tx, id, userID, messageID, kind, address, principal string, now int64) (bool, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ses_events WHERE user_id=? AND at<=?`, userID, now-sesWindow); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO ses_events(id,user_id,message_id,kind,address,complaint_principal,at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, id, userID, messageID, kind, strings.ToLower(address), principal, now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	reason := "bounce"
	if kind == SESComplaint || kind == SESComplaintUnattributed {
		reason = "complaint"
	}
	if kind != SESSoft && address != "" {
		// A complaint is never downgraded to a bounce.
		if _, err := tx.ExecContext(ctx, `INSERT INTO ses_suppressions(user_id,address,reason,at) VALUES(?,?,?,?)
			ON CONFLICT(user_id,address) DO UPDATE SET at=excluded.at,
			reason=CASE WHEN ses_suppressions.reason='complaint' THEN 'complaint' ELSE excluded.reason END`,
			userID, strings.ToLower(address), reason, now); err != nil {
			return false, err
		}
	}
	return true, nil
}

// EvaluateSESPause applies the account, org (orgID "" has none) and cell
// breakers, and those of the customer domains the account wrote from, over the
// last 30 days. It reports the first scope this call paused ("" for none) and why.
func (s *Store) EvaluateSESPause(ctx context.Context, userID, orgID string, now int64) (string, string, error) {
	domains, err := s.domainScopes(ctx, userID, now)
	if err != nil {
		return "", "", err
	}
	return s.evaluateSES(ctx, userID, orgID, true, now, domains...)
}

func (s *Store) evaluateSES(ctx context.Context, userID, orgID string, cell bool, now int64, domains ...sesScope) (string, string, error) {
	scopes := append(domains, accountScope(userID))
	if orgID != "" {
		scopes = append(scopes, orgScope(orgID))
	}
	if cell {
		scopes = append(scopes, cellScope)
	}
	for _, sc := range scopes {
		paused, reason, err := s.evaluateScope(ctx, sc, now)
		if err != nil || paused {
			return sc.key, reason, err
		}
	}
	return "", "", nil
}

// evaluateScope pauses sc when its rule trips. Only messages still counted
// for sc (sent since its last lift, LiftSendPause) take part, and feedback
// counts with its message, so a late complaint about pre-lift mail stays out
// of the restarted rates.
func (s *Store) evaluateScope(ctx context.Context, sc sesScope, now int64) (bool, string, error) {
	var lifts int64
	err := s.db.QueryRowContext(ctx, `SELECT lifts FROM ses_pauses WHERE user_id=?`, sc.key).Scan(&lifts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, "", err
	}
	since := now - sesWindow
	events := `FROM ses_events e JOIN ses_messages m ON m.message_id=e.message_id AND m.user_id=e.user_id WHERE ` + sc.cond + ` AND m.at>?`
	// One statement, one snapshot: recipients and outcomes agree.
	q := `SELECT (SELECT coalesce(sum(m.recipients),0) FROM ses_messages m WHERE ` + sc.cond + ` AND m.at>?),
		(SELECT count(*) ` + events + ` AND e.kind='hard'),
		(SELECT count(*) ` + events + ` AND e.kind='complaint'),
		(SELECT count(DISTINCT coalesce(e.complaint_principal,e.address)) ` + events + ` AND e.kind='complaint')`
	var args []any
	for range 4 {
		args = append(append(args, sc.args...), since)
	}
	var sent, hard, complaints, complainants int
	if err := s.db.QueryRowContext(ctx, q, args...).Scan(&sent, &hard, &complaints, &complainants); err != nil {
		return false, "", err
	}
	if !sc.rule.due(sent, hard, complaints, complainants) {
		return false, "", nil
	}
	reason := fmt.Sprintf("%d hard bounces and %d complaints from %d complainants, in %d recipients", hard, complaints, complainants, sent)
	paused, err := s.pauseSES(ctx, sc.key, lifts, now, reason)
	return paused, reason, err
}

// pauseSES pauses key unless it is already paused or was lifted after the
// rates were read (lifts is the lift count they were read under), so a lift
// racing an evaluation is never undone by pre-lift totals.
func (s *Store) pauseSES(ctx context.Context, key string, lifts, now int64, reason string) (bool, error) {
	res, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `INSERT INTO ses_pauses(user_id,paused,at,lifted_at,lifts,reason,lifted_by) VALUES(?,1,?,0,0,?,'')
		ON CONFLICT(user_id) DO UPDATE SET paused=1, at=excluded.at, reason=excluded.reason
		WHERE ses_pauses.paused=0 AND ses_pauses.lifts=?`, key, now, reason, lifts)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r sesRule) due(recipients, hard, complaints, complainants int) bool {
	return recipients >= r.min && (hard*100 > r.hardPct*recipients ||
		complainants >= 2 && complaints*1000 > r.complaintPerMille*recipients)
}

// SendRefusal is ErrSendPaused when the account, its org (orgID, "" for
// none) or the cell is paused, a *SuppressedError naming every suppressed
// recipient, or nil. It applies the breakers first, so feedback that crosses
// a threshold once later sends lift the volume past its minimum, or whose
// evaluation after a notification failed, pauses before the next send. The
// cell's rates, a scan of the whole window, are re-read once a minute per process.
func (s *Store) SendRefusal(ctx context.Context, userID, orgID string, recipients []string, now int64) error {
	last := s.sesCellEval.Load()
	cell := now-last >= sesCellEvalEvery && s.sesCellEval.CompareAndSwap(last, now)
	if _, _, err := s.evaluateSES(ctx, userID, orgID, cell, now); err != nil {
		return err
	}
	var paused bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_pauses WHERE user_id IN (?,?,?) AND paused=1)`,
		userID, sesOrgKey+orgID, sesCellKey).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return ErrSendPaused
	}
	live, err := s.Suppressions(ctx, userID, now)
	if err != nil || len(live) == 0 {
		return err
	}
	listed := make(map[string]bool, len(live))
	for _, e := range live {
		listed[e.Address] = true
	}
	var hit []string
	for _, r := range recipients {
		if a := strings.ToLower(strings.TrimSpace(r)); listed[a] {
			listed[a] = false // name each address once
			hit = append(hit, a)
		}
	}
	if len(hit) > 0 {
		return &SuppressedError{Addresses: hit}
	}
	return nil
}

// Suppressions lists the account's live entries, oldest first.
func (s *Store) Suppressions(ctx context.Context, userID string, now int64) ([]Suppression, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT address, reason, at FROM ses_suppressions
		WHERE user_id=? AND (reason='complaint' OR at>?) ORDER BY at, address`, userID, now-sesBounceRetention)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Suppression{}
	for rows.Next() {
		var e Suppression
		if err := rows.Scan(&e.Address, &e.Reason, &e.At); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RemoveSuppression deletes one entry. Only staff may remove a complaint.
func (s *Store) RemoveSuppression(ctx context.Context, userID, address string, staff bool) error {
	q := `DELETE FROM ses_suppressions WHERE user_id=? AND address=?`
	if !staff {
		q += ` AND reason<>'complaint'`
	}
	address = strings.ToLower(strings.TrimSpace(address))
	res, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), q, userID, address)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	var complaint bool
	if err := s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `SELECT EXISTS(SELECT 1 FROM ses_suppressions WHERE user_id=? AND address=?)`, userID, address).Scan(&complaint); err != nil {
		return err
	}
	if complaint {
		return ErrComplaintSuppression
	}
	return ErrSuppressionNotFound
}

// SendPauses lists the paused accounts, orgs, customer domains and cell, oldest pause first.
func (s *Store) SendPauses(ctx context.Context) ([]SendPause, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, at, reason FROM ses_pauses WHERE paused=1 ORDER BY at, user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SendPause{}
	for rows.Next() {
		var p SendPause
		if err := rows.Scan(&p.UserID, &p.At, &p.Reason); err != nil {
			return nil, err
		}
		domain, isDomain := PausedDomain(p.UserID)
		switch org, isOrg := strings.CutPrefix(p.UserID, sesOrgKey); {
		case isDomain:
			p.Scope, p.UserID, p.Domain = "domain", "", domain
		case p.UserID == sesCellKey:
			p.Scope, p.UserID = "cell", ""
		case isOrg:
			p.Scope, p.UserID, p.OrgID = "org", "", org
		default:
			p.Scope = "account"
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LiftSendPause unpauses key: an account ID, OrgPauseKey(org), DomainPauseKey or CellPauseKey.
// In the same transaction every message sent so far stops counting for that
// breaker only, so its rates restart with what follows, ordered by the
// database rather than by second-precision times. A direct attempt that nobody has
// accepted yet has not been sent: it keeps counting, as it may leave after the lift.
func (s *Store) LiftSendPause(ctx context.Context, key, by string, now int64) error {
	reset := `UPDATE ses_messages SET counted=0 WHERE recipients>0 AND user_id=?`
	args := []any{key}
	domain, isDomain := PausedDomain(key)
	switch {
	case isDomain:
		reset, args = `UPDATE domain_messages SET counted=0 WHERE domain=?
			AND EXISTS(SELECT 1 FROM ses_messages m WHERE m.message_id=domain_messages.message_id AND m.recipients>0)`, []any{domain}
	case key == sesCellKey:
		reset, args = `UPDATE ses_messages SET cell_counted=0 WHERE recipients>0`, nil
	case strings.HasPrefix(key, sesOrgKey):
		reset, args = `UPDATE ses_messages SET org_counted=0 WHERE recipients>0 AND org_id=?`, []any{strings.TrimPrefix(key, sesOrgKey)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE ses_pauses SET paused=0, lifted_at=?, lifted_by=?, lifts=lifts+1 WHERE user_id=? AND paused=1`, now, by, key)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err == nil {
			err = ErrNotPaused
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, reset, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// OrgPauseKey is the ses_pauses key of org's breaker; CellPauseKey the cell's.
func OrgPauseKey(org string) string { return sesOrgKey + org }

const CellPauseKey = sesCellKey
