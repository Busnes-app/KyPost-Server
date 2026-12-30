package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"slices"
	"strings"
	"time"
)

const ExternalRamp = 7 * 24 * time.Hour
const HostedRecipientLimit = config.HostedRecipientLimit

var ErrMessageRecipientLimit = config.ErrMessageRecipientLimit

// ExternalSend is KyIdentity's KyPost-only, top-level payment entitlement.
// It is never read from editable quotas or from a sending client's claims.
type ExternalSend struct {
	State string `json:"external_send"`
	Since int64  `json:"external_send_since,omitempty"`
	// Both limits: 0 is the default, and below 0 is none at all. ListOrgs reads a grant's 0 as -1.
	PerHour          int `json:"externalSendPerHour,omitempty"`
	RecipientsPerDay int `json:"externalRecipientsPerDay,omitempty"`
	// Until is when externalGranted ends, in Unix seconds. No other state reads it.
	Until int64 `json:"external_send_until,omitempty"`
}

// externalGranted is outside mail until a date, for an organisation that hasn't paid.
const externalGranted = "granted"

// date is what the column external_send_since holds: the first payment or, for a grant, its end.
// One column, so that no server writes a state beside the date of another.
func (e ExternalSend) date() int64 {
	if e.State == externalGranted {
		return e.Until
	}
	return e.Since
}

// setStored reads the columns external_send and external_send_since (date).
func (e *ExternalSend) setStored(state string, date int64) {
	e.State, e.Since, e.Until = state, date, 0
	if state == externalGranted {
		e.Since, e.Until = 0, date
	}
}

// ExternalSendError identifies every refused outside recipient. The entire send
// is refused, so a mixed list is never silently shortened or partly submitted.
type ExternalSendError struct {
	Recipients []string
	// Calendar: ordinary mail may go out, calendar mail may not.
	Calendar bool
}

func (e *ExternalSendError) Error() string {
	if e.Calendar {
		return "Calendar mail can't be sent outside Krotri yet"
	}
	return "Sending outside Krotri unlocks when your subscription starts"
}

// CalendarOnly tells package sso, which can't import this one, that only calendar mail is refused.
func (e *ExternalSendError) CalendarOnly() bool { return e.Calendar }

func (o Org) ExternalAllowed(now time.Time) (allowed, ramp bool) {
	if !o.Served(now) {
		return false, false
	}
	if o.Granted() {
		return o.External.Until > now.Unix(), false
	}
	if o.External.Since <= 0 || o.External.Since > now.Unix() {
		return false, false
	}
	age := now.Sub(time.Unix(o.External.Since, 0))
	switch o.External.State {
	case "ramp":
		return true, age < ExternalRamp
	case "plan":
		return age >= ExternalRamp, false
	default:
		return false, false
	}
}

// Granted reports whether o's outside mail rests on a grant, running or ended.
func (o Org) Granted() bool { return o.External.State == externalGranted }

// paidExternal is ExternalAllowed by a payment, so without a grant.
func (o Org) paidExternal(now time.Time) bool {
	allowed, _ := o.ExternalAllowed(now)
	return allowed && !o.Granted()
}

// FilesAllowed reports whether o's members may send files: from ExternalRamp after the first
// payment, as the terms say, or while a grant runs, and never without a date. Ask
// FilesAllowedAt, which knows when nobody can tell.
func (o Org) FilesAllowed(now time.Time) bool {
	allowed, ramp := o.ExternalAllowed(now)
	return allowed && !ramp
}

// FilesAllowed is FilesAllowedAt for org, by the database's clock: at the edge of the seven days
// every server gives the same answer. Payment, status and clock come in one statement.
func (g *Gate) FilesAllowed(ctx context.Context, org string) (bool, error) {
	if g == nil || g.DB == nil {
		return false, ErrNotServed
	}
	var o Org
	var enabled, polled, revision, sendRevision, since, now int64
	var state string
	err := g.DB.QueryRowContext(ctx, `SELECT unixepoch(), COALESCE(o.status, ''), COALESCE(o.enabled, 0), COALESCE(`+PolledAtSQL("")+`, 0),
 COALESCE(o.revision, 0), COALESCE(o.external_send_revision, -1), COALESCE(o.external_send, ''), COALESCE(o.external_send_since, 0)
 FROM (SELECT 1 AS one) AS always LEFT JOIN orgs AS o ON o.id = ?`, org).
		Scan(&now, &o.Status, &enabled, &polled, &revision, &sendRevision, &state, &since)
	if err != nil {
		return false, err
	}
	o.Known, o.Enabled, o.PolledAt = o.Status != "", enabled == 1, time.Unix(polled, 0)
	o.SetExternal(revision, sendRevision, state, since)
	return g.FilesAllowedAt(org, o, time.Unix(now, 0))
}

// FilesAllowedAt judges o, read as org's row, at now. Only a known, served organisation is told
// no: for one that isn't served now, or a cache too old, the error says that nobody can tell.
// The staff organisation has no payment, so it never may.
func (g *Gate) FilesAllowedAt(org string, o Org, now time.Time) (bool, error) {
	switch {
	case org == "":
		return false, ErrNotServed
	case org == g.StaffOrg:
		return false, nil
	}
	if err := o.ServeErr(now); err != nil {
		return false, err
	}
	return o.FilesAllowed(now), nil
}

// SetExternal fills o.External from a row read outside LookupOrg: columns revision,
// external_send_revision, external_send and external_send_since.
func (o *Org) SetExternal(revision, externalRevision int64, state string, since int64) {
	if revision == externalRevision {
		o.External.setStored(state, since)
	}
}

// Ceiling is the plan's or the grant's outside allowance, conservatively defaulted and
// bounded independently of the Krotri allowance and editable quotas.
func (e ExternalSend) Ceiling(ramp bool) config.SendQuota {
	q, most := config.SendQuota{MessagesPerHour: 10, RecipientsPerDay: 50}, config.SendQuota{MessagesPerHour: 30, RecipientsPerDay: 200}
	if e.State == externalGranted {
		q.RecipientsPerDay = 30
		most = q
	}
	if e.PerHour != 0 {
		q.MessagesPerHour = min(max(e.PerHour, 0), most.MessagesPerHour)
	}
	if e.RecipientsPerDay != 0 {
		q.RecipientsPerDay = min(max(e.RecipientsPerDay, 0), most.RecipientsPerDay)
	}
	if ramp {
		q.MessagesPerHour = min(q.MessagesPerHour, 10)
		q.RecipientsPerDay = min(q.RecipientsPerDay, 50)
	}
	return q
}

// SetSendDomains stores only the authenticated suite domain policy. A stale
// policy grants no cross-cell exemption; established local domains remain local.
func SetSendDomains(ctx context.Context, db *sql.DB, domains []string, now time.Time) error {
	raw, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO send_domains(id, domains_json, polled_at) VALUES(1, ?, ?)
 ON CONFLICT(id) DO UPDATE SET domains_json=excluded.domains_json, polled_at=excluded.polled_at`, string(raw), now.Unix())
	return err
}

// ErrNoSendDomains: the suite's list of mail domains is missing or too old to tell who is outside.
var ErrNoSendDomains = errors.New("the list of mail domains is missing or too old")

// SendDomains is the suite's list of mail domains, for a caller that must not take somebody on
// Krotri for an outsider.
func SendDomains(ctx context.Context, db *sql.DB) ([]string, error) {
	var raw string
	var polled, now int64
	err := db.QueryRowContext(ctx, `SELECT domains_json, polled_at, unixepoch() FROM send_domains WHERE id=1`).Scan(&raw, &polled, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSendDomains
	}
	if err != nil {
		return nil, err
	}
	var domains []string
	if err := json.Unmarshal([]byte(raw), &domains); err != nil {
		return nil, err
	}
	if age := now - polled; len(domains) == 0 || age < -60 || age > int64(StaleAfter/time.Second) {
		return nil, ErrNoSendDomains
	}
	return domains, nil
}

// ExternalRecipients classifies exact domains, never suffixes, display names or
// client-supplied internal flags. Callers pass parsed SMTP envelope addresses.
func ExternalRecipients(ctx context.Context, db *sql.DB, recipients, localDomains []string, now time.Time) ([]string, error) {
	var raw string
	var polled int64
	err := db.QueryRowContext(ctx, `SELECT domains_json, polled_at FROM send_domains WHERE id=1`).Scan(&raw, &polled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var domains []string
	age := now.Sub(time.Unix(polled, 0))
	if err == nil && age >= 0 && age <= StaleAfter {
		if err := json.Unmarshal([]byte(raw), &domains); err != nil {
			return nil, err
		}
	}
	var external []string
	for _, recipient := range recipients {
		at := strings.LastIndexByte(recipient, '@')
		if at <= 0 {
			external = append(external, recipient)
			continue
		}
		domain := strings.ToLower(recipient[at+1:])
		if !slices.Contains(localDomains, domain) && !slices.Contains(domains, domain) {
			external = append(external, recipient)
		}
	}
	return external, nil
}

// storeNow is the database's time, one clock for every replica. SQLite serves one server: now.
func storeNow(ctx context.Context, db *sql.DB, now time.Time) (time.Time, error) {
	if !dbbackend.Postgres() {
		return now, nil
	}
	var unix int64
	err := db.QueryRowContext(ctx, `SELECT CAST(extract(epoch FROM clock_timestamp()) AS bigint)`).Scan(&unix)
	return time.Unix(unix, 0), err
}

// CheckExternal returns the outside recipients and their current ceiling from
// the same payment snapshot. Existing org admission remains independent.
func (g *Gate) CheckExternal(ctx context.Context, org string, recipients, localDomains []string, now time.Time) ([]string, config.SendQuota, error) {
	return g.checkExternal(ctx, org, recipients, localDomains, now, false)
}

// CheckCalendar is CheckExternal for calendar mail, which a grant doesn't include
// (ExternalSendError.Calendar). The caller lets the cancellation of an invitation that reached its
// guest through.
func (g *Gate) CheckCalendar(ctx context.Context, org string, recipients, localDomains []string, now time.Time) ([]string, config.SendQuota, error) {
	return g.checkExternal(ctx, org, recipients, localDomains, now, true)
}

func (g *Gate) checkExternal(ctx context.Context, org string, recipients, localDomains []string, now time.Time, calendar bool) ([]string, config.SendQuota, error) {
	empty := config.SendQuota{}
	if g == nil || g.DB == nil {
		return nil, empty, ErrNotServed
	}
	if err := config.CheckRecipientCount(len(recipients), true); err != nil {
		return nil, empty, err
	}
	if g.Now != nil {
		now = g.Now()
	}
	now, err := storeNow(ctx, g.DB, now)
	if err != nil {
		return nil, empty, err
	}
	external, err := ExternalRecipients(ctx, g.DB, recipients, localDomains, now)
	if err != nil || len(external) == 0 {
		return external, empty, err
	}
	o, err := LookupOrg(ctx, g.DB, org)
	if err != nil {
		return nil, empty, err
	}
	// A stale cache says nothing about payment: try again, never "unpaid".
	if err := o.ServeErr(now); errors.Is(err, ErrStale) {
		return nil, empty, err
	}
	allowed, ramp := o.ExternalAllowed(now)
	ceiling := o.External.Ceiling(ramp)
	if !allowed || ceiling.MessagesPerHour <= 0 || ceiling.RecipientsPerDay <= 0 {
		return external, empty, &ExternalSendError{Recipients: external}
	}
	if calendar && o.Granted() {
		return external, empty, &ExternalSendError{Recipients: external, Calendar: true}
	}
	return external, ceiling, nil
}

const pgExternalSendMigration = `ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS external_send_revision BIGINT NOT NULL DEFAULT -1,
 ADD COLUMN IF NOT EXISTS external_send TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS external_send_since BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS external_send_per_hour BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS external_recipients_per_day BIGINT NOT NULL DEFAULT 0;
 CREATE TABLE IF NOT EXISTS send_domains(id BIGINT PRIMARY KEY CHECK(id=1), domains_json TEXT NOT NULL, polled_at BIGINT NOT NULL);`

func migrateSQLiteExternalSend(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='external_send_revision')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN external_send_revision INTEGER NOT NULL DEFAULT -1;
 ALTER TABLE orgs ADD COLUMN external_send TEXT NOT NULL DEFAULT '';
 ALTER TABLE orgs ADD COLUMN external_send_since INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE orgs ADD COLUMN external_send_per_hour INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE orgs ADD COLUMN external_recipients_per_day INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS send_domains(id INTEGER PRIMARY KEY CHECK(id=1), domains_json TEXT NOT NULL, polled_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	return tx.Commit()
}
