package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/textproto"
	"slices"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// The entitlement cache (K8, K "Lifecycle"). One elected poller writes it from
// KyIdentity's /api/suite/orgs; every replica reads it.

// StaleAfter is how long this cell keeps serving signed-in people while KyIdentity cannot
// be reached: once the last good poll is older, they get a 503 and keep their session
// (K open question 5; owner decision 2026-12-22, one limit for every app). A change
// KyIdentity delivers, a suspension included, applies at the poll that brings it.
const StaleAfter = 24 * time.Hour

// ErrNotServed refuses sign-in, a session or a send for an org that is not active, is
// disabled for KyPost, is missing from the cache, or whose cache is stale. It names no org.
var ErrNotServed = errors.New("this account's organisation is not served")

// ErrStale is ErrNotServed for an org whose last known state allows the credential
// (served, or for an export-only session deletion_scheduled) but whose cache is past
// StaleAfter: an upstream outage, which a credential check answers as "try again later"
// (503, the credential kept) rather than as a dead credential.
var ErrStale = fmt.Errorf("%w: the entitlement cache is stale", ErrNotServed)

// ErrOnHold is ErrNotServed for an org this cell knows that is not deleted: suspended, its
// deletion only scheduled, or KyPost turned off for it, whatever the cache's age. Its
// members are refused, and what signs them in is kept for the day it is active again.
var ErrOnHold = fmt.Errorf("%w: the organisation is on hold", ErrNotServed)

// Quotas are the quotas_json keys KyPost enforces (K "Abuse limits per org"). A missing
// key is nil: today's default applies. The masked-address keys are M D7's: live addresses
// and creations a day per member, and creations a day across the org.
type Quotas struct {
	SendPerHour      *int64 `json:"sendPerHour"`
	RecipientsPerDay *int64 `json:"recipientsPerDay"`
	MailboxBytes     *int64 `json:"mailboxBytes"`
	StorageBytes     *int64 `json:"storageBytes"`
	Mailboxes        *int64 `json:"mailboxes"`
	MaskedPerUser    *int64 `json:"maskedPerUser"`
	MaskedPerDay     *int64 `json:"maskedPerDay"`
	MaskedPerOrg     *int64 `json:"maskedPerOrg"`
}

// Org is one cached org. HomeRegion is its cell (KyIdentity tenancy spec, Cells, C1), one of
// this deployment's; MH11's object keys start with it ("<app>/cells/<home_region>/").
type Org struct {
	Known                  bool
	Status                 string
	Revision               int64
	Enabled                bool
	Quotas                 Quotas
	PolledAt               time.Time
	HomeRegion             string
	MemberSendPerHour      int
	MemberRecipientsPerDay int
	External               ExternalSend
	// Export is KyIdentity's word that a suspended org's members may still take their data
	// out (suitedir.Org.Export).
	Export bool
}

// MemberSendCeiling uses the feed's top-level entitlements, not editable quotas_json.
func (o Org) MemberSendCeiling() config.SendQuota {
	limit := config.HostedSendQuota
	if o.MemberSendPerHour != 0 {
		limit.MessagesPerHour = min(max(o.MemberSendPerHour, 0), 60)
	}
	if o.MemberRecipientsPerDay != 0 {
		limit.RecipientsPerDay = min(max(o.MemberRecipientsPerDay, 0), 1000)
	}
	return limit
}

// Fresh reports whether the last good poll that confirmed o is within StaleAfter. A
// poll stamp in the future is not fresh.
func (o Org) Fresh(now time.Time) bool {
	age := now.Sub(o.PolledAt)
	return o.Known && age >= 0 && age <= StaleAfter
}

// Served reports whether o's members may sign in and send: active, enabled for KyPost
// and fresh (K "Org status").
func (o Org) Served(now time.Time) bool {
	return o.Fresh(now) && o.Status == suitedir.OrgActive && o.Enabled
}

// Receiving is what an inbound RCPT for an org's mailbox gets (K "Org status", open
// question 5). It reads the last known status whatever the cache's age.
type Receiving int

const (
	ReceiveAccept    Receiving = iota // active and enabled
	ReceiveTemporary                  // suspended, disabled or not in the cache: 451, exit 12
	ReceiveUnknown                    // deletion_scheduled or deleted: 550 like an unknown address
)

func (o Org) Receiving() Receiving {
	switch {
	case !o.Known:
		return ReceiveTemporary
	case o.Status == suitedir.OrgDeletionScheduled || o.Status == suitedir.OrgDeleted:
		return ReceiveUnknown
	case o.Status == suitedir.OrgActive && o.Enabled:
		return ReceiveAccept
	}
	return ReceiveTemporary
}

// LookupOrg reads org's cache row; a missing row is Org{Known: false}.
func LookupOrg(ctx context.Context, db *sql.DB, org string) (Org, error) {
	if db == nil {
		return Org{}, ErrOrgMismatch
	}
	return lookupOrg(ctx, db, org)
}

func lookupOrg(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, org string) (Org, error) {
	var (
		o                Org
		enabled          int64
		quotas           string
		polled           int64
		memberRevision   int64
		externalRevision int64
		exportRevision   int64
	)
	err := db.QueryRowContext(ctx, `SELECT o.status, o.revision, o.enabled, o.quotas_json, `+PolledAtSQL("")+`, o.home_region,
	 o.member_send_revision, o.member_send_per_hour, o.member_recipients_per_day,
 o.external_send_revision, o.external_send, o.external_send_since, o.external_send_per_hour, o.external_recipients_per_day, o.export_revision FROM orgs AS o WHERE o.id = ?`, org).
		Scan(&o.Status, &o.Revision, &enabled, &quotas, &polled, &o.HomeRegion, &memberRevision, &o.MemberSendPerHour, &o.MemberRecipientsPerDay, &externalRevision, &o.External.State, &o.External.Since, &o.External.PerHour, &o.External.RecipientsPerDay, &exportRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return Org{}, nil
	}
	if err != nil {
		return Org{}, err
	}
	o.Known, o.Enabled, o.PolledAt, o.Quotas = true, enabled == 1, time.Unix(polled, 0), parseQuotas(quotas)
	if memberRevision != o.Revision {
		o.MemberSendPerHour, o.MemberRecipientsPerDay = 0, 0
	}
	if externalRevision != o.Revision {
		o.External = ExternalSend{}
	}
	o.External.setStored(o.External.State, o.External.Since)
	o.Export = exportRevision == o.Revision
	return o, nil
}

// parseQuotas reads quotas_json. A known key that is not a whole number, or is
// negative, is read as 0, which refuses new mail and creations and never existing data
// (K "Quotas"); a body that does not decode zeroes every key.
func parseQuotas(raw string) Quotas {
	var m map[string]json.RawMessage
	zero := int64(0)
	var q Quotas
	fields := map[string]**int64{"sendPerHour": &q.SendPerHour, "recipientsPerDay": &q.RecipientsPerDay,
		"mailboxBytes": &q.MailboxBytes, "storageBytes": &q.StorageBytes, "mailboxes": &q.Mailboxes,
		"maskedPerUser": &q.MaskedPerUser, "maskedPerDay": &q.MaskedPerDay, "maskedPerOrg": &q.MaskedPerOrg}
	if json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		for _, f := range fields {
			*f = &zero
		}
		return q
	}
	for key, f := range fields {
		v, ok := m[key]
		if !ok {
			continue
		}
		var n int64
		if json.Unmarshal(v, &n) != nil || n < 0 {
			n = 0
		}
		*f = &n
	}
	return q
}

// OrgCursor is the since value for the next poll: one below the highest cached
// revision, other cells' orgs included, so orgs sharing it that a cut-short page left out
// are listed again (an equal revision applies as the same state), or 0 with an empty cache.
func OrgCursor(ctx context.Context, db *sql.DB) (int64, error) {
	var top sql.NullInt64
	var needsSeed bool
	if err := db.QueryRowContext(ctx, `SELECT MAX(revision), EXISTS(SELECT 1 FROM orgs WHERE member_send_revision = -1 OR external_send_revision = -1 OR export_revision = -1 OR holder_revision = -1)
	 FROM (SELECT revision FROM orgs UNION ALL SELECT revision FROM foreign_orgs) AS listed`).Scan(&top, &needsSeed); err != nil {
		return 0, err
	}
	if needsSeed {
		return 0, nil
	}
	return max(top.Int64-1, 0), nil
}

// ValidOrg refuses a listed org that ApplyOrg would not write: an ID that is not
// canonical, a negative revision, an unknown status, or quotas over 4 KiB or not a JSON
// object (null included; an absent field is {}).
func ValidOrg(o suitedir.Org) error {
	var quotas map[string]json.RawMessage
	switch {
	case !config.ValidOrgID(o.ID) || o.Revision < 0 || len(o.Quotas) > 4<<10:
	case len(o.Quotas) > 0 && (json.Unmarshal(o.Quotas, &quotas) != nil || quotas == nil):
	case o.Status == suitedir.OrgActive, o.Status == suitedir.OrgSuspended, o.Status == suitedir.OrgDeletionScheduled, o.Status == suitedir.OrgDeleted:
		return nil
	}
	return errors.New("tenancy: malformed org entry")
}

// ApplyOrg writes one listed org of this deployment's cells (K "one transaction per org").
// A lower revision than the cached one is stale and changes nothing, and deleted is
// terminal (T "Account holder guard"). An entry that is not canonical is refused.
func ApplyOrg(ctx context.Context, db *sql.DB, o suitedir.Org, now time.Time, payment ...ExternalSend) error {
	var external ExternalSend
	if len(payment) == 1 {
		external = payment[0]
	}
	if err := ValidOrg(o); err != nil {
		return err
	}
	// C4: an org never changes cell; if KyIdentity ever says otherwise, the newest answer wins.
	var foreign sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(revision) FROM foreign_orgs WHERE id = ?`, o.ID).Scan(&foreign); err != nil {
		return err
	}
	if foreign.Valid && foreign.Int64 > o.Revision {
		return nil
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM foreign_orgs WHERE id = ?`, o.ID); err != nil {
		return err
	}
	enabled := 0
	if o.Enabled {
		enabled = 1
	}
	export := int64(exportRefused)
	if o.Export {
		export = o.Revision
	}
	quotas := string(o.Quotas)
	if quotas == "" {
		quotas = "{}"
	}
	// holder_revision -2: no holder until SetHolder, and no full replay for want of one.
	_, err := db.ExecContext(ctx, `INSERT INTO orgs(id, status, revision, enabled, quotas_json, polled_at, home_region,
 member_send_revision, member_send_per_hour, member_recipients_per_day,
 external_send_revision, external_send, external_send_since, external_send_per_hour, external_recipients_per_day, export_revision, holder_revision) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, -2)
ON CONFLICT(id) DO UPDATE SET status = excluded.status, revision = excluded.revision, enabled = excluded.enabled,
 quotas_json = excluded.quotas_json, polled_at = excluded.polled_at, home_region = excluded.home_region,
 member_send_revision = excluded.member_send_revision, member_send_per_hour = excluded.member_send_per_hour,
 member_recipients_per_day = excluded.member_recipients_per_day,
 external_send_revision = excluded.external_send_revision, external_send = excluded.external_send,
 external_send_since = excluded.external_send_since,
 external_send_per_hour = excluded.external_send_per_hour, external_recipients_per_day = excluded.external_recipients_per_day,
 export_revision = excluded.export_revision
WHERE excluded.revision >= orgs.revision AND orgs.status <> 'deleted'`,
		o.ID, o.Status, o.Revision, enabled, quotas, now.Unix(), o.HomeRegion, o.Revision, o.MemberSendPerHour, o.MemberRecipientsPerDay, o.Revision, external.State, external.date(), external.PerHour, external.RecipientsPerDay, export)
	if err != nil || o.Status != "deleted" {
		return err
	}
	// A deleted org's domains end with it: KyIdentity stops listing them once it is erased.
	// Only after the status is written: a domain poll between the two would write them back.
	return PurgeMailDomains(ctx, db, o.ID)
}

// ApplyForeignOrg records a listed org of another cell (MH9; KyIdentity tenancy spec, Cells,
// C5) as its ID, cell and revision only, and drops its mail domains and any cached row for
// it that is not a deleted tombstone, so every way in answers it as an org the cache does not
// hold. A lower revision than the recorded one, or than that of a row that says the org is
// ours, changes nothing. One transaction, which excludes every other write to this store
// (see ReserveMail): a marker without the rest would let a domain poll end the mail of an
// org that is ours, or leave another cell's domains here.
func ApplyForeignOrg(ctx context.Context, db *sql.DB, o suitedir.Org) error {
	if err := ValidOrg(o); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var newer int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM orgs WHERE id = ? AND revision > ? AND status <> 'deleted'`, o.ID, o.Revision).Scan(&newer); err != nil || newer != 0 {
		return err
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM orgs WHERE id = ? AND status <> 'deleted'`, []any{o.ID}},
		{`INSERT INTO foreign_orgs(id, home_region, revision) VALUES(?, ?, ?)
ON CONFLICT(id) DO UPDATE SET home_region = excluded.home_region, revision = excluded.revision
WHERE excluded.revision >= foreign_orgs.revision`, []any{o.ID, o.HomeRegion, o.Revision}},
		{`DELETE FROM mail_domains WHERE org_id = ?`, []any{o.ID}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Foreign reports whether org is recorded as another cell's (ApplyForeignOrg).
func Foreign(ctx context.Context, db *sql.DB, org string) (bool, error) {
	id, err := lookup(ctx, db, `SELECT id FROM foreign_orgs WHERE id = ?`, org)
	return id != "", err
}

// legacyStampEvery is how often MarkPolled still stamps every row's own polled_at, for
// a replica that reads only the row (a rolling deploy, or a step back one release).
// Well under StaleAfter, so such a replica never sees a cached org go stale.
// ponytail: drop the row stamp (and this) one release after the watermark ships.
const legacyStampEvery = 5 * time.Minute

// MarkPolled records a good poll's time: KyIdentity answered for every cached org,
// changed or not. One watermark row (org_poll) carries it for all of them, read with
// each row's own stamp (PolledAtSQL), so a poll writes one row instead of every org.
// The watermark only moves forward, as each row's stamp did.
func MarkPolled(ctx context.Context, db *sql.DB, now time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO org_poll(id, polled_at) VALUES(1, ?1)
ON CONFLICT(id) DO UPDATE SET polled_at = CASE WHEN org_poll.polled_at < excluded.polled_at THEN excluded.polled_at ELSE org_poll.polled_at END`, now.Unix()); err != nil {
		return err
	}
	// A completed snapshot needs no replay for old rows the feed did not list.
	if _, err := tx.ExecContext(ctx, `UPDATE orgs SET polled_at = CASE WHEN polled_at < ?2 THEN ?1 ELSE polled_at END,
	 member_send_revision = CASE WHEN member_send_revision = -1 THEN -2 ELSE member_send_revision END,
 external_send_revision = CASE WHEN external_send_revision = -1 THEN -2 ELSE external_send_revision END,
 export_revision = CASE WHEN export_revision = -1 THEN -2 ELSE export_revision END,
 holder_revision = CASE WHEN holder_revision = -1 THEN -2 ELSE holder_revision END
	 WHERE polled_at < ?2 OR member_send_revision = -1 OR external_send_revision = -1 OR export_revision = -1 OR holder_revision = -1`, now.Unix(), now.Add(-legacyStampEvery).Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// LastPoll is when a server last completed a poll (MarkPolled), zero when none ever did.
func LastPoll(ctx context.Context, db *sql.DB) (time.Time, error) {
	var at int64
	err := db.QueryRowContext(ctx, `SELECT polled_at FROM org_poll WHERE id = 1`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(at, 0), nil
}

// PolledAtSQL is an org's poll stamp in a query over orgs AS o in schema prefix ("" or
// "schema."): the later of its row's own stamp (set when the row is written) and the
// last complete poll's watermark. Without a watermark row it is the row's stamp.
func PolledAtSQL(prefix string) string {
	w := `(SELECT w.polled_at FROM ` + prefix + `org_poll AS w WHERE w.id = 1)`
	return `CASE WHEN o.polled_at < ` + w + ` THEN ` + w + ` ELSE o.polled_at END`
}

// OrgUsers lists the accounts bound to org in user_orgs.
func OrgUsers(ctx context.Context, db *sql.DB, org string) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT user_id FROM user_orgs WHERE org_id = ? ORDER BY user_id`, org)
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

// Gate answers whether an org is served, for a process that holds the cache. The staff
// org is never gated (K8); a nil Gate serves nobody, so an unwired caller fails closed.
type Gate struct {
	DB       *sql.DB
	StaffOrg string
	Cells    []string
	Now      func() time.Time
}

// Serve is nil when org's members may sign in and send now, ServeErr's refusal when not,
// and the read error when the cache cannot be read.
func (g *Gate) Serve(ctx context.Context, org string) error {
	_, err := g.ServedOrg(ctx, org)
	return err
}

// ServedOrg returns the same cache row that passed the serving check. The
// staff org bypasses the cache and has no cached quotas here.
func (g *Gate) ServedOrg(ctx context.Context, org string) (Org, error) {
	if g == nil || g.DB == nil || org == "" {
		return Org{}, ErrNotServed
	}
	if org == g.StaffOrg {
		return Org{}, nil
	}
	o, err := LookupOrg(ctx, g.DB, org)
	if err != nil {
		return Org{}, err
	}
	if err := o.ServeErr(g.now()); err != nil {
		return Org{}, err
	}
	return o, nil
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// ServeErr is nil when o is served at now, ErrStale when only the cache's age stops it
// (its last known state is active and enabled), ErrOnHold when it is known and not
// deleted, else ErrNotServed.
func (o Org) ServeErr(now time.Time) error {
	switch {
	case o.Served(now):
		return nil
	case !o.Known || o.Status == suitedir.OrgDeleted:
		return ErrNotServed
	case o.Status == suitedir.OrgActive && o.Enabled:
		return ErrStale
	}
	return ErrOnHold
}

// exportRefused is orgs.export_revision when KyIdentity does not allow the export; when it
// does, the column holds the row's revision, so an older replica's write withdraws it.
const exportRefused = -2

// ExportErr is nil while o's members may hold an export-only session at now: KyPost is on
// for o, and its deletion is scheduled, or it is suspended and KyIdentity allows the export
// (Export). ErrStale when only the cache's age stops it, else ErrNotServed.
func (o Org) ExportErr(now time.Time) error {
	allowed := o.Status == suitedir.OrgDeletionScheduled || o.Status == suitedir.OrgSuspended && o.Export
	switch {
	case !o.Known || !o.Enabled || !allowed:
		return ErrNotServed
	case !o.Fresh(now):
		return ErrStale
	}
	return nil
}

const pgExportMigration = `ALTER TABLE orgs ADD COLUMN IF NOT EXISTS export_revision BIGINT NOT NULL DEFAULT -1;`

func migrateSQLiteExport(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='export_revision')`).Scan(&exists); err != nil || exists {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN export_revision INTEGER NOT NULL DEFAULT -1`); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrOrgCell refuses a mailbox or address of an org this deployment cannot place: no org,
// an org not in the cache, or one whose home region is not a served cell (MH9, C5).
var ErrOrgCell = errors.New("tenancy: the org is not in a cell this deployment serves")

// OrgCell is the cell org's data lives in: its cached home region, which must be one of
// cells. The staff org is in every cell, so outside its own region it uses cells[0], the
// first of the sorted KY_CELLS; a deployment's cells are fixed, as orgs never move.
func OrgCell(ctx context.Context, db *sql.DB, org, staffOrg string, cells []string) (string, error) {
	if org == "" || len(cells) == 0 {
		return "", ErrOrgCell
	}
	o, err := LookupOrg(ctx, db, org)
	if err != nil {
		return "", err
	}
	switch {
	case o.Known && slices.Contains(cells, o.HomeRegion):
		return o.HomeRegion, nil
	case org == staffOrg:
		return cells[0], nil
	}
	return "", ErrOrgCell
}

// MailBlockOwners is MailBlockOwner for same-cell delivery: nil without a tenancy database,
// as on a server for one organisation.
func (g *Gate) MailBlockOwners() func(ctx context.Context, issuer, subject, mailbox string) (org string, shared bool, err error) {
	if g == nil {
		return nil
	}
	return MailBlockOwner(g.DB)
}

// ReceiveLocal enforces recipient org status, cell membership and the org storage pool for
// same-cell native-to-native delivery (without SMTP/MX). It returns ctx bound to the
// recipient's org (dbbackend.WithOrg) for per-org database pool fairness, and maps refusals
// to bounded SMTP-equivalent *textproto.Error codes:
// 550 (deletion_scheduled/deleted or foreign cell), 451 (suspended/disabled/stale/store error),
// 452 (storage pool temporary grace exceeded), 552 (storage pool hard refusal).
func (g *Gate) ReceiveLocal(ctx context.Context, issuer, subject string, bytes int64) (context.Context, func(), error) {
	ctx, reserved, err := g.receiveLocal(ctx, issuer, subject, bytes)
	if err != nil || reserved == "" {
		return ctx, func() {}, err
	}
	// Call when the message was not stored, so a retry is not charged twice.
	return ctx, func() { _ = ReleaseMail(context.WithoutCancel(ctx), g.DB, reserved, bytes) }, nil
}

func (g *Gate) receiveLocal(ctx context.Context, issuer, subject string, bytes int64) (context.Context, string, error) {
	if g == nil || g.DB == nil {
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation gate unavailable"}
	}
	org, err := SubjectOrg(ctx, g.DB, issuer, subject)
	if err != nil {
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation state unavailable"}
	}
	if org != "" {
		ctx = dbbackend.WithOrg(ctx, org)
	}
	if org != "" && org == g.StaffOrg {
		return ctx, "", nil
	}
	if org == "" {
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation temporarily unavailable"}
	}
	o, err := LookupOrg(ctx, g.DB, org)
	if err != nil {
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation state unavailable"}
	}
	if len(g.Cells) > 0 && o.Known && !slices.Contains(g.Cells, o.HomeRegion) {
		return ctx, "", &textproto.Error{Code: 550, Msg: "unknown recipient"}
	}
	switch o.Receiving() {
	case ReceiveAccept:
	case ReceiveUnknown:
		return ctx, "", &textproto.Error{Code: 550, Msg: "unknown recipient"}
	default:
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation temporarily unavailable"}
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	answer, err := ReserveMail(ctx, g.DB, []MailReservation{{Org: org, Bytes: bytes, Limit: o.Quotas.StorageBytes}}, now())
	if err != nil {
		return ctx, "", &textproto.Error{Code: 451, Msg: "recipient organisation storage unavailable"}
	}
	if answer == PoolMailTemporary {
		return ctx, "", &textproto.Error{Code: 452, Msg: "recipient organisation storage temporarily full"}
	}
	if answer == PoolMailRefuse {
		return ctx, "", &textproto.Error{Code: 552, Msg: "recipient organisation storage full"}
	}
	return ctx, org, nil
}
