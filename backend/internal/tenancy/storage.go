package tenancy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The org storage pool (K "Quotas"; KyIdentity tenancy spec "Org storage pool", S4).
// KyPost reports its usage per org to POST /api/suite/storage and gets a headroom grant: a
// ceiling on its own usage, kept in org_storage so every replica checks one figure. A
// write that adds bytes fits only while the grant is unexpired, or could not be renewed for
// less than grantOutage, and usage plus the write stays within the ceiling.

// GrantTTL is a grant's longest life (KyIdentity answers 900 seconds).
const GrantTTL = 15 * time.Minute

// grantOutage is how long past its expiry a grant that could not be renewed is still
// spent, so that sending and storing outlast a KyIdentity outage as long as sign-ins do
// (StaleAfter after the report at most, less by as much as ttl_seconds is under 900). The
// ceiling still holds, and any answer replaces the grant at once.
const grantOutage = StaleAfter - GrantTTL

// MaxStorageReports is the most reports one request carries (KyIdentity's bound).
const MaxStorageReports = 500

// maxStorageAnswer bounds the answer: 500 results of about 200 bytes each.
const maxStorageAnswer = 1 << 20

// maxBytes is the largest byte figure either side may send (2^53).
const maxBytes = 1 << 53

// Grant is an org's last grant, with the pool KyIdentity reported beside it. A missing row
// is the zero Grant, which fits nothing and has no pool. Zero times are unset.
type Grant struct {
	Used, Ceiling      int64
	Admitted, Reported int64
	// DirtyGen is the pre-scan reservation generation snapshot; SetGrant clears
	// an org's dirty mark only on a later stable scan at the same generation.
	DirtyGen int64
	// Revision changes when a report answer is applied, not when its seq is drawn.
	Revision int64
	Expires  time.Time
	// PoolBytes is the org's pool; OrgUsed is every app's usage, KyPost's last report
	// included; OverSince is KyIdentity's start of the overrun.
	PoolBytes, OrgUsed int64
	OverSince          time.Time
	// FirstOver is KyPost's own first sighting of the overrun, GraceEnd the moment the
	// receiving overage ran out (PoolMail); both are written once per overrun.
	FirstOver, GraceEnd time.Time
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOrZero(n int64) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// StorageGrant reads org's grant.
func StorageGrant(ctx context.Context, db *sql.DB, org string) (Grant, error) {
	var g Grant
	var expires, over, first, end int64
	err := db.QueryRowContext(ctx, `SELECT used_bytes, ceiling_bytes, expires_at, admitted_bytes, reported_bytes, dirty_gen, pool_bytes, org_used_bytes, over_since, first_over, grace_end, grant_revision FROM org_storage WHERE org_id = ?`, org).
		Scan(&g.Used, &g.Ceiling, &expires, &g.Admitted, &g.Reported, &g.DirtyGen, &g.PoolBytes, &g.OrgUsed, &over, &first, &end, &g.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, nil
	}
	g.Expires, g.OverSince, g.FirstOver, g.GraceEnd = time.Unix(expires, 0), timeOrZero(over), timeOrZero(first), timeOrZero(end)
	return g, err
}

func storageOrgWriteCtx(ctx context.Context, orgs ...string) context.Context {
	keys := make([]pgdialect.WriteKey, 0, len(orgs))
	for _, org := range orgs {
		if org != "" {
			keys = append(keys, pgdialect.TenancyStorageOrg.Key(org))
		}
	}
	if len(keys) == 0 {
		return ctx
	}
	return pgdialect.ScopedWrite(ctx, keys...)
}

// NextStorageSeq draws org's next report sequence number from the shared database, so
// replicas never reuse one. It returns the org's last grant too, for sizing the request.
//
// A new row starts at the current time in milliseconds, not at 1: after a restore to before
// the org's first report the row is gone, while KyIdentity still holds the higher number and
// would answer every report below it as stale.
func NextStorageSeq(ctx context.Context, db *sql.DB, org string) (int64, Grant, error) {
	var seq, expires int64
	var g Grant
	err := db.QueryRowContext(storageOrgWriteCtx(ctx, org), `INSERT INTO org_storage(org_id, seq, used_bytes, ceiling_bytes, expires_at) VALUES(?, ?, 0, 0, 0)
ON CONFLICT(org_id) DO UPDATE SET seq = org_storage.seq + 1 RETURNING seq, used_bytes, ceiling_bytes, expires_at, admitted_bytes, reported_bytes, dirty_gen, grant_revision`, org, time.Now().UnixMilli()).Scan(&seq, &g.Used, &g.Ceiling, &expires, &g.Admitted, &g.Reported, &g.DirtyGen, &g.Revision)
	g.Expires = time.Unix(expires, 0)
	return seq, g, err
}

// NextStorageSeqs is NextStorageSeq for many orgs in one statement, in orgs' order. orgs
// must be distinct.
func NextStorageSeqs(ctx context.Context, db *sql.DB, orgs []string) ([]int64, []Grant, error) {
	if len(orgs) == 0 {
		return nil, nil, nil
	}
	args, first := make([]any, 0, 2*len(orgs)), time.Now().UnixMilli()
	for _, o := range orgs {
		args = append(args, o, first)
	}
	rows, err := db.QueryContext(storageOrgWriteCtx(ctx, orgs...), `INSERT INTO org_storage(org_id, seq, used_bytes, ceiling_bytes, expires_at) VALUES `+strings.TrimSuffix(strings.Repeat("(?, ?, 0, 0, 0),", len(orgs)), ",")+`
ON CONFLICT(org_id) DO UPDATE SET seq = org_storage.seq + 1 RETURNING org_id, seq, used_bytes, ceiling_bytes, expires_at, admitted_bytes, reported_bytes, dirty_gen, grant_revision`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	at := make(map[string]int, len(orgs))
	for i, o := range orgs {
		at[o] = i
	}
	seqs, grants := make([]int64, len(orgs)), make([]Grant, len(orgs))
	for rows.Next() {
		var org string
		var seq, expires int64
		var g Grant
		if err := rows.Scan(&org, &seq, &g.Used, &g.Ceiling, &expires, &g.Admitted, &g.Reported, &g.DirtyGen, &g.Revision); err != nil {
			return nil, nil, err
		}
		i, ok := at[org]
		if !ok {
			return nil, nil, errors.New("tenancy: unexpected org in sequence draw")
		}
		g.Expires = time.Unix(expires, 0)
		seqs[i], grants[i] = seq, g
	}
	return seqs, grants, rows.Err()
}

// SetGrant preserves reservations since g.Admitted (the pre-scan watermark). See the
// report-overlap bound in the tenancy design; failed writes stay charged until a report.
// SetGrant records the answer to report seq: the grant and the pool. A newer report
// drawn since wins: the write applies only while seq is still the org's latest. An
// answer with the org back within its pool ends the overrun, so the next one gets a
// fresh grace window.
func SetGrant(ctx context.Context, db *sql.DB, org string, seq int64, g Grant) error {
	return setGrant(storageOrgWriteCtx(ctx, org), db, org, seq, g)
}

// GrantWrite is one org's answer to a report, for SetGrants.
type GrantWrite struct {
	Org   string
	Seq   int64
	Grant Grant
}

// SetGrants records many answers in one transaction, each as SetGrant does.
func SetGrants(ctx context.Context, db *sql.DB, writes []GrantWrite) error {
	if len(writes) == 0 {
		return nil
	}
	orgs := make([]string, len(writes))
	for i, w := range writes {
		orgs[i] = w.Org
	}
	tx, err := db.BeginTx(storageOrgWriteCtx(ctx, orgs...), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if dbbackend.Postgres() && len(writes) > 1 && distinctGrantOrgs(writes) {
		if err := setGrantsPostgres(ctx, tx, writes); err != nil {
			return err
		}
		return tx.Commit()
	}
	for _, w := range writes {
		if err := setGrant(ctx, tx, w.Org, w.Seq, w.Grant); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func distinctGrantOrgs(writes []GrantWrite) bool {
	seen := make(map[string]struct{}, len(writes))
	for _, w := range writes {
		if _, dup := seen[w.Org]; dup {
			return false
		}
		seen[w.Org] = struct{}{}
	}
	return true
}

func setGrantsPostgres(ctx context.Context, tx *sql.Tx, writes []GrantWrite) error {
	n := len(writes)
	orgs := make([]string, n)
	seqs := make([]int64, n)
	used := make([]int64, n)
	admitted := make([]int64, n)
	dirty := make([]int64, n)
	ceiling := make([]int64, n)
	expires := make([]int64, n)
	pool := make([]int64, n)
	orgUsed := make([]int64, n)
	overSince := make([]int64, n)
	within := make([]int64, n)
	for i, w := range writes {
		g := w.Grant
		orgs[i] = w.Org
		seqs[i] = w.Seq
		used[i] = g.Used
		admitted[i] = g.Admitted
		dirty[i] = g.DirtyGen
		ceiling[i] = g.Ceiling
		expires[i] = g.Expires.Unix()
		pool[i] = g.PoolBytes
		orgUsed[i] = g.OrgUsed
		overSince[i] = unixOrZero(g.OverSince)
		if g.OverSince.IsZero() && g.OrgUsed <= g.PoolBytes {
			within[i] = 1
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE org_storage AS o
SET grant_revision = o.grant_revision + 1,
 used_bytes = v.used_bytes + o.admitted_bytes - v.admitted_bytes,
 reported_bytes = v.used_bytes,
 scanned_gen = CASE WHEN o.dirty_gen = v.dirty_gen AND o.admitted_bytes = v.admitted_bytes THEN v.dirty_gen ELSE o.scanned_gen END,
 clean_gen = CASE WHEN o.dirty_gen = v.dirty_gen AND o.scanned_gen = v.dirty_gen AND o.admitted_bytes = v.admitted_bytes AND o.reported_bytes = v.used_bytes THEN v.dirty_gen ELSE o.clean_gen END,
 ceiling_bytes = v.ceiling_bytes,
 expires_at = v.expires_at,
 pool_bytes = v.pool_bytes,
 org_used_bytes = v.org_used_bytes,
 over_since = v.over_since,
 first_over = CASE WHEN v.within = 1 THEN 0 ELSE o.first_over END,
 grace_end = CASE WHEN v.within = 1 THEN 0 ELSE o.grace_end END
FROM unnest(?::text[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[], ?::bigint[])
 AS v(org_id, seq, used_bytes, admitted_bytes, dirty_gen, ceiling_bytes, expires_at, pool_bytes, org_used_bytes, over_since, within)
WHERE o.org_id = v.org_id AND o.seq = v.seq`,
		orgs, seqs, used, admitted, dirty, ceiling, expires, pool, orgUsed, overSince, within)
	return err
}

func setGrant(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, org string, seq int64, g Grant) error {
	within := 0
	if g.OverSince.IsZero() && g.OrgUsed <= g.PoolBytes {
		within = 1
	}
	_, err := db.ExecContext(ctx, `UPDATE org_storage SET grant_revision = grant_revision + 1, used_bytes = ? + admitted_bytes - ?, reported_bytes = ?,
 scanned_gen = CASE WHEN dirty_gen = ? AND admitted_bytes = ? THEN ? ELSE scanned_gen END,
 clean_gen = CASE WHEN dirty_gen = ? AND scanned_gen = ? AND admitted_bytes = ? AND reported_bytes = ? THEN ? ELSE clean_gen END,
 ceiling_bytes = ?, expires_at = ?, pool_bytes = ?, org_used_bytes = ?, over_since = ?,
 first_over = CASE WHEN ? = 1 THEN 0 ELSE first_over END, grace_end = CASE WHEN ? = 1 THEN 0 ELSE grace_end END
WHERE org_id = ? AND seq = ?`,
		g.Used, g.Admitted, g.Used,
		g.DirtyGen, g.Admitted, g.DirtyGen,
		g.DirtyGen, g.DirtyGen, g.Admitted, g.Used, g.DirtyGen,
		g.Ceiling, g.Expires.Unix(), g.PoolBytes, g.OrgUsed, unixOrZero(g.OverSince), within, within, org, seq)
	return err
}

// MarkOverrun writes KyPost's first sighting of org's overrun and the end of its
// receiving overage, each only if unset (zero arguments write nothing), so every
// replica keeps the first value. revision must be the applied grant read by the probe;
// a report that clears/replaces it makes this a no-op. seq alone is insufficient: a
// pending report can be applied after the read without drawing another sequence.
func MarkOverrun(ctx context.Context, db *sql.DB, org string, revision int64, firstOver, graceEnd time.Time) error {
	if firstOver.IsZero() && graceEnd.IsZero() {
		return nil
	}
	_, err := db.ExecContext(storageOrgWriteCtx(ctx, org), `UPDATE org_storage SET first_over = CASE WHEN first_over = 0 THEN ? ELSE first_over END,
 grace_end = CASE WHEN grace_end = 0 THEN ? ELSE grace_end END WHERE org_id = ? AND grant_revision = ?`, unixOrZero(firstOver), unixOrZero(graceEnd), org, revision)
	return err
}

// Incoming mail over the pool (K open question 16, owner decision of 2026-11-23): 7 days'
// grace with up to PoolOverage(pool) more, whichever ends first; then a temporary refusal
// for 3 days; then a permanent one.
const (
	GracePeriod    = 7 * 24 * time.Hour
	TemporaryAfter = 3 * 24 * time.Hour
	minOverage     = 2_000_000_000 // 2 GB, the overage of the smallest plan's 20 GB pool
)

// PoolOverage is how far past its pool an org's incoming mail may take it during grace:
// 10 % of the pool, and at least 2 GB.
func PoolOverage(pool int64) int64 { return max(pool/10, minOverage) }

// PoolMail is what incoming mail gets from the pool.
type PoolMail int

const (
	PoolMailAccept    PoolMail = iota
	PoolMailTemporary          // 452 4.2.2, exit 9
	PoolMailRefuse             // 552 5.2.2, exit 14
)

// Mail answers a delivery of add bytes when KyPost stores used bytes for the org now. It
// fits the grant like any write, or else falls under the overrun rule, which starts at
// the earlier of KyIdentity's OverSince and KyPost's FirstOver. Grace ends at 7 days or
// once stored usage reaches the overage. firstOver and graceEnd
// are the dates the caller must record (MarkOverrun), zero when there is nothing new. An
// org with no pool (KyIdentity has not reported one) gets the temporary answer and no
// grace (K open question 15).
func (g Grant) Mail(used, add int64, now time.Time) (answer PoolMail, firstOver, graceEnd time.Time) {
	if now.Before(g.Expires.Add(grantOutage)) && used >= 0 && add >= 0 && used <= g.Ceiling && add <= g.Ceiling-used {
		return PoolMailAccept, time.Time{}, time.Time{}
	}
	if g.PoolBytes <= 0 {
		return PoolMailTemporary, time.Time{}, time.Time{}
	}
	start := g.FirstOver
	if !g.OverSince.IsZero() && (start.IsZero() || g.OverSince.Before(start)) {
		start = g.OverSince
	}
	if start.IsZero() || start.After(now) {
		start, firstOver = now, now
	}
	end := start.Add(GracePeriod)
	if !g.GraceEnd.IsZero() && g.GraceEnd.Before(end) {
		end = g.GraceEnd
	}
	if now.Before(end) {
		// Every other app's last reported usage, plus KyPost's now.
		total := max(g.OrgUsed-g.Reported, 0) + used
		ceiling := g.PoolBytes + PoolOverage(g.PoolBytes)
		if add >= 0 && total+add <= ceiling {
			return PoolMailAccept, firstOver, time.Time{}
		}
		// Reservations can include failed/in-flight writes. They bound admission but
		// cannot end grace: only the periodic report confirms stored usage. A refused
		// oversized delivery or a failed holding write therefore cannot shorten grace.
		if total < ceiling || g.OrgUsed < ceiling {
			return PoolMailTemporary, firstOver, time.Time{}
		}
		end, graceEnd = now, now
	}
	if now.Before(end.Add(TemporaryAfter)) {
		return PoolMailTemporary, firstOver, graceEnd
	}
	return PoolMailRefuse, firstOver, graceEnd
}

// ReserveStorage atomically spends org's cached headroom across mailboxes, processes
// and replicas. The caller invokes it INSIDE its write transaction, after replay checks.
// Reservations commit first: a failed mailbox/photo write can only overcount until a
// report, never let another writer spend the same bytes. No storage is scanned here.
func ReserveStorage(ctx context.Context, db *sql.DB, org string, add int64, now time.Time) (bool, error) {
	res, err := db.ExecContext(storageOrgWriteCtx(ctx, org), `UPDATE org_storage SET used_bytes = used_bytes + ?, admitted_bytes = admitted_bytes + ?, dirty_gen = dirty_gen + 1
 WHERE org_id = ? AND expires_at > ? AND used_bytes >= 0 AND used_bytes <= ceiling_bytes
 AND ? <= ceiling_bytes - used_bytes AND admitted_bytes <= 9223372036854775807 - ?`,
		add, add, org, now.Add(-grantOutage).Unix(), add, add)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MailReservation is all the copies a DATA delivery adds to one org. Limit is the
// optional KyPost storage safety ceiling; the pool and grace still apply separately.
type MailReservation struct {
	Org   string
	Bytes int64
	Limit *int64
}

// ReserveMail admits every org's copies or none, under the shared tenancy writer
// transaction. tenancy.Open uses SQLite immediate transactions or kypg, whose BeginTx
// takes the schema writer advisory lock BEFORE any read (pgdialect/driver.go). Thus
// separate PostgreSQL connections/replicas serialize admission, not just the UPDATE.
// RCPT probes never call it. Refusals persist overrun dates without
// spending bytes; failed holding writes remain charged until the next usage report.
func ReserveMail(ctx context.Context, db *sql.DB, reservations []MailReservation, now time.Time) (PoolMail, error) {
	orgs := make([]string, len(reservations))
	for i, r := range reservations {
		orgs[i] = r.Org
	}
	tx, err := db.BeginTx(storageOrgWriteCtx(ctx, orgs...), nil)
	if err != nil {
		return PoolMailTemporary, err
	}
	defer func() { _ = tx.Rollback() }()
	answer := PoolMailAccept
	for _, r := range reservations {
		var g Grant
		var expires, over, first, end int64
		err := tx.QueryRowContext(ctx, `SELECT used_bytes, ceiling_bytes, expires_at, reported_bytes, pool_bytes, org_used_bytes, over_since, first_over, grace_end, grant_revision FROM org_storage WHERE org_id = ?`, r.Org).
			Scan(&g.Used, &g.Ceiling, &expires, &g.Reported, &g.PoolBytes, &g.OrgUsed, &over, &first, &end, &g.Revision)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return PoolMailTemporary, err
		}
		g.Expires, g.OverSince, g.FirstOver, g.GraceEnd = timeOrZero(expires), timeOrZero(over), timeOrZero(first), timeOrZero(end)
		if r.Limit != nil && (g.Used > *r.Limit || r.Bytes > *r.Limit-g.Used) {
			return PoolMailTemporary, nil
		}
		decision, firstAt, endAt := g.Mail(g.Used, r.Bytes, now)
		answer = max(answer, decision)
		if _, err := tx.ExecContext(ctx, `UPDATE org_storage SET first_over = CASE WHEN first_over = 0 THEN ? ELSE first_over END,
   grace_end = CASE WHEN grace_end = 0 THEN ? ELSE grace_end END WHERE org_id = ?`, unixOrZero(firstAt), unixOrZero(endAt), r.Org); err != nil {
			return PoolMailTemporary, err
		}
	}
	if answer == PoolMailAccept {
		for _, r := range reservations {
			result, err := tx.ExecContext(ctx, `UPDATE org_storage SET used_bytes = used_bytes + ?, admitted_bytes = admitted_bytes + ?, dirty_gen = dirty_gen + 1
    WHERE org_id = ? AND admitted_bytes <= 9223372036854775807 - ?`, r.Bytes, r.Bytes, r.Org, r.Bytes)
			if err != nil {
				return PoolMailTemporary, err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return PoolMailTemporary, err
			}
			if n != 1 {
				return PoolMailTemporary, nil
			}
		}
	}
	return answer, tx.Commit()
}

// ReleaseMail returns bytes ReserveMail took when the message was then not stored.
func ReleaseMail(ctx context.Context, db *sql.DB, org string, bytes int64) error {
	_, err := db.ExecContext(storageOrgWriteCtx(ctx, org), `UPDATE org_storage SET
    used_bytes = CASE WHEN used_bytes > ? THEN used_bytes - ? ELSE 0 END,
    admitted_bytes = CASE WHEN admitted_bytes > ? THEN admitted_bytes - ? ELSE 0 END,
    dirty_gen = dirty_gen + 1 WHERE org_id = ?`, bytes, bytes, bytes, bytes, org)
	return err
}

// markStorageDirtyTimeout bounds MarkStorageDirty when a caller passes a detached context
// with no deadline, so a stalled database never holds a post-commit caller indefinitely.
const markStorageDirtyTimeout = 5 * time.Second

// MarkStorageDirty durably bumps dirty_gen for each org after a storage write commits,
// so reportDueStorage re-scans the org even if earlier reports ran and stabilized while
// the writer was paused between reservation and commit.
func MarkStorageDirty(ctx context.Context, db *sql.DB, orgs ...string) error {
	if db == nil || len(orgs) == 0 {
		return nil
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, markStorageDirtyTimeout)
		defer cancel()
	}
	for _, org := range orgs {
		if org == "" {
			continue
		}
		if _, err := db.ExecContext(storageOrgWriteCtx(ctx, org), `UPDATE org_storage SET dirty_gen = dirty_gen + 1 WHERE org_id = ?`, org); err != nil {
			return err
		}
	}
	return nil
}

// StorageReportOrg holds one report's membership and pre-scan reservation watermark.
// It is not an authorization cache.
type StorageReportOrg struct {
	ID       string
	UserIDs  []string
	Admitted int64
	DirtyGen int64
	Expires  int64 // the org's grant expiry, unix seconds; 0 when it has none
}

// StorageReportDue restricts StorageReportOrgs to orgs needing a report now: no grant
// yet, expiry at or before RenewBefore, un-reconciled local reservations (used_bytes !=
// reported_bytes), an un-stabilized dirty generation (dirty_gen != clean_gen), remaining
// headroom below MinHeadroom (so deletions on full or near-full orgs free space on the
// next poll), or an active overrun.
type StorageReportDue struct {
	RenewBefore time.Time
	MinHeadroom int64
}

// StorageReportOrgs reads the membership and watermark in the same snapshot.
// Writes that reserve bytes after this read must remain charged by SetGrant,
// even when their account was only bound after the snapshot. When due is passed with a
// non-zero RenewBefore, only orgs that need a report now are returned.
func StorageReportOrgs(ctx context.Context, db *sql.DB, staff string, due ...StorageReportDue) ([]StorageReportOrg, error) {
	query := `SELECT o.id, u.user_id, COALESCE(g.admitted_bytes, 0), COALESCE(g.dirty_gen, 0), COALESCE(g.expires_at, 0)
FROM orgs o LEFT JOIN user_orgs u ON u.org_id = o.id LEFT JOIN org_storage g ON g.org_id = o.id
WHERE o.status <> 'deleted' AND o.id <> ?`
	args := []any{staff}
	if len(due) > 0 && !due[0].RenewBefore.IsZero() {
		minHeadroom := max(due[0].MinHeadroom, 0)
		query += ` AND (g.org_id IS NULL OR g.expires_at <= ? OR g.used_bytes <> g.reported_bytes OR g.dirty_gen <> g.clean_gen OR g.ceiling_bytes < ? OR g.used_bytes > g.ceiling_bytes - ? OR g.over_since <> 0 OR g.first_over <> 0)`
		args = append(args, due[0].RenewBefore.Unix(), minHeadroom, minHeadroom)
	}
	query += ` ORDER BY o.id, u.user_id`
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orgs []StorageReportOrg
	for rows.Next() {
		var org StorageReportOrg
		var user sql.NullString
		if err := rows.Scan(&org.ID, &user, &org.Admitted, &org.DirtyGen, &org.Expires); err != nil {
			return nil, err
		}
		if len(orgs) == 0 || orgs[len(orgs)-1].ID != org.ID {
			orgs = append(orgs, org)
		}
		if user.Valid {
			last := &orgs[len(orgs)-1]
			last.UserIDs = append(last.UserIDs, user.String)
		}
	}
	return orgs, rows.Err()
}

// StorageReport is one org's entry in a report.
type StorageReport struct {
	OrgID     string `json:"org_id"`
	UsedBytes int64  `json:"used_bytes"`
	Seq       int64  `json:"seq"`
	WantBytes int64  `json:"want_bytes"`
}

// StorageResult is KyIdentity's answer for one org.
type StorageResult struct {
	OrgID        string `json:"org_id"`
	Result       string `json:"result"`
	Seq          int64  `json:"seq"`
	CeilingBytes int64  `json:"ceiling_bytes"`
	TTLSeconds   int64  `json:"ttl_seconds"`
	PoolBytes    int64  `json:"pool_bytes"`
	OrgUsedBytes int64  `json:"org_used_bytes"`
	OverSince    *int64 `json:"over_since"`
}

// ErrStorageAnswer is a malformed answer; nothing of it is applied.
var ErrStorageAnswer = errors.New("tenancy: malformed storage answer")

// ReportStorage sends reports (1 to MaxStorageReports) with dir's client credentials and
// returns one checked result per report, in the reports' order.
func ReportStorage(ctx context.Context, dir suitedir.Client, reports []StorageReport) ([]StorageResult, error) {
	if len(reports) == 0 || len(reports) > MaxStorageReports {
		return nil, errors.New("tenancy: 1 to 500 storage reports per request")
	}
	body, err := json.Marshal(map[string]any{"reports": reports})
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(strings.TrimRight(dir.Issuer, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		base.Scheme != "https" && (base.Scheme != "http" || !loopbackHost(base.Hostname())) {
		return nil, suitedir.ErrInsecureIssuer
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.JoinPath("api", "suite", "storage").String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(dir.ClientID, dir.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := http.Client{Timeout: 10 * time.Second}
	if dir.HTTP != nil {
		client = *dir.HTTP
	}
	// Go would resend the Basic credentials wherever a redirect pointed.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are refused") }
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("tenancy: storage report: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStorageAnswer+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("tenancy: storage report: %w", err)
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, suitedir.ErrUnauthorized
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("tenancy: storage report: status %d", resp.StatusCode)
	case len(raw) > maxStorageAnswer:
		return nil, ErrStorageAnswer
	}
	var answer struct {
		Results []StorageResult `json:"results"`
	}
	if json.Unmarshal(raw, &answer) != nil {
		return nil, ErrStorageAnswer
	}
	return matchResults(reports, answer.Results)
}

// ValidGrant reports whether an "ok" result grants the report with this seq: its seq is the
// one sent, its bytes are in range and its lifetime is KyIdentity's 1 to 900 seconds. One
// that is not is no answer for its org alone; the others in the batch stand.
func (r StorageResult) ValidGrant(seq int64) bool {
	bytes := func(n int64) bool { return n >= 0 && n <= maxBytes }
	return r.Seq == seq && bytes(r.CeilingBytes) && bytes(r.PoolBytes) && bytes(r.OrgUsedBytes) &&
		(r.OverSince == nil || *r.OverSince > 0) && r.TTLSeconds >= 1 && r.TTLSeconds <= int64(GrantTTL/time.Second)
}

// matchResults pairs each report with exactly one result for its org, refusing the whole
// answer when that pairing is in doubt: a result missing, repeated, unknown or for another org.
// The numbers of an "ok" are ValidGrant's.
func matchResults(reports []StorageReport, results []StorageResult) ([]StorageResult, error) {
	if len(results) != len(reports) {
		return nil, ErrStorageAnswer
	}
	byOrg := make(map[string]StorageResult, len(results))
	for _, r := range results {
		if _, seen := byOrg[r.OrgID]; seen || r.Result != "ok" && r.Result != "stale" && r.Result != "unknown_org" {
			return nil, ErrStorageAnswer
		}
		byOrg[r.OrgID] = r
	}
	out := make([]StorageResult, len(reports))
	for i, rep := range reports {
		r, ok := byOrg[rep.OrgID]
		if !ok {
			return nil, ErrStorageAnswer
		}
		out[i] = r
	}
	return out, nil
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
