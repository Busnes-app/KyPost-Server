package tenancy

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// Customer mail domains (KyIdentity-server docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md).
// KyIdentity decides which org a domain belongs to; mail_domains is this deployment's copy
// of its bindings, for the orgs of its own cells. One elected poller writes it.

// The states of a binding. The bound ones hold the domain: at most one binding has one.
const (
	DomainPending   = "pending"
	DomainVerified  = "verified"
	DomainLapsed    = "lapsed"
	DomainReleasing = "releasing"
	DomainRemoved   = "removed"
)

// LapsedReceives is how long a domain whose proof is gone still receives.
const LapsedReceives = 7 * 24 * time.Hour

const mailDomainSchema = `
CREATE TABLE IF NOT EXISTS mail_domains (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''), domain TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','verified','lapsed','releasing','removed')),
 revision BIGINT NOT NULL, proof_name TEXT NOT NULL, proof TEXT NOT NULL,
 lapsed_at BIGINT NOT NULL, release_at BIGINT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS mail_domains_bound ON mail_domains(domain) WHERE state IN ('verified','lapsed','releasing');
CREATE INDEX IF NOT EXISTS mail_domains_domain ON mail_domains(domain);
CREATE INDEX IF NOT EXISTS mail_domains_org ON mail_domains(org_id);
CREATE TABLE IF NOT EXISTS mail_domain_poll (id BIGINT PRIMARY KEY CHECK(id = 1), polled_at BIGINT NOT NULL);
`

// MailDomain is one binding as KyIdentity's feed lists it. ProofName and Proof are the TXT
// record that shows the org still holds the domain, only while it is verified.
type MailDomain struct {
	ID         string `json:"id"`
	Org        string `json:"org_id"`
	HomeRegion string `json:"home_region"`
	Domain     string `json:"domain"`
	State      string `json:"state"`
	ProofName  string `json:"proof_name"`
	Proof      string `json:"proof"`
	Revision   int64  `json:"revision"`
	LapsedAt   int64  `json:"lapsed_at"`
	ReleaseAt  int64  `json:"release_at"`
	// Label is the DKIM label KyIdentity holds for the binding, only while it is verified or
	// lapsed. mail_domain_labels stores it; a cached binding has none.
	Label string `json:"dkim_label"`

	// Kept here, never listed. scope is what the ledger's keys of the domain's addresses name
	// (sso.VisibleAddress): set when the binding first holds the domain, it is its own ID or
	// that of the binding it follows (follows). removedAt is when it was first seen removed.
	scope     string
	removedAt int64
}

// RelinkWithin is how long an organisation that let a domain go gets the addresses on it back
// with a new binding.
const RelinkWithin = 90 * 24 * time.Hour

// follows is the scope of a binding that holds its domain for the first time: that of its
// organisation's last binding of the domain, if that one ended within RelinkWithin and no
// other organisation has held the domain since, else its own. known is every other binding.
// KyIdentity numbers the changes of all bindings with one counter, so revisions also order
// those of different organisations. One of its own that never held the domain has no scope and
// does not count; another organisation's does, because the feed does not tell the two apart.
func (d MailDomain) follows(known []MailDomain, now time.Time) string {
	var last MailDomain
	for _, k := range known {
		if k.Domain == d.Domain && k.Org == d.Org && k.ID != d.ID && k.State == DomainRemoved && k.scope != "" && k.Revision > last.Revision {
			last = k
		}
	}
	if last.ID == "" || now.Sub(time.Unix(last.removedAt, 0)) > RelinkWithin {
		return d.ID
	}
	for _, k := range known {
		if k.Domain == d.Domain && k.Org != d.Org && k.State != DomainPending && k.Revision > last.Revision {
			return d.ID
		}
	}
	return last.scope
}

func (d MailDomain) bound() bool {
	return d.State == DomainVerified || d.State == DomainLapsed || d.State == DomainReleasing
}

var mailDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// proofLabel is the first label of a proof's name; KyIdentity chooses which.
var proofLabel = regexp.MustCompile(`^_[a-z0-9]([a-z0-9-]{0,60}[a-z0-9])?$`)

func (d MailDomain) valid() bool {
	if !config.ValidOrgID(d.ID) || !config.ValidOrgID(d.Org) || !validCell(d.HomeRegion) ||
		len(d.Domain) > 253 || !mailDomain.MatchString(d.Domain) || d.Revision <= 0 || d.LapsedAt < 0 || d.ReleaseAt < 0 ||
		d.Label != "" && !dkimLabel.MatchString(d.Label) {
		return false
	}
	switch d.State {
	case DomainVerified:
		label, under := strings.CutSuffix(d.ProofName, "."+d.Domain)
		return under && len(d.ProofName) <= 253 && proofLabel.MatchString(label) && d.Proof != "" && len(d.Proof) <= 255
	case DomainPending, DomainReleasing, DomainRemoved:
		return d.ProofName == "" && d.Proof == ""
	case DomainLapsed: // the receiving window counts from it
		return d.LapsedAt > 0 && d.ProofName == "" && d.Proof == ""
	}
	return false
}

// maxDomainPages bounds one read. Past it the read fails and the copy goes out of date.
// ponytail: every read is a full one, so an org newly enabled or moved here, a KyIdentity
// restore and a KyPost restore need no path of their own. Read from a cursor when a cell's
// installs hold tens of thousands of domains.
const maxDomainPages = 200

// ListMailDomains reads every binding of every org KyIdentity tells KyPost about, other
// cells' included, in the order of their revisions. One malformed entry refuses the answer.
func ListMailDomains(ctx context.Context, dir suitedir.Client) ([]MailDomain, error) {
	feed, err := newSuiteFeed(dir)
	if err != nil {
		return nil, err
	}
	all := []MailDomain{}
	var last MailDomain
	q := url.Values{"since": {"0"}, "limit": {"500"}}
	for range maxDomainPages {
		raw, err := feed.get(ctx, "mail domain feed", q, "api", "suite", "v1", "org-domains")
		if err != nil {
			return nil, err
		}
		var body struct {
			Domains []MailDomain `json:"domains"`
			Next    string       `json:"next"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Domains == nil {
			return nil, errors.New("tenancy: malformed mail domain feed")
		}
		for _, d := range body.Domains {
			if !d.valid() || cmp.Or(cmp.Compare(d.Revision, last.Revision), cmp.Compare(d.ID, last.ID)) <= 0 {
				return nil, errors.New("tenancy: malformed mail domain entry")
			}
			last = d
		}
		all = append(all, body.Domains...)
		if body.Next == "" || len(body.Domains) == 0 {
			return all, nil
		}
		q = url.Values{"cursor": {body.Next}, "limit": {"500"}}
	}
	return nil, errors.New("tenancy: the mail domain feed has too many pages")
}

// MailDomainClockSkew is how far two replicas' clocks may differ. A copy stamped further in the
// future has no known age.
const MailDomainClockSkew = 5 * time.Second

// DomainFence is sso.HoldDomains: nobody decides on a customer's domain or an account holder
// while it is held.
type DomainFence func(context.Context) (context.Context, func(), error)

// ApplyMailDomains writes one complete read, begun at at, in one transaction, which excludes
// every other write to this store from before its first read (see ReserveMail):
//   - A binding of an org of another cell, or of one that is deleted, is dropped.
//   - A lower revision than the cached one is stale and changes nothing.
//   - A pending binding the read lacks is dropped: it grants nothing.
//   - Any other binding the read lacks stays as it is. KyIdentity drops one only with its
//     whole org, whose deletion ends it here, so an empty answer never ends a customer's mail.
//   - Of two that hold one domain, the higher revision has it and the other is removed.
//   - A binding that holds its domain for the first time gets its scope (MailDomain.follows).
//   - The DKIM labels follow in the same transaction (applyLabels), so no label is made for a
//     binding that already has one.
//   - A read that began before the one the copy comes from changes nothing: it lacks what was
//     added since. A copy stamped in the future is a wrong clock's and is replaced.
//   - hold's fence is held for a read that changes a binding, not for the others, so mail does
//     not wait for every poll. nil says that the caller holds it.
func ApplyMailDomains(ctx context.Context, db *sql.DB, hold DomainFence, cells []string, listed []MailDomain, at time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var polled int64
	if err := tx.QueryRowContext(ctx, `SELECT polled_at FROM mail_domain_poll WHERE id = 1`).Scan(&polled); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if polled > at.Unix() && polled <= time.Now().Add(MailDomainClockSkew).Unix() {
		return nil
	}
	gone := map[string]bool{}
	if err := scanTx(ctx, tx, `SELECT id FROM orgs WHERE status = 'deleted' UNION SELECT id FROM foreign_orgs`, func(row *sql.Rows) error {
		var id string
		err := row.Scan(&id)
		gone[id] = true
		return err
	}); err != nil {
		return err
	}
	cached := map[string]MailDomain{}
	if err := scanTx(ctx, tx, `SELECT id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at, scope, removed_at FROM mail_domains`, func(row *sql.Rows) error {
		var d MailDomain
		err := row.Scan(&d.ID, &d.Org, &d.Domain, &d.State, &d.Revision, &d.ProofName, &d.Proof, &d.LapsedAt, &d.ReleaseAt, &d.scope, &d.removedAt)
		cached[d.ID] = d
		return err
	}); err != nil {
		return err
	}

	var labelled []MailDomain
	next, seen := map[string]MailDomain{}, map[string]bool{}
	for _, d := range listed {
		if !slices.Contains(cells, d.HomeRegion) {
			gone[d.Org] = true
			continue
		}
		seen[d.ID] = true
		if d.State == DomainVerified || d.State == DomainLapsed {
			labelled = append(labelled, d)
		}
		d.HomeRegion, d.Label = "", "" // not stored here: it is one of ours, and see applyLabels
		old, ok := cached[d.ID]
		if ok && old.Revision > d.Revision {
			d = old
		}
		d.scope, d.removedAt = old.scope, old.removedAt
		next[d.ID] = d
	}
	for id, d := range cached {
		if !seen[id] && d.State != DomainPending {
			next[id] = d
		}
	}
	holder := map[string]MailDomain{}
	for id, d := range next {
		if gone[d.Org] {
			delete(next, id)
		} else if h, ok := holder[d.Domain]; d.bound() && (!ok || cmp.Or(cmp.Compare(d.Revision, h.Revision), cmp.Compare(d.ID, h.ID)) > 0) {
			holder[d.Domain] = d
		}
	}
	for id, d := range next {
		if d.bound() && holder[d.Domain].ID != id {
			d.State, d.ProofName, d.Proof = DomainRemoved, "", ""
		}
		if d.State != DomainRemoved {
			d.removedAt = 0
		} else if d.removedAt == 0 {
			d.removedAt = at.Unix()
		}
		next[id] = d
	}
	// Other cells' bindings are not kept, but they count as another organisation's.
	// The kept rows come first: only they have a scope and the time they were removed.
	known := append(slices.Collect(maps.Values(next)), listed...)
	var write []MailDomain
	for id, d := range next {
		if d.bound() && d.scope == "" {
			d.scope = d.follows(known, at)
		}
		if d != cached[id] {
			write = append(write, d)
		}
	}
	if hold != nil && (len(write) > 0 || len(next) < len(cached)) {
		// Taken with no transaction open, then read again: its other holders write to this store.
		_ = tx.Rollback()
		held, release, err := hold(ctx)
		if err != nil {
			return err
		}
		defer release()
		return ApplyMailDomains(held, db, nil, cells, listed, at)
	}
	for id := range cached {
		if _, ok := next[id]; !ok {
			if _, err := tx.ExecContext(ctx, `DELETE FROM mail_domains WHERE id = ?`, id); err != nil {
				return err
			}
		}
	}
	// Those that let a domain go come first: mail_domains_bound allows one holder.
	slices.SortFunc(write, func(a, b MailDomain) int {
		if a.bound() != b.bound() {
			if a.bound() {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.ID, b.ID)
	})
	for _, d := range write {
		if _, err := tx.ExecContext(ctx, `INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at, scope, removed_at)
 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET org_id = excluded.org_id, domain = excluded.domain, state = excluded.state, revision = excluded.revision,
 proof_name = excluded.proof_name, proof = excluded.proof, lapsed_at = excluded.lapsed_at, release_at = excluded.release_at,
 scope = excluded.scope, removed_at = excluded.removed_at
WHERE excluded.revision >= mail_domains.revision`,
			d.ID, d.Org, d.Domain, d.State, d.Revision, d.ProofName, d.Proof, d.LapsedAt, d.ReleaseAt, d.scope, d.removedAt); err != nil {
			return err
		}
	}
	if err := applyLabels(ctx, tx, slices.DeleteFunc(labelled, func(d MailDomain) bool { return gone[d.Org] }), at); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO mail_domain_poll(id, polled_at) VALUES(1, ?)
ON CONFLICT(id) DO UPDATE SET polled_at = excluded.polled_at`, at.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// PollMailDomains applies one full read of the feed, stamped with the time it began.
func PollMailDomains(ctx context.Context, db *sql.DB, hold DomainFence, dir suitedir.Client, cells []string, now time.Time) error {
	listed, err := ListMailDomains(ctx, dir)
	if err != nil {
		return err
	}
	return ApplyMailDomains(ctx, db, hold, cells, listed, now)
}

// LookupMailDomain is the binding that decides what domain answers, and when the copy it comes
// from was read (the zero time: never). The binding that holds the domain decides, else a
// pending one, else a removed one. An unknown domain is the zero MailDomain.
func LookupMailDomain(ctx context.Context, db *sql.DB, domain string) (d MailDomain, polled time.Time, err error) {
	// The time is read first: a refresh in between makes the copy newer than it says.
	var at int64
	switch err := db.QueryRowContext(ctx, `SELECT polled_at FROM mail_domain_poll WHERE id = 1`).Scan(&at); {
	case err == nil:
		polled = time.Unix(at, 0)
	case !errors.Is(err, sql.ErrNoRows):
		return MailDomain{}, time.Time{}, err
	}
	err = db.QueryRowContext(ctx, `SELECT id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at FROM mail_domains
 WHERE domain = ? ORDER BY CASE state WHEN 'pending' THEN 1 WHEN 'removed' THEN 2 ELSE 0 END, revision DESC LIMIT 1`, domain).
		Scan(&d.ID, &d.Org, &d.Domain, &d.State, &d.Revision, &d.ProofName, &d.Proof, &d.LapsedAt, &d.ReleaseAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return d, polled, err
}

// SendingDomains lists the domains that are proven now, sorted, and when the copy they come from
// was read (the zero time: never). Whether one may send at a given moment is KyPost's decision at
// each attempt (processor.DomainKeeper.SendGrant); this only bounds what the gateway passes on.
func SendingDomains(ctx context.Context, db *sql.DB) (domains []string, polled time.Time, err error) {
	// The time is read first: the rows are never older than it says. No domain has the name "".
	if _, polled, err = LookupMailDomain(ctx, db, ""); err != nil {
		return nil, time.Time{}, err
	}
	live, _, err := LiveMailDomains(ctx, db, "")
	if err != nil {
		return nil, time.Time{}, err
	}
	domains = []string{}
	for _, d := range live {
		if d.State == DomainVerified {
			domains = append(domains, d.Domain)
		}
	}
	slices.Sort(domains)
	return domains, polled, nil
}

// LiveMailDomain is a domain whose addresses work: verified or lapsed. A lapsed one's
// addresses stay as they are; what it receives is customDomains' decision (app).
type LiveMailDomain struct {
	Domain, Scope, Org, State string
	// Holder is the subject of the organisation's account holder, "" when KyIdentity named none.
	// HolderKnown is false from an organisation's new revision to its SetHolder: nobody can say.
	Holder      string
	HolderKnown bool
}

// LiveMailDomains lists them, or only domain unless that is "". dormant lists the others whose
// addresses may work again: a binding that waits, or one removed no longer than RelinkWithin ago.
func LiveMailDomains(ctx context.Context, db *sql.DB, domain string) (live, dormant []LiveMailDomain, err error) {
	query, args := `SELECT d.domain, d.scope, d.org_id, COALESCE(CASE WHEN o.holder_revision = o.revision THEN o.holder END, ''),
 COALESCE(o.holder_revision = o.revision, FALSE), d.state
 FROM mail_domains d LEFT JOIN orgs o ON o.id = d.org_id WHERE d.scope <> '' AND (d.state <> 'removed' OR d.removed_at >= ?)`, []any{time.Now().Add(-RelinkWithin).Unix()}
	if domain != "" {
		query, args = query+` AND d.domain = ?`, append(args, domain)
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d LiveMailDomain
		if err := rows.Scan(&d.Domain, &d.Scope, &d.Org, &d.Holder, &d.HolderKnown, &d.State); err != nil {
			return nil, nil, err
		}
		if d.State == DomainVerified || d.State == DomainLapsed {
			live = append(live, d)
		} else {
			dormant = append(dormant, d)
		}
	}
	return live, dormant, rows.Err()
}

// MailDomainScope tells whether an organisation has domain now: the scope its addresses go by,
// or known false when that can't be told because the binding wasn't listed again since a
// restore. "" and true: nobody has it, so mail for it goes elsewhere.
func MailDomainScope(ctx context.Context, db *sql.DB, domain string) (scope string, known bool, err error) {
	err = db.QueryRowContext(ctx, `SELECT scope, state <> 'pending' FROM mail_domains WHERE domain = ? AND scope <> '' AND state IN ('verified','lapsed','pending')
 ORDER BY CASE state WHEN 'pending' THEN 1 ELSE 0 END LIMIT 1`, domain).Scan(&scope, &known)
	if errors.Is(err, sql.ErrNoRows) {
		return "", true, nil
	}
	return scope, known, err
}

// SetHolder records the account holder ("" for none) KyIdentity listed with org's revision, another
// one than before under hold's fence: no change the former one began is committed after it.
func SetHolder(ctx context.Context, db *sql.DB, hold DomainFence, org, holder string, revision int64) error {
	if len(holder) > 255 {
		holder = ""
	}
	var former string
	if err := db.QueryRowContext(ctx, `SELECT holder FROM orgs WHERE id = ? AND revision = ?`, org, revision).Scan(&former); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if former != holder {
		held, release, err := hold(ctx)
		if err != nil {
			return err
		}
		defer release()
		ctx = held
	}
	_, err := db.ExecContext(ctx, `UPDATE orgs SET holder = ?, holder_revision = ? WHERE id = ? AND revision = ?`, holder, revision, org, revision)
	return err
}

// AccountHolder is the subject of org's account holder, "" when KyIdentity named none with
// the revision held.
func AccountHolder(ctx context.Context, db *sql.DB, org string) (holder string, err error) {
	err = db.QueryRowContext(ctx, `SELECT holder FROM orgs WHERE id = ? AND holder_revision = revision`, org).Scan(&holder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return holder, err
}

// The columns that came after their tables.
const pgMailDomainMigration = `ALTER TABLE mail_domains
 ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS removed_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE orgs
 ADD COLUMN IF NOT EXISTS holder TEXT NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS holder_revision BIGINT NOT NULL DEFAULT -1;`

func migrateSQLiteMailDomains(db *sql.DB) error {
	const installed = `SELECT EXISTS(SELECT 1 FROM pragma_table_info('orgs') WHERE name='holder_revision')`
	var exists bool
	if err := db.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(installed).Scan(&exists); err != nil || exists {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE mail_domains ADD COLUMN scope TEXT NOT NULL DEFAULT '';
		ALTER TABLE mail_domains ADD COLUMN removed_at INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE orgs ADD COLUMN holder TEXT NOT NULL DEFAULT '';
		ALTER TABLE orgs ADD COLUMN holder_revision INTEGER NOT NULL DEFAULT -1;`); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeMailDomains deletes the bindings of an org whose data is erased.
func PurgeMailDomains(ctx context.Context, db *sql.DB, org string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM mail_domains WHERE org_id = ?`, org)
	return err
}

// MailDomainRows counts what PurgeMailDomains deletes (the purge's final check).
func MailDomainRows(ctx context.Context, db *sql.DB, org string) (n int, err error) {
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM mail_domains WHERE org_id = ?`, org).Scan(&n)
	return n, err
}

func scanTx(ctx context.Context, tx *sql.Tx, query string, each func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query)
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
