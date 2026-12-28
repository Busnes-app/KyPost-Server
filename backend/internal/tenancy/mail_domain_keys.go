package tenancy

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// DKIM keys of customers' domains (hosted custom domains spec, section 2). Each binding has
// one random label for life. The customer points three CNAMEs, k1 to k3, at names below the
// label, and only this deployment writes the TXT records there. A DomainKeeper makes the
// first key, publishes it and checks what the public sees. mail_domain_rotation.go replaces
// keys and mail_domain_report.go tells KyIdentity what the checks found.

// domainSelectors are a binding's three key slots.
var domainSelectors = []string{"k1", "k2", "k3"}

// Holds: a held label's keys sign nothing and its records are not written.
const (
	holdRestored = "restored" // came from a backup or from KyIdentity's feed, DNS not compared
	holdConflict = "conflict" // KyIdentity has another label
)

// What a check of a slot found, in KyIdentity's words (mail-status version 2).
const (
	checkNone      = "not_checked"
	checkOK        = "ok"
	checkMissing   = "missing"
	checkWrong     = "wrong"
	checkConflict  = "conflict"
	checkInvalid   = "invalid"
	checkTemporary = "temporary_failure"
	checkStandby   = "standby" // a slot without a key, with nothing published
)

const mailDomainKeySchema = `
CREATE TABLE IF NOT EXISTS mail_domain_labels (
 binding_id TEXT PRIMARY KEY, org_id TEXT NOT NULL CHECK(org_id <> ''),
 label TEXT NOT NULL UNIQUE, suffix TEXT NOT NULL, created_at BIGINT NOT NULL,
 told BIGINT NOT NULL CHECK(told IN (0,1)), held TEXT NOT NULL CHECK(held IN ('','restored','conflict')),
 put_at BIGINT NOT NULL, cleared_at BIGINT NOT NULL,
 checked_at BIGINT NOT NULL, proof_ok_at BIGINT NOT NULL, proof_missed_at BIGINT NOT NULL,
 report_seq BIGINT NOT NULL CHECK(report_seq >= 0));
CREATE INDEX IF NOT EXISTS mail_domain_labels_org ON mail_domain_labels(org_id);
CREATE TABLE IF NOT EXISTS mail_domain_keys (
 binding_id TEXT NOT NULL, selector TEXT NOT NULL CHECK(selector IN ('k1','k2','k3')),
 org_id TEXT NOT NULL CHECK(org_id <> ''), generation BIGINT NOT NULL CHECK(generation >= 0),
 state TEXT NOT NULL CHECK(state IN ('active','next','retiring','removable')), sealed TEXT NOT NULL,
 published_at BIGINT NOT NULL, delegation TEXT NOT NULL, key_check TEXT NOT NULL, checked_at BIGINT NOT NULL,
 ok_at BIGINT NOT NULL, seen_at BIGINT NOT NULL, cache_seconds BIGINT NOT NULL, ready_at BIGINT NOT NULL,
 created_at BIGINT NOT NULL, activated_at BIGINT NOT NULL, keep_until BIGINT NOT NULL, idle_from BIGINT NOT NULL,
 request_id TEXT NOT NULL,
 PRIMARY KEY(binding_id, selector), CHECK((state = 'removable') = (sealed = '')));
CREATE UNIQUE INDEX IF NOT EXISTS mail_domain_keys_state ON mail_domain_keys(binding_id, state) WHERE state <> 'removable';
CREATE UNIQUE INDEX IF NOT EXISTS mail_domain_keys_generation ON mail_domain_keys(binding_id, generation) WHERE generation > 0;
CREATE INDEX IF NOT EXISTS mail_domain_keys_org ON mail_domain_keys(org_id);
`

// DomainKeyFile wraps the DKIM keys of customers' domains, in SECRET_DIR. The operator
// provisions it; nothing creates it, because a new one would open none of the stored keys.
const DomainKeyFile = "domain-dkim.key"

// LoadDomainKey reads DomainKeyFile where customers' domains are on, else nil.
func LoadDomainKey(secretDir string) ([]byte, error) {
	if on, err := config.CustomDomainsEnabled(); err != nil || !on {
		return nil, err
	}
	key, err := cryptutil.LoadKey(filepath.Join(secretDir, DomainKeyFile))
	if err != nil {
		return nil, fmt.Errorf("%s requires a provisioned %s in SECRET_DIR: %w", config.CustomDomainsEnv, DomainKeyFile, err)
	}
	return key, nil
}

var dkimLabel = regexp.MustCompile(`^[a-z2-7]{52}$`)

func newDKIMLabel() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)), nil
}

// applyLabels brings the labels in line with the feed: listed are its verified and lapsed
// bindings. KyIdentity is asked first about a label it does not know, and one it knows and
// this store lacks was made before a restore: it is taken over, held.
func applyLabels(ctx context.Context, tx *sql.Tx, listed []MailDomain, at time.Time) error {
	type label struct {
		label, held string
		told        bool
	}
	have := map[string]label{}
	if err := scanTx(ctx, tx, `SELECT binding_id, label, held, told FROM mail_domain_labels`, func(row *sql.Rows) error {
		var id string
		var l label
		var told int
		err := row.Scan(&id, &l.label, &l.held, &told)
		l.told = told != 0
		have[id] = l
		return err
	}); err != nil {
		return err
	}
	for _, d := range listed {
		l, ok := have[d.ID]
		var err error
		switch {
		case !ok && d.Label != "":
			// The records may still be there from before: put_at makes a deletion look. Nobody
			// knows here whether staff had stopped its sending, so staff release it.
			if _, err = tx.ExecContext(ctx, `INSERT INTO mail_domain_holds(domain) VALUES(?) ON CONFLICT(domain) DO NOTHING`, d.Domain); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO mail_domain_labels(binding_id, org_id, label, suffix, created_at, told, held, put_at, cleared_at, checked_at, proof_ok_at, proof_missed_at, report_seq)
 VALUES(?, ?, ?, '', ?, 1, 'restored', ?, 0, 0, 0, 0, 0) ON CONFLICT DO NOTHING`, d.ID, d.Org, d.Label, at.Unix(), at.Unix())
		case !ok:
		case d.Label != "" && d.Label != l.label:
			if l.held != holdConflict {
				_, err = tx.ExecContext(ctx, `UPDATE mail_domain_labels SET held = 'conflict' WHERE binding_id = ?`, d.ID)
			}
		case l.told != (d.Label != ""):
			// A read that began before the label was sent only makes it be sent again.
			told := 0
			if d.Label != "" {
				told = 1
			}
			_, err = tx.ExecContext(ctx, `UPDATE mail_domain_labels SET told = ? WHERE binding_id = ?`, told, d.ID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// DKIMPublisher writes the TXT records of the one zone at the DKIM suffix, with a credential
// that can do nothing else. Values are whole; the publisher splits them into strings. Its
// errors hold no credential. Every call must end with its ctx.
type DKIMPublisher interface {
	// Get returns the TXT values the provider holds at name, none when it has no record.
	Get(ctx context.Context, name string) ([]string, error)
	// Put creates the one TXT record at name.
	Put(ctx context.Context, name, value string, ttl time.Duration) error
	// Delete removes the TXT record at name if it has one value and ours is true of it, and
	// is an error for another; one that is not there is no error.
	Delete(ctx context.Context, name string, ours func(value string) bool) error
}

const (
	domainCheckEvery = 90 * time.Second // KyIdentity wants a report every two minutes
	checkCounts      = 5 * time.Minute  // how long a found proof, key or CNAME counts
	domainCheckBatch = 500
	domainCheckers   = 8
	dkimRecordTTL    = 5 * time.Minute
	publishTimeout   = 30 * time.Second
	// domainStepTime is how long a pass may spend on checks, and then on each kind of removal.
	// The provider takes few requests a second, and none may keep the others or a rotation
	// waiting.
	domainStepTime = time.Minute
	// publishSettled is how long after a write began it can no longer reach the provider,
	// from another replica too. A deletion counts only after it.
	publishSettled  = 5 * time.Minute
	unknownCache    = 24 * time.Hour
	absentCache     = 3 * time.Hour // the longest RFC 2308 section 5 advises for an absent name
	longestCache    = 7 * 24 * time.Hour
	failedCacheTime = 5 * time.Minute // RFC 2308 section 7: the most a resolver keeps SERVFAIL
)

var (
	errBindingMoved    = errors.New("the binding changed meanwhile")
	errStillPublishing = errors.New("a DNS record may still be written; its removal is confirmed later")
	errNoPublisher     = errors.New("no DNS publisher is configured")
	errForeignRecord   = errors.New("the DNS name already holds another record")
	errSuffix          = errors.New("the label was made for another " + config.DKIMSuffixEnv)
	errKeysLost        = fmt.Errorf("%w: key rows are missing", mailmsg.ErrHostedDKIM)
	errStepOver        = errors.New("a pass ran out of time")
	errLabelConflict   = errors.New("KyIdentity holds another label")
)

// DomainKeeper keeps the keys, DNS records and checks of this deployment's customer domains.
// Every write rests on the binding as it is in the store then, so of two keepers one wins and
// the other changes nothing.
type DomainKeeper struct {
	DB     *sql.DB
	Dir    suitedir.Client
	Wrap   []byte // DomainKeyFile
	Suffix string
	DNS    interface {
		TXT(context.Context, string) dnscheck.Answer
	}
	Publisher DKIMPublisher // nil: keys are made and nothing is published
	Settings  error         // why Suffix and DNS cannot be used, nil when both are set

	step time.Duration                                                // domainStepTime, shorter in tests
	now  func() time.Time                                             // the store's clock (onStoreClock); tests set their own
	ask  func(context.Context, *sql.DB, time.Time) (time.Time, error) // storeNow; another in tests
	skew time.Duration                                                // how far that is ahead of this process's clock
}

// clockSlack is how long a look at the store's clock may take, and so how far in the future a
// time in the store can be without being wrong.
const clockSlack = 5 * time.Second

// ClocksApart is how far the store's clock and this process's may differ. More means that one of
// them jumped, and nobody can tell which: a day that never passed would end a new domain's count.
const ClocksApart = 5 * time.Minute

var (
	errSlowClock   = errors.New("the store's clock took too long to read")
	errClocksApart = errors.New("the store's clock and this server's differ too much")
)

// onStoreClock is k with the store's clock. What one replica saw counts for another only until
// a time, so all of them measure by that clock and none by its own. From the one look at it on,
// this process's monotonic clock goes on, which no change of the system's time moves.
func (k DomainKeeper) onStoreClock(ctx context.Context) (DomainKeeper, error) {
	if k.now != nil {
		return k, nil
	}
	began := time.Now()
	ask := k.ask
	if ask == nil {
		ask = storeNow
	}
	at, err := ask(ctx, k.DB, began)
	if err != nil {
		return k, err
	}
	if time.Since(began) > clockSlack {
		return k, errSlowClock
	}
	return k.follow(began, at)
}

// follow is k with a clock that said at when this process's said began.
func (k DomainKeeper) follow(began, at time.Time) (DomainKeeper, error) {
	skew := at.Sub(began)
	if skew.Abs() > ClocksApart {
		tellClocksApart(skew)
		return k, errClocksApart
	}
	k.skew, k.now = skew, func() time.Time { return began.Add(skew + time.Since(began)) }
	return k, nil
}

var clocksTold struct {
	sync.Mutex
	at time.Time
}

// tellClocksApart logs, once a minute, why this process sends nothing for any customer domain:
// callers wait and try again, and the outbox's own line gives no cause.
func tellClocksApart(skew time.Duration) {
	clocksTold.Lock()
	defer clocksTold.Unlock()
	if !clocksTold.at.IsZero() && time.Since(clocksTold.at) < time.Minute {
		return
	}
	clocksTold.at = time.Now()
	slog.Error("customers' domains send nothing here: the database's clock and this server's differ too much", "actor", "customer-domains", "database_ahead_seconds", int64(skew/time.Second))
}

type domainLabel struct {
	MailDomain
	label, suffix, held, cell string
	told, sendHeld            bool
	putAt, proofOK, checkedAt int64

	createdAt, sendSince, dmarcAt, dmarcOK int64
}

func (l domainLabel) target(selector string) string {
	return selector + "." + l.label + "." + l.suffix
}

// bindingAt is true of a label's or key's binding at the revision that was read, in the cell
// that was read, while its organisation is served. Its state follows.
const bindingAt = `EXISTS(SELECT 1 FROM mail_domains d JOIN orgs o ON o.id = d.org_id
 WHERE d.id = ? AND d.revision = ? AND o.status = 'active' AND o.enabled = 1 AND o.home_region = ? AND d.state `

const (
	servedBinding = bindingAt + `= 'verified')`
	seenBinding   = bindingAt + `IN ('verified','lapsed'))` // checks go on after a lapse
)

// Run makes one pass: first keys for new domains, checks of those due, and the removal of
// the records of ended keys and of removed domains. Its errors name bindings, never a domain.
func (k DomainKeeper) Run(ctx context.Context) error {
	k, err := k.onStoreClock(ctx)
	if errors.Is(err, errClocksApart) {
		// A destroyed key may be known to others, so its record goes all the same.
		return errors.Join(err, k.withdrawEnded(ctx))
	}
	if err != nil {
		return err
	}
	fresh, err := k.unlabelled(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range fresh {
		if err := k.start(ctx, d); err != nil && !errors.Is(err, errBindingMoved) {
			errs = append(errs, bindingError(d.ID, "first DKIM key", err))
		}
	}
	due, err := k.labels(ctx, `WHERE d.state IN ('verified','lapsed') AND o.status = 'active' AND o.enabled = 1 AND (l.checked_at <= ? OR l.checked_at > ?) ORDER BY l.checked_at, l.binding_id LIMIT ?`,
		k.now().Add(-domainCheckEvery).Unix(), k.now().Add(clockSlack).Unix(), domainCheckBatch) // a time in the future is wrong and holds nothing up
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	errs = append(errs, k.within(ctx, domainCheckers, due, k.check))
	errs = append(errs, k.withdrawEnded(ctx))
	removed, err := k.labels(ctx, `WHERE d.state = 'removed' AND l.cleared_at = 0 ORDER BY random() LIMIT ?`, domainCheckBatch)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	return errors.Join(append(errs, k.within(ctx, 1, removed, func(ctx context.Context, l domainLabel) error {
		if err := k.clear(ctx, l); err != nil {
			if errors.Is(err, errStillPublishing) {
				return nil // the next pass confirms it
			}
			return bindingError(l.ID, "removal of its DNS records", err)
		}
		return k.forget(ctx, l)
	}))...)
}

// withdrawEnded deletes the records of ended keys, whatever became of the domain or its
// organisation. In no fixed order, so those that fail or fill the time each pass don't keep the
// others waiting.
func (k DomainKeeper) withdrawEnded(ctx context.Context) error {
	ended, err := k.labels(ctx, `WHERE d.state <> 'removed' AND l.held = '' AND EXISTS(SELECT 1 FROM mail_domain_keys e WHERE e.binding_id = l.binding_id AND e.state = 'removable' AND e.published_at > 0)
 ORDER BY random() LIMIT ?`, domainCheckBatch)
	if err != nil {
		return err
	}
	return k.within(ctx, 1, ended, func(ctx context.Context, l domainLabel) error {
		if err := k.withdraw(ctx, l); err != nil && !errors.Is(err, errStillPublishing) && !errors.Is(err, errBindingMoved) {
			return bindingError(l.ID, "removal of an ended key's DNS record", err)
		}
		return nil
	})
}

func bindingError(id, what string, err error) error {
	return fmt.Errorf("customer domain binding %s: %s: %w", id, what, err)
}

// within is each for a pass. All of a step has one deadline, which also ends what has begun:
// that and what was not reached stay due. Removals go one after the other, as a slow provider
// could otherwise cut them all off in every pass.
func (k DomainKeeper) within(ctx context.Context, workers int, rows []domainLabel, do func(context.Context, domainLabel) error) error {
	step, cancel := context.WithTimeout(ctx, cmp.Or(k.step, domainStepTime))
	defer cancel()
	var left atomic.Int64
	err := k.each(workers, rows, func(l domainLabel) error {
		var err error
		if step.Err() == nil {
			err = do(step, l)
		}
		if step.Err() == nil {
			return err
		}
		left.Add(1)
		if errors.Is(err, step.Err()) {
			return nil
		}
		return err
	})
	if n := left.Load(); n > 0 && ctx.Err() == nil {
		err = errors.Join(err, fmt.Errorf("%w, with %d bindings left for the next one", errStepOver, n))
	}
	return err
}

func (k DomainKeeper) each(workers int, rows []domainLabel, do func(domainLabel) error) error {
	errs := make([]error, len(rows))
	slots := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, l := range rows {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			errs[i] = do(l)
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (k DomainKeeper) unlabelled(ctx context.Context) ([]domainLabel, error) {
	return k.scan(ctx, `SELECT d.id, d.org_id, d.domain, d.revision, d.state, d.lapsed_at, d.proof_name, d.proof, o.home_region, '', '', '', 0, 0, 0, 0, d.scope, 0, 0, 0, 0, 0
 FROM mail_domains d JOIN orgs o ON o.id = d.org_id LEFT JOIN mail_domain_labels l ON l.binding_id = d.id
 WHERE d.state = 'verified' AND o.status = 'active' AND o.enabled = 1 AND o.home_region <> '' AND l.binding_id IS NULL
 ORDER BY d.id LIMIT 50`)
}

func (k DomainKeeper) labels(ctx context.Context, where string, args ...any) ([]domainLabel, error) {
	return k.scan(ctx, `SELECT d.id, d.org_id, d.domain, d.revision, d.state, d.lapsed_at, d.proof_name, d.proof, COALESCE(o.home_region, ''), l.label, l.suffix, l.held, l.told, l.put_at, l.proof_ok_at, l.checked_at,
 d.scope, l.created_at, CASE WHEN EXISTS(SELECT 1 FROM mail_domain_holds h WHERE h.domain = d.domain) THEN 1 ELSE 0 END, l.send_since, l.dmarc_at, l.dmarc_ok_at
 FROM mail_domain_labels l JOIN mail_domains d ON d.id = l.binding_id LEFT JOIN orgs o ON o.id = d.org_id `+where, args...)
}

func (k DomainKeeper) scan(ctx context.Context, query string, args ...any) ([]domainLabel, error) {
	rows, err := k.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domainLabel
	for rows.Next() {
		var l domainLabel
		var told, held int
		if err := rows.Scan(&l.ID, &l.Org, &l.Domain, &l.Revision, &l.State, &l.LapsedAt, &l.ProofName, &l.Proof, &l.cell, &l.label, &l.suffix, &l.held, &told, &l.putAt, &l.proofOK, &l.checkedAt,
			&l.scope, &l.createdAt, &held, &l.sendSince, &l.dmarcAt, &l.dmarcOK); err != nil {
			return nil, err
		}
		l.told, l.sendHeld = told != 0, held != 0
		if l.suffix == "" { // taken over from the feed, which does not name it
			l.suffix = k.Suffix
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (k DomainKeeper) owner(l domainLabel, selector string, generation int64, state string) mailmsg.HostedDKIMOwner {
	return mailmsg.HostedDKIMOwner{Issuer: k.Dir.Issuer, Cell: l.cell, Org: l.Org, Binding: l.ID, Domain: l.Domain,
		Label: l.label, Suffix: l.suffix, Selector: selector, Generation: generation, State: state}
}

// start stores a verified domain's label, its first key in k1 and its two empty slots, all or
// none. Nothing is told or published before that is stored.
func (k DomainKeeper) start(ctx context.Context, l domainLabel) error {
	label, err := newDKIMLabel()
	if err != nil {
		return err
	}
	l.label, l.suffix = label, k.Suffix
	now := k.now()
	_, sealed, err := mailmsg.NewHostedDKIM(k.owner(l, domainSelectors[0], 1, mailmsg.DKIMActive), k.Wrap, now)
	if err != nil {
		return err
	}
	tx, err := k.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// SELECT ... WHERE: PostgreSQL and SQLite both take a fenced INSERT this way.
	res, err := tx.ExecContext(ctx, `INSERT INTO mail_domain_labels(binding_id, org_id, label, suffix, created_at, told, held, put_at, cleared_at, checked_at, proof_ok_at, proof_missed_at, report_seq)
 SELECT d.id, d.org_id, ?, ?, ?, 0, '', 0, 0, 0, 0, 0, 0
 FROM mail_domains d WHERE d.id = ? AND `+servedBinding+`
 ON CONFLICT(binding_id) DO NOTHING`, l.label, l.suffix, now.Unix(), l.ID, l.ID, l.Revision, l.cell)
	if err := oneRow(res, err); err != nil {
		return err
	}
	for i, selector := range domainSelectors {
		generation, state, body, made := 0, mailmsg.DKIMRemovable, "", int64(0)
		if i == 0 {
			generation, state, body, made = 1, mailmsg.DKIMActive, sealed, now.Unix()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mail_domain_keys(binding_id, selector, org_id, generation, state, sealed, published_at, delegation, key_check, checked_at, ok_at, seen_at, cache_seconds, ready_at,
 created_at, activated_at, keep_until, idle_from, request_id)
 VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?, 0, 0, 0, 0, 0, ?, ?, 0, 0, '')`, l.ID, selector, l.Org, generation, state, body, checkNone, checkNone, made, made); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// oneRow is errBindingMoved when a fenced write changed nothing.
func oneRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return errBindingMoved
}

type domainKey struct {
	selector, state, sealed, delegation, keyCheck, request   string
	generation, published, checked, okAt, seen, cache, ready int64
	created, activated, keep, idle                           int64
}

// slot is the key in state, nil when no slot has it. At most one is active, next or retiring.
func slot(keys []domainKey, state string) *domainKey {
	if i := slices.IndexFunc(keys, func(d domainKey) bool { return d.state == state }); i >= 0 {
		return &keys[i]
	}
	return nil
}

// check looks at one binding. While it is verified and not held: its live proof, label,
// records and rotation. A lapsed one is only looked at. KyIdentity then gets what was found.
func (k DomainKeeper) check(ctx context.Context, l domainLabel) error {
	if _, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET checked_at = ? WHERE binding_id = ?`, k.now().Unix(), l.ID); err != nil {
		return err
	}
	var errs []error
	fail := func(what string, err error) {
		if err != nil && !errors.Is(err, errBindingMoved) {
			errs = append(errs, bindingError(l.ID, what, err))
		}
	}
	if l.State == DomainVerified {
		fail("ownership proof", k.checkProof(ctx, l))
		fail("DMARC policy", k.checkDMARC(ctx, l))
	}
	opened := map[int64]mailmsg.DKIMKey{}
	switch {
	case l.held == holdConflict:
		fail("DKIM label", errLabelConflict)
		return errors.Join(errs...)
	case l.held != "":
		fail("DKIM keys", errors.New("held after a restore; staff reset them"))
	case l.suffix != k.Suffix:
		fail("DKIM label", errSuffix)
		return errors.Join(errs...)
	case !l.told && l.State == DomainVerified:
		if err := k.tell(ctx, l); err != nil {
			fail("DKIM label", err)
			return errors.Join(errs...)
		}
		l.told = true
		fallthrough
	case l.told:
		k.tend(ctx, l, opened, fail)
		if l.State == DomainVerified {
			fail("first week", k.noteFirstSend(ctx, l))
		}
	}
	if l.told || l.held != "" {
		fail("mail status", k.report(ctx, l.ID, opened))
	}
	return errors.Join(errs...)
}

// tend moves a binding's keys on, publishes what is missing and checks every slot. The keys
// that open are added to opened, by generation.
func (k DomainKeeper) tend(ctx context.Context, l domainLabel, opened map[int64]mailmsg.DKIMKey, fail func(string, error)) {
	verified := l.State == DomainVerified
	if verified {
		fail("DKIM key rotation", k.advance(ctx, l))
	}
	keys, err := k.keys(ctx, l)
	if err != nil {
		fail("DKIM keys", err)
		return
	}
	for _, key := range keys {
		var private mailmsg.DKIMKey
		if key.state != mailmsg.DKIMRemovable {
			if private, err = mailmsg.OpenHostedDKIM(key.sealed, k.owner(l, key.selector, key.generation, key.state), k.Wrap); err != nil {
				fail("DKIM key "+key.selector, errors.Join(err, k.save(ctx, l, key, k.now().Unix(), checkNone, checkInvalid, dnscheck.Answer{Result: dnscheck.Bogus})))
				continue
			}
			opened[key.generation] = private
			// Also a record that is gone: a replica that stood still for minutes may have
			// deleted it for the slot's last key.
			if verified && (key.published == 0 || key.keyCheck == checkMissing) && k.Publisher != nil {
				err := k.publish(ctx, l, key, private)
				fail("DKIM record "+key.selector, err)
				if err == nil {
					key.published = k.now().Unix()
				}
			}
		}
		fail("DKIM check "+key.selector, k.observe(ctx, l, key, private))
	}
	if verified {
		fail("DKIM key switch", k.switchKeys(ctx, l, opened))
	}
}

// checkProof reads the TXT record that shows the organisation still holds the domain. Found:
// the domain may send for a while. Surely gone: sending stops at once and KyIdentity is told.
// No usable answer changes nothing, and the last proof runs out by itself.
func (k DomainKeeper) checkProof(ctx context.Context, l domainLabel) error {
	now := k.now().Unix() // before the question: the answer is no younger than that
	a := k.DNS.TXT(ctx, l.ProofName)
	if a.Result == dnscheck.Temporary {
		return nil
	}
	okAt, missedAt := now, int64(0)
	if !slices.ContainsFunc(a.TXT, func(v string) bool { return strings.TrimSpace(v) == l.Proof }) {
		okAt, missedAt = 0, now
	}
	res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET proof_ok_at = ?, proof_missed_at = ? WHERE binding_id = ?
 AND EXISTS(SELECT 1 FROM mail_domains d WHERE d.id = ? AND d.proof_name = ? AND d.proof = ?) AND `+servedBinding, okAt, missedAt, l.ID, l.ID, l.ProofName, l.Proof, l.ID, l.Revision, l.cell)
	if err := oneRow(res, err); err != nil || missedAt == 0 {
		return err
	}
	feed, err := newSuiteFeed(k.Dir)
	if err != nil {
		return err
	}
	// 404: KyIdentity no longer has it verified, which the next read of the feed brings.
	if status, _, err := feed.send(ctx, http.MethodPost, "mail domain miss", nil, "api", "suite", "v1", "org-domains", l.ID, "miss"); err != nil || status != http.StatusNoContent && status != http.StatusNotFound {
		return errors.Join(err, errors.New("the missing proof was not reported"))
	}
	return nil
}

// tell gives KyIdentity the label. Nothing is published before it has it.
func (k DomainKeeper) tell(ctx context.Context, l domainLabel) error {
	feed, err := newSuiteFeed(k.Dir)
	if err != nil {
		return err
	}
	status, code, err := feed.send(ctx, http.MethodPut, "DKIM label", map[string]any{"binding_revision": l.Revision, "label": l.label}, "api", "suite", "v1", "org-domains", l.ID, "dkim-label")
	switch {
	case err != nil:
		return err
	case status == http.StatusNoContent:
		res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET told = 1 WHERE binding_id = ? AND label = ? AND held = ''`, l.ID, l.label)
		return oneRow(res, err)
	case status == http.StatusConflict && code == "label_conflict":
		_, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET held = 'conflict' WHERE binding_id = ? AND label = ?`, l.ID, l.label)
		return errors.Join(errLabelConflict, err)
	case status == http.StatusConflict && code == "stale_binding":
		return errBindingMoved // the next read of the feed brings the revision
	}
	return fmt.Errorf("KyIdentity refused the label with status %d", status)
}

func (k DomainKeeper) keys(ctx context.Context, l domainLabel) ([]domainKey, error) {
	rows, err := k.DB.QueryContext(ctx, `SELECT selector, state, sealed, delegation, key_check, request_id, generation, published_at, checked_at, ok_at, seen_at, cache_seconds, ready_at,
 created_at, activated_at, keep_until, idle_from FROM mail_domain_keys WHERE binding_id = ? AND org_id = ? ORDER BY selector`, l.ID, l.Org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domainKey
	for rows.Next() {
		var d domainKey
		if err := rows.Scan(&d.selector, &d.state, &d.sealed, &d.delegation, &d.keyCheck, &d.request, &d.generation, &d.published, &d.checked, &d.okAt, &d.seen, &d.cache, &d.ready,
			&d.created, &d.activated, &d.keep, &d.idle); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(domainSelectors) { // stored with the label or not at all
		return nil, errKeysLost
	}
	return out, nil
}

// publishing lets one record be published at a time. The provider takes one request at a time
// anyway, and eight begun together could all be cut off in every pass.
var publishing sync.Mutex

// publish writes a key's record at its own target. The time is stored first, on condition
// that the binding still stands, so a removal knows that a write may be on its way.
func (k DomainKeeper) publish(ctx context.Context, l domainLabel, key domainKey, private mailmsg.DKIMKey) error {
	want, err := private.PublicRecord()
	if err != nil {
		return err
	}
	publishing.Lock()
	defer publishing.Unlock()
	target := l.target(key.selector)
	held, err := k.published(ctx, target)
	if err != nil {
		return err
	}
	if len(held) == 0 {
		// The time runs from before the check, so a process that stands still after it does
		// not write minutes later, when the key may be gone.
		put, cancel := context.WithTimeout(ctx, publishTimeout)
		defer cancel()
		res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET put_at = ? WHERE binding_id = ? AND label = ? AND held = '' AND told = 1 AND cleared_at = 0
 AND `+servedBinding+` AND EXISTS(SELECT 1 FROM mail_domain_keys WHERE binding_id = ? AND selector = ? AND sealed = ?)`,
			k.now().Unix(), l.ID, l.label, l.ID, l.Revision, l.cell, l.ID, key.selector, key.sealed)
		if err := oneRow(res, err); err != nil {
			return err
		}
		if err := k.Publisher.Put(put, target, want, dkimRecordTTL); err != nil {
			return err // the next pass looks at what arrived
		}
		if held, err = k.published(ctx, target); err != nil {
			return err
		}
	}
	if len(held) != 1 || held[0] != want {
		return errForeignRecord
	}
	res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_keys SET published_at = ? WHERE binding_id = ? AND selector = ? AND sealed = ?`, k.now().Unix(), l.ID, key.selector, key.sealed)
	return oneRow(res, err)
}

func (k DomainKeeper) published(ctx context.Context, target string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	return k.Publisher.Get(ctx, target)
}

// observe asks the public DNS for the customer's name of one slot, once: the answer shows the
// CNAME and what is at its end.
func (k DomainKeeper) observe(ctx context.Context, l domainLabel, key domainKey, private mailmsg.DKIMKey) error {
	asked := k.now().Unix()
	a := k.DNS.TXT(ctx, key.selector+"._domainkey."+l.Domain)
	delegation, record := judgeDelegation(a, l.target(key.selector)), checkNone
	switch {
	case delegation == checkTemporary:
		record = checkTemporary
	case delegation == checkOK && key.state == mailmsg.DKIMRemovable:
		record = checkStandby
		if a.Result == dnscheck.Found {
			record = checkWrong
		}
	case delegation == checkOK:
		record = judgeRecord(a, private)
	}
	return k.save(ctx, l, key, asked, delegation, record, a)
}

func judgeDelegation(a dnscheck.Answer, target string) string {
	switch {
	case a.Result == dnscheck.Temporary:
		return checkTemporary
	case a.Result == dnscheck.Bogus:
		return checkInvalid
	case len(a.Aliases) == 1 && a.Aliases[0] == target: // and no further alias
		return checkOK
	case len(a.Aliases) == 0 && a.Result == dnscheck.Absent:
		return checkMissing
	}
	return checkWrong
}

// judgeRecord accepts only the record KyPost published, byte for byte: another tag, such as
// t=y, or a second record is refused.
func judgeRecord(a dnscheck.Answer, private mailmsg.DKIMKey) string {
	want, err := private.PublicRecord()
	switch {
	case err != nil:
		return checkInvalid
	case a.Result == dnscheck.Absent:
		return checkMissing
	case len(a.TXT) > 1:
		return checkConflict
	case a.TXT[0] != want:
		return checkWrong
	case !private.Verifies(a.TXT[0]):
		return checkInvalid
	}
	return checkOK
}

// save stores what a check found. A key is ready once every cache that may hold an older
// answer has let it go, counted from the first time it was seen right. A definitive failure
// starts that again; a temporary one changes only what is shown. Nothing is stored once the
// binding moved, its organisation is not served or its label is held, or once another replica
// stored a newer check, whose failure this one would undo. Which of two checks in one second
// is the newer one is not known: the later writer adds its own to what the other one stored.
// What was found counts from asked, when the question began; a wait begins with the answer.
func (k DomainKeeper) save(ctx context.Context, l domainLabel, key domainKey, asked int64, delegation, record string, a dnscheck.Answer) error {
	now, was := k.now().Unix(), key
	seconds := int64(min(a.TTL, longestCache) / time.Second)
	switch {
	case a.Result == dnscheck.Temporary:
	case delegation == checkOK && record == checkOK && key.published == 0: // the next pass confirms the record first
	case delegation == checkOK && record == checkOK:
		key.okAt = asked
		if key.seen == 0 {
			key.seen = now
			if key.cache == 0 { // never seen wrong, so nothing said how long that is kept
				key.cache = int64(unknownCache / time.Second)
			}
		} else if now >= key.ready {
			break
		}
		key.cache = max(key.cache, seconds, int64(dkimRecordTTL/time.Second))
		key.ready = key.seen + key.cache
	default:
		// The resolver tells what is left of the time, not what another one may have left.
		floor := unknownCache
		switch {
		case a.Result == dnscheck.Bogus:
			floor = failedCacheTime
		case a.Result == dnscheck.Absent && seconds != 0 && (len(a.Aliases) == 0 || delegation == checkOK):
			floor = absentCache
		}
		seconds = max(seconds, int64(floor/time.Second))
		if key.seen != 0 && now >= key.ready {
			key.cache = 0 // only this answer is kept anywhere now
		}
		key.cache = max(key.cache, seconds)
		key.okAt, key.seen, key.ready = 0, 0, 0
	}
	back := int64(0) // when a record came back into a slot whose record was gone: withdraw deletes it
	if key.state == mailmsg.DKIMRemovable && record == checkWrong {
		back = now
	}
	res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_keys SET delegation = ?, key_check = ?, checked_at = ?, ok_at = ?, seen_at = ?, cache_seconds = ?, ready_at = ?,
 published_at = CASE published_at WHEN 0 THEN ? ELSE published_at END
 WHERE binding_id = ? AND selector = ? AND generation = ? AND state = ? AND sealed = ? AND checked_at = ? AND seen_at = ? AND cache_seconds = ?
 AND EXISTS(SELECT 1 FROM mail_domain_labels WHERE binding_id = ? AND held = '') AND `+seenBinding,
		delegation, record, asked, key.okAt, key.seen, key.cache, key.ready, back, l.ID, key.selector, key.generation, key.state, key.sealed, was.checked, was.seen, was.cache, l.ID, l.ID, l.Revision, l.cell)
	if err = oneRow(res, err); !errors.Is(err, errBindingMoved) {
		return err
	}
	last := was
	if scan := k.DB.QueryRowContext(ctx, `SELECT published_at, checked_at, ok_at, seen_at, cache_seconds, ready_at FROM mail_domain_keys
 WHERE binding_id = ? AND selector = ? AND generation = ? AND state = ? AND sealed = ?`, l.ID, was.selector, was.generation, was.state, was.sealed).
		Scan(&last.published, &last.checked, &last.okAt, &last.seen, &last.cache, &last.ready); scan != nil && !errors.Is(scan, sql.ErrNoRows) {
		return scan
	}
	if last.checked != asked || last.checked == was.checked && last.seen == was.seen && last.cache == was.cache {
		return err
	}
	return k.save(ctx, l, last, asked, delegation, record, a)
}

// clear removes a binding's records from DNS and returns nil only when none is left and no
// write begun earlier can still arrive.
func (k DomainKeeper) clear(ctx context.Context, l domainLabel) error {
	if l.putAt == 0 {
		return nil // no write ever began
	}
	if k.Settings != nil { // also where customers' domains are off: these names must be looked up
		return k.Settings
	}
	if k.Publisher == nil {
		// Nothing can be deleted here. A restore marks labels that never had a record too, so
		// the names being absent from DNS is enough. A resolver's cache can hide a record
		// written just before; its private key is gone then, and it proves nothing.
		for _, selector := range domainSelectors {
			if k.DNS.TXT(ctx, l.target(selector)).Result != dnscheck.Absent {
				return errNoPublisher
			}
		}
		if !k.settled(l) {
			return errStillPublishing
		}
		return nil
	}
	if l.suffix != k.Suffix {
		return errSuffix
	}
	for _, selector := range domainSelectors {
		if err := k.remove(ctx, l.target(selector)); err != nil {
			return err
		}
	}
	if !k.settled(l) {
		return errStillPublishing
	}
	return nil
}

// settled is true once no write begun earlier can still arrive.
func (k DomainKeeper) settled(l domainLabel) bool {
	return k.now != nil && k.now().Unix() >= l.putAt+int64(publishSettled/time.Second)
}

// remove deletes the record at target, a name of a random label that only this deployment
// ever had. Which key it is for doesn't matter: after a restore, or a late write, it can be one
// that no row knows. A record of another form is somebody else's: it stays, and so do the rows.
func (k DomainKeeper) remove(ctx context.Context, target string) error {
	del, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	if err := k.Publisher.Delete(del, target, mailmsg.IsHostedDKIMRecord); err != nil {
		return err
	}
	if left, err := k.published(ctx, target); err != nil {
		return err
	} else if len(left) != 0 {
		return errors.New("the record is still there after its deletion")
	}
	return nil
}

// forget destroys the keys of a removed binding whose records are gone. Its label stays, so
// it is never used again.
func (k DomainKeeper) forget(ctx context.Context, l domainLabel) error {
	tx, err := k.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE mail_domain_labels SET cleared_at = ? WHERE binding_id = ? AND put_at = ?
 AND EXISTS(SELECT 1 FROM mail_domains d WHERE d.id = ? AND d.state = 'removed')`, k.now().Unix(), l.ID, l.putAt, l.ID)
	if err := oneRow(res, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail_domain_keys WHERE binding_id = ?`, l.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeOrg removes the DNS records of an organisation that is erased, then its keys and
// labels. An error leaves both, and the purge comes back.
func (k DomainKeeper) PurgeOrg(ctx context.Context, org string) error {
	k, err := k.onStoreClock(ctx)
	if err != nil {
		return err
	}
	// Not through mail_domains: the deletion of the organisation dropped its bindings.
	rows, err := k.scan(ctx, `SELECT binding_id, org_id, '', 0, '', 0, '', '', '', label, suffix, held, told, put_at, proof_ok_at, checked_at, '', created_at, 0, send_since, dmarc_at, dmarc_ok_at FROM mail_domain_labels WHERE org_id = ?`, org)
	if err != nil {
		return err
	}
	if err := k.each(domainCheckers, rows, func(l domainLabel) error {
		if err := k.clear(ctx, l); err != nil {
			return bindingError(l.ID, "removal of its DNS records", err)
		}
		return nil
	}); err != nil {
		return err
	}
	tx, err := k.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail_domain_keys WHERE org_id = ?`, org); err != nil {
		return err
	}
	for _, l := range rows {
		res, err := tx.ExecContext(ctx, `DELETE FROM mail_domain_labels WHERE binding_id = ? AND put_at = ?`, l.ID, l.putAt)
		if err := oneRow(res, err); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MailDomainKeyRows counts what PurgeOrg deletes (the purge's final check).
func MailDomainKeyRows(ctx context.Context, db *sql.DB, org string) (n int, err error) {
	err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM mail_domain_labels WHERE org_id = ?) + (SELECT count(*) FROM mail_domain_keys WHERE org_id = ?)`, org, org).Scan(&n)
	return n, err
}

// DomainKeysOpen reports whether wrap opens the stored keys, true where none is stored. One
// is enough: a single damaged row must not stop every backup.
func DomainKeysOpen(ctx context.Context, db *sql.DB, wrap []byte) (bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT sealed FROM mail_domain_keys WHERE sealed <> ''`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	open := true
	for rows.Next() {
		var sealed string
		if err := rows.Scan(&sealed); err != nil {
			return false, err
		}
		if open = mailmsg.HostedDKIMOpens(sealed, wrap); open {
			return true, nil
		}
	}
	return open, rows.Err()
}
