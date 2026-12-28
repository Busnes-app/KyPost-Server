package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Rotation of customers' DKIM keys (hosted custom domains spec, section 3). The customer's
// three CNAMEs never change: the next key goes into an idle slot, signs once every cache has
// it, and the old one's record stays until nothing it signed can still arrive.

const (
	rotateAfter = 180 * 24 * time.Hour
	// oldKeyKept is how long a retired key's record stays: seven days after its last possible
	// signature, and an hour for a sender that read the key just before the switch.
	oldKeyKept = 7*24*time.Hour + time.Hour
)

// recent is true of something seen at at, no longer than age ago. A time in the future is a
// wrong clock's: how old that is nobody knows, so it counts for nothing.
func (k DomainKeeper) recent(at int64, age time.Duration) bool {
	old := k.now().Unix() - at
	return at > 0 && old >= -int64(clockSlack/time.Second) && old <= int64(age/time.Second)
}

func (k DomainKeeper) fresh(at int64) bool { return k.recent(at, checkCounts) }

// advance ends a retired key whose time is over and makes the next key when the active one is
// old, or when there is none after a reset. A key that does not open is not replaced here.
func (k DomainKeeper) advance(ctx context.Context, l domainLabel) error {
	keys, err := k.keys(ctx, l)
	if err != nil {
		return err
	}
	now := k.now()
	if old := slot(keys, mailmsg.DKIMRetiring); old != nil && now.Unix() >= old.keep {
		res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_keys SET state = 'removable', sealed = '', key_check = 'not_checked', ok_at = 0, seen_at = 0, ready_at = 0
 WHERE binding_id = ? AND selector = ? AND generation = ? AND state = 'retiring'`, l.ID, old.selector, old.generation)
		return oneRow(res, err) // its record goes in this pass, and the slot is free later
	}
	active := slot(keys, mailmsg.DKIMActive)
	if active != nil && (active.ready == 0 || !k.fresh(active.okAt) || now.Sub(time.Unix(active.activated, 0)) < rotateAfter) {
		return nil
	}
	_, err = k.stage(ctx, l, keys, "")
	return err
}

// stage makes the next key in an idle slot: one whose record is gone, from the caches too, and
// where the public was just seen to find nothing. It returns false when there is no such slot
// or another rotation is under way. A slot keeps the ID of its last request, as its answer
// may still be lost: KyIdentity opens no other request before that one is answered.
func (k DomainKeeper) stage(ctx context.Context, l domainLabel, keys []domainKey, request string) (bool, error) {
	if k.Publisher == nil || slot(keys, mailmsg.DKIMNext) != nil || slot(keys, mailmsg.DKIMRetiring) != nil {
		return false, nil
	}
	now := k.now()
	var free *domainKey
	var last int64
	for i, d := range keys {
		last = max(last, d.generation)
		if free == nil && d.state == mailmsg.DKIMRemovable && d.published == 0 && d.idle <= now.Unix() && d.keyCheck == checkStandby && k.fresh(d.checked) {
			free = &keys[i]
		}
	}
	if free == nil {
		return false, nil
	}
	_, sealed, err := mailmsg.NewHostedDKIM(k.owner(l, free.selector, last+1, mailmsg.DKIMNext), k.Wrap, now)
	if err != nil {
		return false, err
	}
	res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_keys SET generation = ?, state = 'next', sealed = ?, key_check = 'not_checked', ok_at = 0, seen_at = 0, ready_at = 0,
 created_at = ?, activated_at = 0, keep_until = 0, idle_from = 0, request_id = COALESCE(NULLIF(?, ''), request_id)
 WHERE binding_id = ? AND selector = ? AND generation = ? AND state = 'removable' AND published_at = 0 AND key_check = 'standby' AND idle_from <= ?
 AND NOT EXISTS(SELECT 1 FROM mail_domain_keys o WHERE o.binding_id = ? AND o.state IN ('next','retiring'))
 AND EXISTS(SELECT 1 FROM mail_domain_labels WHERE binding_id = ? AND label = ? AND held = '' AND told = 1 AND cleared_at = 0) AND `+servedBinding,
		last+1, sealed, now.Unix(), request, l.ID, free.selector, free.generation, now.Unix(), l.ID, l.ID, l.label, l.ID, l.Revision, l.cell)
	if err := oneRow(res, err); err != nil {
		return false, err
	}
	return true, nil
}

// switchKeys makes the next key the one that signs, in one step with the old one's
// retirement, once it was just seen right behind all three CNAMEs and its wait is over.
func (k DomainKeeper) switchKeys(ctx context.Context, l domainLabel, opened map[int64]mailmsg.DKIMKey) error {
	keys, err := k.keys(ctx, l)
	if err != nil {
		return err
	}
	now := k.now()
	next, active := slot(keys, mailmsg.DKIMNext), slot(keys, mailmsg.DKIMActive)
	if next == nil || slot(keys, mailmsg.DKIMRetiring) != nil || next.ready == 0 || now.Unix() < next.ready || next.keyCheck != checkOK || !k.fresh(next.okAt) || !k.delegated(keys) {
		return nil
	}
	key, ok := opened[next.generation]
	if !ok {
		return nil
	}
	tx, err := k.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if active != nil {
		old, ok := opened[active.generation]
		if !ok {
			return nil // it does not open, which the check has reported; staff reset the keys
		}
		keep := now.Add(oldKeyKept)
		sealed, err := mailmsg.RetireHostedDKIM(old, k.owner(l, active.selector, active.generation, active.state), k.Wrap, now, keep)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE mail_domain_keys SET state = 'retiring', sealed = ?, keep_until = ? WHERE binding_id = ? AND selector = ? AND sealed = ?`,
			sealed, keep.Unix(), l.ID, active.selector, active.sealed)
		if err := oneRow(res, err); err != nil {
			return err
		}
	}
	// Another replica may have seen a failure since the keys were read, so the write asks again.
	oldest := k.now().Add(-checkCounts).Unix()
	sealed, err := mailmsg.ActivateHostedDKIM(key, k.owner(l, next.selector, next.generation, next.state), k.Wrap, now)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE mail_domain_keys SET state = 'active', sealed = ?, activated_at = ? WHERE binding_id = ? AND selector = ? AND sealed = ?
 AND ready_at = ? AND key_check = 'ok' AND ok_at >= ?
 AND (SELECT count(*) FROM mail_domain_keys c WHERE c.binding_id = ? AND c.delegation = 'ok' AND c.checked_at >= ?) = ?
 AND EXISTS(SELECT 1 FROM mail_domain_labels WHERE binding_id = ? AND label = ? AND held = '') AND `+servedBinding,
		sealed, now.Unix(), l.ID, next.selector, next.sealed, next.ready, oldest, l.ID, oldest, len(domainSelectors), l.ID, l.label, l.ID, l.Revision, l.cell)
	if err := oneRow(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// delegated is true when all three CNAMEs were just seen right.
func (k DomainKeeper) delegated(keys []domainKey) bool {
	for _, d := range keys {
		if d.delegation != checkOK || !k.fresh(d.checked) {
			return false
		}
	}
	return true
}

// withdraw deletes the records of ended keys. A slot is idle once its record is gone, no write
// begun earlier can bring it back and its TTL has run out.
func (k DomainKeeper) withdraw(ctx context.Context, l domainLabel) error {
	if k.Publisher == nil {
		return errNoPublisher
	}
	if l.suffix != k.Suffix {
		return errSuffix
	}
	// From before the read to the last deletion, and shorter than a slot rests, so a process
	// that stands still can't delete the record of the slot's next key.
	ctx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	keys, err := k.keys(ctx, l)
	if err != nil {
		return err
	}
	for _, d := range keys {
		if d.state != mailmsg.DKIMRemovable || d.published == 0 {
			continue
		}
		if err := k.remove(ctx, l.target(d.selector)); err != nil {
			return err
		}
		if !k.settled(l) {
			continue
		}
		res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_keys SET published_at = 0, idle_from = ?, key_check = 'not_checked' WHERE binding_id = ? AND selector = ? AND generation = ? AND state = 'removable'
 AND EXISTS(SELECT 1 FROM mail_domain_labels WHERE binding_id = ? AND put_at = ? AND held = '')`,
			k.now().Add(dkimRecordTTL).Unix(), l.ID, d.selector, d.generation, l.ID, l.putAt)
		if err := oneRow(res, err); err != nil {
			return err
		}
	}
	if !k.settled(l) {
		return errStillPublishing
	}
	return nil
}

var (
	ErrDomainBinding = errors.New("no such customer domain binding")
	ErrDomainLabel   = errors.New("KyIdentity holds another DKIM label for this binding; its keys can't be reset")
)

// Known is true for a binding with a label that is not removed.
func (k DomainKeeper) Known(ctx context.Context, id string) (bool, error) {
	rows, err := k.labels(ctx, `WHERE d.id = ? AND d.state <> 'removed'`, id)
	return len(rows) != 0, err
}

// Name is the domain of a binding with a label that is not removed, else ErrDomainBinding.
func (k DomainKeeper) Name(ctx context.Context, id string) (string, error) {
	rows, err := k.labels(ctx, `WHERE d.id = ? AND d.state <> 'removed'`, id)
	if err != nil {
		return "", err
	}
	if len(rows) != 1 {
		return "", ErrDomainBinding
	}
	return rows[0].Domain, nil
}

// Reset destroys every private key of a binding at once, for a key that is lost, may be known
// to others or came from a backup, and ends a hold after a restore. The records follow, then a
// new key, which signs only after its own wait: until then the domain sends nothing. It asks no
// clock, so it also works while the clocks differ.
func (k DomainKeeper) Reset(ctx context.Context, id string) error {
	tx, err := k.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var org, held string
	err = tx.QueryRowContext(ctx, `SELECT l.org_id, l.held FROM mail_domain_labels l JOIN mail_domains d ON d.id = l.binding_id WHERE l.binding_id = ? AND d.state <> 'removed'`, id).Scan(&org, &held)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrDomainBinding
	case err != nil:
		return err
	case held == holdConflict:
		return ErrDomainLabel
	}
	const maybe = 1                            // published_at is read only as "not 0": a record may be there
	for _, selector := range domainSelectors { // a missing row says nothing about its record
		if _, err := tx.ExecContext(ctx, `INSERT INTO mail_domain_keys(binding_id, selector, org_id, generation, state, sealed, published_at, delegation, key_check, checked_at, ok_at, seen_at, cache_seconds, ready_at,
 created_at, activated_at, keep_until, idle_from, request_id)
 VALUES(?, ?, ?, 0, 'removable', '', ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, 0, 0, '') ON CONFLICT(binding_id, selector) DO NOTHING`, id, selector, org, maybe, checkNone, checkNone); err != nil {
			return err
		}
	}
	// published_at also where no write was confirmed, as one may be on its way, and after a
	// restore in every slot, as DNS may be newer than the backup.
	if _, err := tx.ExecContext(ctx, `UPDATE mail_domain_keys SET published_at = ?, state = 'removable', sealed = '', key_check = 'not_checked', ok_at = 0, seen_at = 0, ready_at = 0, keep_until = 0
 WHERE binding_id = ? AND (sealed <> '' OR ? = 'restored')`, maybe, id, held); err != nil {
		return err
	}
	// Due at once, and the suffix of a label taken over from the feed is fixed now.
	if _, err := tx.ExecContext(ctx, `UPDATE mail_domain_labels SET held = '', checked_at = 0, suffix = CASE suffix WHEN '' THEN ? ELSE suffix END WHERE binding_id = ?`, k.Suffix, id); err != nil {
		return err
	}
	return tx.Commit()
}

// CustomerDomain is what staff see of a binding with a label. It holds no key.
type CustomerDomain struct {
	ID        string         `json:"id"`
	Org       string         `json:"orgId"`
	Domain    string         `json:"domain"`
	State     string         `json:"state"`
	Held      string         `json:"held"`
	Told      bool           `json:"labelTold"`
	CheckedAt int64          `json:"checkedAt"`
	SendHeld  bool           `json:"sendHeld"`
	SendSince int64          `json:"sendSince"` // when it could first send, 0 until then; its first week counts from here
	DMARCOkAt int64          `json:"dmarcOkAt"`
	Slots     []CustomerSlot `json:"slots"`
}

type CustomerSlot struct {
	Selector   string `json:"selector"`
	State      string `json:"state"`
	Generation int64  `json:"generation"`
	Delegation string `json:"delegationCheck"`
	Key        string `json:"keyCheck"`
	ReadyAt    int64  `json:"readyAt"`
}

const maxCustomerDomains = 500

// CustomerDomains lists bindings that are not removed, the held ones first.
// ponytail: the first 500; page it when an install has more held ones than that.
func (k DomainKeeper) CustomerDomains(ctx context.Context) ([]CustomerDomain, error) {
	rows, err := k.labels(ctx, `WHERE d.state <> 'removed' ORDER BY CASE l.held WHEN '' THEN 1 ELSE 0 END, l.binding_id LIMIT ?`, maxCustomerDomains)
	if err != nil {
		return nil, err
	}
	out := make([]CustomerDomain, 0, len(rows))
	for _, l := range rows {
		c := CustomerDomain{ID: l.ID, Org: l.Org, Domain: l.Domain, State: l.State, Held: l.held, Told: l.told, CheckedAt: l.checkedAt,
			SendHeld: l.sendHeld, SendSince: l.sendSince, DMARCOkAt: l.dmarcOK, Slots: []CustomerSlot{}}
		keys, err := k.keys(ctx, l)
		if err != nil && !errors.Is(err, errKeysLost) {
			return nil, err
		}
		for _, d := range keys {
			c.Slots = append(c.Slots, CustomerSlot{d.selector, d.state, d.generation, d.delegation, d.keyCheck, d.ready})
		}
		out = append(out, c)
	}
	return out, nil
}

type rotationRequest struct {
	ID       string `json:"request_id"`
	Domain   string `json:"domain_id"`
	Org      string `json:"org_id"`
	Revision int64  `json:"binding_revision"`
}

// Rotations answers the holders' requests for a new key of these cells' domains.
func (k DomainKeeper) Rotations(ctx context.Context, cells []string) error {
	k, err := k.onStoreClock(ctx)
	if err != nil {
		return err
	}
	feed, err := newSuiteFeed(k.Dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, cell := range cells {
		raw, err := feed.get(ctx, "key rotation feed", url.Values{"cell": {cell}}, "api", "suite", "v1", "org-domains", "rotations")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var body struct {
			Rotations []rotationRequest `json:"rotations"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Rotations == nil {
			errs = append(errs, errors.New("tenancy: malformed key rotation feed"))
			continue
		}
		for _, r := range body.Rotations {
			if r.ID == "" || len(r.ID) > 128 || !config.ValidOrgID(r.Domain) || !config.ValidOrgID(r.Org) {
				errs = append(errs, errors.New("tenancy: malformed key rotation request")) // its words stay out of the log
				continue
			}
			if err := k.rotate(ctx, feed, r); err != nil && !errors.Is(err, errBindingMoved) {
				errs = append(errs, bindingError(r.Domain, "requested key rotation", err))
			}
		}
	}
	return errors.Join(errs...)
}

// rotate answers one request, or leaves it open when the answer may be another one later.
func (k DomainKeeper) rotate(ctx context.Context, feed suiteFeed, r rotationRequest) error {
	rows, err := k.labels(ctx, `WHERE d.id = ? AND d.org_id = ? AND d.revision = ? AND d.state = 'verified' AND o.status = 'active' AND o.enabled = 1`, r.Domain, r.Org, r.Revision)
	if err != nil || len(rows) == 0 { // KyIdentity ended it, or the feed brings the binding soon
		return err
	}
	outcome, err := k.requested(ctx, rows[0], r.ID)
	if err != nil || outcome == "" {
		return err
	}
	status, _, err := feed.send(ctx, http.MethodPost, "key rotation", map[string]string{"request_id": r.ID, "outcome": outcome}, "api", "suite", "v1", "org-domains", r.Domain, "rotation")
	switch {
	case err != nil:
		return err
	case status == http.StatusNoContent, status == http.StatusNotFound, status == http.StatusConflict: // answered or ended before
		return nil
	}
	return fmt.Errorf("KyIdentity refused the answer with status %d", status)
}

func (k DomainKeeper) requested(ctx context.Context, l domainLabel, request string) (string, error) {
	const started, running, refused = "started", "already_running", "refused"
	if l.held != "" {
		return refused, nil
	}
	keys, err := k.keys(ctx, l)
	if err != nil {
		return "", err
	}
	for _, d := range keys {
		if d.request == request {
			return started, nil // made before, and the answer was lost
		}
	}
	active := slot(keys, mailmsg.DKIMActive)
	switch {
	case slot(keys, mailmsg.DKIMNext) != nil || active == nil:
		return running, nil // without an active key a new one comes by itself
	case active.ready == 0:
		return refused, nil // it was never ready, does not open or its DNS is wrong: first that
	case !k.fresh(active.okAt):
		return "", nil
	}
	made, err := k.stage(ctx, l, keys, request)
	if err != nil || !made {
		return "", err
	}
	return started, nil
}
