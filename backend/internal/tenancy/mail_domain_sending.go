package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"golang.org/x/net/publicsuffix"
)

// Whether a customer's domain may send (hosted custom domains spec, section 3). The keeper's
// checks leave their evidence in the store; a send reads only that and asks no DNS server, so
// evidence that nothing renews runs out and sending stops by itself.

const (
	// newDomainWeek is how long state.NewDomainRecipientsPerDay caps a domain, from the moment
	// it can send. A binding made anew starts again.
	newDomainWeek  = 7 * 24 * time.Hour
	dmarcCounts    = 24 * time.Hour
	dmarcEvery     = time.Hour
	dmarcEveryOpen = 5 * time.Minute // while no good policy was seen
	// sendTime is what one delivery may take: a last question to this store, connecting, the
	// message, and some room. The evidence must outlast it.
	sendTime = 100 * time.Second
)

// mailDomainHoldSchema: a domain staff stopped from sending. The row belongs to the domain and to
// no organisation, so no removal, new binding or deleted organisation ends the hold.
const mailDomainHoldSchema = `CREATE TABLE IF NOT EXISTS mail_domain_holds (domain TEXT PRIMARY KEY);
`

const pgMailDomainSendingMigration = mailDomainHoldSchema + `ALTER TABLE mail_domain_labels
 ADD COLUMN IF NOT EXISTS send_since BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS dmarc_at BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS dmarc_ok_at BIGINT NOT NULL DEFAULT 0;`

func migrateSQLiteMailDomainSending(db *sql.DB) error {
	const installed = `SELECT EXISTS(SELECT 1 FROM pragma_table_info('mail_domain_labels') WHERE name='send_since')`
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
	if _, err := tx.Exec(mailDomainHoldSchema + `ALTER TABLE mail_domain_labels ADD COLUMN send_since INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE mail_domain_labels ADD COLUMN dmarc_at INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE mail_domain_labels ADD COLUMN dmarc_ok_at INTEGER NOT NULL DEFAULT 0;`); err != nil {
		return err
	}
	return tx.Commit()
}

var (
	// ErrDomainWaits: the domain is the organisation's and can't send now. Queued mail waits.
	ErrDomainWaits = errors.New("the customer domain can't send now")
	// ErrDomainGone: the domain is not the organisation's any more. Queued mail goes back.
	ErrDomainGone = errors.New("the customer domain is not this organisation's")
)

// SendGrant is the authority to send one message as an organisation's own domain.
type SendGrant struct {
	Binding, Scope string
	Key            mailmsg.DKIMKey
	Until          time.Time // no delivery begins after it: sendTime before the first evidence runs out
	// NewDomain is the name the first week's cap counts under, "" once that is over.
	NewDomain string
	// Earlier is the bindings that had the domain before this one, whichever organisation's.
	Earlier []EarlierBinding
}

// EarlierBinding names a binding that is over.
type EarlierBinding struct{ Org, ID string }

// SendGrant answers for exactly this organisation's binding of domain, at a server that serves
// cells. Its errors are ErrDomainWaits, ErrDomainGone or a store that can't be read, and name
// neither the domain nor the organisation. With ErrDomainWaits the grant holds the Scope alone,
// "" when the domain never had one.
func (k DomainKeeper) SendGrant(ctx context.Context, domain, org string, cells []string) (SendGrant, error) {
	scope := ""
	waits := func(why string) (SendGrant, error) {
		return SendGrant{Scope: scope}, fmt.Errorf("%w: %s", ErrDomainWaits, why)
	}
	if domain == "" || org == "" {
		return SendGrant{}, ErrDomainGone
	}
	rows, err := k.labels(ctx, `WHERE d.domain = ? AND d.org_id = ? AND d.state = 'verified' AND d.scope <> ''`, domain, org)
	if err != nil {
		return SendGrant{}, err
	}
	if len(rows) != 1 {
		// Lapsed, not listed again since a restore, or its first key is still to be made.
		err := k.DB.QueryRowContext(ctx, `SELECT scope FROM mail_domains WHERE domain = ? AND org_id = ? AND state IN ('verified','lapsed','pending')
 ORDER BY scope DESC LIMIT 1`, domain, org).Scan(&scope)
		if errors.Is(err, sql.ErrNoRows) {
			return SendGrant{}, ErrDomainGone
		} else if err != nil {
			return SendGrant{}, err
		}
		return waits("not verified now")
	}
	l, now := rows[0], k.Now()
	scope = l.scope
	switch {
	case !slices.Contains(cells, l.cell):
		return waits("another cell's organisation")
	case l.sendHeld:
		return waits("held by staff")
	case l.dmarcOK == 0 || now.Unix()-l.dmarcOK >= int64(dmarcCounts/time.Second):
		return waits("no enforced DMARC policy")
	}
	o, err := LookupOrg(ctx, k.DB, org)
	if err != nil {
		return SendGrant{}, err
	}
	if allowed, _ := o.ExternalAllowed(now); !allowed {
		return waits("no settled payment")
	}
	keys, err := k.keys(ctx, l)
	if errors.Is(err, errKeysLost) {
		return waits("no usable key")
	} else if err != nil {
		return SendGrant{}, err
	}
	active := slot(keys, mailmsg.DKIMActive)
	if active == nil || l.suffix != k.Suffix {
		return waits("no usable key")
	}
	private, err := mailmsg.OpenHostedDKIM(active.sealed, k.owner(l, active.selector, active.generation, active.state), k.Wrap)
	if err != nil {
		return waits("no usable key")
	}
	if s := k.signing(l, keys, map[int64]mailmsg.DKIMKey{active.generation: private}); s != "ready" {
		return waits("signing is " + s)
	}
	seen := min(l.proofOK, active.okAt)
	for _, d := range keys {
		seen = min(seen, d.checked)
	}
	until := min(seen+int64(checkCounts/time.Second), l.dmarcOK+int64(dmarcCounts/time.Second)) - int64(sendTime/time.Second)
	if now.Unix() >= until {
		return waits("its evidence is about to run out")
	}
	g := SendGrant{Binding: l.ID, Scope: l.scope, Key: private, Until: time.Unix(until, 0)}
	// The week is counted on the store's clock, by which it was started: a replica whose clock is
	// ahead must not end it early.
	if now, err = storeNow(ctx, k.DB, now); err != nil {
		return SendGrant{}, err
	}
	if l.sendSince == 0 || now.Unix() < l.sendSince+int64(newDomainWeek/time.Second) {
		g.NewDomain = registrable(l.Domain)
	}
	if g.Earlier, err = k.earlier(ctx, l); err != nil {
		return SendGrant{}, err
	}
	return g, nil
}

func (k DomainKeeper) earlier(ctx context.Context, l domainLabel) ([]EarlierBinding, error) {
	rows, err := k.DB.QueryContext(ctx, `SELECT org_id, id FROM mail_domains WHERE domain = ? AND id <> ? ORDER BY id`, l.Domain, l.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EarlierBinding
	for rows.Next() {
		var e EarlierBinding
		if err := rows.Scan(&e.Org, &e.ID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// registrable is the name a customer registered: domains below it share one first-week count,
// or every subdomain would bring its own.
func registrable(domain string) string {
	if name, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return name
	}
	return domain
}

// noteFirstSend starts a domain's first week once it can send. Until that is stored the cap
// holds without an end.
func (k DomainKeeper) noteFirstSend(ctx context.Context, l domainLabel) error {
	if l.sendSince != 0 {
		return nil
	}
	if _, err := k.SendGrant(ctx, l.Domain, l.Org, []string{l.cell}); errors.Is(err, ErrDomainWaits) || errors.Is(err, ErrDomainGone) {
		return nil
	} else if err != nil {
		return err
	}
	now, err := storeNow(ctx, k.DB, k.Now())
	if err != nil {
		return err
	}
	_, err = k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET send_since = ? WHERE binding_id = ? AND send_since = 0`, now.Unix(), l.ID)
	return err
}

// checkDMARC looks at the domain's DMARC policy now and then. A domain that lets everybody
// forge its mail sends nothing; no usable answer changes nothing.
func (k DomainKeeper) checkDMARC(ctx context.Context, l domainLabel) error {
	now, every := k.Now().Unix(), dmarcEvery
	if l.dmarcOK == 0 {
		every = dmarcEveryOpen
	}
	if now-l.dmarcAt < int64(every/time.Second) {
		return nil
	}
	enforced, err := mailmsg.DMARCEnforced(ctx, l.Domain, func(ctx context.Context, name string) ([]string, error) {
		switch a := k.DNS.TXT(ctx, name); a.Result {
		case dnscheck.Found:
			return a.TXT, nil
		case dnscheck.Absent:
			return nil, nil
		}
		return nil, errors.New("no usable answer")
	})
	okAt := int64(0)
	if err != nil {
		okAt = l.dmarcOK
	} else if enforced {
		okAt = now
	}
	res, err := k.DB.ExecContext(ctx, `UPDATE mail_domain_labels SET dmarc_at = ?, dmarc_ok_at = ? WHERE binding_id = ? AND dmarc_at = ?`, now, okAt, l.ID, l.dmarcAt)
	return oneRow(res, err)
}

// HoldSending stops the sending of a binding's domain until staff release it, or ends that hold.
// It counts for every later binding of the domain, whichever organisation has it. Receiving,
// stored mail and the first week stay as they are.
func (k DomainKeeper) HoldSending(ctx context.Context, id string, hold bool) error {
	rows, err := k.labels(ctx, `WHERE d.id = ? AND d.state <> 'removed'`, id)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return ErrDomainBinding
	}
	q := `DELETE FROM mail_domain_holds WHERE domain = ?`
	if hold {
		q = `INSERT INTO mail_domain_holds(domain) VALUES(?) ON CONFLICT(domain) DO NOTHING`
	}
	_, err = k.DB.ExecContext(ctx, q, rows[0].Domain)
	return err
}
