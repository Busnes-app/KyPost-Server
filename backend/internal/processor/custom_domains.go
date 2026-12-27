package processor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// LedgerDomains answers the address ledger's questions about customers' own mail domains from
// the tenancy store. nil where they are off: the ledger then has none.
func LedgerDomains(db *sql.DB, settings *sso.Store) sso.CustomDomains {
	// Startup refused a bad value.
	if on, err := config.CustomDomainsEnabled(); err != nil || !on || db == nil {
		return nil
	}
	return ledgerDomains{db: db, settings: settings}
}

type ledgerDomains struct {
	db       *sql.DB
	settings *sso.Store
}

func (l ledgerDomains) Live(ctx context.Context, domain string) (map[string]sso.CustomDomain, error) {
	rows, _, err := tenancy.LiveMailDomains(ctx, l.db, domain)
	if err != nil {
		return nil, err
	}
	issuer := l.settings.Load().IssuerURL
	live := make(map[string]sso.CustomDomain, len(rows))
	for _, d := range rows {
		live[d.Domain] = sso.CustomDomain{Scope: d.Scope, Org: d.Org, HolderIssuer: issuer, HolderSubject: d.Holder, HolderKnown: d.HolderKnown}
	}
	return live, nil
}

func (l ledgerDomains) Dormant(ctx context.Context) (map[string]bool, error) {
	_, rows, err := tenancy.LiveMailDomains(ctx, l.db, "")
	if err != nil {
		return nil, err
	}
	scopes := make(map[string]bool, len(rows))
	for _, d := range rows {
		scopes[d.Scope] = true
	}
	return scopes, nil
}

func (l ledgerDomains) SubjectOrg(ctx context.Context, issuer, subject string) (string, error) {
	return tenancy.SubjectOrg(ctx, l.db, issuer, subject)
}

// DomainSending tells the outbox whether an organisation may send from its own domain now, and
// lends it the key. nil where customers' domains are off: the outbox then refuses each.
func DomainSending(db *sql.DB, settings *sso.Store, breakers *state.Store, cells []string) sso.CustomerSending {
	if on, err := config.CustomDomainsEnabled(); err != nil || !on || db == nil || breakers == nil {
		return nil
	}
	return domainSending{db: db, settings: settings, breakers: breakers, cells: cells}
}

type domainSending struct {
	db       *sql.DB
	settings *sso.Store
	breakers *state.Store
	cells    []string
}

func (d domainSending) SendGrant(ctx context.Context, domain, org string) (sso.CustomerGrant, error) {
	key, err := tenancy.LoadDomainKey(config.SecretDir())
	if err != nil {
		return sso.CustomerGrant{}, err
	}
	suffix, _, err := config.CustomDomainDNS()
	if err != nil {
		return sso.CustomerGrant{}, err
	}
	dir, _ := d.settings.Load().SuiteDirectory()
	g, err := tenancy.DomainKeeper{DB: d.db, Dir: dir, Wrap: key, Suffix: suffix, Now: time.Now}.SendGrant(ctx, domain, org, d.cells)
	if err == nil {
		// Too many bounces or complaints: like a hold by staff, until they lift it. A pause of an
		// earlier binding holds too, or adding the domain again would end it.
		var earlier []string
		for _, e := range g.Earlier {
			earlier = append(earlier, state.DomainPauseKey(e.Org, e.ID))
		}
		if err = d.breakers.DomainRefusal(ctx, org, g.Binding, earlier, time.Now()); errors.Is(err, state.ErrSendPaused) {
			g, err = tenancy.SendGrant{Scope: g.Scope}, tenancy.ErrDomainWaits
		} else if err != nil {
			return sso.CustomerGrant{}, err
		}
	}
	out := sso.CustomerGrant{Binding: g.Binding, Scope: g.Scope, Key: g.Key, Until: g.Until, NewDomain: g.NewDomain}
	switch {
	case errors.Is(err, tenancy.ErrDomainWaits):
		err = fmt.Errorf("%w (%w)", sso.ErrCustomerDomainWaits, err)
	case errors.Is(err, tenancy.ErrDomainGone):
		err = fmt.Errorf("%w (%w)", sso.ErrCustomerDomainGone, err)
	}
	return out, err
}
