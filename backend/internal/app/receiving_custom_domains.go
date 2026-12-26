package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"golang.org/x/net/idna"
)

// Customers' own mail domains at RCPT TO (KyIdentity-server
// docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md, "Receiving"). They run
// only in multi mode with KYPOST_CUSTOM_DOMAINS=true.

const (
	// domainCopyLimit: an older copy could still name a domain's former org, so no customer
	// domain is answered from it.
	domainCopyLimit = 10 * time.Minute
	// domainRefreshEvery is one replica's shortest time between two refreshes, whatever the
	// number of unknown domains, and the age up to which a copy says a domain is unknown.
	domainRefreshEvery   = 10 * time.Second
	domainRefreshTimeout = 5 * time.Second

	customDomainCodes = `
            code 17 reject 451 4.4.0 "Domain information unavailable; try again later"
            code 18 reject 550 5.7.1 "Domain does not receive mail here"
            code 19 reject 451 4.7.0 "Domain not ready yet; try again later"`
)

var (
	errDomainCopyOld = &receivingCommandError{err: errors.New("the copy of customer mail domains is out of date"), code: 17}
	errDomainRefused = &receivingCommandError{err: errors.New("the domain does not receive mail here"), code: 18}
	errDomainPending = &receivingCommandError{err: errors.New("the domain is not proven yet"), code: 19}
)

// customDomains answers for the domains that are not the platform's.
type customDomains struct {
	db      *sql.DB
	refresh func(context.Context, time.Time) error
	now     func() time.Time

	mu        sync.Mutex // held through a refresh: the others wait for its answer
	refreshed time.Time
}

// openCustomDomains is nil where they are off.
func openCustomDomains(configDir string, db *sql.DB) (*customDomains, error) {
	on, err := config.CustomDomainsEnabled()
	if err != nil || !on {
		return nil, err
	}
	cells, err := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil {
		return nil, err
	}
	return &customDomains{db: db, now: time.Now, refresh: func(ctx context.Context, now time.Time) error {
		dir, ok := sso.NewStore(configDir).Load().SuiteDirectory()
		if !ok {
			return errors.New("no suite directory")
		}
		return tenancy.PollMailDomains(ctx, db, dir, cells, now)
	}}, nil
}

// asciiDomain is address with its domain in ASCII. Maddy hands over an xn-- domain in
// Unicode; the feed, the copy and the ledger hold the ASCII form.
func (r *receivingRuntime) asciiDomain(address string) (string, error) {
	at := strings.LastIndexByte(address, '@')
	if r.customDomains == nil || at < 0 {
		return address, nil
	}
	domain, err := idna.Lookup.ToASCII(address[at+1:])
	if err != nil {
		return "", errDomainRefused
	}
	return address[:at+1] + domain, nil
}

// customDomainReceives refuses a domain that is not the platform's and may not receive now.
// One that may, or where customer domains are off, goes on to the address checks.
func (r *receivingRuntime) customDomainReceives(ctx context.Context, domain string) error {
	if r.customDomains == nil {
		return nil
	}
	set, err := r.domains.ReadSet()
	if err != nil {
		return err
	}
	if _, platform := set.Domains[domain]; platform {
		return nil
	}
	return r.customDomains.receives(ctx, domain)
}

func (c *customDomains) receives(ctx context.Context, domain string) error {
	d, polled, err := tenancy.LookupMailDomain(ctx, c.db, domain)
	if err == nil && d.ID == "" && !c.fresh(polled) {
		d, polled, err = c.lookAgain(ctx, domain)
	}
	if err != nil {
		return err
	}
	if c.now().Sub(polled) > domainCopyLimit {
		return errDomainCopyOld
	}
	switch d.State {
	case tenancy.DomainVerified:
		return nil
	case tenancy.DomainLapsed:
		if c.now().Sub(time.Unix(d.LapsedAt, 0)) <= tenancy.LapsedReceives {
			return nil
		}
	case tenancy.DomainPending:
		return errDomainPending
	case "":
		// A final answer needs a copy from now: the domain may have been added since.
		if !c.fresh(polled) {
			return errDomainCopyOld
		}
	}
	return errDomainRefused
}

// fresh compares whole seconds, as the store keeps them.
func (c *customDomains) fresh(polled time.Time) bool {
	return c.now().Unix()-polled.Unix() <= int64(domainRefreshEvery/time.Second)
}

// lookAgain refreshes the copy, at most once in domainRefreshEvery, and looks again. A
// refresh that fails leaves the old copy, whose age then decides.
func (c *customDomains) lookAgain(ctx context.Context, domain string) (tenancy.MailDomain, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, polled, err := tenancy.LookupMailDomain(ctx, c.db, domain)
	now := c.now()
	if err != nil || d.ID != "" || c.fresh(polled) || now.Sub(c.refreshed) < domainRefreshEvery {
		return d, polled, err
	}
	c.refreshed = now
	refresh, cancel := context.WithTimeout(ctx, domainRefreshTimeout)
	defer cancel()
	_ = c.refresh(refresh, now)
	return tenancy.LookupMailDomain(ctx, c.db, domain)
}
