package api

import (
	"context"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const mailDomainPollInterval = 30 * time.Second

// StartMailDomainPoller keeps the copy of KyIdentity's customer mail domains current until
// ctx ends. A restore hold does not stop it: it only reads, and the fence emptied the copy.
func (s *Server) StartMailDomainPoller(ctx context.Context) {
	// Startup refused a bad value.
	if on, err := config.CustomDomainsEnabled(); err != nil || !on || !s.multiTenant() {
		return
	}
	t := time.NewTicker(mailDomainPollInterval)
	defer t.Stop()
	for {
		if err := s.pollMailDomains(ctx, time.Now()); err != nil && ctx.Err() == nil {
			// The error can quote an org or a domain; the line names none.
			s.logger.Error("customer mail domains not refreshed; the last copy stands", "error", "suite directory unavailable, its answer malformed or the copy not written")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pollMailDomains applies one full read of the feed, stamped with the time it began.
func (s *Server) pollMailDomains(ctx context.Context, now time.Time) error {
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	return tenancy.PollMailDomains(ctx, s.tenancy, dir, s.cells, now)
}

const domainKeeperInterval = 30 * time.Second

// StartDomainKeeper keeps the DKIM keys, DNS records and checks of customers' domains until
// ctx ends. Unlike the poller it stands still during a restore hold: DNS may be newer than
// the restored keys.
func (s *Server) StartDomainKeeper(ctx context.Context) {
	if s.domainKey == nil || !s.multiTenant() {
		return
	}
	t := time.NewTicker(domainKeeperInterval)
	defer t.Stop()
	for {
		if err := s.keepDomains(ctx); err != nil && ctx.Err() == nil {
			// Its errors name bindings and key slots, never a domain or an organization.
			s.logger.Error("customer mail domains need attention", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) keepDomains(ctx context.Context) error {
	if sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		return nil
	}
	if _, ok := s.ssoStore.Load().SuiteDirectory(); !ok {
		return errNoSuiteDirectory
	}
	return s.domainKeeper().Run(ctx)
}

// domainKeeper also serves the purge, which has to work where customers' domains are off.
func (s *Server) domainKeeper() tenancy.DomainKeeper {
	dir, _ := s.ssoStore.Load().SuiteDirectory()
	suffix, resolver, err := config.CustomDomainDNS() // startup refused a bad value where they are on
	k := tenancy.DomainKeeper{DB: s.tenancy, Dir: dir, Wrap: s.domainKey, Suffix: suffix,
		DNS: dnscheck.Resolver{Addr: resolver}, Publisher: s.dkimPublisher, Now: time.Now, Settings: err}
	if sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		k.Publisher = nil
	}
	return k
}
