package api

import (
	"context"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
	listed, err := tenancy.ListMailDomains(ctx, dir)
	if err != nil {
		return err
	}
	return tenancy.ApplyMailDomains(ctx, s.tenancy, s.cells, listed, now)
}
