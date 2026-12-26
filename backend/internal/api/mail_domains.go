package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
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
	for n := 0; ; n++ {
		// KyIdentity's rotation requests are read once a minute.
		if err := s.keepDomains(ctx, n%2 == 0); err != nil && ctx.Err() == nil {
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

func (s *Server) keepDomains(ctx context.Context, requests bool) error {
	if sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		return nil
	}
	if _, ok := s.ssoStore.Load().SuiteDirectory(); !ok {
		return errNoSuiteDirectory
	}
	k := s.domainKeeper()
	err := k.Run(ctx)
	if requests {
		err = errors.Join(err, k.Rotations(ctx, s.cells))
	}
	return err
}

// domainKeeper also serves the purge, which has to work where customers' domains are off.
func (s *Server) domainKeeper() tenancy.DomainKeeper {
	dir, _ := s.ssoStore.Load().SuiteDirectory()
	suffix, resolver, _ := config.CustomDomainDNS() // startup refused a bad value
	auto, _ := config.EnvBool(config.DomainAutoReleaseEnv)
	k := tenancy.DomainKeeper{DB: s.tenancy, Dir: dir, Wrap: s.domainKey, Suffix: suffix,
		DNS: dnscheck.Resolver{Addr: resolver}, Publisher: s.dkimPublisher, Now: time.Now, AutoRelease: auto}
	if sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		k.Publisher = nil
	}
	return k
}

// customDomainsOff answers 404 where the feature is off.
func (s *Server) customDomainsOff(w http.ResponseWriter) bool {
	if s.domainKey != nil {
		return false
	}
	http.Error(w, "customers' own mail domains are off", http.StatusNotFound)
	return true
}

// handleCustomerDomains lists customers' domains with their key slots for platform staff.
func (s *Server) handleCustomerDomains(w http.ResponseWriter, r *http.Request) {
	if s.customDomainsOff(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	list, err := s.domainKeeper().CustomerDomains(r.Context())
	if err != nil {
		http.Error(w, "customer domains unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": list})
}

// handleCustomerDomainReset destroys a domain's DKIM keys and lets the keeper make a new one.
// It is the answer to a known, lost or restored key.
func (s *Server) handleCustomerDomainReset(w http.ResponseWriter, r *http.Request) {
	s.changeCustomerDomain(w, r, "admin.reset_domain_keys", []string{"compromised", "lost", "restored"}, tenancy.DomainKeeper.Reset)
}

// handleCustomerDomainHold stops a domain's sending until staff release it. Receiving and
// stored mail stay as they are; mail that waits goes back to its sender after five days.
func (s *Server) handleCustomerDomainHold(w http.ResponseWriter, r *http.Request) {
	s.changeCustomerDomain(w, r, "admin.hold_domain_sending", []string{"abuse", "new_domain", "customer_request", "review"},
		func(k tenancy.DomainKeeper, ctx context.Context, id string) error {
			return k.HoldSending(ctx, id, true)
		})
}

// handleCustomerDomainRelease ends that hold, and the wait of a domain that is new here.
func (s *Server) handleCustomerDomainRelease(w http.ResponseWriter, r *http.Request) {
	s.changeCustomerDomain(w, r, "admin.release_domain_sending", []string{"reviewed", "restored", "customer_request"},
		func(k tenancy.DomainKeeper, ctx context.Context, id string) error {
			return k.HoldSending(ctx, id, false)
		})
}

// caseReference is a support case's number or ID: too narrow for a name or an address.
var caseReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,39}$`)

// changeCustomerDomain is one staff action on a binding: step-up confirmed, audited before and
// after, with a reason from reasons and, if there is one, a case reference.
func (s *Server) changeCustomerDomain(w http.ResponseWriter, r *http.Request, action string, reasons []string, change func(tenancy.DomainKeeper, context.Context, string) error) {
	if s.customDomainsOff(w) {
		return
	}
	var body struct {
		Reason string `json:"reason"`
		Case   string `json:"case"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !slices.Contains(reasons, body.Reason) || body.Case != "" && !caseReference.MatchString(body.Case) { // bounded by withActionDigest
		http.Error(w, "invalid request: reason must be one of "+strings.Join(reasons, ", ")+"; case is letters, digits and hyphens", http.StatusBadRequest)
		return
	}
	if sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the server is held after a restore; release it first"})
		return
	}
	if s.backup == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "the audit log is unavailable; nothing was changed"})
		return
	}
	ac, _ := authFromContext(r)
	id := r.PathValue("id")
	if exists, err := s.domainKeeper().Known(r.Context(), id); err != nil {
		http.Error(w, "customer domains unavailable", http.StatusServiceUnavailable)
		return
	} else if !exists { // checked first, so the audit log takes no free text
		writeJSON(w, http.StatusNotFound, map[string]any{"error": tenancy.ErrDomainBinding.Error()})
		return
	}
	target, details := "mail-domain:"+id, map[string]any{"reason": body.Reason}
	if body.Case != "" {
		details["case"] = body.Case
	}
	if !s.auditOrRefuse(w, action, ac.UserID, target, details) {
		return
	}
	err := change(s.domainKeeper(), r.Context(), id)
	result := "success"
	if err != nil {
		result = "failed"
	}
	if auditErr := s.backup.Audit(action, ac.UserID, target, result, details); auditErr != nil {
		s.logger.Error("audit write failed", "error", auditErr.Error())
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case errors.Is(err, tenancy.ErrDomainBinding):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	case errors.Is(err, tenancy.ErrDomainLabel):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	default:
		http.Error(w, "nothing was changed", http.StatusServiceUnavailable)
	}
}
