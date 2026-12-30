package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Entitlements and lifecycle (docs/superpowers/specs/2026-11-20-tenancy-design.md, K8,
// "Lifecycle" and "PR 5 as built"). A single-tenant install never polls and gates nothing.

var orgPollInterval = time.Minute // a var for the tests

// reasonHeld is a scheduled send's reason while its org is not served; past the retry
// window it returns to Drafts with it (K open question 6).
const reasonHeld = "sending is paused for this account; it was not sent"

var errNoSuiteDirectory = errors.New("the suite directory is not configured")

// errOrgMailboxQuota refuses an extra mailbox past the org's mailboxes quota.
var errOrgMailboxQuota = errors.New("this organisation has reached its mailbox quota")

// UseTenancy enables multi-tenant enforcement on s with the open tenancy.db store,
// the staff org ID, and the cells this replica serves (KY_CELLS). It also connects
// the SSO lifecycle's address-tombstone and purge checks (K10) and its mailbox hand-over.
func (s *Server) UseTenancy(db *sql.DB, staffOrg string, cells []string) {
	s.tenancy = db
	s.staffOrg = staffOrg
	s.users.StaffOrg = staffOrg
	s.cells = slices.Clone(cells)
	if s.ssoLifecycle != nil {
		s.ssoLifecycle.Tombstoned = func(address string) (bool, error) {
			key, err := tenancy.TombstoneKey(context.Background(), db, config.SecretDir())
			if err != nil {
				return false, err
			}
			return tenancy.Tombstoned(context.Background(), db, tenancy.Tombstone(key, address))
		}
		s.ssoLifecycle.Purged = s.purgedMailboxes
		// The app being off is no hold: the poll that switches it on often follows the
		// directory events that need the accounts.
		s.ssoLifecycle.OrgOnHold = func(ctx context.Context, org string) (bool, error) {
			o, err := tenancy.LookupOrg(ctx, db, org)
			return org != staffOrg && o.Known && o.Status != suitedir.OrgActive, err
		}
		s.ssoLifecycle.Shared = sharedMailboxes{s}
		s.ssoLifecycle.Custom = processor.LedgerDomains(db, s.ssoStore)
	}
}

func (s *Server) orgGate() *tenancy.Gate {
	return &tenancy.Gate{DB: s.tenancy, StaffOrg: s.staffOrg, Cells: s.cells}
}

// orgServe is nil when org's members may sign in, hold a credential and send now.
func (s *Server) orgServe(ctx context.Context, org string) error {
	if !s.multiTenant() {
		return nil
	}
	return s.orgGate().Serve(ctx, org)
}

// orgServed reports whether u's org is served; err is a cache read failure or a stale
// cache (tenancy.ErrStale), which a credential check answers as "try again later", never
// as a dead credential.
func (s *Server) orgServed(ctx context.Context, u users.User) (served bool, err error) {
	err = s.orgServe(ctx, u.OrgID)
	if errors.Is(err, tenancy.ErrNotServed) && !errors.Is(err, tenancy.ErrStale) {
		return false, nil
	}
	return err == nil, err
}

var (
	errAccountInactive = errors.New("account is deactivated")
	errLinkRevoked     = errors.New("sso link revoked")
	errNoOrg           = errors.New("account has no organisation")
	errPaused          = errors.New("this app is turned off or paused for the account")
)

// accountStanding is the one ruling on an account at sign-in, the second factor,
// every session check, a paired device and an agent token. Everything known
// against it is answered first: a deactivated account, a restore hold in place,
// a revoked SSO link (ssoLink: the credential came through it), no org in multi
// mode, an org confirmed not served, a pause (users.User.Paused). An org only on hold
// (tenancy.ErrOnHold: suspended, its deletion scheduled, KyPost off for it) is a pause
// too: refused at once, with nothing ended. Only then is anything temporary answered:
// an org cache that is out of date or unreadable, or a hold marker that cannot
// be read (temporary, 503). orgErr is from orgServe or orgExportable,
// restoreErr from requireAccountRestoreReleased.
func (s *Server) accountStanding(u users.User, ssoLink bool, orgErr, restoreErr error) (temporary bool, err error) {
	switch {
	case !u.Active:
		return false, errAccountInactive
	case errors.Is(restoreErr, sso.ErrNativeRestoreHold):
		return false, restoreErr
	case ssoLink && u.SSOLinkRevoked():
		return false, errLinkRevoked
	case s.multiTenant() && u.OrgID == "":
		return false, errNoOrg
	case errors.Is(orgErr, tenancy.ErrOnHold):
		return false, errPaused
	case errors.Is(orgErr, tenancy.ErrNotServed) && !errors.Is(orgErr, tenancy.ErrStale):
		return false, orgErr
	case u.Paused: // after the organisation: one that was deleted is final
		return false, errPaused
	case orgErr != nil:
		return true, orgErr
	case restoreErr != nil:
		return true, restoreErr
	}
	return false, nil
}

// standingNow is accountStanding for a stored account, read now; one that is missing is refused
// for good, one that can't be read is temporary.
func (s *Server) standingNow(ctx context.Context, userID string) (u users.User, temporary bool, err error) {
	if u, err = s.users.Get(userID); err != nil {
		return u, !errors.Is(err, users.ErrNotFound), err
	}
	temporary, err = s.accountStanding(u, false, s.orgServe(ctx, u.OrgID), nil)
	return u, temporary, err
}

// linkOwner rules on the account behind a link somebody else opens. The link waits, unused,
// while the account is paused or can't be read; when it is refused for good (disabled, missing,
// its organisation gone) the link is dead, as if it had expired.
func (s *Server) linkOwner(ctx context.Context, userID string) (u users.User, waits, dead bool) {
	u, temporary, err := s.standingNow(ctx, userID)
	waits = temporary || errors.Is(err, errPaused)
	return u, waits, err != nil && !waits
}

// callerStanding is the caller's accountStanding now, not when the request was let in.
func (s *Server) callerStanding(r *http.Request) (temporary bool, err error) {
	ac, _ := authFromContext(r)
	_, temporary, err = s.standingNow(r.Context(), ac.UserID)
	return temporary, err
}

// stillServed asks again once a slow read is done, before its content leaves: the caller may
// have been put on hold since the request was let in. It writes the refusal.
func (s *Server) stillServed(w http.ResponseWriter, r *http.Request) bool {
	temporary, standing := s.callerStanding(r)
	switch {
	case standing == nil:
		return true
	case errors.Is(standing, errPaused):
		writePaused(w)
	case temporary:
		writeUnavailable(w)
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	}
	return false
}

// secondFactorStanding is accountStanding for the account behind a second-factor
// challenge; a missing account is refused, one that can't be read now is temporary.
func (s *Server) secondFactorStanding(ctx context.Context, userID string) (u users.User, temporary bool, err error) {
	if u, err = s.users.Get(userID); err != nil {
		return u, !errors.Is(err, users.ErrNotFound), err
	}
	temporary, err = s.accountStanding(u, false, s.orgServe(ctx, u.OrgID), s.requireAccountRestoreReleased(u))
	return u, temporary, err
}

// StartOrgPoller refreshes the orgs cache about every minute, on the api-sweepers owner.
func (s *Server) StartOrgPoller(ctx context.Context) {
	if !s.multiTenant() {
		return
	}
	t := time.NewTicker(orgPollInterval)
	defer t.Stop()
	var erased erasedPosition
	var readFor string // the hold's epoch that erased belongs to, "" without a hold
	for {
		// While a restore hold stands, the poll is the full restore read (6c).
		poll := s.pollOrgs
		epoch, held := s.heldEpoch()
		if epoch != readFor {
			erased, readFor = erasedPosition{}, epoch // a restore took back what was recorded
		}
		if held {
			poll = func(ctx context.Context, now time.Time) error { return s.restoreReads(ctx, epoch, &erased, now) }
		}
		var stuck *erasedPurgeError
		if err := poll(ctx, time.Now()); errors.As(err, &stuck) && ctx.Err() == nil {
			s.logger.Error("restore hold stays: an erased subject's purge cannot start", "revision", strconv.FormatInt(stuck.revision, 10))
		} else if err != nil && ctx.Err() == nil {
			// The error can quote an org ID; the line names none.
			s.logger.Error("org entitlements not refreshed; members get a 503 once the cache is 24 hours old", "error", "suite directory unavailable or its answer malformed")
		}
		// After the org poll, which caches the orgs the list names, but also when it failed.
		// While a hold stands, the restore read has the list.
		if !held {
			s.pollErased(ctx, &erased, time.Now())
		}
		// Grants expire on their own, so a failed poll does not stop the report. Its errors
		// can quote an org ID; the line names none.
		if err := s.reportDueStorage(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.logger.Error("org storage not reported; writes that add bytes are refused once the grant expires", "error", "suite directory unavailable or its answer malformed")
		}
		if err := s.finishHandOvers(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("shared mailboxes' hand-overs not finished; the next poll tries again", "error", err.Error())
		}
		// The purge reads only the cache, so it runs whether or not this poll succeeded. Its
		// errors can carry paths and database detail; the line names none.
		if err := s.duePurges(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.logger.Error("an org purge did not finish; it runs again after the next poll", "error", "a purge step or its final check failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pollOrgs applies one /api/suite/orgs answer, refusing the whole answer if any entry is
// malformed. An org that ends here for good has its
// members' sessions revoked before its row changes, so a failed revocation is retried by
// the next poll. The poll stamp is written only after every org applied.
func (s *Server) pollOrgs(ctx context.Context, now time.Time) error {
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	since, err := tenancy.OrgCursor(ctx, s.tenancy)
	if err != nil {
		return err
	}
	return s.pollOrgsFrom(ctx, dir, since, now)
}

// pollOrgsFrom is pollOrgs from a given revision; the restore reads start at 0.
func (s *Server) pollOrgsFrom(ctx context.Context, dir suitedir.Client, since int64, now time.Time) error {
	// A call cut short at its page bound returns a cursor below its last revision; keep
	// listing, so MarkPolled never stamps fresh an org whose change is still unread.
	for {
		orgs, next, err := tenancy.ListOrgs(ctx, dir, since)
		if err != nil {
			return err
		}
		if err := s.applyListedOrgs(ctx, orgs, now); err != nil {
			return err
		}
		if len(orgs) == 0 || next >= orgs[len(orgs)-1].Revision {
			// Domain-policy failure cannot refresh an old exemption or stop lifecycle
			// processing. Unknown outside destinations remain payment-gated.
			if domains, err := s.ssoStore.Load().SuiteEmailDomains(ctx); err == nil {
				if err := tenancy.SetSendDomains(ctx, s.tenancy, domains, now); err != nil {
					return err
				}
			}
			return tenancy.MarkPolled(ctx, s.tenancy, now)
		}
		since = next
	}
}

func (s *Server) applyListedOrgs(ctx context.Context, orgs []tenancy.ListedOrg, now time.Time) error {
	// A malformed entry fails the poll before any session is revoked.
	for _, o := range orgs {
		if err := tenancy.ValidOrg(o.Org); err != nil {
			return err
		}
	}
	for _, o := range orgs {
		apply := func(ctx context.Context) error {
			if err := s.applyOrg(ctx, o.Org, now, o.ExternalSend); err != nil {
				return err
			}
			return tenancy.SetHolder(ctx, s.tenancy, sso.HoldDomains(s.configDir), o.ID, o.AccountHolder, o.Revision)
		}
		var err error
		if s.orgBlockRoutesEnabled() {
			err = s.withAccountOrgFence(ctx, o.ID, false, apply)
		} else {
			err = apply(ctx)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) applyOrg(ctx context.Context, o suitedir.Org, now time.Time, payment ...tenancy.ExternalSend) error {
	old, err := tenancy.LookupOrg(ctx, s.tenancy, o.ID)
	if err != nil {
		return err
	}
	// A cached org that belongs to another cell now ends here like a deleted one.
	if o.ID != s.staffOrg && !slices.Contains(s.cells, o.HomeRegion) {
		if old.Known {
			if err := s.revokeIfEnding(ctx, old, o, true); err != nil {
				return err
			}
		}
		return tenancy.ApplyForeignOrg(ctx, s.tenancy, o)
	}
	if err := s.revokeIfEnding(ctx, old, o, false); err != nil {
		return err
	}
	return tenancy.ApplyOrg(ctx, s.tenancy, o, now, payment...)
}

// revokeIfEnding revokes every session of next's members when next ends the org here for
// good: it is deleted, or another cell's now (moved). An org only on hold ends nothing:
// accountStanding refuses its members on every request, from the cache row this writes. A
// stale revision or a row already deleted changes nothing, and the staff org is never gated.
func (s *Server) revokeIfEnding(ctx context.Context, old tenancy.Org, next suitedir.Org, moved bool) error {
	if next.ID == s.staffOrg || !moved && next.Status != suitedir.OrgDeleted {
		return nil
	}
	if old.Known && (next.Revision < old.Revision || old.Status == suitedir.OrgDeleted) {
		return nil
	}
	members, err := tenancy.OrgUsers(ctx, s.tenancy, next.ID)
	if err != nil {
		return err
	}
	for _, id := range members {
		if err := s.revokeUserSessions(id, ""); err != nil {
			return err
		}
	}
	s.logger.Info("org ended here; member sessions revoked", "action", "org_stop", "result", "committed", "count", strconv.Itoa(len(members)))
	return nil
}

// orgMailboxRoom refuses a new extra mailbox for u once its org holds its mailboxes
// quota of extra mailboxes, in any state. Lowering the quota keeps existing mailboxes.
// ponytail: two staff creations for one org at once can pass together; a per-org lock
// is the upgrade if staff tooling ever creates them in bulk.
func (s *Server) orgMailboxRoom(ctx context.Context, u users.User) error {
	if !s.multiTenant() || u.OrgID == s.staffOrg {
		return nil
	}
	o, err := tenancy.LookupOrg(ctx, s.tenancy, u.OrgID)
	if err != nil || o.Quotas.Mailboxes == nil {
		return err
	}
	mailboxes, err := s.ssoLifecycle.NativeMailboxes()
	if err != nil {
		return err
	}
	all, err := s.users.List()
	if err != nil {
		return err
	}
	org := map[string]string{}
	for _, a := range all {
		org[a.ID] = a.OrgID
	}
	n := int64(0)
	for _, m := range mailboxes {
		if m.Kind == "extra" && org[m.User] == u.OrgID {
			n++
		}
	}
	if n >= *o.Quotas.Mailboxes {
		return errOrgMailboxQuota
	}
	return nil
}

// exportOnlyLanding is where an export-only sign-in lands: the export page.
const exportOnlyLanding = "/settings/account?tab=export"

// exportOnlyRoutes are the only routes an export-only session reaches (K open question 4
// (a)): who it is, sign-out, the step-up that confirms an export, the mailbox list, the
// export itself, the list of the private addresses' keys, the address book with its photos, and the claim of the key that opens it. Any
// other answers as for a session that does not exist. None changes the member's data
// (TestExportOnlySessionWritesNothing).
var exportOnlyRoutes = map[string]bool{
	"GET /api/auth/me": true, "GET /api/auth/csrf": true, "POST /api/auth/logout": true,
	"POST /api/auth/oidc/step-up": true, "GET /api/auth/oidc/step-up/{id}": true, "DELETE /api/auth/oidc/step-up/{id}": true,
	"GET /api/auth/oidc/callback": true, "GET /auth/sso/callback": true, // the first is ssoRedirectURI
	"GET /api/mailboxes": true, "GET /api/export/folders": true, "POST /api/export": true, "GET /api/export/{token}": true,
	"GET /api/export/{token}/messages": true, "DELETE /api/export/{token}": true,
	"POST /api/auth/sso/keyring-binding": true, "GET /api/addresses/keys": true, "GET /api/contact-book": true,
	"GET /api/contact-book/photos/{ref}": true, "GET /api/contacts/{id}/photo": true,
}

// orgExportable is nil while org's members may hold an export-only session
// (tenancy.Org.ExportErr). The staff org's never may.
func (s *Server) orgExportable(ctx context.Context, org string) error {
	if !s.multiTenant() || org == s.staffOrg {
		return tenancy.ErrNotServed
	}
	o, err := tenancy.LookupOrg(ctx, s.tenancy, org)
	if err != nil {
		return err
	}
	return o.ExportErr(time.Now())
}

// exportOnlySession reports whether r carries a live export-only session.
func (s *Server) exportOnlySession(r *http.Request) bool {
	ac, ok, err := s.currentUser(r)
	return err == nil && ok && ac.ExportOnly
}
