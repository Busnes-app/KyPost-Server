package api

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// KyIdentity's list of erased people (GET /api/suite/erased), read with every org poll. A
// signed user.erased normally comes first; the list repairs one that was lost for good.

// erasedFullRead is how often the whole list is read again, for what an incremental read
// cannot see: an org that another cell had before, or that KyIdentity did not list for Mail.
const erasedFullRead = 24 * time.Hour

var (
	errErasedOrgUnknown = errors.New("the org is not cached yet")
	errErasedElsewhere  = errors.New("the subject is bound to another org")
)

// erasedPosition is how far this process has read the list. It is only in memory: a new
// process, or the next owner of the poller, reads from the start, and what is recorded
// already (org_purges) is not begun again.
type erasedPosition struct {
	last   suitedir.ErasedSubject // the last entry whose purge is recorded, or that needs none
	fullAt time.Time              // when the list was last begun from the start
}

// readErased starts the purge of everybody listed since at, with one call. The position moves
// only past entries whose purge is recorded, so what fails is read again with the next poll.
//
// The call asks for the last entry again. If it doesn't come first, the list isn't the one that
// was read (KyIdentity was restored), and the next poll begins from the start. An entry that is
// missing means nothing: only a listed person is ever erased.
func (s *Server) readErased(ctx context.Context, at *erasedPosition, now time.Time) error {
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	if at.fullAt.IsZero() || now.Sub(at.fullAt) >= erasedFullRead {
		*at = erasedPosition{fullAt: now}
	}
	erased, _, err := dir.Erased(ctx, max(at.last.Revision-1, 0))
	if err != nil {
		return err
	}
	if at.last.Revision != 0 {
		if len(erased) == 0 || erased[0] != at.last {
			*at = erasedPosition{}
			return nil
		}
		erased = erased[1:]
	}
	if len(erased) == 0 {
		return nil // an idle poll reads nothing from the database
	}
	done, err := s.eraseListed(ctx, erased, now)
	if done > 0 {
		at.last = erased[done-1]
	}
	return err
}

// eraseListed starts the purge of each listed person who has none. One that cannot start does
// not keep the others waiting: err is the first of them (erasedPurgeError), and done counts the
// entries before it.
func (s *Server) eraseListed(ctx context.Context, erased []suitedir.ErasedSubject, now time.Time) (done int, err error) {
	named := map[string]bool{}
	for _, e := range erased {
		named[e.OrgID] = true
	}
	_, begun, err := tenancy.HandOverMembers(ctx, s.tenancy, nil, slices.Collect(maps.Keys(named)))
	if err != nil {
		return 0, err
	}
	for i, e := range erased {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if begun[[2]string{e.OrgID, ""}] || begun[[2]string{e.OrgID, e.Sub}] {
			continue
		}
		if failed := s.erasePerson(ctx, e, now); failed != nil && err == nil {
			done, err = i, &erasedPurgeError{revision: e.Revision, err: failed}
		}
	}
	if err == nil {
		done = len(erased)
	}
	return done, err
}

// erasePerson starts the purge of one listed person, as eraseMember does for a signed event.
// The purge ends their access with its first step. Nobody of the staff org is purged, a
// deleted org is purged as a whole, and another cell's org has nothing here.
func (s *Server) erasePerson(ctx context.Context, e suitedir.ErasedSubject, now time.Time) error {
	if e.OrgID == s.staffOrg {
		return nil
	}
	return s.withAccountOrgFence(ctx, e.OrgID, false, func(ctx context.Context) error {
		org, err := tenancy.LookupOrg(ctx, s.tenancy, e.OrgID)
		if err != nil || org.Status == suitedir.OrgDeleted {
			return err
		}
		if !org.Known {
			foreign, err := tenancy.Foreign(ctx, s.tenancy, e.OrgID)
			if err == nil && !foreign {
				err = errErasedOrgUnknown
			}
			return err
		}
		ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
		if err != nil {
			return err
		}
		defer release()
		if err := s.bindErased(ctx, e); err != nil {
			return err
		}
		return s.beginPurgeHeld(ctx, tenancy.PurgeScope{Org: e.OrgID, Subject: e.Sub}, now)
	})
}

// bindErased binds a person nobody bound yet to the org, which the erasure order needs, with
// bindDirectoryOrg's refusals: the list never takes somebody of another org.
func (s *Server) bindErased(ctx context.Context, e suitedir.ErasedSubject) error {
	u, err := s.users.GetBySSOSub(e.Sub) // under any issuer, as purgeSnapshot takes them
	switch {
	case errors.Is(err, users.ErrNotFound):
	case err != nil:
		return err
	case u.OrgID != "" && u.OrgID != e.OrgID:
		s.orgRefused("erased_list", u.ID)
		return errErasedElsewhere
	}
	bound, err := tenancy.OrgSubjects(ctx, s.tenancy, e.OrgID, e.Sub)
	if err != nil || len(bound) != 0 {
		return err
	}
	issuer := cmp.Or(u.SSOIssuer, s.ssoStore.Load().IssuerURL)
	if err := tenancy.BindSubject(ctx, s.tenancy, issuer, e.Sub, e.OrgID); errors.Is(err, tenancy.ErrOrgMismatch) {
		s.orgRefused("erased_list", u.ID)
		return errErasedElsewhere
	} else if err != nil {
		return err
	}
	return nil
}

// pollErased is readErased with its log line, which names no person and no org.
func (s *Server) pollErased(ctx context.Context, at *erasedPosition, now time.Time) {
	err := s.readErased(ctx, at, now)
	if err == nil || ctx.Err() != nil {
		return
	}
	var stuck *erasedPurgeError
	if errors.As(err, &stuck) {
		s.logger.Error("an erased person's purge cannot start; the next poll tries again", "revision", strconv.FormatInt(stuck.revision, 10))
		return
	}
	s.logger.Error("the list of erased people not read; the next poll tries again", "error", "suite directory or database unavailable, or the answer malformed")
}
