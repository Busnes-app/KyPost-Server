package api

import (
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

// erasedRetries is how many waiting entries one read tries again. It bounds the read's work,
// and with a call's 50,000 entries its query stays below PostgreSQL's 65,535 parameters.
const erasedRetries = 1000

var (
	errErasedOrgUnknown  = errors.New("the org is not cached yet")
	errErasedElsewhere   = errors.New("the subject is bound to another org")
	errErasedOtherIssuer = errors.New("the subject belongs to another issuer")
)

// erasedPosition is how far this process has read the list. It is only in memory: a new
// process, or the next owner of the poller, reads from the start, and what is recorded
// already (org_purges) is not begun again.
type erasedPosition struct {
	last    suitedir.ErasedSubject   // the last entry read
	waiting []suitedir.ErasedSubject // the entries up to last whose purge could not start
	fullAt  time.Time                // when the list was last begun from the start
}

// readErased starts the purge of everybody listed since at, with one call (at most 100
// requests), and of those that wait. more is false once the list has nothing new and nobody
// waits untried. An entry is done with only when its purge is recorded or it needs none; one
// that cannot start waits in at and is tried again, the longest untried first (erasedRetries),
// so it keeps neither the others nor the rest of a long list back.
//
// The call asks for the last entry again. If it doesn't come first, the list isn't the one that
// was read (KyIdentity was restored): what waits is forgotten, because it may not be listed any
// more, and the next call begins from the start. An entry that is missing means nothing: only a
// listed person is ever erased.
func (s *Server) readErased(ctx context.Context, at *erasedPosition, now time.Time) (more bool, err error) {
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return false, errNoSuiteDirectory
	}
	if at.fullAt.IsZero() || now.Sub(at.fullAt) >= erasedFullRead {
		*at = erasedPosition{fullAt: now}
	}
	erased, _, err := dir.Erased(ctx, max(at.last.Revision-1, 0))
	if err != nil {
		return false, err
	}
	if at.last.Revision != 0 {
		if len(erased) == 0 || erased[0] != at.last {
			*at = erasedPosition{}
			return true, nil
		}
		erased = erased[1:]
	}
	retried := min(len(at.waiting), erasedRetries)
	due := slices.Concat(at.waiting[:retried], erased)
	if len(due) == 0 {
		return false, nil // an idle poll reads nothing from the database
	}
	waiting, err := s.eraseListed(ctx, dir.Issuer, due, now)
	if stuck := (*erasedPurgeError)(nil); err != nil && !errors.As(err, &stuck) {
		return false, err // nothing is known about the entries: the next poll reads them again
	}
	untried := at.waiting[retried:]
	at.waiting = slices.Concat(untried, waiting)
	if len(erased) != 0 {
		at.last = erased[len(erased)-1]
	}
	return len(erased) != 0 || len(untried) != 0, err
}

// eraseListed starts the purge of each listed person who has none, and returns those whose
// purge cannot start, with the first one's reason (erasedPurgeError).
func (s *Server) eraseListed(ctx context.Context, issuer string, erased []suitedir.ErasedSubject, now time.Time) (waiting []suitedir.ErasedSubject, err error) {
	named := map[string]bool{}
	for _, e := range erased {
		named[e.OrgID] = true
	}
	_, begun, err := tenancy.HandOverMembers(ctx, s.tenancy, nil, slices.Collect(maps.Keys(named)))
	if err != nil {
		return nil, err
	}
	for _, e := range erased {
		if begun[[2]string{e.OrgID, ""}] || begun[[2]string{e.OrgID, e.Sub}] {
			continue
		}
		failed := s.erasePerson(ctx, issuer, e, now)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if failed != nil {
			waiting = append(waiting, e)
			if err == nil {
				err = &erasedPurgeError{revision: e.Revision, err: failed}
			}
		}
	}
	return waiting, err
}

// erasePerson starts the purge of one listed person, as eraseMember does for a signed event.
// The purge ends their access with its first step. Nobody of the staff org is purged, a
// deleted org is purged as a whole, and another cell's org has nothing here.
func (s *Server) erasePerson(ctx context.Context, issuer string, e suitedir.ErasedSubject, now time.Time) error {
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
		if err := s.bindErased(ctx, issuer, e); err != nil {
			return err
		}
		return s.beginPurgeHeld(ctx, tenancy.PurgeScope{Org: e.OrgID, Subject: e.Sub}, now)
	})
}

// bindErased binds a person nobody bound yet to the org, which the erasure order needs, with
// bindDirectoryOrg's refusals: the list never takes somebody of another org, nor the account or
// binding that the same subject has under another issuer, who is another person.
func (s *Server) bindErased(ctx context.Context, issuer string, e suitedir.ErasedSubject) error {
	u, err := s.users.GetBySSOSubIssuer(issuer, e.Sub)
	if err == nil {
		_, err = s.users.GetBySSOSub(e.Sub) // a conflict when another issuer has an account too
	}
	switch {
	case errors.Is(err, users.ErrNotFound):
	case errors.Is(err, users.ErrNativeAccountConflict):
		return errErasedOtherIssuer
	case err != nil:
		return err
	case u.OrgID != "" && u.OrgID != e.OrgID:
		s.orgRefused("erased_list", u.ID)
		return errErasedElsewhere
	}
	bound, err := tenancy.OrgSubjects(ctx, s.tenancy, e.OrgID, e.Sub) // which purgeSnapshot takes
	if err != nil {
		return err
	}
	if slices.ContainsFunc(bound, func(b tenancy.Subject) bool { return b.Issuer != issuer }) {
		return errErasedOtherIssuer
	}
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
	_, err := s.readErased(ctx, at, now)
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
