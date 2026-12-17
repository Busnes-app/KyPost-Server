package sso

import (
	"context"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// AdmitNativeMailbox reads current authority before an operation, never
// permission cached with a client. Directory updates serialize with this
// decision; an operation already admitted may finish after later offboarding.
// mailboxID equal to the user ID is the primary. Unknown, foreign and
// disabled mailboxes refuse alike with ErrNativeMailboxUnknown.
func (s *LifecycleStore) AdmitNativeMailbox(ctx context.Context, stateRoot, issuer, userID, mailboxID string, accounts *users.Store) (NativeAssignment, error) {
	return s.AdmitOpenMailbox(ctx, stateRoot, issuer, userID, mailboxID, accounts, nil)
}

// AdmitOpenMailbox is AdmitNativeMailbox; held is the open client's storage
// (nil without one), re-validated without reopening its databases.
func (s *LifecycleStore) AdmitOpenMailbox(ctx context.Context, stateRoot, issuer, userID, mailboxID string, accounts *users.Store, held *mailbox.Prepared) (NativeAssignment, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, release, err := s.lockDirectoryShared(ctx)
	if err != nil {
		return NativeAssignment{}, err
	}
	defer release()
	u, err := accounts.Get(userID)
	if err != nil {
		return NativeAssignment{}, err
	}
	var a NativeAssignment
	err = storeAuthority{s}.viewSubject(ctx, issuer, u.SSOSub, func(r authorityReader) error {
		a, err = s.admitNativeMailbox(ctx, r, stateRoot, issuer, u, mailboxID, held)
		return err
	})
	return a, err
}

// WithNativeMailAccess holds coherent directory and user authority through a
// local receive/import commit. The action must not re-enter either authority
// store or perform network I/O. Partial mailbox commits recover via receipts.
// mailboxIDs name primary or extra mailboxes; each owner is admitted.
func (s *LifecycleStore) WithNativeMailAccess(ctx context.Context, stateRoot, issuer string, accounts *users.Store, mailboxIDs []string, action func(context.Context, map[string]NativeAssignment) error) error {
	return s.withNativeMailAccess(ctx, s.LockDirectoryContext, stateRoot, issuer, accounts, mailboxIDs, action)
}

// WithNativeSharedAccess is WithNativeMailAccess for an action that writes
// neither authority nor users (a receiving bind, accept or import): it shares
// the directory fence like admission, so directory writers still wait for it.
func (s *LifecycleStore) WithNativeSharedAccess(ctx context.Context, stateRoot, issuer string, accounts *users.Store, mailboxIDs []string, action func(context.Context, map[string]NativeAssignment) error) error {
	return s.withNativeMailAccess(ctx, s.lockDirectoryShared, stateRoot, issuer, accounts, mailboxIDs, action)
}

func (s *LifecycleStore) withNativeMailAccess(ctx context.Context, lock func(context.Context) (context.Context, func(), error), stateRoot, issuer string, accounts *users.Store, mailboxIDs []string, action func(context.Context, map[string]NativeAssignment) error) error {
	if len(mailboxIDs) == 0 || len(mailboxIDs) > 100 || action == nil {
		return ErrNativeProvisioning
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, release, err := lock(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.withNativeMailAccessHeld(ctx, stateRoot, issuer, accounts, mailboxIDs, action)
}

func (s *LifecycleStore) withNativeMailAccessHeld(ctx context.Context, stateRoot, issuer string, accounts *users.Store, mailboxIDs []string, action func(context.Context, map[string]NativeAssignment) error) error {
	// Resolve mailbox owner IDs under the already-held directory fence so
	// accounts only loads those exact owners instead of scanning all accounts.
	ownerIDs := make([]string, 0, len(mailboxIDs))
	if err := s.authority().View(ctx, func(r authorityReader) error {
		for _, id := range mailboxIDs {
			m, _, ok, err := r.Mailbox(id)
			if err != nil {
				return err
			}
			if !ok || m.UserID() == "" {
				return ErrNativeProvisioning
			}
			ownerIDs = append(ownerIDs, m.UserID())
		}
		return nil
	}); err != nil {
		return err
	}
	return accounts.WithCurrentUsersByIDs(ctx, ownerIDs, func(current []users.User) error {
		byID := make(map[string]users.User, len(current))
		for _, u := range current {
			byID[u.ID] = u
		}
		assignments := make(map[string]NativeAssignment, len(mailboxIDs))
		owners := make(map[string]users.User, len(mailboxIDs))
		err := s.authority().View(ctx, func(r authorityReader) error {
			for _, id := range mailboxIDs {
				m, _, ok, err := r.Mailbox(id)
				if err != nil {
					return err
				}
				u, found := byID[m.UserID()]
				if !ok || !found {
					return ErrNativeProvisioning
				}
				a, err := s.admitNativeMailbox(ctx, r, stateRoot, issuer, u, id, nil)
				if err != nil {
					return err
				}
				assignments[id], owners[id] = a, u
			}
			return nil
		})
		if err != nil {
			return err
		}
		return action(users.WithMailboxOwners(ctx, owners), assignments)
	})
}

// admitNativeMailbox admits the owner, then the mailbox: the primary when
// mailboxID is the user's ID, else an extra one owned by the same subject,
// not administrator-disabled, with its storage intact.
func (s *LifecycleStore) admitNativeMailbox(ctx context.Context, r authorityReader, stateRoot, issuer string, u users.User, mailboxID string, held *mailbox.Prepared) (NativeAssignment, error) {
	a, err := s.admitNativeMailUser(ctx, r, stateRoot, issuer, u, held)
	if err != nil || mailboxID == u.ID {
		return a, err
	}
	m, record, ok, err := r.Mailbox(mailboxID)
	if err != nil {
		return NativeAssignment{}, err
	}
	if !ok || record.State != "active" || m.Owner.Issuer != issuer || m.Owner.Subject != u.SSOSub || m.Source == "" || m.StateRoot != a.StateRoot {
		return NativeAssignment{}, ErrNativeMailboxUnknown
	}
	source, err := held.ValidatePreparedMailbox(filepath.Join(m.StateRoot, nativeMailboxesDir), m.Owner, m.Address, m.Limits)
	if err != nil {
		return NativeAssignment{}, err
	}
	if source != m.Source {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	return m, ctx.Err()
}

// Caller holds the directory fence and supplies a current user snapshot.
func (s *LifecycleStore) admitNativeMailUser(ctx context.Context, r authorityReader, stateRoot, issuer string, u users.User, held *mailbox.Prepared) (NativeAssignment, error) {
	if issuer == "" || u.NativeMailboxIssuer != issuer || u.NativeMailboxSource == "" || !u.Active || u.SSOLinkRevoked() {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	d, known, err := r.Directory(issuer, u.SSOSub)
	if err != nil {
		return NativeAssignment{}, err
	}
	if !known || !d.Active || d.Resource == nil || d.Resource.Active == nil || !*d.Resource.Active || d.Resource.ID != u.SSOSub {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	revision, err := d.Resource.Revision("user.updated")
	if err != nil || revision != d.Revision {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	role := users.RoleUser
	if HasAdminRole(d.Resource.Roles) {
		role = users.RoleAdmin
	}
	if u.Role != role {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	// Reuse only this fenced call's validated assignment; later operations
	// still perform their own fresh admission.
	a, err := s.nativeUserStorageForAdmission(stateRoot, u, r, held)
	if err != nil {
		return NativeAssignment{}, err
	}
	// Administrators get no mailbox; promotion refuses from the next request.
	if role == users.RoleAdmin && !a.LegacyMixedUse {
		return NativeAssignment{}, ErrNativeAdministrator
	}
	// The primary address may sit on any configured, non-retired domain.
	// nativeUserStorageForAdmission already checked the native format under
	// this directory fence; read the current domain set without decoding the
	// same ledger header again. Standalone ReadSet callers keep their guard.
	domains, err := NewNativeDomainStore(filepath.Dir(s.path)).readSet()
	domain := AddressDomain(a.Address)
	if _, configured := domains.Domains[domain]; err != nil || domains.Issuer != issuer || !configured {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	address, err := nativePrimary(*d.Resource, domain, u.OrgID != "")
	if err != nil || address != a.Address || a.Revision > d.Revision {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	return a, ctx.Err()
}
