package sso

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// AdmitNativeMailbox reads current authority before an operation, never
// permission cached with a client. Directory updates serialize with this
// decision; an operation already admitted may finish after later offboarding.
// mailboxID equal to the user ID is the primary. Unknown, foreign and
// disabled mailboxes refuse alike with ErrNativeMailboxUnknown.
func (s *LifecycleStore) AdmitNativeMailbox(ctx context.Context, stateRoot, issuer, userID, mailboxID string, accounts *users.Store) (NativeAssignment, error) {
	return s.AdmitOpenMailbox(ctx, stateRoot, issuer, userID, mailboxID, accounts, nil)
}

// admitAfterSnapshotHook runs in tests after reading the authority snapshot
// while AdmitOpenMailbox still holds fence:sso-lifecycle.
var admitAfterSnapshotHook func()

// admitAfterValidationHook runs in tests after authorization validation
// succeeds while AdmitOpenMailbox still holds its transactional shared fences
// before ROLLBACK.
var admitAfterValidationHook func()

// admitFenceHook observes transactional shared fence acquire (released=false)
// and release (released=true) in tests.
var admitFenceHook func(released bool)

// AdmitOpenMailbox is AdmitNativeMailbox; held is the open client's storage
// (nil without one), re-validated without reopening its databases.
//
// Admission holds the shared directory fence (sso-lifecycle) through
// completion so offboarding, suspension, promotion and directory writes
// strictly serialize with it. In PostgreSQL table mode without an already-held
// fence on ctx, primary-mailbox admission runs inside a single READ COMMITTED
// READ ONLY transaction holding pg_advisory_xact_lock_shared(fence:sso-lifecycle).
func (s *LifecycleStore) AdmitOpenMailbox(ctx context.Context, stateRoot, issuer, userID, mailboxID string, accounts *users.Store, held *mailbox.Prepared) (NativeAssignment, error) {
	return s.admitOpenMailbox(ctx, stateRoot, issuer, userID, mailboxID, accounts, nil, held)
}

// hint is the account's own row as the caller has just read it from accounts, nil to read it
// here. Only admitOpenMailboxShared uses it, which checks it against the live row.
func (s *LifecycleStore) admitOpenMailbox(ctx context.Context, stateRoot, issuer, userID, mailboxID string, accounts *users.Store, hint *users.User, held *mailbox.Prepared) (NativeAssignment, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return NativeAssignment{}, err
	} else if shared && !s.offline && mailboxID == userID && !state.HasHeldFence(ctx) {
		// The sign-in identity comes from the account's own row, never from a request.
		if hint == nil {
			u, err := accounts.Get(userID)
			if err != nil {
				return NativeAssignment{}, err
			}
			hint = &u
		}
		return s.admitOpenMailboxShared(ctx, stateRoot, issuer, *hint, mailboxID)
	}
	if a, handled, err := s.admitOpenMailboxTablePG(ctx, stateRoot, issuer, userID, mailboxID); handled {
		return a, err
	}
	ctx, release, err := s.lockDirectoryShared(ctx)
	if err != nil {
		return NativeAssignment{}, err
	}
	defer release()
	u, err := accounts.Get(userID)
	if err != nil {
		return NativeAssignment{}, err
	}
	if u.SSOSub != "" && u.NativeMailboxIssuer != "" {
		rememberPGUserSubject(stateRoot, u.ID, u.SSOSub)
	}
	if issuer == "" || u.NativeMailboxIssuer != issuer || u.NativeMailboxSource == "" || !u.Active || u.SSOLinkRevoked() {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	var snap admissionSnapshot
	err = storeAuthority{s}.viewSubject(ctx, issuer, u.SSOSub, func(r authorityReader) error {
		var rerr error
		snap, rerr = readAdmissionSnapshot(r, issuer, u, mailboxID)
		return rerr
	})
	if err != nil {
		return NativeAssignment{}, err
	}
	if admitAfterSnapshotHook != nil {
		admitAfterSnapshotHook()
	}
	return s.validateAdmissionSnapshot(ctx, stateRoot, issuer, u, mailboxID, held, snap)
}

type admissionSnapshot struct {
	dir      DirectoryState
	role     users.Role
	acct     NativeAssignment
	acctOK   bool
	extra    NativeAssignment
	extraRec nativeLedgerMailbox
	extraOK  bool
}

func readAdmissionSnapshot(r authorityReader, issuer string, u users.User, mailboxID string) (admissionSnapshot, error) {
	d, known, err := r.Directory(issuer, u.SSOSub)
	if err != nil {
		return admissionSnapshot{}, err
	}
	if !known || !d.Active || d.Resource == nil || d.Resource.Active == nil || !*d.Resource.Active || d.Resource.ID != u.SSOSub {
		return admissionSnapshot{}, ErrNativeProvisioning
	}
	revision, err := d.Resource.Revision("user.updated")
	if err != nil || revision != d.Revision {
		return admissionSnapshot{}, ErrNativeProvisioning
	}
	role := users.RoleUser
	if HasAdminRole(d.Resource.Roles) {
		role = users.RoleAdmin
	}
	if u.Role != role {
		return admissionSnapshot{}, ErrNativeProvisioning
	}
	acct, acctOK, err := r.Account(u.NativeMailboxIssuer, u.SSOSub)
	if err != nil {
		return admissionSnapshot{}, err
	}
	snap := admissionSnapshot{dir: d, role: role, acct: acct, acctOK: acctOK}
	if mailboxID != u.ID {
		m, record, ok, err := r.Mailbox(mailboxID)
		if err != nil {
			return admissionSnapshot{}, err
		}
		snap.extra, snap.extraRec, snap.extraOK = m, record, ok
	}
	return snap, nil
}

func (s *LifecycleStore) validateAdmissionSnapshot(ctx context.Context, stateRoot, issuer string, u users.User, mailboxID string, held *mailbox.Prepared, snap admissionSnapshot) (NativeAssignment, error) {
	if err := requireNativeRestoreReleased(ctx, stateRoot); err != nil {
		return NativeAssignment{}, err
	}
	root, err := nativeUserRoot(stateRoot, u)
	if err != nil {
		return NativeAssignment{}, err
	}
	a, err := validateNativeUserAssignment(ctx, root, u, snap.acct, snap.acctOK, held)
	if err != nil {
		return NativeAssignment{}, err
	}
	// Administrators get no mailbox; promotion refuses from the next request.
	if snap.role == users.RoleAdmin && !a.LegacyMixedUse {
		return NativeAssignment{}, ErrNativeAdministrator
	}
	// The primary address may sit on any configured, non-retired domain.
	// storeAuthority.backend already checked the native format before viewSubject;
	// read the current domain set without decoding the same ledger header again.
	stored := NewNativeDomainStore(filepath.Dir(s.path))
	domains, err := stored.readSetDocument(ctx, vol.OpenDocument(stored.path))
	if err != nil {
		return NativeAssignment{}, fmt.Errorf("%w: %w", ErrNativeUnavailable, err)
	}
	domain := AddressDomain(a.Address)
	if _, configured := domains.Domains[domain]; domains.Issuer != issuer || !configured {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	address, err := nativePrimary(*snap.dir.Resource, domain, u.OrgID != "")
	if err != nil || address != a.Address || a.Revision > snap.dir.Revision {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	if mailboxID == u.ID {
		return a, ctx.Err()
	}
	m, record, ok := snap.extra, snap.extraRec, snap.extraOK
	if !ok || record.State != "active" || m.Owner.Issuer != issuer || m.UserID() != u.ID || m.Source == "" || m.StateRoot != a.StateRoot {
		return NativeAssignment{}, ErrNativeMailboxUnknown
	}
	source, err := held.ValidatePreparedMailbox(ctx, filepath.Join(m.StateRoot, nativeMailboxesDir), m.Owner, m.Address, m.Limits)
	if err != nil {
		return NativeAssignment{}, err
	}
	if source != m.Source {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	return m, ctx.Err()
}

// WithNativeMailAccess holds coherent directory and user authority through a
// local receive/import commit. The action must not re-enter either authority
// store or perform network I/O. Partial mailbox commits recover via receipts.
// mailboxIDs name primary or extra mailboxes; each owner is admitted, or a mailbox that is
// kept for its members without them (admitForMembers).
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
		var checks []admissionCheck // of the first mailboxIDs, in their order
		viewErr := s.authority().View(ctx, func(r authorityReader) error {
			checks = checks[:0]
			for _, id := range mailboxIDs {
				m, _, ok, err := r.Mailbox(id)
				if err != nil {
					return err
				}
				u, found := byID[m.UserID()]
				if !ok || !found {
					return ErrNativeProvisioning
				}
				check, err := s.admitForMembers(r, stateRoot, issuer, u, id)
				if err != nil {
					return err
				}
				checks = append(checks, check)
				owners[id] = u
			}
			return nil
		})
		for i, check := range checks { // a mailbox's own refusal goes before a later one's
			a, err := check.run(ctx)
			if err != nil {
				return err
			}
			assignments[mailboxIDs[i]] = a
		}
		if viewErr != nil {
			return viewErr
		}
		return action(users.WithMailboxOwners(ctx, owners), assignments)
	})
}

// admissionCheck is the second half of an admission: the storage and domain checks on what
// the first half read. Run it after the authority View and under the same fences. Every one
// of its reads needs a connection, and inside the View it would wait for one while it holds
// another, with everybody who waits for the fences behind it.
type admissionCheck func(context.Context) (NativeAssignment, error)

// run bounds the check by HeldReadWait.
func (c admissionCheck) run(ctx context.Context) (NativeAssignment, error) {
	ctx, end := context.WithTimeout(ctx, HeldReadWait)
	defer end()
	return c(ctx)
}

// admitNativeMailbox admits the owner, then the mailbox: the primary when
// mailboxID is the user's ID, else an extra one owned by the same subject,
// not administrator-disabled, with its storage intact.
func (s *LifecycleStore) admitNativeMailbox(r authorityReader, stateRoot, issuer string, u users.User, mailboxID string, held *mailbox.Prepared) (admissionCheck, error) {
	if issuer == "" || u.NativeMailboxIssuer != issuer || u.NativeMailboxSource == "" || !u.Active || u.SSOLinkRevoked() {
		return nil, ErrNativeProvisioning
	}
	snap, err := readAdmissionSnapshot(r, issuer, u, mailboxID)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (NativeAssignment, error) {
		return s.validateAdmissionSnapshot(ctx, stateRoot, issuer, u, mailboxID, held, snap)
	}, nil
}

// admitForMembers is admitNativeMailbox for what a shared mailbox does for its members, who
// read it and get its mail: one that is kept for them (Kept) is admitted without its owner's
// access. Never use it for what the owner does, which includes sending from the mailbox.
func (s *LifecycleStore) admitForMembers(r authorityReader, stateRoot, issuer string, u users.User, mailboxID string) (admissionCheck, error) {
	m, record, ok, err := r.Mailbox(mailboxID)
	if err != nil || !ok || record.Kept == "" {
		return s.admitNativeMailbox(r, stateRoot, issuer, u, mailboxID, nil)
	}
	root, err := nativeUserRoot(stateRoot, u)
	if err != nil {
		return nil, err
	}
	if issuer == "" || record.State != "active" || m.Owner.Issuer != issuer || m.UserID() != u.ID || m.Source == "" || m.StateRoot != root {
		return nil, ErrNativeMailboxUnknown
	}
	return func(ctx context.Context) (NativeAssignment, error) {
		if err := requireNativeRestoreReleased(ctx, stateRoot); err != nil {
			return NativeAssignment{}, err
		}
		var held *mailbox.Prepared
		source, err := held.ValidatePreparedMailbox(ctx, filepath.Join(m.StateRoot, nativeMailboxesDir), m.Owner, m.Address, m.Limits)
		if err != nil {
			return NativeAssignment{}, err
		}
		if source != m.Source {
			return NativeAssignment{}, ErrNativeProvisioning
		}
		return m, ctx.Err()
	}, nil
}
