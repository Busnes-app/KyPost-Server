package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// The org purge (docs/superpowers/specs/2026-11-20-tenancy-design.md, "Purge (`deleted`)",
// "Delete everything" and "PR 6 as built"). It runs on the api-sweepers owner after each
// org poll, only in multi-tenant mode. Every step deletes whatever of the snapshot still
// exists, so a purge killed anywhere resumes by running every step again.

// errPurgeLeft refuses to mark a purge done while its final check finds something.
var errPurgeLeft = errors.New("the purge's final check found data of the org")

// purgeStepHook is a test seam: called before step i (1-based) runs, and with -i after it
// ran and before its progress is recorded. A non-nil error stops the purge there.
var purgeStepHook func(step int) error

// eraseBeforePurgeHook is a test seam called immediately before beginPurgeHeld
// in eraseMember so concurrency tests can deterministically force overlap.
var eraseBeforePurgeHook func(scope tenancy.PurgeScope)

// eraseAfterPurgeHook is a test seam called once the purge row is committed; its error
// stands in for a crash before the replay ledger is completed.
var eraseAfterPurgeHook func() error

// duePurges is the poller's runPurges. While a restore hold stands it only records what is to
// be purged: nothing leaves storage until the restored state is released.
func (s *Server) duePurges(ctx context.Context, now time.Time) error {
	if _, held := s.heldEpoch(); held {
		return s.startPurges(ctx, now)
	}
	return s.runPurges(ctx, now)
}

// startPurges records a purge for every deleted org without one.
func (s *Server) startPurges(ctx context.Context, now time.Time) error {
	orgs, err := tenancy.DeletedOrgsToPurge(ctx, s.tenancy)
	if err != nil {
		return err
	}
	var errs []error
	for _, org := range orgs {
		if err := s.beginPurge(ctx, tenancy.PurgeScope{Org: org}, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// runPurges starts what is due, then runs every live purge.
func (s *Server) runPurges(ctx context.Context, now time.Time) error {
	errs := []error{s.startPurges(ctx, now)}
	live, err := tenancy.LivePurges(ctx, s.tenancy)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, scope := range live {
		if err := s.purge(ctx, scope); err != nil && !errors.Is(err, errPurgeShared) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) handlePurgeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query := r.URL.Query()
	org := query.Get("org")
	if !config.ValidOrgID(org) {
		http.Error(w, "invalid org", http.StatusBadRequest)
		return
	}
	subject := query.Get("subject")
	status, err := tenancy.ReadPurgeStatus(r.Context(), s.tenancy, tenancy.PurgeScope{Org: org, Subject: subject})
	if errors.Is(err, sql.ErrNoRows) {
		var waits []string
		if subject != "" && s.nativeMail {
			if waits, err = s.ssoLifecycle.WaitingHandOvers(r.Context(), s.ssoStore.Load().IssuerURL, subject); err != nil {
				writeUnavailable(w)
				return
			}
		}
		if len(waits) != 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "waiting_for_hand_over", "error": "This person can't be erased until a shared mailbox has completely passed to its new owner. That is tried again every minute; the log says what stops it.", "mailboxes": waits})
			return
		}
		http.NotFound(w, r)
		return
	}
	shared, sharedErr := dbbackend.ServesShared(r.Context())
	if err != nil || sharedErr != nil {
		writeUnavailable(w)
		return
	}
	if shared && status.DoneAt == nil {
		at, err := tenancy.ReadSharedPurge(r.Context(), s.tenancy, tenancy.PurgeScope{Org: org, Subject: query.Get("subject")})
		switch {
		case err != nil:
			writeUnavailable(w)
			return
		case at.Order == nil:
			status.WaitingFor = "erasure_order"
		case at.State == tenancy.AdmissionBlocked:
			status.WaitingFor = "storage_erasure"
		}
	}
	writeJSON(w, http.StatusOK, status)
}

// beginPurge snapshots scope and records its row, once. The staff org is never purged.
func (s *Server) beginPurge(ctx context.Context, scope tenancy.PurgeScope, now time.Time) error {
	if scope.Org == s.staffOrg || !config.ValidOrgID(scope.Org) {
		return nil
	}
	return s.withAccountOrgFence(ctx, scope.Org, false, func(ctx context.Context) error {
		if scope.Subject != "" {
			fctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
			if err != nil {
				return err
			}
			defer release()
			ctx = fctx
		}
		return s.beginPurgeHeld(ctx, scope, now)
	})
}

// beginPurgeHeld is beginPurge for a caller that holds the org's fence and, for one member,
// the directory fence.
func (s *Server) beginPurgeHeld(ctx context.Context, scope tenancy.PurgeScope, now time.Time) error {
	if scope.Org == s.staffOrg || !config.ValidOrgID(scope.Org) {
		return nil
	}
	if done, err := tenancy.Purged(ctx, s.tenancy, scope.Org, scope.Subject); err != nil || done {
		return err
	}
	snap, err := s.purgeSnapshot(ctx, scope)
	if err != nil {
		return err
	}
	// A member's shared mailboxes pass to the others, with all that belongs to them, before the
	// snapshot that counts says what goes. The caller holds the directory fence through all.
	if scope.Subject != "" {
		for _, member := range snap.Subjects {
			if err := s.ssoLifecycle.HandOverBeforeErasureHeld(ctx, member.Issuer, member.Subject); err != nil {
				if errors.Is(err, errMembersUnconfirmed) {
					s.logger.Error("an erasure waits: confirm who has access to the mailbox, or that nobody has", "error", err.Error())
				} else {
					s.logger.Error("an erasure waits until every shared mailbox of the account has passed on completely; it is tried again", "user_id", strings.Join(snap.Users, ","), "error", logging.WithoutAddresses(err.Error()))
				}
				return err
			}
		}
		if snap, err = s.purgeSnapshot(ctx, scope); err != nil {
			return err
		}
	}
	_, err = tenancy.StartPurge(ctx, s.tenancy, scope, snap, now)
	return err
}

// purgeSnapshot is the union K names, so a crash between provisioning's three writes
// cannot hide an account: user_orgs, the users.json accounts bound to the org, and the
// accounts of the org's subject_orgs subjects; then every ledger mailbox of those
// subjects. A one-user scope takes only that subject and its account. An account bound to
// another org is never taken.
func (s *Server) purgeSnapshot(ctx context.Context, scope tenancy.PurgeScope) (tenancy.PurgeSnapshot, error) {
	var snap tenancy.PurgeSnapshot
	subjects, err := tenancy.OrgSubjects(ctx, s.tenancy, scope.Org, scope.Subject)
	if err != nil {
		return snap, err
	}
	all, err := s.users.List()
	if err != nil {
		return snap, err
	}
	ids := map[string]bool{}
	if scope.Subject == "" {
		bound, err := tenancy.OrgUsers(ctx, s.tenancy, scope.Org)
		if err != nil {
			return snap, err
		}
		for _, id := range bound {
			ids[id] = true
		}
	}
	for _, u := range all {
		subject := tenancy.Subject{Issuer: u.SSOIssuer, Subject: u.SSOSub}
		mine := u.OrgID == scope.Org && (scope.Subject == "" || u.SSOSub == scope.Subject)
		if u.OrgID != "" && u.OrgID != scope.Org || !mine && !slices.Contains(subjects, subject) {
			if ids[u.ID] && u.OrgID != scope.Org {
				return snap, errors.New("a user_orgs row names an account of another org; repair the bindings before the purge")
			}
			continue
		}
		ids[u.ID] = true
		if u.SSOSub != "" && !slices.Contains(subjects, subject) {
			subjects = append(subjects, subject)
		}
	}
	for id := range ids {
		snap.Users = append(snap.Users, id)
	}
	slices.Sort(snap.Users)
	snap.Subjects = subjects
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return snap, err
	}
	if snap.Mailboxes, err = s.ssoLifecycle.NativePurgeMailboxes(ctx, purgeOwners(subjects, shared && scope.Subject != "")); errors.Is(err, sso.ErrNoNativeLedger) {
		err = nil
	}
	return snap, err
}

func purgeOwners(subjects []tenancy.Subject, founded bool) []sso.PurgeOwner {
	out := make([]sso.PurgeOwner, len(subjects))
	for i, s := range subjects {
		out[i] = sso.PurgeOwner{Issuer: s.Issuer, Subject: s.Subject, Founded: founded}
	}
	return out
}

// purge runs scope's steps from the first, then the final check, then records it done.
func (s *Server) purge(ctx context.Context, scope tenancy.PurgeScope) error {
	return s.withAccountOrgFence(ctx, scope.Org, false, func(ctx context.Context) error {
		for range 5 {
			err := s.purgePass(ctx, scope)
			if !errors.Is(err, errPurgeGrew) {
				return err
			}
		}
		return errPurgeLeft
	})
}

var (
	errPurgeGrew     = errors.New("purge snapshot grew; repeat member steps")
	errPurgeUnsigned = errors.New("there is an account or a mailbox that the signed erasure order does not name")
)

func (s *Server) purgePass(ctx context.Context, scope tenancy.PurgeScope) error {
	snap, err := tenancy.PurgeMembers(ctx, s.tenancy, scope)
	if err != nil {
		return err
	}
	if s.globalStore == nil || s.backup == nil {
		return errors.New("the purge needs the root state store and the audit log")
	}
	key, err := tenancy.TombstoneKey(ctx, s.tenancy, config.SecretDir())
	if err != nil {
		return err
	}
	// The ledger names the addresses only until step 4 has run. After an earlier pass, which
	// may have got that far, addresses stays nil: every receiving tombstone is read.
	step, err := tenancy.PurgeStep(ctx, s.tenancy, scope)
	if err != nil {
		return err
	}
	var addresses []string
	if step == 0 {
		addresses = []string{}
	}
	steps := []func() error{
		func() error { return s.purgeBlock(ctx, snap) },
		func() error { return s.purgeReceiving(ctx, scope, snap) },
		func() error { return s.purgeStorage(ctx, scope, snap) },
		func() (err error) { addresses, err = s.purgeLedger(ctx, scope, snap, key, addresses); return err },
		func() error { return s.purgeRoot(ctx, scope, snap) },
	}
	for i, step := range steps {
		if purgeStepHook != nil {
			if err := purgeStepHook(i + 1); err != nil {
				return err
			}
		}
		if err := step(); err != nil {
			return fmt.Errorf("purge step %d: %w", i+1, err)
		}
		if purgeStepHook != nil {
			if err := purgeStepHook(-(i + 1)); err != nil {
				return err
			}
		}
		if err := tenancy.MarkPurgeStep(ctx, s.tenancy, scope, i+1); err != nil {
			return err
		}
	}
	if users.TableMode(s.configDir) {
		fresh, err := s.purgeSnapshot(ctx, scope)
		if err != nil {
			return err
		}
		shared, err := dbbackend.ServesShared(ctx)
		if err != nil {
			return err
		}
		if shared {
			if snap, err = s.purgeLatePeople(ctx, scope, snap, fresh); err != nil {
				return err
			}
		} else if !snapshotContains(snap, fresh) {
			if err := tenancy.ExtendPurge(ctx, s.tenancy, scope, fresh); err != nil {
				return err
			}
			return errPurgeGrew
		}
	}
	if scope.Subject == "" {
		if err := volumes.PurgeKey(ctx, s.stateDir, scope.Org); err != nil {
			return err
		}
		if err := tenancy.PurgeMailDomains(ctx, s.tenancy, scope.Org); err != nil {
			return err
		}
		// Last: it waits for DNS, and nothing else of the org may wait with it.
		if err := s.domainKeeper().PurgeOrg(ctx, scope.Org); err != nil {
			return err
		}
	}
	gone, err := s.tombstoned(ctx, key)
	if err != nil {
		return err
	}
	left, err := s.purgeLeft(ctx, snap, addresses, gone, scope)
	if err != nil {
		return err
	}
	for check, n := range left {
		if n > 0 {
			return fmt.Errorf("%w (%s: %d)", errPurgeLeft, check, n)
		}
	}
	doneAt := time.Now().UTC().Truncate(time.Second)
	var order []byte
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if shared {
		at, err := tenancy.ReadSharedPurge(ctx, s.tenancy, scope)
		if err != nil {
			return err
		}
		order = at.Order
	}
	details := purgeDetails(scope, snap, order, nil)
	var storageErasureDueAt time.Time
	if s.objects != nil {
		days, err := config.ObjectVersionDays()
		if err != nil {
			return err
		}
		// The bucket's rule counts whole days, up to the next midnight UTC.
		storageErasureDueAt = doneAt.Add(time.Duration(days+1)*24*time.Hour - time.Second).Truncate(24 * time.Hour)
	}
	if err := s.backup.Audit("tenancy.purge", "system", "org:"+scope.Org, "verified", details); err != nil {
		return err
	}
	return tenancy.FinishPurge(ctx, s.tenancy, scope, doneAt, storageErasureDueAt)
}

// purgeLatePeople finishes what came after the order was signed, on the shared_v2 layout. The
// signed entries are fixed, so nothing is added to them. A directory event may still name
// somebody of the organisation for the first time: it binds them to it for good
// (subject_orgs) and stores their directory entry, but makes no account and no mailbox. An
// event of an earlier version may also have stored the entry of somebody whom the order names
// again, after the daemon's pass. So everybody's entry is scrubbed here, and all count in the
// final check. An account or a mailbox that the order doesn't name is an error: nobody may
// erase it without an order.
func (s *Server) purgeLatePeople(ctx context.Context, scope tenancy.PurgeScope, snap, fresh tenancy.PurgeSnapshot) (tenancy.PurgeSnapshot, error) {
	signed := snap
	signed.Subjects = fresh.Subjects
	if !snapshotContains(signed, fresh) || scope.Subject != "" && !snapshotContains(snap, fresh) {
		return snap, errPurgeUnsigned
	}
	for _, subject := range fresh.Subjects {
		if !slices.Contains(snap.Subjects, subject) {
			snap.Subjects = append(snap.Subjects, subject)
		}
	}
	if err := s.ssoLifecycle.PurgeLatePeople(ctx, purgeOwners(snap.Subjects, false)); err != nil && !errors.Is(err, sso.ErrNoNativeLedger) {
		return snap, err
	}
	return snap, nil
}

// recordPurgedDevices stores why for every phone of id whose row is still there, before any
// step deletes it: the last step keeps of it only what names nobody (state.PurgeUsers). The
// records of phones whose sign-in had ended before start again, so that none lapses meanwhile.
//
// Under the lock (holdUserPairing) a pairing holds from its erasureBegun check to its write: one that passed
// the check has written its row by now, and none is written after this.
func (s *Server) recordPurgedDevices(ctx context.Context, id string) error {
	release, err := s.holdUserPairing(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	devices, err := s.everyDevice(id) // none once an earlier pass has stored it and deleted the rows
	if err != nil {
		return err
	}
	for i := range devices {
		devices[i].UserID = id
	}
	return errors.Join(s.restartEndedNativeDevices(ctx, id), s.recordRevokedNativeDevice(ctx, devices...))
}

// erasureBegun reports whether the purge of userID or of its organisation was recorded. That
// record is never withdrawn, and it is there before the purge's first step, on every replica.
// The caller holds a lock through its write that the purge takes after the record and before it
// removes what is written: the pairing lock for a device (recordPurgedDevices), the settings
// lock for the settings (PurgeStorage).
func (s *Server) erasureBegun(ctx context.Context, userID string) (bool, error) {
	if !s.multiTenant() {
		return false, nil
	}
	u, err := s.users.Get(userID)
	if errors.Is(err, users.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return tenancy.Purged(ctx, s.tenancy, u.OrgID, u.SSOSub)
}

// Step 1: store why for every phone, before anything at all is deleted; then end every
// session, delete agent tokens and scheduled sends, cancel imports.
func (s *Server) purgeBlock(ctx context.Context, snap tenancy.PurgeSnapshot) error {
	for _, id := range snap.Users {
		if err := s.recordPurgedDevices(ctx, id); err != nil {
			return err
		}
	}
	for _, id := range snap.Users {
		if err := s.revokeUserSessions(id, ""); err != nil {
			return err
		}
		if err := s.globalStore.DeleteUserAgentTokens(ctx, id); err != nil {
			return err
		}
		if err := s.globalStore.DeleteUserScheduledSends(ctx, id); err != nil {
			return err
		}
		s.importMu.Lock()
		if j := s.imports[id]; j != nil && j.cancel != nil {
			j.cancel()
		}
		s.importMu.Unlock()
	}
	return nil
}

// Step 2: the org's routes and bindings, before storage, so no pending delivery is left
// that an import could write back; then the mailboxes' import leases and retired records.
func (s *Server) purgeReceiving(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) error {
	h, err := s.openHolding()
	if err != nil {
		return err
	}
	err = PurgeReceiving(ctx, h, s.tenancy, snap.Mailboxes)
	if h == nil {
		return err
	}
	if err == nil {
		var blocks []ingress.MailBlockScope
		blocks, err = mailBlockPurgeScopes(scope, snap.Users)
		for _, blockScope := range blocks {
			if err = h.PurgeMailBlockScope(ctx, blockScope); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = h.PurgeForwardOwners(ctx, snap.Users)
	}
	if err == nil {
		err = h.ForgetCalendar(ctx, snap.Users...)
	}
	return errors.Join(err, h.Close())
}

func mailBlockPurgeScopes(scope tenancy.PurgeScope, localIDs []string) ([]ingress.MailBlockScope, error) {
	if scope.Subject == "" {
		return []ingress.MailBlockScope{{Org: scope.Org}}, nil
	}
	out := make([]ingress.MailBlockScope, 0, len(localIDs))
	for _, id := range localIDs {
		if id == "" {
			return nil, errors.New("sender block purge needs a nonempty local account ID")
		}
		out = append(out, ingress.MailBlockScope{Org: scope.Org, Account: id})
	}
	return out, nil
}

// PurgeReceiving is purge step 2 over the ingress store h (nil when receiving was never
// initialized). A delivery left with only other, finished bindings is archived by the
// receiving daemon's Completion sweep (RX R8).
func PurgeReceiving(ctx context.Context, h *ingress.Store, db *sql.DB, mailboxes []string) error {
	if h != nil {
		if err := h.PurgeMailboxes(ctx, mailboxes); err != nil {
			return err
		}
	}
	return tenancy.PurgeImports(ctx, db, mailboxes)
}

// purgeDirs is every directory of users and mailboxes: each user's under configDir and
// stateDir, and each mailbox's (a primary one is its user's directory).
func purgeDirs(configDir, stateDir string, users, mailboxes []string) ([]string, error) {
	var dirs []string
	for _, id := range append(slices.Clone(users), mailboxes...) {
		if id == "" || !fsutil.SafePathComponent(id) {
			return nil, errors.New("the purge snapshot holds an unsafe ID")
		}
		dirs = append(dirs, config.UserDir(configDir, id), config.UserDir(stateDir, id), filepath.Join(stateDir, "mailboxes", id))
	}
	slices.Sort(dirs)
	return slices.Compact(dirs), nil
}

// errPurgeShared is a purge that waits for the daemon's part (Eraser): its access is ended
// (steps 1 and 2), its rows are not gone.
var errPurgeShared = errors.New("the daemon has not erased this purge's storage yet")

// checkShared lets step 3 go on once the daemon has erased the rows. The accounts are the last
// thing that says whose the objects are, so this looks at the bucket itself, and has the
// database look once more whether an account of the purge is another org's. Then it has the
// two ingress audits erased.
func (s *Server) checkShared(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) error {
	at, err := tenancy.ReadSharedPurge(ctx, s.tenancy, scope)
	if err != nil {
		return err
	}
	if at.State == tenancy.AdmissionBlocked {
		return errPurgeShared
	}
	if err := sweepObjects(ctx, s.objects, s.cells, scope, snap, nil); err != nil {
		return err
	}
	var foreign bool
	if err := s.tenancy.QueryRowContext(ctx, `SELECT kypost_tenancy.sys_other_orgs(?, ?)`, scope.Org, slices.Concat(snap.Users, snap.Mailboxes)).Scan(&foreign); err != nil {
		return err
	}
	if foreign {
		return errors.New("an account or mailbox of this purge is recorded for another org too")
	}
	// Step 2 can't: it runs before the order is signed.
	// Each call is a transaction of its own; one that finds nothing ends it. A pass that stops
	// between two leaves the purge open, and the next pass goes on, on whichever server.
	for {
		var found int
		if err := s.tenancy.QueryRowContext(ctx, `SELECT kypost_ingress.sys_purge_audits(?, ?, 1000)`, scope.Org, scope.Subject).Scan(&found); err != nil || found == 0 {
			return err
		}
	}
}

// sweepObjects deletes the purge's objects on the shared_v2 layout and looks again. found, if
// any, runs before some are deleted. This hides current objects now; only the bucket's
// lifecycle expires older versions.
func sweepObjects(ctx context.Context, objects *vol.Object, cells []string, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot, found func() error) error {
	if objects == nil {
		return errors.New("the shared_v2 layout keeps message bodies in object storage, which is not configured here")
	}
	for _, prefix := range purgeObjectPrefixes(objects, cells, scope, snap) {
		keys, err := objects.List(ctx, prefix)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			continue
		}
		if found != nil {
			if err := found(); err != nil {
				return err
			}
		}
		if err := objects.RemoveAll(ctx, prefix); err != nil {
			return err
		}
		if keys, err = objects.List(ctx, prefix); err != nil {
			return err
		}
		if len(keys) > 0 {
			return errPurgeLeft
		}
	}
	return nil
}

// Step 3: storage, then the users' pickup records.
func (s *Server) purgeStorage(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) error {
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if shared {
		if err := s.checkShared(ctx, scope, snap); err != nil {
			return err
		}
	}
	// Removing accounts first closes the same-database owner guard. A paused D
	// writer cannot recreate a document or org key after the following deletes.
	if users.TableMode(s.configDir) {
		if _, err := s.users.RemoveUsers(snap.Users); err != nil {
			return err
		}
	}

	if err := PurgeStorage(ctx, s.configDir, s.stateDir, snap.Users, snap.Mailboxes); err != nil {
		return err
	}
	// Purge hides current objects now; only the bucket lifecycle expires older versions.
	for _, prefix := range purgeObjectPrefixes(s.objects, s.cells, scope, snap) {
		if err := s.objects.RemoveAll(ctx, prefix); err != nil {
			return err
		}
	}
	if err := volumes.PurgeDocuments(ctx, s.stateDir, snap.Users, snap.Mailboxes); err != nil {
		return err
	}
	if s.pickupStore != nil {
		_, err := s.pickupStore.SenderRecords(snap.Users, true)
		return err
	}
	return nil
}

// PurgeStorage is purge step 3's storage: each mailbox's under its receiving quota lock,
// which fences an import write; then the users' directories (paired devices, CardDAV
// passwords, sealed IMAP and CardDAV client credentials, every per-user file).
//
// Each user's settings lock is held too, until their directory is gone: a writer that
// must not recreate it (config.UpdateExistingUserSettings) checks and writes under the
// same lock, so it runs wholly before or after this. Locks are taken in fence order
// (state.fenceOrder: settings before quota; the caller holds only the org fence), each
// kind sorted by ID. ponytail: every lock is held for the whole step; in file mode that
// is one open lock file per user and per mailbox, so an organisation of N accounts needs
// about 2N descriptors (Go raises the soft limit to the hard one at start). Per-user
// batches would be the upgrade if that ever runs short.
func PurgeStorage(ctx context.Context, configDir, stateDir string, userIDs, mailboxes []string) error {
	dirs, err := purgeDirs(configDir, stateDir, userIDs, mailboxes)
	if err != nil {
		return err
	}
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return err
	}
	receiving := filepath.Join(stateDir, "receiving")
	_, noReceiving := os.Lstat(receiving)
	locks := map[string]func(){}
	var held []func()
	defer func() {
		for _, release := range locks {
			release()
		}
		for _, release := range slices.Backward(held) {
			release()
		}
	}()
	for _, id := range slices.Sorted(slices.Values(userIDs)) {
		path := config.UserSettingsPath(configDir, id)
		var release func()
		ctx, release, err = vol.Lock(ctx, path, config.UserSettingsFence(path), vol.Exclusive)
		if err != nil {
			return err
		}
		held = append(held, release)
	}
	if noReceiving == nil {
		for _, id := range slices.Sorted(slices.Values(mailboxes)) {
			var release func()
			ctx, release, err = vol.Lock(ctx, filepath.Join(receiving, "quota-"+id), vol.FenceQuota+id, vol.Exclusive)
			if err != nil {
				return err
			}
			locks[id] = release
		}
	}
	for _, dir := range dirs {
		if dbbackend.Postgres() {
			if shared {
				// No store of its own: the signed purge's entries keep the ID out for good.
			} else if users.TableMode(configDir) {
				if err := dbbackend.TombstoneDir(ctx, dir); err != nil {
					return err
				}
			} else if err := dbbackend.Remove(ctx, dir); err != nil {
				return err
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	for id, release := range locks {
		release()
		delete(locks, id)
		if err := os.Remove(filepath.Join(receiving, "quota-"+id+".lock")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Step 4: tombstone every address, then scrub the ledger under the named trigger
// exception, then drop the tombstoned addresses from the receiving tombstones. It looks for
// those it adds to only, or reads every receiving tombstone if only is nil. On the shared_v2
// layout the daemon did the ledger's part (Eraser.eraseLedger), so only is nil from here on.
func (s *Server) purgeLedger(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot, key []byte, only []string) ([]string, error) {
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return nil, err
	}
	if shared {
		only = nil
	}
	if len(snap.Subjects) > 0 && !shared {
		err := s.ssoLifecycle.PurgeNative(ctx, purgeOwners(snap.Subjects, false),
			func() error { return tenancy.PurgeLive(ctx, s.tenancy, scope) },
			func(addresses []string) error {
				if only != nil { // added, not set: a repeated transaction may find none left
					only = append(only, addresses...)
				}
				return tombstoneAddresses(ctx, s.tenancy, key, addresses)
			}, nil)
		if err != nil && !errors.Is(err, sso.ErrNoNativeLedger) {
			return nil, err
		}
	}
	h, err := s.openHolding()
	if err != nil || h == nil {
		return only, err
	}
	defer h.Close()
	gone, err := s.tombstoned(ctx, key)
	if err != nil {
		return nil, err
	}
	return only, h.ScrubArchived(ctx, only, gone)
}

// tombstoned answers whether an address has a tombstone, from one read of them all.
func (s *Server) tombstoned(ctx context.Context, key []byte) (func(address string) bool, error) {
	hashes, err := tenancy.Tombstones(ctx, s.tenancy)
	if err != nil {
		return nil, err
	}
	return func(address string) bool {
		_, held := hashes[tenancy.Tombstone(key, address)]
		return held
	}, nil
}

func tombstoneAddresses(ctx context.Context, db *sql.DB, key []byte, addresses []string) error {
	hashes := make([]string, len(addresses))
	for i, a := range addresses {
		hashes[i] = tenancy.Tombstone(key, a)
	}
	return tenancy.AddTombstones(ctx, db, hashes)
}

// Step 5: the users' memberships and root-store rows (and an org's SES breaker), their
// users.json records, then their user_orgs rows.
func (s *Server) purgeRoot(ctx context.Context, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) error {
	if err := s.dropFromMailboxes(ctx, snap.Users); err != nil {
		return err
	}
	if scope.Subject != "" { // an org's mailboxes are gone by now
		if err := s.dropReads(ctx, scope.Org, snap.Users); err != nil {
			return err
		}
	}
	if err := s.globalStore.PurgeUsers(ctx, rootStateKeys(snap, scope)); err != nil {
		return err
	}
	if _, err := s.users.RemoveUsers(snap.Users); err != nil {
		return err
	}
	return tenancy.RemoveUserOrgs(ctx, s.tenancy, snap.Users)
}

// purgeChecks names the final check's parts; tenancy.PurgeCoverage maps every org-owned and
// derived store of the classification to one of them.
var purgeChecks = []string{"users.json", "user_orgs", "root-state", "directories", "schemas", "pickup", "ingress", "ledger", "documents", "doc_keys", "mail_domains", "mail_domain_keys", "objects", "shared_reads"}

// purgeObjectPrefixes selects the whole org or only the snapshot's mailboxes in each served cell.
func purgeObjectPrefixes(objects *vol.Object, cells []string, scope tenancy.PurgeScope, snap tenancy.PurgeSnapshot) []string {
	if objects == nil {
		return nil
	}
	var prefixes []string
	for _, cell := range cells {
		if scope.Subject == "" {
			prefixes = append(prefixes, objects.BodyPrefix(cell, scope.Org))
			continue
		}
		for _, mailbox := range snap.Mailboxes {
			prefixes = append(prefixes, objects.BodyPrefix(cell, scope.Org, mailbox))
		}
	}
	return prefixes
}

// rootStateKeys are the root-state keys a purge removes: its users, and for
// an org purge the org's SES breaker row (state.OrgPauseKey).
func rootStateKeys(snap tenancy.PurgeSnapshot, scopes ...tenancy.PurgeScope) []string {
	keys := slices.Clone(snap.Users)
	for _, scope := range scopes {
		if scope.Subject == "" && scope.Org != "" {
			keys = append(keys, state.OrgPauseKey(scope.Org))
		}
	}
	return keys
}

// purgeLeft is the final check: what of the snapshot each part still finds.
func (s *Server) purgeLeft(ctx context.Context, snap tenancy.PurgeSnapshot, addresses []string, gone func(string) bool, scopes ...tenancy.PurgeScope) (map[string]int, error) {
	left := map[string]int{}
	for _, check := range purgeChecks {
		left[check] = 0
	}
	var errs []error
	note := func(check string, n int, err error) {
		left[check] += n
		errs = append(errs, err)
	}
	for _, id := range snap.Users {
		if _, err := s.users.Get(id); err == nil {
			note("users.json", 1, nil)
		} else if !errors.Is(err, users.ErrNotFound) {
			note("users.json", 0, err)
		}
	}
	n, err := tenancy.UserOrgRows(ctx, s.tenancy, snap.Users)
	note("user_orgs", n, err)
	n, err = tenancy.DocumentRows(ctx, s.stateDir, snap.Users, snap.Mailboxes)
	note("documents", n, err)
	for _, scope := range scopes {
		if scope.Subject == "" {
			n, err := volumes.KeyRows(ctx, s.stateDir, scope.Org)
			note("doc_keys", n, err)
			n, err = tenancy.MailDomainRows(ctx, s.tenancy, scope.Org)
			note("mail_domains", n, err)
			n, err = tenancy.MailDomainKeyRows(ctx, s.tenancy, scope.Org)
			note("mail_domain_keys", n, err)
		} else {
			n, err := s.readsLeft(ctx, scope.Org, snap.Users)
			note("shared_reads", n, err)
		}
		for _, prefix := range purgeObjectPrefixes(s.objects, s.cells, scope, snap) {
			keys, err := s.objects.List(ctx, prefix)
			note("objects", len(keys), err)
		}
	}

	n, err = s.globalStore.UserRows(ctx, rootStateKeys(snap, scopes...))
	note("root-state", n, err)
	dirs, err := purgeDirs(s.configDir, s.stateDir, snap.Users, snap.Mailboxes)
	note("directories", 0, err)
	storageDirCount := len(dirs)
	for _, id := range snap.Mailboxes {
		dirs = append(dirs, filepath.Join(s.stateDir, "receiving", "quota-"+id+".lock"))
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(dir); err == nil {
			note("directories", 1, nil)
		} else if !errors.Is(err, os.ErrNotExist) {
			note("directories", 0, err)
		}
	}
	// On the shared_v2 layout sys_advance_purge counted the mail and the state instead.
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		note("schemas", 0, err)
	} else if dbbackend.Postgres() && !shared {
		stores, err := dbbackend.Stores(ctx)
		note("schemas", 0, err)
		if users.TableMode(s.configDir) {
			for _, dir := range dirs[:storageDirCount] {
				held, err := dbbackend.DirectoryTombstoned(ctx, dir)
				n := 0
				if !held {
					n = 1
				}
				note("schemas", n, err)
			}
		}
		for _, st := range stores {
			for _, dir := range dirs {
				if strings.HasPrefix(st.LivePath(), dir+string(filepath.Separator)) {
					note("schemas", 1, nil)
				}
			}
		}
	}
	if s.pickupStore != nil {
		n, err = s.pickupStore.SenderRecords(snap.Users, false)
		note("pickup", n, err)
	}
	if h, err := s.openHolding(); err != nil {
		note("ingress", 0, err)
	} else if h != nil {
		n, err = h.PurgeLeft(ctx, snap.Mailboxes, addresses, gone)
		note("ingress", n, err)
		n, err = h.ForwardOwnerRows(ctx, snap.Users)
		note("ingress", n, err)
		n, err = h.CalendarRows(ctx, snap.Users)
		note("ingress", n, err)
		for _, scope := range scopes {
			blocks, err := mailBlockPurgeScopes(scope, snap.Users)
			note("ingress", 0, err)
			for _, blockScope := range blocks {
				n, err := h.MailBlockRows(ctx, blockScope)
				note("ingress", n, err)
			}
		}
		note("ingress", 0, h.Close())
	}
	n, err = tenancy.ImportRows(ctx, s.tenancy, snap.Mailboxes)
	note("ingress", n, err)
	if len(snap.Subjects) > 0 {
		member := slices.ContainsFunc(scopes, func(scope tenancy.PurgeScope) bool { return scope.Subject != "" })
		n, err = s.ssoLifecycle.NativePurgeLeft(ctx, purgeOwners(snap.Subjects, shared && member), snap.Mailboxes)
		if errors.Is(err, sso.ErrNoNativeLedger) {
			err = nil
		}
		note("ledger", n, err)
	}
	return left, errors.Join(errs...)
}

// errErasureNotRecorded stands in the log for a failure whose own text may name the member.
var errErasureNotRecorded = errors.New("member erasure not recorded")

// eraseMember applies a signed user.erased (multi-tenant only): one member's own Delete
// everything (K "Delete everything"). The replay ledger is checked before taking the org
// fence and again under both the exclusive org fence and the global directory fence
// (vol.FenceSSOLifecycle) before any write (including bindDirectoryOrg and
// ApplyDirectoryErasureHeld), so a fence wait timeout answers 503 with zero writes, exact
// replays return already_applied without calling beginPurgeHeld again, and simultaneous
// events reusing one event ID across different orgs serialize globally before any purge row
// is persisted. Otherwise the purge is recorded first, so a failure after it still purges;
// then the event applies as a removal, which revokes their credentials now. A revision-fence
// conflict is not a failure: the purge does not depend on the revision, and the event ID is
// still recorded under the same global directory fence so later replays hit the ledger.
func (s *Server) eraseMember(w http.ResponseWriter, r *http.Request, issuer string, event syncauth.Event, u sso.DirectoryUser, body []byte, org string) {
	digest := sso.EventDigest(event.Type, body)
	seen, err := s.ssoLifecycle.DirectoryEventSeen(r.Context(), issuer, event.ID, digest)
	if errors.Is(err, sso.ErrDirectoryConflict) {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		s.writeSyncNotApplied(w, event.ID, body, err)
		return
	}
	if seen {
		writeJSON(w, http.StatusOK, map[string]any{"status": sso.DirectoryAlreadyApplied, "eventId": event.ID, "version": u.Meta.Version})
		return
	}
	run := func(ctx context.Context) error {
		fctx, releaseDir, err := s.ssoLifecycle.LockDirectoryContext(ctx)
		if err != nil {
			s.writeSyncNotApplied(w, event.ID, body, err)
			return nil
		}
		defer releaseDir()

		seen, err := s.ssoLifecycle.DirectoryEventSeen(fctx, issuer, event.ID, digest)
		if errors.Is(err, sso.ErrDirectoryConflict) {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return nil
		}
		if err != nil {
			s.writeSyncNotApplied(w, event.ID, body, err)
			return nil
		}
		if seen {
			writeJSON(w, http.StatusOK, map[string]any{"status": sso.DirectoryAlreadyApplied, "eventId": event.ID, "version": u.Meta.Version})
			return nil
		}

		if _, status, err := s.bindDirectoryOrg(fctx, issuer, event.ID, body, &u); err != nil {
			s.writeSyncRefusal(w, event.ID, body, status, err)
			return nil
		}

		var beginFailed bool
		scope := tenancy.PurgeScope{Org: org, Subject: u.ID}
		u.Erased = org != s.staffOrg // beginPurgeHeld records nothing for the staff org
		status, err := s.ssoLifecycle.ApplyDirectoryErasureHeld(fctx, issuer, event, u, digest,
			func(ctx context.Context) error {
				if eraseBeforePurgeHook != nil {
					eraseBeforePurgeHook(scope)
				}
				if err := s.beginPurgeHeld(ctx, scope, time.Now()); err != nil {
					beginFailed = true
					return err
				}
				if eraseAfterPurgeHook != nil {
					return eraseAfterPurgeHook()
				}
				return nil
			},
			func(ctx context.Context) (bool, error) {
				return s.applyDirectoryUserContext(ctx, issuer, u, false)
			},
		)
		var refusal *syncRefusal
		switch {
		case errors.Is(err, sso.ErrDirectoryConflict):
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return nil
		case errors.As(err, &refusal):
			s.writeSyncRefusal(w, event.ID, body, refusal.status, refusal.err)
			return nil
		case beginFailed:
			s.writeSyncNotApplied(w, event.ID, body, errErasureNotRecorded)
			return nil
		case err != nil:
			s.writeSyncNotApplied(w, event.ID, body, err)
			return nil
		}
		if status != sso.DirectoryAlreadyApplied {
			s.logger.Info("member erasure recorded", "event_id", event.ID)
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": status, "eventId": event.ID, "version": u.Meta.Version})
		return nil
	}
	if err := s.withAccountOrgFence(r.Context(), org, false, run); err != nil {
		if !isSyncBusy(err) {
			err = errErasureNotRecorded
		}
		s.writeSyncNotApplied(w, event.ID, body, err)
	}
}

func snapshotContains(prior, next tenancy.PurgeSnapshot) bool {
	for _, id := range next.Users {
		if !slices.Contains(prior.Users, id) {
			return false
		}
	}
	for _, id := range next.Mailboxes {
		if !slices.Contains(prior.Mailboxes, id) {
			return false
		}
	}
	for _, subject := range next.Subjects {
		if !slices.Contains(prior.Subjects, subject) {
			return false
		}
	}
	return true
}
