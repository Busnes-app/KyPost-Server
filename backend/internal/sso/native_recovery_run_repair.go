package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
)

// Directory rows the repair of a run wrote name it instead of an event.
const (
	recoveryEvidenceEventID = "native-recovery-evidence"
	recoveryClosedEventID   = "native-recovery-closed"
)

// RequestNativeRecoveryRunRepairHeld starts the repair of everybody in the open run; it goes on
// by itself, also after a restart. A finished one runs again, an unfinished one just goes on.
// Caller holds the directory fence.
func (s *LifecycleStore) RequestNativeRecoveryRunRepairHeld(ctx context.Context, root string, settings SSOSettings, key []byte) (people int, err error) {
	now := time.Now().UTC()
	run, progress, err := s.openRecoveryRunHeld(ctx, root, settings, key, now)
	if err != nil {
		return 0, err
	}
	evidence, missing, err := s.recoveryEvidence(ctx, run)
	if err != nil {
		return 0, err
	}
	if len(missing) > 0 {
		return 0, recoveryRefused("parts are missing: %v", missing)
	}
	open, err := s.uncovered(ctx, run, progress, evidence)
	if err != nil {
		return 0, err
	}
	if len(open) > 0 {
		return 0, recoveryRefused("KyIdentity has no record of these people; give them the app there, or confirm that they are kept out until it says more: %v", open)
	}
	if progress.CompletedAt != nil {
		if err := s.settleOpenHoldHeld(ctx, root); err != nil {
			return 0, err
		}
		progress.Done, progress.CompletedAt = nil, nil
	}
	if progress.RequestedAt == nil {
		progress.RequestedAt = &now
	}
	return run.Count, s.writeRecoveryProgress(ctx, progress)
}

// NativeRecoveryRepair is a run as its repair works on it, read once: the list and the evidence
// never change under one nonce. What does change, the progress, is read again for each person.
type NativeRecoveryRepair struct {
	Issuer string
	Order  []int // everybody who is not done, administrators first, so the last one can lose the role
	run    recoveryRunDoc
	people []recoveryPerson
}

// Subject is the person at i, one of Order.
func (r *NativeRecoveryRepair) Subject(i int) string { return r.run.People[i].ID }

// OrgID is the organisation the evidence names for the person at i, or "".
func (r *NativeRecoveryRepair) OrgID(i int) string { return r.people[i].OrgID }

// Profile is the evidence's profile of the person at i; without a name unless they are active.
func (r *NativeRecoveryRepair) Profile(i int) DirectoryUser { return r.people[i].Profile }

// Nonce is the run it belongs to.
func (r *NativeRecoveryRepair) Nonce() string { return r.run.Nonce }

// NativeRecoveryRepairOpen returns the requested repair that isn't finished, or nil.
func (s *LifecycleStore) NativeRecoveryRepairOpen(ctx context.Context) (*NativeRecoveryRepair, error) {
	if progress, ok, err := s.readRecoveryProgress(ctx); err != nil || !ok || progress.RequestedAt == nil || progress.CompletedAt != nil {
		return nil, err
	}
	run, progress, ok, err := s.loadRecoveryRun(ctx)
	if err != nil || !ok || progress.RequestedAt == nil || !time.Now().Before(run.ExpiresAt) {
		return nil, err
	}
	people, missing, err := s.recoveryEvidence(ctx, run)
	if err != nil || len(missing) > 0 {
		return nil, errors.Join(err, ErrNativeRecovery)
	}
	r := &NativeRecoveryRepair{Issuer: run.Issuer, run: run, people: people}
	var others []int
	for i, p := range people {
		switch {
		case progress.done(i):
		case *p.Profile.Active && HasAdminRole(p.Profile.Roles):
			r.Order = append(r.Order, i)
		default:
			others = append(others, i)
		}
	}
	r.Order = append(r.Order, others...)
	return r, nil
}

// NativeRecoveryRepairSteps is the caller's part of one person's repair. All of it runs while
// the caller holds that person's directory lock.
type NativeRecoveryRepairSteps struct {
	// Admit applies what the installation adds to any update of u, as for a directory event:
	// orgID, "" when the evidence names none, must be the organisation the person has already.
	// reason is recoveryPerson.standing; with LogoutOrgNotActive it may make u the active state of
	// somebody who is only paused. erased: the person's data was erased, so nothing about
	// them may be written back.
	Admit func(ctx context.Context, u *DirectoryUser, orgID, reason string) (erased bool, err error)
	// Account makes the local account match u, as for a directory event. again: u is what the
	// directory held already, so a pause it does not mention stays. paused: the run itself pauses
	// them, so a pause that was lifted since comes back.
	Account func(ctx context.Context, u DirectoryUser, again, paused bool) (fence bool, err error)
	// Deleted records on the account Account closed that KyIdentity deleted the person.
	Deleted func() error
	// End ends every credential the person had before.
	End func(ctx context.Context) error
}

// RepairNativeRecoveryPersonHeld brings one person to the newer of evidence, event and
// confirmation, ends their old credentials and records them as done. It refuses with
// ErrNativeRecoveryRunOver once the run is not the open one. Caller holds
// LockDirectorySubjectContext(ctx, r.Issuer, r.Subject(i)).
func (s *LifecycleStore) RepairNativeRecoveryPersonHeld(ctx context.Context, root string, settings SSOSettings, key []byte, r *NativeRecoveryRepair, i int, steps NativeRecoveryRepairSteps) error {
	current := func() (recoveryProgress, error) {
		p, ok, err := s.readRecoveryProgress(ctx)
		if err == nil && (!ok || p.Nonce != r.run.Nonce) {
			err = ErrNativeRecoveryRunOver
		}
		if err == nil {
			err = s.recoveryRunReasons(root, settings, key, r.run.recoveryRun, time.Now())
			if refused := (*NativeRecoveryRefusedError)(nil); errors.As(err, &refused) {
				err = fmt.Errorf("%w: %w", ErrNativeRecoveryRunOver, err)
			}
		}
		return p, err
	}
	progress, err := current()
	if err != nil || progress.done(i) {
		return err
	}
	start, evidence := r.run.People[i], r.people[i]
	row, known, err := s.Directory(r.Issuer, start.ID)
	if err != nil {
		return err
	}
	u := DirectoryUser{ID: start.ID, ExternalID: start.ID, Active: new(false)}
	erased, err := steps.Admit(ctx, &u, evidence.OrgID, "")
	if err != nil {
		return err
	}
	// The run is checked once more inside the transaction that writes the profile.
	account := func(u DirectoryUser, again bool) func() (bool, error) {
		return func() (bool, error) {
			if _, err := current(); err != nil {
				return false, err
			}
			fence, err := steps.Account(ctx, u, again, again && evidence.paused(row))
			if err == nil && evidence.Deleted && !*u.Active && evidence.Revision >= row.Revision {
				err = steps.Deleted()
			}
			return fence, err
		}
	}
	// again is for a row that stays: what the account's change means for shared mailboxes.
	again := func(u DirectoryUser) error {
		if _, err := account(u, true)(); err != nil {
			return err
		}
		return s.PassMailboxesOfHeld(ctx, r.Issuer, start.ID)
	}
	switch {
	// An end that KyIdentity knows of wins over a confirmation, which only pauses.
	case erased || progress.closes(start, evidence, row.Revision) && (!evidence.ends() || evidence.Revision <= row.Revision) && !evidence.endsNow(row):
		if !row.Active && known && (erased || row.EventID == recoveryClosedEventID) {
			err = again(u)
			break
		}
		// Nobody said that their access ended, so they are paused; without an account to pause
		// they stay inactive.
		if !erased {
			if _, err = steps.Admit(ctx, &u, evidence.OrgID, LogoutOrgNotActive); err != nil {
				return err
			}
		}
		err = s.closeDirectoryHeld(ctx, r.Issuer, u, max(row.Revision, evidence.Revision, start.Start, 1), erased, account(u, false))
	case evidence.endsNow(row):
		err = s.closeDirectoryHeld(ctx, r.Issuer, u, evidence.Revision, false, account(u, false))
	case evidence.Revision > row.Revision:
		eventType, profile := evidence.event()
		if _, err = steps.Admit(ctx, &profile, evidence.OrgID, evidence.standing()); err != nil {
			return err
		}
		var raw []byte
		if raw, err = json.Marshal(profile); err != nil {
			return err
		}
		// Evidence has no time as an event: nobody delivers it again, so the replay list drops it.
		_, err = s.applyDirectoryHeld(ctx, r.Issuer, syncauth.Event{ID: recoveryEvidenceEventID, Type: eventType}, start.ID, evidence.Revision, EventDigest("recovery.evidence", raw), *profile.Active, &profile, account(profile, false))
	case !known || evidence.Revision == 0 && row.Revision <= start.Start:
		return recoveryRefused("KyIdentity has no record of %s", start.ID)
	case row.Resource != nil:
		// The row is right already; a change made in KyPost itself may have moved the account.
		err = again(*row.Resource)
	}
	if err != nil {
		return err
	}
	if err := steps.End(ctx); err != nil {
		return err
	}
	if progress, err = current(); err != nil {
		return err
	}
	progress.setDone(i, true)
	if progress.allDone(len(r.run.People)) {
		now := time.Now().UTC()
		progress.CompletedAt, progress.Failed = &now, nil
	}
	return s.writeRecoveryProgress(ctx, progress)
}

// RecordNativeRecoveryFailuresHeld keeps for the status why people of the run could not be
// repaired in the last pass; they are tried again. Whoever is done by now, on another server, is
// left out. Caller holds the directory fence.
func (s *LifecycleStore) RecordNativeRecoveryFailuresHeld(ctx context.Context, r *NativeRecoveryRepair, failed map[string]string) error {
	_, progress, ok, err := s.loadRecoveryRun(ctx)
	if err != nil || !ok || progress.Nonce != r.run.Nonce {
		return err
	}
	for i, p := range r.run.People {
		if progress.done(i) {
			delete(failed, p.ID)
		}
	}
	if maps.Equal(progress.Failed, failed) {
		return nil
	}
	progress.Failed = failed
	return s.writeRecoveryProgress(ctx, progress)
}

func (p recoveryProgress) allDone(people int) bool {
	for i := range people {
		if !p.done(i) {
			return false
		}
	}
	return true
}

// ErrNativeRecoveryRunOver: the run ended, was replaced or no longer fits this server's settings;
// its repair must touch nothing more.
var ErrNativeRecoveryRunOver = errors.New("the recovery run is over")

// closeDirectoryHeld writes u, somebody paused or inactive, at revision without an update of
// KyIdentity saying so. A higher number opens them again. For an erased person it keeps no profile.
func (s *LifecycleStore) closeDirectoryHeld(ctx context.Context, issuer string, u DirectoryUser, revision int64, erased bool, apply func() (bool, error)) error {
	prior, _, err := s.Directory(issuer, u.ID)
	if err != nil {
		return err
	}
	if prior.Revision > revision {
		return recoveryRefused("a newer update of %s arrived in between", u.ID)
	}
	if _, err := apply(); err != nil {
		return err
	}
	resource := u
	if prior.Resource != nil && !erased && !*u.Active {
		resource = *prior.Resource
	}
	resource.Schemas, resource.Active = []string{scimUserSchema}, u.Active
	resource.Meta.Version = `W/"` + strconv.FormatInt(revision, 10) + `"`
	state := DirectoryState{Resource: &resource, Active: *u.Active, Revision: revision, Digest: EventDigest("recovery.closed", []byte(u.ID)), EventID: recoveryClosedEventID}
	decided, err := s.decideEvent(ctx, issuer, u.ID, state)
	if err != nil {
		return err
	}
	return s.updateDirectory(ctx, decided, func(w authorityWriter) error {
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		key := directoryKey(issuer, u.ID)
		state.RevokedBefore = max(f.Directory[key].RevokedBefore, time.Now().Unix())
		if err := s.syncNativeDirectory(w, key, state, decided); err != nil {
			return err
		}
		f.Directory[key] = state
		return w.PutLifecycle(f)
	})
}

// CoveredByRecoveryEvidence reports whether an update of subject with number revision is older
// than the evidence a repair wrote for them. The evidence was signed after the update was made
// and is complete, so the update has nothing to add.
func (s *LifecycleStore) CoveredByRecoveryEvidence(issuer, subject string, revision int64) (bool, error) {
	d, ok, err := s.Directory(issuer, subject)
	return err == nil && ok && strings.HasPrefix(d.EventID, "native-recovery-") && revision < d.Revision, err
}
