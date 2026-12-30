package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// NativeReleaseFloor is the signed evidence a restore hold release consumed
// for one subject. Active directory state below Revision, or at it when the
// evidence was inactive, predates or contradicts that evidence, so it cannot
// provision, allocate or reactivate. Newer revisions and inactive state pass.
type NativeReleaseFloor struct {
	Revision int64 `json:"revision"`
	Active   bool  `json:"active"`
}

var ErrNativeReleaseFloor = errors.New("native subject is at or below its restore release floor; only a newer KyIdentity revision (resync) can provision or reactivate it")

// RecordNativeReleaseFloors raises floors monotonically: a lower revision never
// replaces a higher one, and disagreeing evidence at one revision keeps inactive.
func (s *LifecycleStore) RecordNativeReleaseFloors(issuer string, floors map[string]NativeReleaseFloor) error {
	return s.update(func(w authorityWriter) error {
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		if err = f.raiseReleaseFloors(issuer, floors); err != nil {
			return err
		}
		return w.PutLifecycle(f)
	})
}

func (f *lifecycleFile) raiseReleaseFloors(issuer string, floors map[string]NativeReleaseFloor) error {
	if !directoryIdentifier(issuer) {
		return ErrNativeRecovery
	}
	// Validate every floor before changing the loaded file.
	for subject, floor := range floors {
		if !nativeRecoveryIdentifier(subject) || floor.Revision <= 0 {
			return ErrNativeRecovery
		}
	}
	if f.ReleaseFloors == nil {
		f.ReleaseFloors = map[string]NativeReleaseFloor{}
	}
	for subject, floor := range floors {
		k := directoryKey(issuer, subject)
		prior, ok := f.ReleaseFloors[k]
		switch {
		case !ok || floor.Revision > prior.Revision:
			f.ReleaseFloors[k] = floor
		case floor.Revision == prior.Revision:
			prior.Active = prior.Active && floor.Active
			f.ReleaseFloors[k] = prior
		}
	}
	return nil
}

// refuses reports whether active state at revision predates the evidence.
// KyIdentity bumps the revision on every desired-state change, so the evidence
// revision with the evidence's own activity is that state, not a stale one.
// Inactive state always passes: it can only fail closed.
func (floor NativeReleaseFloor) refuses(revision int64, active bool) bool {
	return active && (revision < floor.Revision || revision == floor.Revision && !floor.Active)
}

// CheckNativeReleaseFloor refuses provisioning from retained directory state
// the release evidence superseded; the disable path always passes. It reads the
// subject's one floor, never the whole lifecycle: repair calls it per subject.
func (s *LifecycleStore) CheckNativeReleaseFloor(issuer, subject string, d DirectoryState) error {
	var floor NativeReleaseFloor
	var ok bool
	if err := s.authority().View(context.Background(), func(r authorityReader) (err error) {
		floor, ok, err = r.ReleaseFloor(issuer, subject)
		return err
	}); err != nil {
		return err
	}
	if ok && floor.refuses(d.Revision, d.Active) {
		return ErrNativeReleaseFloor
	}
	return nil
}

// NativeRestoreReleasedFile is the hold, renamed by a completed release. It
// keeps the hold's epoch; RequireNativeRestoreReleased only looks for the hold.
const NativeRestoreReleasedFile = "native-restore-released.json"

// nativeReleaseEventID marks directory rows the release wrote from evidence.
const nativeReleaseEventID = "native-restore-release"

// NativeRestoreReleaseRecord is written as the release intent before any other
// release write. While the hold exists it refuses a second attempt; only a new
// challenge, and so fresh evidence, clears it.
type NativeRestoreReleaseRecord struct {
	Epoch         string     `json:"epoch"`
	Nonce         string     `json:"nonce"`
	ReceiptDigest string     `json:"receiptDigest"`
	AfterDigest   string     `json:"afterDigest"`
	Actor         string     `json:"actor"`
	At            time.Time  `json:"at"`
	Deactivated   []string   `json:"deactivated,omitempty"` // non-native accounts (a)
	Demoted       []string   `json:"demoted,omitempty"`     // non-native administrators (a)
	Resynced      bool       `json:"resynced,omitempty"`    // a run in parts: KyIdentity's statement proved its resync
	CompletedAt   *time.Time `json:"completedAt,omitempty"`
}

// ErrNativeReleaseUnconfirmed: the hold was renamed, so the host is released,
// but a later step failed; repeating the request confirms and records it.
var ErrNativeReleaseUnconfirmed = errors.New("native restore hold released, but its durability is unconfirmed; repeat the request to confirm")

// NativeRestoreRefusedError names every release precondition that failed.
type NativeRestoreRefusedError struct{ Reasons []string }

func (e *NativeRestoreRefusedError) Error() string {
	return "native restore hold release refused: " + strings.Join(e.Reasons, "; ")
}

// NativeRestoreReleaseAttempt is one request to release: what was read before its account
// transaction, and the intent it wrote, as the database may ask to repeat that transaction.
type NativeRestoreReleaseAttempt struct {
	q       NativeRestoreQualification
	qualErr error
	intent  *NativeRestoreReleaseRecord
}

// BeginNativeRestoreReleaseHeld reads every mailbox (P3). That can take minutes, so it comes
// before the account transaction, which the database ends when it is idle for 30 seconds.
// Caller holds the directory fence until the release is over.
func (s *LifecycleStore) BeginNativeRestoreReleaseHeld(ctx context.Context, root string) *NativeRestoreReleaseAttempt {
	a := &NativeRestoreReleaseAttempt{}
	a.q, a.qualErr = checkRestoreQualification(s, ctx, root)
	return a
}

// Unread is why mailboxes could not be read, for the log; nil when all were.
func (a *NativeRestoreReleaseAttempt) Unread() error { return qualificationCause(a.qualErr) }

func qualificationCause(err error) error {
	var unqualified *NativeRestoreUnqualifiedError
	if errors.As(err, &unqualified) {
		return unqualified.Cause
	}
	return err
}

// interrupted reports whether another attempt has left its intent for the hold of epoch.
func (a *NativeRestoreReleaseAttempt) interrupted(f lifecycleFile, epoch string) bool {
	r := f.RestoreRelease
	return r != nil && r.Epoch == epoch && (a.intent == nil || r.Nonce != a.intent.Nonce || r.Actor != a.intent.Actor || !r.At.Equal(a.intent.At))
}

// NativeRestoreReleasePlan is everything one release writes, computed and
// validated before the first write. Record.Deactivated and Record.Demoted are
// the account changes (a); the release never activates or promotes.
type NativeRestoreReleasePlan struct {
	Record NativeRestoreReleaseRecord
	s      *LifecycleStore
	root   string
	issuer string
	floors map[string]NativeReleaseFloor
	rows   map[string]DirectoryState // evidence-inactive subjects whose row was active

	attempt *NativeRestoreReleaseAttempt
	hold    restoreHold                 // read before anything else; the rename moves exactly that one
	prior   *NativeRestoreReleaseRecord // the intent RecordIntent replaces, of whichever epoch
	earlier *NativeRestoreReleaseRecord // prior, when it is a broken release of this run
	run     *recoveryProgress           // of a run in parts, as the plan checked it; nil for version 1
}

// stands reports whether what the plan checked is still there: a new challenge, a confirmation,
// a repair begun again and, for version 1, a directory event each take it away.
func (p *NativeRestoreReleasePlan) stands(ctx context.Context, f lifecycleFile) error {
	if p.run != nil {
		now, ok, err := p.s.readRecoveryProgress(ctx)
		if err != nil {
			return err
		}
		if now.read = p.run.read; !ok || !reflect.DeepEqual(now, *p.run) {
			return ErrNativeRecovery
		}
		return nil
	}
	receipt, repair := f.RecoveryReceipt, f.RecoveryRepair
	if receipt == nil || repair == nil || repair.CompletedAt == nil || receipt.Challenge.Nonce != p.Record.Nonce || repair.Nonce != p.Record.Nonce ||
		repair.ReceiptDigest != p.Record.ReceiptDigest || repair.AfterDigest != p.Record.AfterDigest {
		return ErrNativeRecovery
	}
	return nil
}

// Interrupted reports that an earlier release of this run left its intent and nothing else that
// counts. SettleInterruptedHeld, then an audit row, come before RecordIntent replaces it.
func (p *NativeRestoreReleasePlan) Interrupted() bool { return p.earlier != nil }

// SettleInterruptedHeld makes certain that the hold still stands and that the earlier release can
// no longer take it.
func (p *NativeRestoreReleasePlan) SettleInterruptedHeld(ctx context.Context) error {
	return p.s.settleHoldHeld(ctx, p.root, p.hold)
}

// settleHoldHeld gives hold, exactly as it was read, a new revision that no release from before knows.
// The rename of one may still be on its way in the database: this write waits for it and then
// finds the hold gone. That release went through, which ErrNativeReleaseUnconfirmed says.
func (s *LifecycleStore) settleHoldHeld(ctx context.Context, root string, hold restoreHold) error {
	err := ctx.Err()
	if err == nil {
		err = hold.doc.Write(hold.body)
	}
	if err != nil {
		if _, released, rerr := s.NativeRestoreReleased(root); rerr == nil && released {
			return fmt.Errorf("%w: %w", ErrNativeReleaseUnconfirmed, err)
		}
	}
	return err
}

// settleOpenHoldHeld comes before a run's progress goes back: no release that has checked the
// finished one can end the hold any more.
func (s *LifecycleStore) settleOpenHoldHeld(ctx context.Context, root string) error {
	hold, err := readRestoreHold(context.Background(), filepath.Join(root, NativeRestoreHoldFile))
	if err != nil {
		return err
	}
	return s.settleHoldHeld(ctx, root, hold)
}

// PlanNativeRestoreReleaseHeld checks P1, P2, P3, P7 and P9 with the functions
// status uses, under the caller's settings -> directory -> users fences, and
// writes nothing. P5, P6 and P8 belong to the caller.
func (s *LifecycleStore) PlanNativeRestoreReleaseHeld(root string, settings SSOSettings, key []byte, accounts []users.User, attempt *NativeRestoreReleaseAttempt, actor string, now time.Time) (*NativeRestoreReleasePlan, error) {
	hold, holdErr := readRestoreHold(context.Background(), filepath.Join(root, NativeRestoreHoldFile))
	current, revisions, _, inputErr := s.nativeRecoveryInputs(root, settings, key, accounts)
	if errors.Is(inputErr, errNativeRecoveryNoSubjects) {
		return nil, &NativeRestoreRefusedError{[]string{"P9: zero-subject hold: its release path is not available yet"}}
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	if inputErr != nil || holdErr != nil || hold.epoch != current.Epoch {
		return nil, &NativeRestoreRefusedError{[]string{"P2: " + uncomputedAuthority}}
	}
	var reasons []string
	add := func(id string, list []string) {
		for _, r := range list {
			reasons = append(reasons, id+": "+r)
		}
	}
	journal, authority := s.completedRepairReasons(f, root, current, revisions, key, accounts, now)
	add("P1", journal)
	add("P2", authority)
	q, qualErr := attempt.q, attempt.qualErr
	var unqualified *NativeRestoreUnqualifiedError
	switch {
	case errors.As(qualErr, &unqualified):
		add("P3", unqualified.Reasons)
		add("P7", []string{"needs the restore qualification marker (P3)"})
	case qualErr != nil:
		add("P3", []string{"restore qualification cannot be checked"})
		add("P7", []string{"needs the restore qualification marker (P3)"})
	case f.RecoveryReceipt == nil:
		add("P7", []string{"no recovery challenge is recorded"})
	default:
		add("P7", s.nativeRestoreTokenFenceReasons(f, q, &f.RecoveryReceipt.Challenge))
	}
	// A record from another epoch belongs to an earlier, restored-over release.
	if attempt.interrupted(f, current.Epoch) {
		reasons = append(reasons, "an earlier release attempt for this hold was interrupted; request a new challenge and fresh evidence")
	}
	if len(reasons) != 0 {
		return nil, &NativeRestoreRefusedError{reasons}
	}
	receipt, repair := f.RecoveryReceipt, f.RecoveryRepair
	before := current
	before.AuthorityDigest = repair.BeforeDigest
	evidence, err := validateNativeRecoveryEvidence(before, revisions, &receipt.Challenge, key, receipt.Body, receipt.Headers, now)
	if err != nil {
		return nil, &NativeRestoreRefusedError{[]string{"P1: recorded evidence no longer verifies"}}
	}
	p := &NativeRestoreReleasePlan{
		Record: NativeRestoreReleaseRecord{Epoch: current.Epoch, Nonce: receipt.Challenge.Nonce, ReceiptDigest: repair.ReceiptDigest, AfterDigest: repair.AfterDigest, Actor: actor, At: now},
		s:      s, root: root, issuer: current.Issuer,
		floors: map[string]NativeReleaseFloor{}, rows: map[string]DirectoryState{}, attempt: attempt, hold: hold, prior: f.RestoreRelease,
	}
	inactive, notAdmin := map[string]bool{}, map[string]bool{}
	for _, sub := range evidence.Subjects {
		var profile DirectoryUser
		if json.Unmarshal(sub.Profile, &profile) != nil {
			return nil, ErrNativeRecovery
		}
		profile.DropUnusable()
		revision := *sub.Revision
		p.floors[sub.ID] = NativeReleaseFloor{Revision: revision, Active: *profile.Active}
		if *profile.Active {
			notAdmin[sub.ID] = !HasAdminRole(profile.Roles)
			continue
		}
		inactive[sub.ID] = true
		k := directoryKey(current.Issuer, sub.ID)
		prior, known := f.Directory[k]
		if known && !prior.Active {
			continue // already inactive; nothing to revive
		}
		// Expiry need not allocate a revision, so the evidence may deactivate
		// the row at its own revision; validation already proved it is not older.
		resource := profile
		resource.Schemas = []string{scimUserSchema}
		resource.Meta.Version = fmt.Sprintf(`W/"%d"`, revision)
		if _, err := resource.Revision("user.updated"); err != nil {
			reasons = append(reasons, "P1: evidence profile for subject "+sub.ID+" is not a directory resource")
			continue
		}
		p.rows[k] = DirectoryState{Resource: &resource, Revision: revision, Digest: EventDigest("recovery.evidence", sub.Profile), EventID: nativeReleaseEventID, RevokedBefore: prior.RevokedBefore}
	}
	for _, u := range accounts {
		switch {
		case !u.Active || u.NativeMailboxIssuer != "" || u.NativeMailboxSource != "":
		case inactive[u.SSOSub]:
			p.Record.Deactivated = append(p.Record.Deactivated, u.ID)
		case notAdmin[u.SSOSub] && u.Role == users.RoleAdmin:
			p.Record.Demoted = append(p.Record.Demoted, u.ID)
		}
	}
	if len(reasons) != 0 {
		return nil, &NativeRestoreRefusedError{reasons}
	}
	return p, nil
}

// RecordIntent persists the release record before any account, ledger or
// directory write. The caller holds the plan's fences. When the account transaction runs again
// the attempt replaces its own. Should the caller have lost its fences, whoever has them since
// has given the hold a new revision or taken away what the plan checked: nothing is written then.
func (p *NativeRestoreReleasePlan) RecordIntent(ctx context.Context) error {
	if epoch, err := nativeRecoveryEpoch(p.root); err != nil || epoch != p.Record.Epoch {
		return ErrNativeRecovery
	}
	if err := p.s.settleHoldHeld(ctx, p.root, p.hold); err != nil {
		return err
	}
	record := p.Record
	p.attempt.intent = &record
	return p.s.changeLifecycle(ctx, func(f *lifecycleFile) error {
		if !reflect.DeepEqual(f.RestoreRelease, p.prior) {
			return ErrNativeRecovery
		}
		if err := p.stands(ctx, *f); err != nil {
			return err
		}
		f.RestoreRelease = &record
		return nil
	})
}

// Commit runs after the intent and account writes, under the plan's fences.
// Its writes, each a crash point:
//   - "lifecycle": one transaction that reads the intent, what the plan checked, the directory
//     and the ledger again and changes only what the release does: the evidence-inactive rows, with their
//     reservations and address states, the release floors and the token fences;
//   - "rename": the hold becomes the released marker, then SyncDir.
//
// Before the rename the hold stays and the intent refuses a retry until a new
// challenge. After it the host is released: a later failure returns
// ErrNativeReleaseUnconfirmed. hit injects crashes in tests (nil in production).
func (p *NativeRestoreReleasePlan) Commit(ctx context.Context, hit func(string) error) error {
	if hit == nil {
		hit = func(string) error { return nil }
	}
	err := p.s.authority().Update(ctx, func(w authorityWriter) error { return p.write(ctx, w) })
	// Pending routes are retried by every later commit and the worker; import already
	// quarantines on the ledger generation.
	if err != nil && !errors.Is(err, ErrNativeRoutesPending) {
		return err
	}
	if err = hit("lifecycle"); err != nil {
		return err
	}
	epoch, err := nativeRecoveryEpoch(p.root)
	if err != nil || epoch != p.Record.Epoch {
		return ErrNativeRecovery
	}
	if err = p.hold.doc.MoveTo(ctx, filepath.Join(p.root, NativeRestoreReleasedFile)); err != nil {
		// The connection can break after the database has committed.
		if _, released, rerr := p.s.NativeRestoreReleased(p.root); rerr == nil && released {
			return fmt.Errorf("%w: %w", ErrNativeReleaseUnconfirmed, err)
		}
		return err
	}
	if err = errors.Join(p.hold.doc.SyncDir(), hit("rename")); err != nil {
		return fmt.Errorf("%w: %w", ErrNativeReleaseUnconfirmed, err)
	}
	return nil
}

func (p *NativeRestoreReleasePlan) write(ctx context.Context, w authorityWriter) error {
	f, err := w.Lifecycle()
	if err != nil {
		return err
	}
	if f.RestoreRelease == nil || !reflect.DeepEqual(*f.RestoreRelease, p.Record) {
		return ErrNativeRecovery
	}
	if err = p.stands(ctx, f); err != nil {
		return err
	}
	ledger, _, err := w.Snapshot()
	if err != nil {
		return err
	}
	for k, d := range p.rows {
		prior := f.Directory[k]
		if prior.Revision > d.Revision { // a newer update, which the evidence knows nothing of
			return ErrNativeRecovery
		}
		d.RevokedBefore = max(d.RevokedBefore, prior.RevokedBefore)
		f.Directory[k] = d
		// A reservation at the row's revision mirrors that row's desired state.
		if a, ok := ledger.Accounts[k]; ok && a.Revision == d.Revision {
			a.DesiredActive, a.Digest = false, d.Digest
			ledger.Accounts[k] = a
		}
	}
	if len(p.rows) != 0 && len(ledger.Accounts) != 0 {
		if err = p.s.writeNative(w, ledger, p.rows, true); err != nil {
			return err
		}
	}
	// Every token the verifier could still admit, as FenceRestoredNativeTokens.
	cutoff := time.Now().Unix() + 31
	fence := func(k string) bool {
		d, ok := f.Directory[k]
		if ok {
			d.RevokedBefore = max(d.RevokedBefore, cutoff)
			f.Directory[k] = d
		}
		return ok
	}
	for subject := range p.floors {
		fence(directoryKey(p.issuer, subject))
	}
	for k, a := range ledger.Accounts {
		if a.Source != "" && !fence(k) {
			return ErrNativeProvisioning
		}
	}
	if err = f.raiseReleaseFloors(p.issuer, p.floors); err != nil {
		return err
	}
	return w.PutLifecycle(f)
}

// NativeRestoreReleased reports a completed release: no hold, and a released
// marker whose epoch matches the recorded release.
func (s *LifecycleStore) NativeRestoreReleased(root string) (NativeRestoreReleaseRecord, bool, error) {
	if exists, err := vol.Exists(filepath.Join(root, NativeRestoreHoldFile)); err != nil || exists {
		return NativeRestoreReleaseRecord{}, false, nil
	}
	return s.restoreReleaseRecord(context.Background(), root)
}

// restoreReleaseRecord is NativeRestoreReleased for a caller that found no hold
// (RequireNativeRestoreReleased): the recorded release, none when nothing was ever released.
func (s *LifecycleStore) restoreReleaseRecord(ctx context.Context, root string) (NativeRestoreReleaseRecord, bool, error) {
	if exists, err := vol.ExistsContext(ctx, filepath.Join(root, NativeRestoreReleasedFile)); err == nil && !exists {
		return NativeRestoreReleaseRecord{}, false, nil
	} else if Temporary(err) {
		return NativeRestoreReleaseRecord{}, false, err
	}
	epoch, err := readRestoreEpoch(ctx, filepath.Join(root, NativeRestoreReleasedFile))
	if err != nil {
		return NativeRestoreReleaseRecord{}, false, err
	}
	f, err := s.loadContext(ctx)
	if err != nil {
		return NativeRestoreReleaseRecord{}, false, err
	}
	if f.RestoreRelease == nil || f.RestoreRelease.Epoch != epoch {
		return NativeRestoreReleaseRecord{}, false, ErrNativeRecovery
	}
	return *f.RestoreRelease, true, nil
}

// CompleteNativeRestoreRelease records completion once, after its audit.
func (s *LifecycleStore) CompleteNativeRestoreRelease(root string) error {
	return s.update(func(w authorityWriter) error {
		record, released, err := s.NativeRestoreReleased(root)
		if err != nil || !released {
			return errors.Join(err, ErrNativeRecovery)
		}
		if record.CompletedAt != nil {
			return nil
		}
		// A run of version 2 holds the evidence about everybody: it goes with the release.
		if err := s.endRecoveryRunHeld(context.Background()); err != nil {
			return err
		}
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		f.RestoreRelease.CompletedAt = &now
		return w.PutLifecycle(f)
	})
}
