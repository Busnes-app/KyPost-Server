package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// maxNamedWaiting bounds how many people with an open update a refusal names.
const maxNamedWaiting = 50

// runReleaseReasons is P1 and P2 of a run: the repair is finished for everybody, everybody KyPost
// knows is covered by it, and every account is still as the directory says. named holds the
// people of a statement of open updates. It also returns each person's lasting floor.
func (s *LifecycleStore) runReleaseReasons(ctx context.Context, f lifecycleFile, run recoveryRunDoc, progress recoveryProgress, known []string, accounts []users.User, named map[string]string) (journal, authority []string, floors map[string]NativeReleaseFloor, err error) {
	evidence, missing, err := s.recoveryEvidence(ctx, run)
	if err != nil {
		return nil, nil, nil, err
	}
	switch {
	case len(missing) > 0:
		return []string{fmt.Sprintf("signed parts are missing: %v", missing)}, []string{"no repair to compare with current authority"}, nil, nil
	case progress.RequestedAt == nil:
		return []string{"all parts are here but the repair has not run"}, []string{"no repair to compare with current authority"}, nil, nil
	case progress.CompletedAt == nil:
		journal = append(journal, "the repair is not finished")
	}
	var waiting []string
	// Known or not: a first update may have arrived and a second one be open.
	for _, id := range slices.Sorted(maps.Keys(named)) {
		if !run.lists(id) {
			waiting = append(waiting, "an update of "+id+", who is not in this run, has not arrived ("+named[id]+")")
		}
	}
	floors = make(map[string]NativeReleaseFloor, len(run.People))
	paused := map[string]bool{}
	for i, p := range run.People {
		row, ok := f.Directory[directoryKey(run.Issuer, p.ID)]
		paused[p.ID] = evidence[i].paused(row)
		// A closed person is kept out by the closing itself: paused, or inactive without an account.
		closed := progress.closes(p, evidence[i], row.Revision)
		kept := closed && (!row.Active || row.EventID == recoveryClosedEventID)
		if named[p.ID] != "" && !kept {
			waiting = append(waiting, "an update of "+p.ID+" has not arrived ("+named[p.ID]+")")
		}
		if !progress.done(i) {
			if progress.CompletedAt != nil {
				authority = append(authority, p.ID+" has not been repaired; run the repair again")
			}
			continue
		}
		if !ok || row.Active && !kept && (closed || row.Revision < evidence[i].Revision || evidence[i].endsNow(row) || evidence[i].Revision == 0 && row.Revision <= p.Start) {
			authority = append(authority, "the directory entry of "+p.ID+" changed since its repair; run the repair again")
			continue
		}
		floors[p.ID] = NativeReleaseFloor{Revision: max(row.Revision, evidence[i].Revision, p.Start, 1), Active: row.Active}
	}
	if n := len(waiting); n > 0 {
		journal = append(journal, fmt.Sprintf("updates of %d people have not arrived yet; the run ends at %s", n, run.ExpiresAt.UTC().Format(time.RFC3339)))
		if journal = append(journal, waiting[:min(n, maxNamedWaiting)]...); n > maxNamedWaiting {
			journal = append(journal, fmt.Sprintf("and %d more; the statement names them", n-maxNamedWaiting))
		}
	}
	// Somebody new since the challenge came with their own update and has no old credentials.
	// One who was erased since has an inactive entry without a profile.
	for _, id := range known {
		row := f.Directory[directoryKey(run.Issuer, id)]
		if row.Resource == nil && (row.Active || row.Revision == 0) && !run.lists(id) {
			authority = append(authority, id+" is not in the evidence and no update came for them; start a new run")
		}
	}
	for _, u := range accounts {
		if u.SSOSub == "" {
			continue
		}
		row, ok := f.Directory[directoryKey(run.Issuer, u.SSOSub)]
		if ok && row.Resource == nil && !row.Active && u.Active {
			authority = append(authority, "account "+u.ID+" is not what the directory says; run the repair again")
		}
		if !ok || row.Resource == nil {
			continue // named above, or in the list and not done
		}
		role := users.RoleUser
		if row.Active && HasAdminRole(row.Resource.Roles) {
			role = users.RoleAdmin
		}
		if u.Active != row.Active || row.Active && u.Role != role || paused[u.SSOSub] && !u.Paused {
			authority = append(authority, "account "+u.ID+" is not what the directory says; run the repair again")
		}
	}
	return journal, authority, floors, nil
}

// runInputs is everybody KyPost knows now, and a digest of their authority.
func (s *LifecycleStore) runInputs(run recoveryRun, settings SSOSettings, key []byte, accounts []users.User, f lifecycleFile) (NativeRecoveryChallenge, error) {
	ledger, err := s.loadNative()
	if err != nil {
		return NativeRecoveryChallenge{}, err
	}
	c, _, _, err := recoverySubjects(run.Epoch, settings, key, accounts, f, ledger, true)
	return c, err
}

func (r recoveryRunDoc) lists(id string) bool {
	_, ok := slices.BinarySearchFunc(r.People, id, func(p recoveryStart, id string) int { return strings.Compare(p.ID, id) })
	return ok
}

// PlanNativeRecoveryRunReleaseHeld is PlanNativeRestoreReleaseHeld for a run: statement is
// KyIdentity's signed list of the updates that are open now. The release changes no account and
// no directory entry; the repair has done that. Caller holds the same fences.
func (s *LifecycleStore) PlanNativeRecoveryRunReleaseHeld(ctx context.Context, root string, settings SSOSettings, key []byte, accounts []users.User, attempt *NativeRestoreReleaseAttempt, statement []byte, headers syncauth.Headers, actor string, now time.Time) (*NativeRestoreReleasePlan, error) {
	var refused *NativeRecoveryRefusedError
	hold, err := readRestoreHold(context.Background(), filepath.Join(root, NativeRestoreHoldFile))
	if err != nil {
		return nil, err
	}
	run, progress, err := s.openRecoveryRunHeld(ctx, root, settings, key, now)
	if err == nil && run.Epoch != hold.epoch {
		err = ErrNativeRecovery
	}
	if errors.As(err, &refused) {
		return nil, &NativeRestoreRefusedError{refused.Reasons}
	} else if err != nil {
		return nil, err
	}
	named, err := verifyRecoveryStatement(run.recoveryRun, key, statement, headers, now)
	if errors.As(err, &refused) {
		return nil, &NativeRestoreRefusedError{refused.Reasons}
	} else if err != nil {
		return nil, err
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	current, err := s.runInputs(run.recoveryRun, settings, key, accounts, f)
	if err != nil {
		return nil, &NativeRestoreRefusedError{[]string{"P2: " + uncomputedAuthority}}
	}
	journal, authority, floors, err := s.runReleaseReasons(ctx, f, run, progress, current.Subjects, accounts, named)
	if err != nil {
		return nil, err
	}
	var reasons []string
	add := func(id string, list []string) {
		for _, r := range list {
			reasons = append(reasons, id+": "+r)
		}
	}
	add("P1", journal)
	add("P2", authority)
	q, qualErr := attempt.q, attempt.qualErr
	var unqualified *NativeRestoreUnqualifiedError
	switch {
	case errors.As(qualErr, &unqualified):
		add("P3", unqualified.Reasons)
	case qualErr != nil:
		add("P3", []string{"restore qualification cannot be checked"})
	default:
		add("P7", s.nativeRestoreTokenFenceReasons(f, q, &NativeRecoveryChallenge{CreatedAt: run.CreatedAt}))
	}
	sum := sha256.Sum256(statement)
	digest := hex.EncodeToString(sum[:])
	var earlier *NativeRestoreReleaseRecord
	if attempt.interrupted(f, run.Epoch) {
		// The release of a run changes no account, and what it wrote before the rename only
		// tightens. So while the hold stands, a new attempt may take the place of a broken one.
		earlier = f.RestoreRelease
		why, err := interruptedRunRelease(root, run.recoveryRun, *earlier, digest)
		if err != nil {
			return nil, err
		}
		if why != "" {
			reasons = append(reasons, why)
		}
	}
	if len(reasons) != 0 {
		return nil, &NativeRestoreRefusedError{reasons}
	}
	return &NativeRestoreReleasePlan{
		Record: NativeRestoreReleaseRecord{Epoch: run.Epoch, Nonce: run.Nonce, ReceiptDigest: digest, AfterDigest: current.AuthorityDigest, Actor: actor, At: now, Resynced: true},
		s:      s, root: root, issuer: run.Issuer, floors: floors, rows: map[string]DirectoryState{}, attempt: attempt, hold: hold, prior: f.RestoreRelease, earlier: earlier, run: &progress,
	}, nil
}

// interruptedRunRelease says why the broken attempt earlier can't be replaced, "" if it can.
func interruptedRunRelease(root string, run recoveryRun, earlier NativeRestoreReleaseRecord, statement string) (string, error) {
	switch {
	case earlier.Nonce != run.Nonce || earlier.CompletedAt != nil || len(earlier.Deactivated)+len(earlier.Demoted) != 0:
		return "an earlier release attempt for this hold was interrupted; request a new challenge and fresh evidence", nil
	case earlier.ReceiptDigest == statement:
		return "an earlier release attempt with this statement was interrupted; get a new statement", nil
	}
	path := filepath.Join(root, NativeRestoreReleasedFile)
	if marked, err := vol.Exists(path); err != nil || !marked {
		return "", err
	}
	// One of another epoch belongs to a release before the restore.
	if epoch, err := readRestoreEpoch(context.Background(), path); err != nil {
		return "", err
	} else if epoch == run.Epoch {
		return "both the hold and its released marker exist; preserve the state and investigate", nil
	}
	return "", nil
}
