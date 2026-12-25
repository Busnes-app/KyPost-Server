package sso

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

type recoveryRunFixture struct {
	life     *LifecycleStore
	root     string
	settings SSOSettings
	ctx      context.Context
}

// newRecoveryRunFixture is a held restore whose directory knows n people, each at number 5. The
// directory fence is held until the test ends.
func newRecoveryRunFixture(t *testing.T, n int) recoveryRunFixture {
	t.Helper()
	dir := t.TempDir()
	fx := recoveryRunFixture{life: NewLifecycleStore(dir), root: dir, settings: SSOSettings{Enabled: true, IssuerURL: "https://id.test", ClientID: "kypost"}, ctx: t.Context()}
	if err := fsutil.PersistJSONFile(filepath.Join(dir, NativeRestoreHoldFile), map[string]any{"version": 1, "epoch": "12345678-1234-4123-8123-123456789abc"}); err != nil {
		t.Fatal(err)
	}
	if err := fx.life.saveNative(nativeAssignments{Accounts: map[string]NativeAssignment{}}); err != nil {
		t.Fatal(err)
	}
	f, err := fx.life.load()
	if err != nil {
		t.Fatal(err)
	}
	f.Directory = map[string]DirectoryState{}
	for i := range n {
		id := fmt.Sprintf("p%05d", i)
		f.Directory[directoryKey(fx.settings.IssuerURL, id)] = DirectoryState{Revision: 5, Digest: "d", Active: true, EventID: id}
	}
	if err := fx.life.persistLifecycle(f); err != nil {
		t.Fatal(err)
	}
	release, err := fx.life.LockDirectory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return fx
}

func (fx recoveryRunFixture) begin(t *testing.T) (recoveryRunDoc, []NativeRecoveryPartRequest) {
	t.Helper()
	fingerprint := sha256.Sum256(recoverySetKey)
	begun, err := fx.life.BeginNativeRecoverySetHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nil, "sys", hex.EncodeToString(fingerprint[:]), false)
	if err != nil {
		t.Fatal(err)
	}
	run, _, ok, err := fx.life.loadRecoveryRun(fx.ctx)
	if err != nil || !ok {
		t.Fatal("no run is open", err)
	}
	return run, begun.Requests
}

func (fx recoveryRunFixture) importPart(t *testing.T, run recoveryRunDoc, part int, change func(anyMap)) error {
	t.Helper()
	body, headers := signedPart(t, run.recoveryRun, run.People, part, time.Now(), change)
	return fx.life.ImportNativeRecoveryPartHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, body, headers)
}

func (fx recoveryRunFixture) status(t *testing.T) *NativeRecoveryRunStatus {
	t.Helper()
	st, err := fx.life.NativeRecoveryRun(fx.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func wantRefused(t *testing.T, err error, words string) {
	t.Helper()
	var refused *NativeRecoveryRefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), words) {
		t.Errorf("got %v, want a refusal with %q", err, words)
	}
}

func TestRecoveryRunImportsItsPartsInAnyOrder(t *testing.T) {
	fx := newRecoveryRunFixture(t, 1001)
	run, requests := fx.begin(t)
	if len(requests) != 2 || run.Count != 1001 || run.People[0].Start != 5 {
		t.Fatalf("%d requests for %d people, start %d", len(requests), run.Count, run.People[0].Start)
	}
	if err := fx.importPart(t, run, 2, nil); err != nil {
		t.Fatal(err)
	}
	if st := fx.status(t); !slices.Equal(st.MissingParts, []int{1}) {
		t.Fatalf("missing: %v", st.MissingParts)
	}
	// The same bytes again change nothing, other content is refused.
	at := time.Now()
	body, headers := signedPart(t, run.recoveryRun, run.People, 1, at, nil)
	for range 2 {
		if err := fx.life.ImportNativeRecoveryPartHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, body, headers); err != nil {
			t.Fatal(err)
		}
	}
	wantRefused(t, fx.importPart(t, run, 1, func(m anyMap) { m["subjects"].([]any)[0].(anyMap)["revision"] = 9 }), "imported already")
	if st := fx.status(t); len(st.MissingParts) != 0 || len(st.WithoutRecord) != 0 || st.People != 1001 {
		t.Fatalf("%+v", st)
	}
	other := fx.settings
	other.ClientID = "another"
	wantRefused(t, fx.life.ImportNativeRecoveryPartHeld(fx.ctx, fx.root, other, recoverySetKey, body, headers), "settings changed")
	if err := fsutil.PersistJSONFile(filepath.Join(fx.root, NativeRestoreHoldFile), map[string]any{"version": 1, "epoch": "22345678-1234-4123-8123-123456789abc"}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, fx.life.ImportNativeRecoveryPartHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, body, headers), "restored again")
}

// A new run ends the old one and starts above every number seen before: the directory's, the
// lasting floors', and those of the old run's evidence, applied or not.
func TestRecoveryRunReplacesTheOldOne(t *testing.T) {
	fx := newRecoveryRunFixture(t, 300)
	first, _ := fx.begin(t)
	if err := fx.importPart(t, first, 1, func(m anyMap) { m["subjects"].([]any)[1].(anyMap)["revision"] = 40 }); err != nil {
		t.Fatal(err)
	}
	f, err := fx.life.load()
	if err != nil {
		t.Fatal(err)
	}
	f.ReleaseFloors = map[string]NativeReleaseFloor{directoryKey(fx.settings.IssuerURL, "p00002"): {Revision: 50}}
	f.RecoveryFloors = map[string]int64{directoryKey(fx.settings.IssuerURL, "p00003"): 60}
	if err := fx.life.persistLifecycle(f); err != nil {
		t.Fatal(err)
	}
	second, _ := fx.begin(t)
	var got []int64
	for _, p := range second.People[:4] {
		got = append(got, p.Start)
	}
	if fmt.Sprint(got) != "[6 40 50 60]" || second.Nonce == first.Nonce {
		t.Fatalf("start numbers %v", got)
	}
	if st := fx.status(t); !slices.Equal(st.MissingParts, []int{1}) {
		t.Fatal("the old run's part counts for the new one")
	}
	wantRefused(t, fx.importPart(t, first, 1, nil), "another run")
	third, _ := fx.begin(t)
	if third.People[1].Start != 40 {
		t.Fatal("a number was lost after two runs")
	}
	if err := fx.life.endRecoveryRunHeld(fx.ctx); err != nil {
		t.Fatal(err)
	}
	if fx.status(t) != nil {
		t.Fatal("the run is still open")
	}
	wantRefused(t, fx.importPart(t, third, 1, nil), "no run is open")
}

func TestRecoveryRunClosesExactlyThePeopleWithoutARecord(t *testing.T) {
	fx := newRecoveryRunFixture(t, 300)
	run, _ := fx.begin(t)
	none := func(ids ...int) func(anyMap) {
		return func(m anyMap) {
			for _, i := range ids {
				p := m["subjects"].([]any)[i].(anyMap)
				p["revision"] = nil
				p["profile"].(anyMap)["active"] = false
			}
		}
	}
	confirm := func(nonce string, statement []byte, headers syncauth.Headers, ids ...string) error {
		return fx.life.CloseNativeRecoveryPeopleHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nonce, ids, statement, headers, func() error { return nil })
	}
	wantRefused(t, confirm(run.Nonce, nil, syncauth.Headers{}, "p00001"), "parts are missing")
	if err := fx.importPart(t, run, 1, none(1, 2, 3)); err != nil {
		t.Fatal(err)
	}
	active := true
	_, resource := recoveryPerson{ID: "p00003", Revision: 7, Profile: DirectoryUser{ID: "p00003", ExternalID: "p00003", UserName: "p00003", Active: &active, Roles: []byte(`[]`)}}.event()
	// Somebody who gets the app after the challenge is covered by that update.
	if _, err := fx.life.ApplyDirectoryUserHeld(fx.ctx, fx.settings.IssuerURL, syncauth.Event{ID: "given", Type: "user.updated", At: time.Now()}, resource, "given", func(context.Context) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if st := fx.status(t); !slices.Equal(st.WithoutRecord, []string{"p00001", "p00002"}) {
		t.Fatalf("without a record: %v", st.WithoutRecord)
	}
	for _, ids := range [][]string{nil, {"p00001"}, {"p00001", "p00002", "p00003"}, {"p00001", "p00004"}} {
		wantRefused(t, confirm(run.Nonce, nil, syncauth.Headers{}, ids...), "exactly")
	}
	wantRefused(t, confirm(strings.Repeat("cd", 32), nil, syncauth.Headers{}, "p00001", "p00002"), "another run")
	if err := confirm(run.Nonce, nil, syncauth.Headers{}, "p00002", "p00001"); err != nil {
		t.Fatal(err)
	}
	if st := fx.status(t); len(st.WithoutRecord) != 0 || !slices.Equal(st.Closed, []string{"p00001", "p00002"}) {
		t.Fatalf("%+v", st)
	}
	// An update nobody can settle: the statement names the person, and only then they can be closed.
	wantRefused(t, confirm(run.Nonce, nil, syncauth.Headers{}, "p00009"), "exactly")
	statement, headers := signRecovery(t, recoveryStatementEvent, run.Nonce+".release", time.Now(), anyMap{"version": 2, "issuer": run.Issuer, "systemId": run.SystemID, "nonce": run.Nonce, "issuedAt": time.Now(), "resyncQueued": true,
		"openCount": 2, "open": []any{anyMap{"id": "p00009", "state": "refused"}, anyMap{"id": "somebody-new", "state": "waiting"}}}, nil)
	if err := confirm(run.Nonce, statement, headers, "p00009"); err != nil {
		t.Fatal(err)
	}
	if st := fx.status(t); !slices.Equal(st.Closed, []string{"p00001", "p00002", "p00009"}) {
		t.Fatalf("%+v", st)
	}
	// Nobody has a record: that is the pairing.
	run, _ = fx.begin(t)
	all := make([]int, 300)
	ids := make([]string, 300)
	for i := range all {
		all[i], ids[i] = i, fmt.Sprintf("p%05d", i)
	}
	if err := fx.importPart(t, run, 1, none(all...)); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, confirm(run.Nonce, nil, syncauth.Headers{}, ids...), "pairing is wrong")
}

func TestRecoveryRunRefusesTooManyPeople(t *testing.T) {
	fx := newRecoveryRunFixture(t, nativeRecoveryPeople+1)
	fingerprint := sha256.Sum256(recoverySetKey)
	_, err := fx.life.BeginNativeRecoverySetHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nil, "sys", hex.EncodeToString(fingerprint[:]), false)
	wantRefused(t, err, "10001 people")
}

// repair runs the whole repair, with an installation that adds nothing.
func (fx recoveryRunFixture) repair(t *testing.T) {
	t.Helper()
	if _, err := fx.life.RequestNativeRecoveryRunRepairHeld(fx.ctx, fx.root, fx.settings, recoverySetKey); err != nil {
		t.Fatal(err)
	}
	r, err := fx.life.NativeRecoveryRepairOpen(fx.ctx)
	if err != nil || r == nil {
		t.Fatal("no repair is open", err)
	}
	steps := NativeRecoveryRepairSteps{
		Admit:   func(context.Context, *DirectoryUser, string, string) (bool, error) { return false, nil },
		Account: func(context.Context, DirectoryUser, bool, bool) (bool, error) { return false, nil },
		Deleted: func() error { return nil },
		End:     func(context.Context) error { return nil },
	}
	for _, i := range r.Order {
		if err := fx.life.RepairNativeRecoveryPersonHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, r, i, steps); err != nil {
			t.Fatal(r.Subject(i), err)
		}
	}
}

// update delivers an ordinary directory update.
func (fx recoveryRunFixture) update(t *testing.T, id string, revision int64, active bool) {
	t.Helper()
	_, resource := recoveryPerson{ID: id, Revision: revision, Profile: DirectoryUser{ID: id, ExternalID: id, UserName: id, Active: &active, Roles: []byte(`[]`)}}.event()
	event := syncauth.Event{ID: fmt.Sprint(id, ".", revision), Type: "user.updated", At: time.Now()}
	if got, err := fx.life.ApplyDirectoryUserHeld(fx.ctx, fx.settings.IssuerURL, event, resource, event.ID, func(context.Context) (bool, error) { return false, nil }); err != nil || got != DirectoryApplied {
		t.Fatal(got, err)
	}
}

// reasons is what stands against the release while KyIdentity still has the updates of named.
func (fx recoveryRunFixture) reasons(t *testing.T, named map[string]string) string {
	t.Helper()
	run, progress, ok, err := fx.life.loadRecoveryRun(fx.ctx)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	f, err := fx.life.load()
	if err != nil {
		t.Fatal(err)
	}
	var known []string
	for _, row := range f.Directory {
		if row.Resource != nil {
			known = append(known, row.Resource.ID)
		}
	}
	journal, authority, _, err := fx.life.runReleaseReasons(fx.ctx, f, run, progress, known, nil, named)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(append(journal, authority...), "; ")
}

// Somebody added after the backup is known only once their update came, and even then a second
// one, which may take their access away, holds the release.
func TestRecoveryRunWaitsForPeopleItDoesNotList(t *testing.T) {
	fx := newRecoveryRunFixture(t, 3)
	run, _ := fx.begin(t)
	if err := fx.importPart(t, run, 1, nil); err != nil {
		t.Fatal(err)
	}
	fx.repair(t)
	want := func(when string, named map[string]string, reason string) {
		t.Helper()
		if got := fx.reasons(t, named); reason == "" && got != "" || !strings.Contains(got, reason) {
			t.Errorf("%s: %q, want %q", when, got, reason)
		}
	}
	open := map[string]string{"added-later": "waiting"}
	want("nothing open", nil, "")
	want("the first update is open", open, "added-later, who is not in this run, has not arrived (waiting)")
	fx.update(t, "added-later", 7, true)
	want("the first arrived, a second is open", open, "added-later, who is not in this run, has not arrived (waiting)")
	fx.update(t, "added-later", 8, false)
	want("both arrived", nil, "")
	want("an update of somebody listed", map[string]string{"p00001": "failing"}, "p00001 has not arrived (failing)")
}

// The resync sends everybody's update again: whatever its number, it doesn't undo the evidence.
func TestRecoveryRunGoesOnWithTheUpdatesOfItsResync(t *testing.T) {
	fx := newRecoveryRunFixture(t, 3)
	run, _ := fx.begin(t)
	fx.update(t, "p00000", 20, true) // before the part was signed
	if err := fx.importPart(t, run, 1, func(m anyMap) {
		for i, s := range m["subjects"].([]any) {
			s.(anyMap)["revision"] = 30 + i
		}
	}); err != nil {
		t.Fatal(err)
	}
	fx.repair(t)
	if covered, err := fx.life.CoveredByRecoveryEvidence(fx.settings.IssuerURL, "p00001", 25); err != nil || !covered {
		t.Errorf("an update from before the part: covered %v %v", covered, err)
	}
	fx.update(t, "p00001", 40, true) // first tried after it
	if got := fx.reasons(t, nil); got != "" {
		t.Errorf("%q", got)
	}
}

// A confirmation that somebody has no access is not for good: their next update opens them.
func TestRecoveryRunClosedPersonOpensAgain(t *testing.T) {
	for _, when := range []string{"before the repair", "after the repair"} {
		fx := newRecoveryRunFixture(t, 3)
		run, _ := fx.begin(t)
		if err := fx.importPart(t, run, 1, func(m anyMap) {
			p := m["subjects"].([]any)[1].(anyMap)
			p["revision"] = nil
			p["profile"].(anyMap)["active"] = false
		}); err != nil {
			t.Fatal(err)
		}
		if err := fx.life.CloseNativeRecoveryPeopleHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, run.Nonce, []string{"p00001"}, nil, syncauth.Headers{}, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if when == "before the repair" {
			fx.update(t, "p00001", 6, true)
			fx.repair(t)
		} else {
			fx.repair(t)
			if d, _, err := fx.life.Directory(fx.settings.IssuerURL, "p00001"); err != nil || d.Active {
				t.Fatalf("closed: %+v %v", d, err)
			}
			if got := fx.reasons(t, nil); got != "" {
				t.Errorf("closed: %q", got)
			}
			fx.update(t, "p00001", 6, true)
		}
		if d, _, err := fx.life.Directory(fx.settings.IssuerURL, "p00001"); err != nil || !d.Active || d.Revision != 6 {
			t.Errorf("%s: %+v %v", when, d, err)
		}
		if got := fx.reasons(t, nil); got != "" {
			t.Errorf("%s: %q", when, got)
		}
	}
}

// Two servers can work on one repair for a moment. What one of them reports as failed is left
// out when the other has done it since.
func TestRecoveryRunFailureOfSomebodyDone(t *testing.T) {
	fx := newRecoveryRunFixture(t, 2)
	run, _ := fx.begin(t)
	if err := fx.importPart(t, run, 1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.life.RequestNativeRecoveryRunRepairHeld(fx.ctx, fx.root, fx.settings, recoverySetKey); err != nil {
		t.Fatal(err)
	}
	late, err := fx.life.NativeRecoveryRepairOpen(fx.ctx)
	if err != nil || late == nil {
		t.Fatal("no repair is open", err)
	}
	fx.repair(t)
	if err := fx.life.RecordNativeRecoveryFailuresHeld(fx.ctx, late, map[string]string{"p00001": "busy"}); err != nil {
		t.Fatal(err)
	}
	if st := fx.status(t); st.RepairedAt == nil || len(st.Failed) != 0 {
		t.Fatalf("%+v", st)
	}
}

// A server that lost its lock without noticing must not write its old progress over a newer
// one: that could drop a confirmation or call a repair finished that was started again.
func TestTableRecoveryProgressKeepsTheNewerOne(t *testing.T) {
	dbbackend.RequirePostgres(t)
	dir, other := t.TempDir(), t.TempDir()
	t.Setenv("STATE_DIR", dir)
	dbbackend.FreshDatabaseForTest(t)
	db, err := volumes.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	table, err := vol.NewTable(db, "state", vol.TableOptions{MasterKey: bytes.Repeat([]byte{6}, 32), Org: func(context.Context, string) (string, error) { return "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, other} {
		release, err := vol.Mount(d, table)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	frozen, live := NewLifecycleStore(dir), NewLifecycleStore(other)
	if err := live.writeRecoveryDoc(t.Context(), recoveryProgressFile, recoveryProgress{Nonce: "n"}); err != nil {
		t.Fatal(err)
	}
	old, ok, err := frozen.readRecoveryProgress(t.Context())
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	now, _, err := live.readRecoveryProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now.Closed = []recoveryStart{{ID: "p", Start: 5}}
	if err := live.writeRecoveryProgress(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	old.setDone(0, true)
	old.CompletedAt = &at
	if err := frozen.writeRecoveryProgress(t.Context(), old); !errors.Is(err, vol.ErrStale) {
		t.Fatal("an old progress was written:", err)
	}
	if got, _, err := live.readRecoveryProgress(t.Context()); err != nil || len(got.Closed) != 1 || got.CompletedAt != nil || got.done(0) {
		t.Fatalf("%+v %v", got, err)
	}
}

// inactive makes the part's person at i somebody inactive, as KyIdentity states it: no roles.
func inactive(i int, reason string, deleted bool) func(anyMap) {
	return func(m anyMap) {
		p := m["subjects"].([]any)[i].(anyMap)
		p["profile"] = anyMap{"id": p["id"], "externalId": p["id"], "active": false, "roles": []any{}}
		if reason != "" {
			p["profile"].(anyMap)["ky_reason"] = reason
		}
		if deleted {
			p["deleted"] = true
		}
	}
}

// Evidence says of nobody inactive which roles they have. For somebody who is only paused that
// takes none away: the repair asks for the ones they had.
func TestRecoveryRunPauseKeepsRoles(t *testing.T) {
	for _, c := range []struct {
		reason  string
		deleted bool
		stated  bool // the empty list is meant
	}{{"org_not_active", false, false}, {"", false, false}, {"something_new", false, false}, {"access_ended", false, true}, {"access_ended", true, true}} {
		fx := newRecoveryRunFixture(t, 2)
		run, _ := fx.begin(t)
		if err := fx.importPart(t, run, 1, inactive(0, c.reason, c.deleted)); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.life.RequestNativeRecoveryRunRepairHeld(fx.ctx, fx.root, fx.settings, recoverySetKey); err != nil {
			t.Fatal(err)
		}
		r, err := fx.life.NativeRecoveryRepairOpen(fx.ctx)
		if err != nil || r == nil {
			t.Fatal("no repair is open", err)
		}
		asked := false
		steps := NativeRecoveryRepairSteps{
			Admit: func(_ context.Context, u *DirectoryUser, _, reason string) (bool, error) {
				if reason != "" {
					if asked = true; (u.Roles != nil) != c.stated {
						t.Errorf("%+v: roles %s", c, u.Roles)
					}
				}
				return false, nil
			},
			Account: func(context.Context, DirectoryUser, bool, bool) (bool, error) { return false, nil },
			Deleted: func() error { return nil },
			End:     func(context.Context) error { return nil },
		}
		if err := fx.life.RepairNativeRecoveryPersonHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, r, 0, steps); err != nil || !asked {
			t.Fatal(asked, err)
		}
	}
}

// The release believes each person's own mark, not only the date the repair was finished, and
// no account that is open while the directory has nothing but an inactive number.
func TestRecoveryRunReleaseChecksEverybody(t *testing.T) {
	fx := newRecoveryRunFixture(t, 3)
	run, _ := fx.begin(t)
	if err := fx.importPart(t, run, 1, nil); err != nil {
		t.Fatal(err)
	}
	fx.repair(t)
	if got := fx.reasons(t, nil); got != "" {
		t.Fatal(got)
	}
	_, progress, _, err := fx.life.loadRecoveryRun(fx.ctx)
	if err != nil {
		t.Fatal(err)
	}
	progress.setDone(1, false)
	if err := fx.life.writeRecoveryProgress(fx.ctx, progress); err != nil {
		t.Fatal(err)
	}
	if got := fx.reasons(t, nil); !strings.Contains(got, "p00001 has not been repaired") {
		t.Errorf("%q", got)
	}
	f, err := fx.life.load()
	if err != nil {
		t.Fatal(err)
	}
	f.Directory[directoryKey(run.Issuer, "p00002")] = DirectoryState{Revision: 9, Digest: "d", EventID: "e"}
	_, authority, _, err := fx.life.runReleaseReasons(fx.ctx, f, run, progress, nil, []users.User{{ID: "account-2", SSOSub: "p00002", Active: true}}, nil)
	if err != nil || !slices.ContainsFunc(authority, func(r string) bool { return strings.HasPrefix(r, "account account-2 is not") }) {
		t.Errorf("%v %v", authority, err)
	}
}

// Whatever can't be read is named, up to 20; what nobody has looked at is not called unreadable.
func TestQualificationNamesOnlyWhatItRead(t *testing.T) {
	fx := newRecoveryRunFixture(t, 1)
	for i := range 30 {
		dir := filepath.Join(fx.root, nativeMailboxesDir, fmt.Sprintf("box-%02d", i), "mailbox")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mailbox.db"), []byte("no database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	all := func(ctx context.Context) (named int, reasons string, cause error) {
		_, err := fx.life.CheckNativeRestoreQualification(ctx, fx.root)
		var u *NativeRestoreUnqualifiedError
		if !errors.As(err, &u) {
			t.Fatal(err)
		}
		reasons = strings.Join(u.Reasons, "; ")
		return strings.Count(reasons, "cannot be read"), reasons, u.Cause
	}
	named, reasons, cause := all(fx.ctx)
	if named != 20 || !strings.Contains(reasons, "stopped before") || cause == nil || !strings.Contains(cause.Error(), "box-00") {
		t.Errorf("%d named: %s, cause %v", named, reasons, cause)
	}
	over, cancel := context.WithCancel(fx.ctx)
	cancel()
	if named, reasons, _ = all(over); named != 0 || !strings.Contains(reasons, "stopped before") {
		t.Errorf("out of time, %d named: %s", named, reasons)
	}
}

// Somebody who joined after the challenge and was erased since keeps an inactive entry without
// a profile. Their update came, so they hold up nothing; one with no entry at all does.
func TestRecoveryRunErasedNewcomerHoldsUpNothing(t *testing.T) {
	fx := newRecoveryRunFixture(t, 2)
	run, _ := fx.begin(t)
	if err := fx.importPart(t, run, 1, nil); err != nil {
		t.Fatal(err)
	}
	fx.repair(t)
	doc, progress, _, err := fx.life.loadRecoveryRun(fx.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fx.life.load()
	if err != nil {
		t.Fatal(err)
	}
	f.Directory[directoryKey(run.Issuer, "erased")] = DirectoryState{Revision: 9, Digest: "d", EventID: "e"}
	journal, authority, _, err := fx.life.runReleaseReasons(fx.ctx, f, doc, progress, []string{"erased", "unheard-of"}, nil, nil)
	if err != nil || len(journal) != 0 || len(authority) != 1 || !strings.HasPrefix(authority[0], "unheard-of is not in the evidence") {
		t.Fatal(journal, authority, err)
	}
}

// Closing somebody never lowers their number, and nothing of theirs is touched then.
func TestCloseDirectoryKeepsANewerUpdate(t *testing.T) {
	fx := newRecoveryRunFixture(t, 1)
	fx.update(t, "p00000", 20, true)
	touched := false
	u := DirectoryUser{ID: "p00000", ExternalID: "p00000", Active: new(false)}
	err := fx.life.closeDirectoryHeld(fx.ctx, fx.settings.IssuerURL, u, 19, false, func() (bool, error) { touched = true; return false, nil })
	wantRefused(t, err, "newer update of p00000")
	if d, _, err := fx.life.Directory(fx.settings.IssuerURL, "p00000"); err != nil || touched || !d.Active || d.Revision != 20 {
		t.Fatalf("%+v touched=%v %v", d, touched, err)
	}
}
