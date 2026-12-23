package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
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
	requests, _, err := fx.life.BeginNativeRecoverySetHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nil, "sys", hex.EncodeToString(fingerprint[:]))
	if err != nil {
		t.Fatal(err)
	}
	run, _, ok, err := fx.life.loadRecoveryRun(fx.ctx)
	if err != nil || !ok {
		t.Fatal("no run is open", err)
	}
	return run, requests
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
		return fx.life.CloseNativeRecoveryPeopleHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nonce, ids, statement, headers)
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
	statement, headers := signRecovery(t, recoveryStatementEvent, run.Nonce+".release", time.Now(), anyMap{"version": 2, "issuer": run.Issuer, "systemId": run.SystemID, "nonce": run.Nonce, "issuedAt": time.Now(),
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
	_, _, err := fx.life.BeginNativeRecoverySetHeld(fx.ctx, fx.root, fx.settings, recoverySetKey, nil, "sys", hex.EncodeToString(fingerprint[:]))
	wantRefused(t, err, "10001 people")
}
