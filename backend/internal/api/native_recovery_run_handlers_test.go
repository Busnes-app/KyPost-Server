package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// recoverySigner stands in for KyIdentity: what it knows about each person, and the signatures.
type recoverySigner struct {
	t      *testing.T
	issuer string
	people map[string]map[string]any // the update's body; nil for no record
	gone   map[string]bool           // deleted accounts
	next   int64
}

func (k *recoverySigner) sign(eventType, id string, at time.Time, body any) map[string]any {
	k.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		k.t.Fatal(err)
	}
	h, err := syncauth.Sign([]byte(testSyncKey), at, eventType, id, raw)
	if err != nil {
		k.t.Fatal(err)
	}
	return map[string]any{"bodyBase64": base64.StdEncoding.EncodeToString(raw), "signature": h.Signature, "timestamp": h.Timestamp, "eventType": h.EventType, "eventId": h.EventID}
}

func (k *recoverySigner) part(r sso.NativeRecoveryPartRequest) map[string]any {
	now := time.Now().UTC()
	var subjects []any
	for _, id := range r.Subjects {
		profile := map[string]any{"id": id, "externalId": id, "active": false, "roles": []any{}}
		var revision any
		if u := k.people[id]; u != nil {
			k.next++
			revision = k.next
			profile["org_id"] = u["org_id"]
			if u["active"] == true {
				for _, field := range []string{"active", "userName", "roles", "emails"} {
					profile[field] = u[field]
				}
			} else if u["ky_reason"] != nil {
				profile["ky_reason"] = u["ky_reason"]
			}
		}
		person := map[string]any{"id": id, "revision": revision, "profile": profile}
		if k.gone[id] {
			person["deleted"] = true
		}
		subjects = append(subjects, person)
	}
	return k.sign("recovery.evidence.part", fmt.Sprintf("%s.%d", r.Nonce, r.Part), now, map[string]any{"version": 2, "issuer": k.issuer, "systemId": "paired-system", "nonce": r.Nonce,
		"part": r.Part, "parts": r.Parts, "setCount": r.SetCount, "setSha256": r.SetSHA256, "issuedAt": now, "expiresAt": now.Add(time.Hour), "subjects": subjects})
}

func (k *recoverySigner) statement(nonce string, resync bool, open map[string]string) map[string]any {
	now := time.Now().UTC()
	list := []any{}
	for id, state := range open {
		list = append(list, map[string]any{"id": id, "state": state})
	}
	return k.sign("recovery.release", nonce+".release", now, map[string]any{"version": 2, "issuer": k.issuer, "systemId": "paired-system", "nonce": nonce, "issuedAt": now, "resyncQueued": resync, "openCount": len(open), "open": list})
}

// update delivers the person's ordinary update.
func (k *recoverySigner) update(srv *Server, id string) *httptest.ResponseRecorder {
	k.t.Helper()
	k.next++
	u := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}}
	for field, v := range k.people[id] {
		u[field] = v
	}
	u["meta"] = map[string]any{"version": fmt.Sprintf(`W/"%d"`, k.next)}
	return postDirectory(k.t, srv, testSyncKey, "user.updated", fmt.Sprintf("ev-%s-%d", id, k.next), int(k.next), u)
}

// recoveryCell is a restored hosted cell with native mail held, and its KyIdentity.
type recoveryCell struct {
	*purgeFixture
	t     *testing.T
	kid   *recoverySigner
	staff users.User
}

// before adds people while the cell is still open.
func newRecoveryCell(t *testing.T, before ...func(*purgeFixture)) *recoveryCell {
	t.Helper()
	if dbbackend.Postgres() { // the release reads every store in the database, so no other test's
		dirs := filepath.Dir(t.TempDir())
		t.Setenv("STATE_DIR", dirs)
		t.Setenv("CONFIG_DIR", dirs)
		dbbackend.FreshDatabaseForTest(t)
	}
	px := newPurgeFixture(t)
	for _, add := range before {
		add(px)
	}
	srv, ctx := px.srv, t.Context()
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-staff", 1, orgUser("staff-1", staffOrg, true, "kypost.admin")))
	staff, err := srv.users.GetBySSOSub("staff-1")
	if err != nil {
		t.Fatal(err)
	}
	if staff, err = srv.users.ClearMustChangePassword(staff.ID); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_NATIVE_RESTORE_RELEASE", "true")
	epoch := heldAfterRestore(t, px)
	setOrg(t, px.db, orgA, "active", true, `{}`)
	setOrg(t, px.db, orgB, "active", true, `{}`)
	if err := tenancy.RecordRestoreRead(ctx, px.db, epoch, time.Now()); err != nil {
		t.Fatal(err)
	}
	restored, err := srv.ssoLifecycle.NativeRestoreMailboxes(srv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pg, qualified := dbbackend.Postgres(), time.Now()
	for _, m := range restored {
		path := filepath.Join(m.Dir, "mailbox", "mailbox.db")
		if !pg {
			err = mailbox.RotateRestoredMessageReferences(path, m.Source)
		} else if db, oerr := dbbackend.Open(path, dbbackend.Options{Kind: mailbox.Kind}); oerr != nil {
			err = oerr
		} else {
			err = errors.Join(mailbox.FenceRestored(ctx, db, m.Source), db.Close())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if pg {
		// The release looks for data from before the restore. These tests keep their phones and
		// sessions, so for them it was long ago; fence-restored-database has its own tests.
		qualified = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := srv.users.ClearRestoredCredentials(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.ssoLifecycle.RecordNativeRestoreQualification(srv.stateDir, qualified); err != nil {
		t.Fatal(err)
	}
	if pg {
		err = srv.ssoLifecycle.FenceRestoredTokens()
	} else {
		var all []users.User
		if all, err = srv.users.List(); err == nil {
			err = srv.ssoLifecycle.FenceRestoredNativeTokens(srv.stateDir, all)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	kid := &recoverySigner{t: t, issuer: srv.ssoStore.Load().IssuerURL, next: 100, gone: map[string]bool{}, people: map[string]map[string]any{
		"member-a": orgUser("member-a", orgA, true), "member-a2": orgUser("member-a2", orgA, true), "member-b": orgUser("member-b", orgB, true),
		"staff-1": orgUser("staff-1", staffOrg, true, "kypost.admin"),
	}}
	return &recoveryCell{purgeFixture: px, t: t, kid: kid, staff: staff}
}

func (c *recoveryCell) call(path string, body map[string]any) *httptest.ResponseRecorder {
	c.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.staffCall(c.staff, http.MethodPost, "/api/admin/native-recovery/"+path, string(raw), "")
}

func (c *recoveryCell) begin() sso.NativeRecoveryRunRequest {
	c.t.Helper()
	fingerprint := sha256.Sum256([]byte(testSyncKey))
	w := c.call("challenge", map[string]any{"systemId": "paired-system", "keyFingerprint": hex.EncodeToString(fingerprint[:])})
	var answer struct{ Run *sso.NativeRecoveryRunRequest }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer.Run == nil {
		c.t.Fatal("challenge", w.Code, w.Body)
	}
	return *answer.Run
}

func (c *recoveryCell) want(w *httptest.ResponseRecorder, code int, words ...string) {
	c.t.Helper()
	for _, word := range words {
		if !strings.Contains(w.Body.String(), word) {
			c.t.Errorf("answer without %q", word)
		}
	}
	if w.Code != code || c.t.Failed() {
		c.t.Fatalf("got %d, want %d: %s", w.Code, code, w.Body)
	}
}

func (c *recoveryCell) status() *sso.NativeRecoveryRunStatus {
	c.t.Helper()
	return c.fullStatus().Run
}

func (c *recoveryCell) fullStatus() (st sso.NativeRestoreReleaseStatus) {
	c.t.Helper()
	w := c.staffCall(c.staff, http.MethodGet, "/api/admin/native-recovery/status", "", "")
	if w.Code == http.StatusUnauthorized {
		// The run just repaired this administrator too, which ends their session: sign in again.
		w = c.staffCall(c.staff, http.MethodGet, "/api/admin/native-recovery/status", "", "")
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Run == nil {
		c.t.Fatal("status", w.Code, w.Body)
	}
	return st
}

func (c *recoveryCell) repair() {
	c.t.Helper()
	c.want(c.call("repair", map[string]any{}), http.StatusAccepted, `"repairRequested":true`)
	c.srv.repairRecoveryRun(c.t.Context())
}

func (c *recoveryCell) user(sub string) users.User {
	c.t.Helper()
	u, err := c.srv.users.GetBySSOSub(sub)
	if err != nil {
		c.t.Fatal(sub, err)
	}
	return u
}

// TestRecoveryRunReleasesAHostedCell: a run from the challenge to the release. After the backup
// one member was deleted, one joined and one lost their record; everybody else is unchanged.
func TestRecoveryRunReleasesAHostedCell(t *testing.T) {
	c := newRecoveryCell(t)
	srv := c.srv
	c.want(c.call("part", map[string]any{}), http.StatusConflict, "no run is open")
	run := c.begin()
	if run.People != 4 || len(run.Requests) != 1 || !slices.Equal(run.Requests[0].Subjects, []string{"member-a", "member-a2", "member-b", "staff-1"}) {
		t.Fatalf("%+v", run)
	}
	c.kid.people["member-a"] = map[string]any{"id": "member-a", "org_id": orgA, "active": false}
	c.kid.gone["member-a"] = true
	c.kid.people["member-a2"] = nil
	c.want(c.call("repair", map[string]any{}), http.StatusConflict, "parts are missing: [1]")
	part := c.kid.part(run.Requests[0])
	c.want(c.call("part", part), 200, `"restoreHeld":true`)
	c.want(c.call("part", part), 200) // the same again
	c.want(c.call("part", c.kid.part(run.Requests[0])), http.StatusConflict, "imported already")
	if st := c.status(); len(st.MissingParts) != 0 || !slices.Equal(st.WithoutRecord, []string{"member-a2"}) || st.SecondsLeft < 3000 {
		t.Fatalf("%+v", st)
	}

	// Nobody without a record is forgotten, and only the exact list closes them.
	c.want(c.call("repair", map[string]any{}), http.StatusConflict, "member-a2")
	for _, people := range [][]string{{}, {"member-b"}, {"member-a2", "member-b"}} {
		c.want(c.call("confirm", map[string]any{"nonce": run.Nonce, "people": people}), http.StatusConflict, "exactly these people")
	}
	c.want(c.call("confirm", map[string]any{"nonce": strings.Repeat("0", 64), "people": []string{"member-a2"}}), http.StatusConflict, "another run")
	c.want(c.call("confirm", map[string]any{"nonce": run.Nonce, "people": []string{"member-a2"}}), 200)
	audit, err := srv.globalStore.RecentBackupAudit(5)
	if err != nil || len(audit) != 1 || audit[0].Action != "admin.native_recovery_confirm" || audit[0].Actor != c.staff.ID || !strings.Contains(audit[0].Details, "member-a2") {
		t.Fatalf("%+v %v", audit, err)
	}

	// The repair ends every credential of everybody and gives each person the signed state.
	c.repair()
	if st := c.status(); st.Repaired != 4 || st.RepairedAt == nil || len(st.Failed) != 0 || len(st.AddressChanged) != 0 {
		t.Fatalf("%+v", st)
	}
	for sub, active := range map[string]bool{"member-a": false, "member-a2": true, "member-b": true, "staff-1": true} {
		if u := c.user(sub); u.Active != active || u.Paused != (sub == "member-a2") {
			t.Errorf("%s: active is %v, paused %v", sub, u.Active, u.Paused)
		}
	}
	for _, m := range []orgMember{c.a, c.other, c.b} {
		if _, live, err := srv.lookupSession(t.Context(), "session-"+m.ID); live || err != nil {
			t.Error("an old session survived", m.SSOSub, err)
		}
		// The server itself opens no mailbox store while mail is held.
		store, err := state.OpenNative(srv.userStateDir(m.ID), m.NativeMailboxSource)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if devices, err := store.ListNativeDevicesStrict(); err != nil || len(devices) != 0 {
			t.Error("a phone survived", m.SSOSub, err)
		}
		if tokens, err := srv.globalStore.AgentTokens(t.Context(), m.ID); err != nil || len(tokens) != 0 {
			t.Error("an agent token survived", m.SSOSub, err)
		}
	}
	// An older update arrives late: the evidence covers it.
	next := c.kid.next
	c.kid.next = 50
	if got := directoryStatus(t, c.kid.update(srv, "member-b")); got != "superseded" {
		t.Fatal(got)
	}
	c.kid.next = next

	release := func(resync bool, open map[string]string) *httptest.ResponseRecorder {
		return c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, resync, open)})
	}
	c.want(c.call("release", map[string]any{}), http.StatusConflict, "not a signed statement")
	if dbbackend.Postgres() { // a store the release can't read is named, never passed over
		path := filepath.Join(srv.userStateDir(c.b.ID), "state.db")
		db := openTestStateDB(t, path)
		if _, err := db.Exec(`ALTER TABLE native_devices RENAME TO away`); err != nil {
			t.Fatal(err)
		}
		_, name, err := dbbackend.SchemaName(path)
		if err != nil {
			t.Fatal(err)
		}
		c.want(release(true, nil), http.StatusConflict, "can't be read", name)
		if !releaseHeld(t, srv) {
			t.Fatal("released past a store it could not read")
		}
		if _, err := db.Exec(`ALTER TABLE away RENAME TO native_devices`); err != nil {
			t.Fatal(err)
		}
	}
	c.want(release(false, nil), http.StatusConflict, "has not queued the resync")
	// member-new isn't in the backup, and nobody but KyIdentity knows it.
	c.kid.people["member-new"] = orgUser("member-new", orgB, true)
	c.want(release(true, map[string]string{"member-new": "waiting"}), http.StatusConflict, "updates of 1 people have not arrived", "member-new, who is not in this run")
	directoryStatus(t, c.kid.update(srv, "member-new"))
	c.want(release(true, map[string]string{"member-new": "failing"}), http.StatusConflict, "member-new, who is not in this run")
	if !releaseHeld(t, srv) {
		t.Fatal("the hold is gone")
	}
	// The confirmed person may stay open; nobody else.
	c.want(release(true, map[string]string{"member-a2": "refused"}), 200, `"released":true`)
	if releaseHeld(t, srv) {
		t.Fatal("still held")
	}
	if err := srv.reconcileNativeSubject(t.Context(), c.kid.issuer, "member-new"); err != nil {
		t.Fatal(err)
	}
	if u := c.user("member-new"); !u.Active || u.NativeMailboxSource == "" {
		t.Fatalf("%+v", u)
	}
	// The run is gone with its evidence.
	for _, name := range []string{"native-recovery-run.json", "native-recovery-part-1.json", "native-recovery-progress.json"} {
		if matches, _ := filepath.Glob(filepath.Join(srv.configDir, name)); len(matches) != 0 {
			t.Error(name, "was kept")
		}
	}
	c.want(c.call("part", part), http.StatusConflict, "no run is open")
	// A later update opens the closed person again.
	c.kid.people["member-a2"] = orgUser("member-a2", orgA, true)
	directoryStatus(t, c.kid.update(srv, "member-a2"))
	if u := c.user("member-a2"); !u.Active || u.Paused {
		t.Fatal("a newer update did not open the account")
	}
}

// TestRecoveryRunOutOfTimeOpensNothing: when the time is over, no step works any more and the
// hold stands.
func TestRecoveryRunOutOfTimeOpensNothing(t *testing.T) {
	c := newRecoveryCell(t)
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	path := filepath.Join(c.srv.configDir, "native-recovery-run.json")
	expireRecoveryRun(t, path)
	statement := c.kid.statement(run.Nonce, true, nil)
	c.want(c.call("release", map[string]any{"statement": statement}), http.StatusConflict, "the run ended at")
	c.want(c.call("repair", map[string]any{}), http.StatusConflict, "the run ended at")
	c.want(c.call("part", c.kid.part(run.Requests[0])), http.StatusConflict, "no run is open")
	c.want(c.call("confirm", map[string]any{"nonce": run.Nonce, "people": []string{"member-b"}}), http.StatusConflict, "the run ended at")
	if st := c.status(); st.SecondsLeft != 0 {
		t.Fatalf("%+v", st)
	}
	if !releaseHeld(t, c.srv) {
		t.Fatal("the hold is gone")
	}
	if err := c.srv.reconcileNativeSubject(t.Context(), c.kid.issuer, "member-b"); !errors.Is(err, sso.ErrNativeRestoreHold) {
		t.Fatal("a mailbox opened:", err)
	}
}

// TestRecoveryRunRepairGoesOn: a person who fails is named, doesn't stop the others and is
// done with the next pass.
func TestRecoveryRunRepairGoesOn(t *testing.T) {
	c := newRecoveryCell(t)
	c.kid.people["member-a"]["org_id"] = orgB // never a silent move
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	if st := c.status(); st.Repaired != 3 || st.RepairedAt != nil || !strings.Contains(st.Failed["member-a"], "bound to another org") || len(st.Failed) != 1 {
		t.Fatalf("%+v", st)
	}
	if u := c.user("member-a"); u.OrgID != orgA {
		t.Fatal("moved to", u.OrgID)
	}
	mailboxesRead := func() bool { // P3 reads every mailbox, so it waits until the repair is done
		all := c.fullStatus().Preconditions
		return !all[slices.IndexFunc(all, func(p sso.NativeRestoreReleaseCheck) bool { return p.ID == "P3" })].CheckedAtRelease
	}
	if mailboxesRead() {
		t.Fatal("the status reads every mailbox during the repair")
	}
	c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), http.StatusConflict, "the repair is not finished")
	// Their own newer update settles it.
	c.kid.people["member-a"]["org_id"] = orgA
	directoryStatus(t, c.kid.update(c.srv, "member-a"))
	c.srv.repairRecoveryRun(t.Context())
	if st := c.status(); st.Repaired != 3 {
		t.Fatalf("the evidence still names another organisation: %+v", st)
	}
	// The loop in the provisioning worker does the same.
	run = c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.want(c.call("repair", map[string]any{}), http.StatusAccepted)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { c.srv.StartNativeProvisioning(ctx); close(done) }()
	for deadline := time.Now().Add(20 * time.Second); c.status().RepairedAt == nil && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if st := c.status(); st.RepairedAt == nil || len(st.Failed) != 0 || !mailboxesRead() {
		t.Fatalf("%+v", st)
	}
}

// TestRecoveryRunLogNamesNobody: a person who can't be repaired is in the log with the cause,
// but without the names and addresses the cause quotes, and in the status without the cause.
func TestRecoveryRunLogNamesNobody(t *testing.T) {
	c := newRecoveryCell(t)
	logs := &syncBuffer{}
	logger, err := logging.NewWithOutput(logs)
	if err != nil {
		t.Fatal(err)
	}
	c.srv.logger = logger
	c.kid.people["member-a"]["ky_reason"], c.kid.people["member-a"]["active"] = "access_ended", false
	directoryStatus(t, c.kid.update(c.srv, "member-a"))
	c.kid.people["member-a"] = orgUser("member-a", orgA, true)
	c.kid.people["member-a"]["userName"] = "annakern"
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	activationCleanupHook = func() error {
		return errors.New(`disk full while reading {"username":"u_member-a","new":"annakern","mail":["member-a@example.test","other@elsewhere.test"]}`)
	}
	t.Cleanup(func() { activationCleanupHook = nil })
	c.repair()
	line := ""
	for l := range strings.Lines(logs.take()) {
		if strings.Contains(l, "person not repaired") {
			line += l
		}
	}
	failed := c.status().Failed
	if len(failed) != 1 || failed["member-a"] != "failed to reactivate user; retry later" {
		t.Errorf("status: %v", failed)
	}
	if !strings.Contains(line, "failed to reactivate user: ") || !strings.Contains(line, "disk full") || !strings.Contains(line, "[removed]") {
		t.Errorf("the log lacks the cause: %q", line)
	}
	for _, private := range []string{"u_member-a", "annakern", "example.test", "elsewhere"} {
		if strings.Contains(line, private) || strings.Contains(failed["member-a"], private) {
			t.Errorf("%q got out: %s", private, line)
		}
	}
}

// TestRecoveryRunErasureOlderThanTheEvidence: a user.erased that had no answer before the
// restore comes again after the repair wrote the removal under a higher number. The data goes.
func TestRecoveryRunErasureOlderThanTheEvidence(t *testing.T) {
	c := newRecoveryCell(t)
	c.kid.people["member-a2"], c.kid.gone["member-a2"] = orgUser("member-a2", orgA, false), true
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	d, _, err := c.srv.ssoLifecycle.Directory(c.kid.issuer, "member-a2")
	if err != nil || d.Active || d.Revision < 100 {
		t.Fatalf("the repair wrote %+v %v", d, err)
	}
	id := c.user("member-a2").ID
	directoryStatus(t, postDirectory(t, c.srv, testSyncKey, "user.erased", "ev-erased-late", 50, orgUser("member-a2", orgA, false)))
	if after, _, err := c.srv.ssoLifecycle.Directory(c.kid.issuer, "member-a2"); err != nil || after.Revision != d.Revision || after.Active {
		t.Fatalf("the older number moved the directory: %+v %v", after, err)
	}
	if live, err := tenancy.LivePurges(t.Context(), c.db); err != nil || !slices.Contains(live, tenancy.PurgeScope{Org: orgA, Subject: "member-a2"}) {
		t.Fatal("no purge was recorded", live, err)
	}
	if err := c.srv.runPurges(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.srv.users.Get(id); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("the erased person's account is still here", err)
	}
	if done, err := tenancy.Purged(t.Context(), c.db, orgA, "member-a2"); err != nil || !done {
		t.Fatal("not recorded as erased", err)
	}
}

// TestRecoveryRunTellsPhones: what the repair makes of each person, and what their signed-in
// phone hears. Only a removal erases it, whether the evidence or an update says so first; the
// rest wait or sign in again.
func TestRecoveryRunTellsPhones(t *testing.T) {
	const (
		again, wait, erase = "session_expired", "org_not_active", "device_revoked"
		on, none           = "on", "no record" // the person has the app; KyIdentity knows nobody (the administrator confirms it)
		secret             = "phone-secret"
	)
	// Everything else is the ky_reason of somebody inactive, "" for none.
	said := func(sub, what string) map[string]any {
		switch u := orgUser(sub, orgB, what == on); what {
		case none:
			return nil
		case on, "":
			return u
		default:
			u["ky_reason"] = what
			return u
		}
	}
	type step struct{ says, heard string }
	cases := []struct {
		before string // an update that arrives before the evidence; "-": none
		step          // the evidence, and what the phone hears after the repair
		gone   bool
		after  []step // updates that arrive then
	}{
		{"-", step{on, again}, false, []step{{"access_ended", erase}}},
		{"-", step{"org_not_active", wait}, false, []step{{on, again}}},
		{"-", step{"", wait}, false, []step{{"org_not_active", wait}, {"access_ended", erase}}},
		{"-", step{"something_new", wait}, false, []step{{on, again}}},
		{"org_not_active", step{"", wait}, false, []step{{on, again}}},
		{"-", step{"access_ended", erase}, false, []step{{"access_ended", erase}}},
		{"access_ended", step{"", erase}, false, nil},
		{"-", step{"access_ended", erase}, true, nil},
		{"-", step{"", erase}, true, nil},
		{"-", step{none, wait}, false, []step{{on, again}}},
		{"-", step{none, wait}, false, []step{{"org_not_active", wait}, {"access_ended", erase}}},
		{"org_not_active", step{none, wait}, false, []step{{on, again}}},
	}
	name := func(i int) string { return fmt.Sprintf("person-%02d", i) }
	c := newRecoveryCell(t, func(px *purgeFixture) {
		issuer := px.srv.ssoStore.Load().IssuerURL
		for i := range cases {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "seed-"+name(i), 1, orgUser(name(i), orgB, true)))
			if err := px.srv.reconcileNativeSubject(t.Context(), issuer, name(i)); err != nil {
				t.Fatal(err)
			}
			u, err := px.srv.users.GetBySSOSub(name(i))
			if err != nil {
				t.Fatal(err)
			}
			store, err := px.srv.userStore(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone-" + name(i), UserID: u.ID, Platform: "android", SecretHash: users.HashDeviceSecret(secret), SSOIssuer: issuer, SSOSubject: name(i)}); err != nil {
				t.Fatal(err)
			}
		}
	})
	hears := func(i int, when, want string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
		r.Header.Set("X-Kypost-Device-Id", "phone-"+name(i))
		r.Header.Set("X-Kypost-Device-Secret", secret)
		_, _, ok, retry := c.srv.deviceAuthFromRequest(r)
		rec := httptest.NewRecorder()
		writeDeviceAuthFailure(rec, retry)
		if ok || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%+v, %s: let in %v, hears %d %s, want %s", cases[i], when, ok, rec.Code, rec.Body, want)
		}
		if u := c.user(name(i)); u.Active != (want != erase) || u.Paused != (want == wait) {
			t.Errorf("%+v, %s: active %v, paused %v", cases[i], when, u.Active, u.Paused)
		}
	}
	unknown := []string{}
	for i, tc := range cases {
		if tc.before != "-" {
			c.kid.people[name(i)] = said(name(i), tc.before)
			directoryStatus(t, c.kid.update(c.srv, name(i)))
		}
		c.kid.people[name(i)], c.kid.gone[name(i)] = said(name(i), tc.says), tc.gone
		if tc.says == none {
			unknown = append(unknown, name(i))
		}
	}
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.want(c.call("confirm", map[string]any{"nonce": run.Nonce, "people": unknown}), 200)
	c.repair()
	if st := c.status(); st.RepairedAt == nil || len(st.Failed) != 0 {
		t.Fatalf("%+v", st)
	}
	if w := c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, false, nil)}); strings.Contains(w.Body.String(), "changed since") {
		t.Fatal(w.Body)
	}
	for i, tc := range cases {
		hears(i, "after the repair", tc.heard)
		for _, next := range tc.after {
			c.kid.people[name(i)] = said(name(i), next.says)
			directoryStatus(t, c.kid.update(c.srv, name(i)))
			hears(i, "then "+next.says, next.heard)
		}
	}
}

// TestRecoveryPartNeedsAnAdministrator: no step-up, but the administrator's own session.
func TestRecoveryPartNeedsAnAdministrator(t *testing.T) {
	c := newRecoveryCell(t)
	run := c.begin()
	raw, _ := json.Marshal(c.kid.part(run.Requests[0]))
	mintSessionForTest(c.srv, c.b.ID)
	if w := c.purgeFixture.call(c.b, http.MethodPost, "/api/admin/native-recovery/part", string(raw), nil); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code, w.Body)
	}
	if len(c.status().MissingParts) != 1 {
		t.Fatal("the part was taken")
	}
}

// expireRecoveryRun ends the stored run a minute ago.
func expireRecoveryRun(t *testing.T, path string) {
	t.Helper()
	doc := vol.OpenDocument(path)
	raw, err := doc.ReadContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var run map[string]any
	if err := json.Unmarshal(raw, &run); err != nil {
		t.Fatal(err)
	}
	run["expiresAt"] = time.Now().Add(-time.Minute).UTC()
	if raw, err = json.Marshal(run); err != nil {
		t.Fatal(err)
	}
	if err := doc.Replace(raw); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryRunAtScale measures a run: KYPOST_RECOVERY_SCALE people, KYPOST_RECOVERY_MAILBOXES
// of them with a mailbox. It asks for a database of its own, so it runs only by hand.
func TestRecoveryRunAtScale(t *testing.T) {
	people, _ := strconv.Atoi(os.Getenv("KYPOST_RECOVERY_SCALE"))
	mailboxes, _ := strconv.Atoi(os.Getenv("KYPOST_RECOVERY_MAILBOXES"))
	if people == 0 {
		t.Skip("set KYPOST_RECOVERY_SCALE, for example to 10000")
	}
	name := func(i int) string { return fmt.Sprintf("p%05d", i) }
	at := time.Now()
	step := func(what string, n int) {
		t.Logf("%-28s %8.1f s  %6.1f ms each", what, time.Since(at).Seconds(), time.Since(at).Seconds()*1000/float64(max(n, 1)))
		at = time.Now()
	}
	each := func(n int, work func(int)) {
		next := make(chan int)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for i := range next {
					work(i)
				}
			})
		}
		for i := range n {
			next <- i
		}
		close(next)
		wg.Wait()
	}
	deliver := func(send func() *httptest.ResponseRecorder) *httptest.ResponseRecorder { // as KyIdentity: later again
		w := send()
		for try := 0; w.Code == http.StatusServiceUnavailable && try < 100; try++ {
			time.Sleep(100 * time.Millisecond)
			w = send()
		}
		return w
	}
	c := newRecoveryCell(t, func(px *purgeFixture) {
		for i := range people { // one after the other: they share one lock
			if i%1000 == 999 {
				t.Logf("%d people after %.0f s", i, time.Since(at).Seconds())
			}
			sub := name(i)
			if w := deliver(func() *httptest.ResponseRecorder {
				return postDirectory(t, px.srv, testSyncKey, "user.updated", "seed-"+sub, 1, orgUser(sub, orgA, i < mailboxes))
			}); w.Code != 200 {
				t.Fatal(sub, w.Code, w.Body)
			}
		}
		step("seed: directory", people)
		each(mailboxes, func(i int) {
			var err error
			for range 20 { // on a busy machine one runs out of its own time limit
				if err = px.srv.reconcileNativeSubject(t.Context(), px.srv.ssoStore.Load().IssuerURL, name(i)); err == nil {
					return
				}
			}
			t.Error(name(i), err)
		})
		step("seed: mailboxes", mailboxes)
		for i := range mailboxes {
			if u, err := px.srv.users.GetBySSOSub(name(i)); err != nil || u.NativeMailboxSource == "" {
				t.Fatal("no mailbox", name(i), err)
			}
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	for i := range people {
		c.kid.people[name(i)] = orgUser(name(i), orgA, i < mailboxes)
	}
	step("hold", people)
	run := c.begin()
	step("challenge", people)
	for _, r := range run.Requests {
		c.want(c.call("part", c.kid.part(r)), 200)
	}
	step("import", len(run.Requests))
	c.want(c.call("repair", map[string]any{}), http.StatusAccepted)
	step("repair requested", 1)
	c.srv.repairRecoveryRun(t.Context())
	step("repair", run.People)
	if st := c.status(); st.RepairedAt == nil || len(st.Failed) != 0 {
		t.Fatalf("%d of %d, failed %v", st.Repaired, st.People, st.Failed)
	}
	step("status", 1)
	for i := range people { // as KyIdentity: one after the other
		if w := deliver(func() *httptest.ResponseRecorder { return c.kid.update(c.srv, name(i)) }); w.Code != 200 {
			t.Fatal(name(i), w.Code, w.Body)
		}
	}
	step("the updates of the resync", people)
	w := c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)})
	c.want(w, 200, `"released":true`)
	step("release", people)
}
