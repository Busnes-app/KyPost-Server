package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	if pg { // documents and accounts are rows, as in every hosted cell
		mountServerDocuments(t, srv)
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
	erase := func() *httptest.ResponseRecorder {
		return postDirectory(t, c.srv, testSyncKey, "user.erased", "ev-erased-late", 50, orgUser("member-a2", orgA, false))
	}
	// It waits until staff have said who else has access to the person's shared mailbox.
	c.want(erase(), http.StatusServiceUnavailable, "retry later")
	c.want(c.staffCall(c.staff, http.MethodPost, "/api/admin/mailboxes/"+c.other.extra+"/members", `{"members":[]}`, orgA), http.StatusOK)
	directoryStatus(t, erase())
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

// TestPurgesWaitForTheRelease: while the hold stands, a deleted organisation and an erased person
// are only written down. The run goes through with their accounts still there; the next pass
// after its release deletes them.
func TestPurgesWaitForTheRelease(t *testing.T) {
	c := newRecoveryCell(t)
	for sub, org := range map[string]string{"member-a2": orgA, "member-b": orgB} {
		c.kid.people[sub], c.kid.gone[sub] = orgUser(sub, org, false), true
	}
	run := c.begin()
	setOrg(t, c.db, orgB, "deleted", false, `{}`)
	// Staff confirmed that nobody else had access to the erased person's other mailbox.
	if err := tenancy.SetMailboxMembers(t.Context(), c.db, c.other.extra, nil); err != nil {
		t.Fatal(err)
	}
	directoryStatus(t, postDirectory(t, c.srv, testSyncKey, "user.erased", "ev-erased-held", 50, orgUser("member-a2", orgA, false)))
	ids := []string{c.user("member-a2").ID, c.user("member-b").ID}
	pass := func() {
		t.Helper()
		if err := c.srv.duePurges(t.Context(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	pass()
	live, err := tenancy.LivePurges(t.Context(), c.db)
	if err != nil || len(live) != 2 || !slices.Contains(live, tenancy.PurgeScope{Org: orgB}) || !slices.Contains(live, tenancy.PurgeScope{Org: orgA, Subject: "member-a2"}) {
		t.Fatal("written down:", live, err)
	}
	for _, id := range ids {
		if _, err := c.srv.users.Get(id); err != nil {
			t.Fatal("deleted while the hold stood:", err)
		}
	}
	c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), 200, `"released":true`)
	pass()
	for _, id := range ids {
		if _, err := c.srv.users.Get(id); !errors.Is(err, users.ErrNotFound) {
			t.Fatal("still here after the release:", err)
		}
	}
	if live, err := tenancy.LivePurges(t.Context(), c.db); err != nil || len(live) != 0 {
		t.Fatal("not finished:", live, err)
	}
}

// TestRecoveryRunPausedAdministrator: the app is off for the staff, too. Evidence never says
// which roles somebody inactive has, and a paused administrator stays one.
func TestRecoveryRunPausedAdministrator(t *testing.T) {
	c := newRecoveryCell(t, func(px *purgeFixture) {
		for _, sub := range []string{"staff-2", "staff-3"} {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.created", "seed-"+sub, 1, orgUser(sub, staffOrg, true, "kypost.admin")))
		}
	})
	for sub, reason := range map[string]string{"staff-2": "org_not_active", "staff-3": ""} {
		c.kid.people[sub] = orgUser(sub, staffOrg, false)
		if reason != "" {
			c.kid.people[sub]["ky_reason"] = reason
		}
	}
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	if st := c.status(); st.RepairedAt == nil {
		t.Fatalf("%+v", st)
	}
	for _, sub := range []string{"staff-2", "staff-3"} {
		if u := c.user(sub); !u.Active || !u.Paused || u.Role != users.RoleAdmin {
			t.Errorf("%s: active %v, paused %v, %s", sub, u.Active, u.Paused, u.Role)
		}
		c.kid.people[sub] = orgUser(sub, staffOrg, true, "kypost.admin")
		directoryStatus(t, c.kid.update(c.srv, sub))
		if u := c.user(sub); !u.Active || u.Paused || u.Role != users.RoleAdmin {
			t.Errorf("%s, app on again: %+v", sub, u)
		}
	}
}

// TestRecoveryRunEndWinsOverConfirmation: an administrator can confirm somebody whose update is
// open. That only pauses; when the evidence says their access ended, it ended, whichever came first.
func TestRecoveryRunEndWinsOverConfirmation(t *testing.T) {
	for _, first := range []string{"confirmation", "repair"} {
		c := newRecoveryCell(t)
		c.kid.people["member-a2"], c.kid.gone["member-a2"] = orgUser("member-a2", orgA, false), true
		c.kid.people["member-b"] = orgUser("member-b", orgB, false)
		c.kid.people["member-b"]["ky_reason"] = "access_ended"
		run := c.begin()
		c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
		if first == "repair" {
			c.repair()
		}
		open := map[string]string{"member-a2": "refused", "member-b": "refused"}
		c.want(c.call("confirm", map[string]any{"nonce": run.Nonce, "people": []string{"member-a2", "member-b"}, "statement": c.kid.statement(run.Nonce, true, open)}), 200)
		c.repair()
		if st := c.status(); st.RepairedAt == nil || len(st.Failed) != 0 {
			t.Fatalf("%s first: %+v", first, st)
		}
		for sub := range open {
			d, _, err := c.srv.ssoLifecycle.Directory(c.kid.issuer, sub)
			if u := c.user(sub); err != nil || u.Active || u.Paused || d.Active {
				t.Errorf("%s first, %s: active %v, paused %v, directory %v, %v", first, sub, u.Active, u.Paused, d.Active, err)
			}
		}
		c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, open)}), 200, `"released":true`)
	}
}

// ready is a repaired cell that only waits for its release.
func (c *recoveryCell) ready() (release func() *httptest.ResponseRecorder) {
	c.t.Helper()
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	return func() *httptest.ResponseRecorder {
		return c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)})
	}
}

// TestRecoveryReleaseReadsBeforeItsTransaction: reading every mailbox takes longer than the
// database lets a transaction sit idle.
func TestRecoveryReleaseReadsBeforeItsTransaction(t *testing.T) {
	dbbackend.RequirePostgres(t)
	u, err := url.Parse(os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("idle_in_transaction_session_timeout", "1s")
	u.RawQuery = q.Encode()
	dbbackend.SetURLForTest(t, u.String())
	c := newRecoveryCell(t)
	release := c.ready()
	db, err := dbbackend.Open(filepath.Join(c.srv.userStateDir(c.b.ID), "mailbox", "mailbox.db"), dbbackend.Options{Kind: mailbox.Kind})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var limit string
	if err := db.QueryRow(`SELECT current_setting('idle_in_transaction_session_timeout')`).Scan(&limit); err != nil || limit != "1s" {
		t.Fatal("the limit is", limit, err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE outbox_deliveries IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	slow := make(chan error, 1)
	go func() {
		defer func() { _ = tx.Rollback() }()
		for waiting := false; !waiting; {
			if err := tx.QueryRow(`SELECT count(*) > 0 FROM pg_sleep(0.02), pg_locks WHERE NOT granted AND relation = 'outbox_deliveries'::regclass`).Scan(&waiting); err != nil {
				slow <- err
				return
			}
		}
		_, err := tx.Exec(`SELECT pg_sleep(2)`)
		slow <- err
	}()
	w := release()
	if err := <-slow; err != nil {
		t.Fatal("the mailbox was not slow:", err)
	}
	c.want(w, 200, `"released":true`)
}

// openAccountTransactions is the age in ms of the oldest open serializable transaction that has
// read accounts, -1 for none. PostgreSQL keeps a record of every serializable transaction that
// ends while another one is open, and refuses new ones everywhere when it has too many.
const openAccountTransactions = `SELECT coalesce(max(extract(epoch FROM clock_timestamp() - a.xact_start) * 1000), -1)::bigint
 FROM pg_stat_activity a JOIN pg_locks own ON own.pid = a.pid AND own.locktype = 'virtualxid' AND own.mode = 'ExclusiveLock'
 JOIN pg_locks l ON l.virtualtransaction = own.virtualxid AND l.mode = 'SIReadLock' JOIN pg_class r ON r.oid = l.relation
 WHERE a.datname = current_database() AND (r.relname LIKE 'accounts%')`

// TestRecoveryReleaseHoldsNoAccountTransaction: a run's release changes no account and can take
// long, so no account transaction is open meanwhile.
func TestRecoveryReleaseHoldsNoAccountTransaction(t *testing.T) {
	dbbackend.RequirePostgres(t)
	c := newRecoveryCell(t)
	release := c.ready()
	open := func() (ms int64) {
		if err := c.db.QueryRow(openAccountTransactions).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	if err := c.srv.users.DeactivateForRestoreRelease(t.Context(), func([]users.User) ([]string, []string, func(), error) {
		if open() < 0 {
			t.Error("the query does not see an open account transaction")
		}
		return nil, nil, nil, nil
	}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	points := 0
	c.srv.nativeReleaseHit = func(point string) error {
		if points++; open() >= 0 {
			t.Error("open at", point)
		}
		return nil
	}
	c.want(release(), 200, `"released":true`)
	if points != 3 {
		t.Error("points:", points)
	}
}

// commitCutter stands between KyPost and PostgreSQL. Once armed it breaks the next connection
// that commits a transaction with text in it, before or after the database gets the commit.
type commitCutter struct{ next atomic.Pointer[commitCut] }

type commitCut struct {
	text string
	sent bool
}

func newCommitCutter(t *testing.T) *commitCutter {
	t.Helper()
	u, err := url.Parse(os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	server, c := u.Host, &commitCutter{}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go c.pass(client, server)
		}
	}()
	q := u.Query()
	q.Set("sslmode", "disable")
	u.Host, u.RawQuery = ln.Addr().String(), q.Encode()
	dbbackend.SetURLForTest(t, u.String())
	return c
}

func (c *commitCutter) pass(client net.Conn, address string) {
	defer client.Close()
	server, err := net.Dial("tcp", address)
	if err != nil {
		return
	}
	defer server.Close()
	var cut atomic.Bool
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		defer client.Close()
		buf := make([]byte, 64<<10)
		for {
			n, err := server.Read(buf)
			if err != nil || cut.Load() {
				return
			}
			if _, err = client.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	var tx []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := client.Read(buf)
		if err != nil {
			return
		}
		if bytes.Contains(buf[:n], []byte("begin")) {
			tx = tx[:0]
		}
		tx = append(tx, buf[:n]...)
		if next := c.next.Load(); next != nil && bytes.Contains(buf[:n], []byte("commit\x00")) && bytes.Contains(tx, []byte(next.text)) && c.next.CompareAndSwap(next, nil) {
			if cut.Store(true); next.sent {
				_, _ = server.Write(buf[:n])
				<-answered
			}
			return
		}
		if _, err = server.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (c *recoveryCell) releaseAudit() (outcomes []string) {
	c.t.Helper()
	rows, err := c.srv.globalStore.RecentBackupAudit(50)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, a := range slices.Backward(rows) {
		if a.Action == "admin.native_restore_release" {
			outcomes = append(outcomes, a.Outcome)
			if a.Actor != c.staff.ID {
				c.t.Error(a.Outcome, "by", a.Actor)
			}
		}
	}
	return outcomes
}

// TestRecoveryReleaseTakesOverABrokenOne: a server that dies or loses its database after the
// intent does not cost the run. While the hold certainly stands, the next request takes over,
// with a new statement and every check again. Once the hold is gone it only confirms.
func TestRecoveryReleaseTakesOverABrokenOne(t *testing.T) {
	const intent, rename = "the statement's digest", "DELETE FROM documents"
	for _, tc := range []struct {
		name, point string
		cut         *commitCut // nil: the server dies there
		began       bool       // the intent is there
		released    bool
	}{
		{"dead after the intent", "intent", nil, true, false},
		{"dead before the rename", "lifecycle", nil, true, false},
		{"commit of the intent lost", "", &commitCut{text: intent}, false, false},
		{"answer to the intent lost", "", &commitCut{text: intent, sent: true}, true, false},
		{"commit of the rename lost", "lifecycle", &commitCut{text: rename}, true, false},
		{"answer to the rename lost", "lifecycle", &commitCut{text: rename, sent: true}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cutter *commitCutter
			if tc.cut != nil {
				dbbackend.RequirePostgres(t)
				cutter = newCommitCutter(t)
			}
			c := newRecoveryCell(t)
			run := c.begin()
			c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
			c.repair()
			c.srv.nativeReleaseHit = func(point string) error {
				if point == tc.point {
					if tc.cut == nil {
						if point == "intent" {
							c.srv.sessMu.RUnlock() // a dead process holds no lock
						}
						panic("the server dies")
					}
					cutter.next.Store(tc.cut)
				}
				return nil
			}
			statement := c.kid.statement(run.Nonce, true, nil)
			first := map[string]any{"statement": statement}
			if tc.point == "" {
				raw, err := base64.StdEncoding.DecodeString(statement["bodyBase64"].(string))
				if err != nil {
					t.Fatal(err)
				}
				cutter.next.Store(&commitCut{text: fmt.Sprintf("%x", sha256.Sum256(raw)), sent: tc.cut.sent})
			}
			w := func() (w *httptest.ResponseRecorder) {
				defer func() {
					if v := recover(); v != nil && v != "the server dies" {
						panic(v)
					}
				}()
				return c.call("release", first)
			}()
			c.srv.nativeReleaseHit = nil
			if tc.cut != nil && cutter.next.Load() != nil {
				t.Fatal("no connection was cut")
			}
			if releaseHeld(t, c.srv) == tc.released {
				t.Fatal("the hold stands:", !tc.released)
			}
			if tc.released {
				c.want(w, 200, `"confirmed":false`)
				c.want(c.call("release", first), 200, `"alreadyReleased":true`)
				if got := c.releaseAudit(); !slices.Equal(got, []string{"started", "completed"}) {
					t.Error("the audit:", got)
				}
				return
			}
			before := []string{"started"}
			if tc.cut != nil {
				c.want(w, http.StatusConflict, "The run is kept")
				before = append(before, "failed")
			}
			// Nothing is withdrawn before everything is right again.
			if tc.began {
				c.want(c.call("release", first), http.StatusConflict, "get a new statement")
			}
			c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, map[string]string{"member-b": "waiting"})}), http.StatusConflict, "an update of member-b has not arrived")
			marker := vol.OpenDocument(filepath.Join(c.srv.stateDir, sso.NativeRestoreReleasedFile))
			hold := vol.OpenDocument(filepath.Join(c.srv.stateDir, sso.NativeRestoreHoldFile))
			body, err := hold.Read()
			if err == nil {
				err = marker.Replace(body)
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.began {
				c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), http.StatusConflict, "both the hold and its released marker exist")
			}
			if err := vol.RemoveFile(filepath.Join(c.srv.stateDir, sso.NativeRestoreReleasedFile)); err != nil {
				t.Fatal(err)
			}
			if got := c.releaseAudit(); !slices.Equal(got, before) {
				t.Error("the audit before:", got)
			}
			c.srv.nativeReleaseHit = func(point string) error {
				now := vol.OpenDocument(filepath.Join(c.srv.stateDir, sso.NativeRestoreHoldFile))
				if _, err := now.Read(); tc.began && point == "intent" && (err != nil || now.IsTable() && now.Revision() == hold.Revision()) {
					t.Error("a late rename could still end the hold", err)
				}
				return nil
			}
			c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), 200, `"confirmed":true`)
			if tc.began {
				before = append(before, "withdrawn")
			}
			if got := c.releaseAudit(); !slices.Equal(got, append(before, "started", "completed")) {
				t.Error("the audit:", got)
			}
			if releaseHeld(t, c.srv) {
				t.Error("still held")
			}
		})
	}
}

// TestRecoveryReleaseLateRename: a release that lost its lock may still be at its rename when
// another one has taken over. It must not end the hold any more.
func TestRecoveryReleaseLateRename(t *testing.T) {
	dbbackend.RequirePostgres(t)
	c := newRecoveryCell(t)
	release := c.ready()
	c.srv.nativeReleaseHit = func(point string) error {
		if point != "lifecycle" {
			return nil
		}
		hold := vol.OpenDocument(filepath.Join(c.srv.stateDir, sso.NativeRestoreHoldFile))
		body, err := hold.Read()
		if err != nil {
			return err
		}
		return hold.Write(body) // as the one that takes over does
	}
	c.want(release(), http.StatusConflict, "The run is kept")
	if !releaseHeld(t, c.srv) {
		t.Fatal("the late rename ended the hold")
	}
}

// TestRecoveryReleaseAfterANewChallenge: a release that lost its lock goes on after somebody
// started again, and after the directory has moved. The hold stands and the newer entry stays.
func TestRecoveryReleaseAfterANewChallenge(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fingerprint := sha256.Sum256([]byte(testSyncKey))
	challenges := map[string]func(*recoveryCell, []users.User, string) error{
		"in parts": func(c *recoveryCell, all []users.User, _ string) error {
			_, err := c.srv.ssoLifecycle.BeginNativeRecoverySetHeld(t.Context(), c.srv.stateDir, c.srv.ssoStore.Load(), []byte(testSyncKey), all, "paired-system", hex.EncodeToString(fingerprint[:]), true)
			return err
		},
		"version 1": func(c *recoveryCell, all []users.User, _ string) error {
			_, err := c.srv.ssoLifecycle.BeginNativeRecoveryHeld(t.Context(), c.srv.stateDir, c.srv.ssoStore.Load(), []byte(testSyncKey), all, "paired-system", hex.EncodeToString(fingerprint[:]))
			return err
		},
		"the repair again": func(c *recoveryCell, _ []users.User, _ string) error {
			c.want(c.call("repair", map[string]any{}), http.StatusAccepted)
			return nil
		},
		"a confirmation": func(c *recoveryCell, _ []users.User, nonce string) error {
			c.want(c.call("confirm", map[string]any{"nonce": nonce, "people": []string{"member-a"}, "statement": c.kid.statement(nonce, true, map[string]string{"member-a": "waiting"})}), 200)
			return nil
		},
	}
	for name, challenge := range challenges {
		for _, point := range []string{"plan", "intent", "lifecycle"} { // where the release stood still
			for _, moved := range []bool{false, true} {
				if moved && name != "in parts" && name != "version 1" {
					continue
				}
				t.Run(fmt.Sprint(name, " after the ", point, ", directory moved ", moved), func(t *testing.T) {
					c := newRecoveryCell(t)
					life := c.srv.ssoLifecycle
					run := c.begin()
					c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
					c.repair()
					all, err := c.srv.users.List()
					if err != nil {
						t.Fatal(err)
					}
					begun := false
					again := func(at string) error {
						if at != point {
							return nil
						}
						begun = true
						if err := challenge(c, all, run.Nonce); err != nil {
							t.Fatal(err)
						}
						if moved {
							c.kid.next = 500
							u := sso.DirectoryUser{Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, ID: "member-b", ExternalID: "member-b", UserName: "member-b", Active: new(true)}
							u.Meta.Version = `W/"501"`
							event := syncauth.Event{ID: "ev-moved", Type: "user.updated", At: time.Now()}
							if _, err := life.ApplyDirectoryUserHeld(t.Context(), c.kid.issuer, event, u, "digest", func(context.Context) (bool, error) { return false, nil }); err != nil {
								t.Fatal(err)
							}
						}
						return nil
					}
					statement := c.kid.statement(run.Nonce, true, nil)
					body, err := base64.StdEncoding.DecodeString(statement["bodyBase64"].(string))
					if err != nil {
						t.Fatal(err)
					}
					headers := syncauth.Headers{Signature: statement["signature"].(string), Timestamp: statement["timestamp"].(string), EventType: statement["eventType"].(string), EventID: statement["eventId"].(string)}
					attempt := life.BeginNativeRestoreReleaseHeld(t.Context(), c.srv.stateDir)
					plan, err := life.PlanNativeRecoveryRunReleaseHeld(t.Context(), c.srv.stateDir, c.srv.ssoStore.Load(), []byte(testSyncKey), all, attempt, body, headers, c.staff.ID, time.Now().UTC())
					if err != nil {
						t.Fatal(err)
					}
					_ = again("plan")
					before := authorityRows(t, c.srv)
					err = plan.RecordIntent(t.Context())
					if point == "plan" && (err == nil || authorityRows(t, c.srv) != before) {
						t.Fatalf("the old release still wrote its intent (%v)", err)
					}
					if err == nil {
						_ = again("intent")
						err = plan.Commit(t.Context(), again)
					}
					if err == nil || !begun || !releaseHeld(t, c.srv) {
						t.Fatalf("the old release ended the hold (%v)", err)
					}
					if d, _, err := life.Directory(c.kid.issuer, "member-b"); err != nil || moved && d.Revision != 501 {
						t.Fatalf("the newer entry is gone: %+v %v", d, err)
					}
					if name == "version 1" {
						return // no hosted cell releases with it
					}
					// Nothing the old release left behind is in the way of the new one.
					if name == "in parts" {
						run = c.begin()
						c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
					}
					c.repair()
					c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), 200, `"released":true`)
				})
			}
		}
	}
}

// authorityRows is everything the directory and the ledger hold, as text.
func authorityRows(t *testing.T, srv *Server) string {
	t.Helper()
	db, err := dbbackend.Open(filepath.Join(srv.configDir, "native-authority.db"), dbbackend.Options{Kind: sso.AuthorityKind})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var all strings.Builder
	for _, table := range []string{"meta", "directory", "accounts", "mailboxes", "addresses", "directory_events", "release_floors", "recovery_floors", "recovery_barriers", "lifecycle_records"} {
		var rows string
		if err := db.QueryRow(`SELECT COALESCE(string_agg(x::text, E'\n' ORDER BY x::text), '') FROM ` + table + ` x`).Scan(&rows); err != nil {
			t.Fatal(table, err)
		}
		all.WriteString(table + "\n" + rows + "\n")
	}
	return all.String()
}

// TestRecoveryReleaseMeetsTheEarlierRename: the rename of a broken release commits while the next
// one takes over. That is told as released and as nothing else, and repeating it confirms.
func TestRecoveryReleaseMeetsTheEarlierRename(t *testing.T) {
	dbbackend.RequirePostgres(t)
	c := newRecoveryCell(t)
	release := c.ready()
	c.srv.nativeReleaseHit = func(point string) error {
		if point == "lifecycle" {
			return errors.New("crash")
		}
		return nil
	}
	c.want(release(), http.StatusConflict, "The run is kept")
	c.srv.nativeReleaseHit = nil
	documents, err := dbbackend.Open(filepath.Join(c.srv.stateDir, "volumes.db"), dbbackend.Options{Kind: "volumes"})
	if err != nil {
		t.Fatal(err)
	}
	defer documents.Close()
	tx, err := documents.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if n, err := tx.Exec(`UPDATE documents SET path=? WHERE path=?`, sso.NativeRestoreReleasedFile, sso.NativeRestoreHoldFile); err != nil {
		t.Fatal(err)
	} else if rows, _ := n.RowsAffected(); rows != 1 {
		t.Fatal("no hold", rows)
	}
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- release() }()
	for waiting, end := 0, time.Now().Add(30*time.Second); waiting == 0; time.Sleep(10 * time.Millisecond) {
		if err := documents.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil || time.Now().After(end) {
			t.Fatal("the next release did not wait for the rename", err)
		}
		select {
		case w := <-answer:
			t.Fatal("the next release did not wait for the rename:", w.Code, w.Body)
		default:
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	c.want(<-answer, 200, `"released":true`, `"confirmed":false`)
	c.want(release(), 200, `"alreadyReleased":true`)
	if got := c.releaseAudit(); !slices.Equal(got, []string{"started", "failed", "completed"}) {
		t.Error("the audit:", got)
	}
}

// TestHeldServerLeavesAccessToKyIdentity: until the release nobody changes the access of a linked
// account here, not even between the release's checks and its last step.
func TestHeldServerLeavesAccessToKyIdentity(t *testing.T) {
	c := newRecoveryCell(t)
	release := c.ready()
	before := c.user("member-b")
	refused := func() {
		t.Helper()
		for _, route := range []struct{ method, path, body string }{
			{http.MethodPut, "", `{"role":"admin"}`}, {http.MethodPost, "/deactivate", ""}, {http.MethodPost, "/reactivate", ""},
			{http.MethodPost, "/clear-mfa", ""},
		} {
			w := c.staffCall(c.staff, route.method, "/api/users/"+before.ID+route.path, route.body, orgB)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"restore_held"`) {
				t.Error(route.path, w.Code, w.Body)
			}
		}
		if u := c.user("member-b"); u.Active != before.Active || u.Role != before.Role || u.CredentialGeneration != before.CredentialGeneration {
			t.Errorf("changed: %+v", u)
		}
	}
	refused()
	if dbbackend.Postgres() { // elsewhere the release holds the accounts' own lock
		c.srv.nativeReleaseHit = func(point string) error {
			if point == "lifecycle" {
				c.srv.sessMu.RUnlock()
				defer c.srv.sessMu.RLock()
				refused()
			}
			return nil
		}
	}
	c.want(release(), 200, `"released":true`)
	if w := c.staffCall(c.staff, http.MethodPost, "/api/users/"+before.ID+"/deactivate", "", orgB); w.Code != 200 {
		t.Error("after the release:", w.Code, w.Body)
	}
}

// TestRecoveryReleaseMissesALiftedPause: whoever the evidence only pauses must be paused at
// the release. The next repair sets the pause again, also on an account that was deactivated.
func TestRecoveryReleaseMissesALiftedPause(t *testing.T) {
	t.Run("evidence first", func(t *testing.T) { liftedPause(t, false) })
	t.Run("update first", func(t *testing.T) { liftedPause(t, true) })
}

// updateFirst: the ordinary update that pauses them has written their entry, with the
// evidence's own number.
func liftedPause(t *testing.T, updateFirst bool) {
	c := newRecoveryCell(t)
	c.kid.people["member-b"] = orgUser("member-b", orgB, false)
	c.kid.people["member-b"]["ky_reason"] = "org_not_active"
	run := c.begin()
	if updateFirst {
		c.updateWithEvidenceNumber()
	}
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	if d, _, err := c.srv.ssoLifecycle.Directory(c.kid.issuer, "member-b"); err != nil || strings.HasPrefix(d.EventID, "native-recovery-") == updateFirst {
		t.Fatalf("who wrote the entry: %+v %v", d, err)
	}
	release := func() *httptest.ResponseRecorder {
		return c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)})
	}
	id := c.user("member-b").ID
	for name, change := range map[string]func() error{
		"lifted":      func() error { _, err := c.srv.users.SetPaused(id, false); return err },
		"deactivated": func() error { _, err := c.srv.users.Deactivate(id); return err },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		c.want(release(), http.StatusConflict, "account "+id+" is not what the directory says")
		c.repair()
		if u := c.user("member-b"); !u.Active || !u.Paused {
			t.Fatalf("%s, then repaired: active %v, paused %v", name, u.Active, u.Paused)
		}
	}
	c.want(release(), 200, `"released":true`)
}

// updateWithEvidenceNumber delivers an ordinary update of member-b with the number that the next
// part gives them, the third in it.
func (c *recoveryCell) updateWithEvidenceNumber() {
	c.t.Helper()
	before := c.kid.next
	c.kid.next += 2
	directoryStatus(c.t, c.kid.update(c.srv, "member-b"))
	c.kid.next = before
}

// TestRecoveryRunEndsAtTheSameNumber: the evidence ends the access of somebody whose entry has
// its number already and is still active. That is an end, not a pause.
func TestRecoveryRunEndsAtTheSameNumber(t *testing.T) {
	c := newRecoveryCell(t)
	run := c.begin()
	c.updateWithEvidenceNumber()
	c.kid.people["member-b"] = orgUser("member-b", orgB, false)
	c.kid.people["member-b"]["ky_reason"] = "access_ended"
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.repair()
	if u := c.user("member-b"); u.Active || u.Paused {
		t.Fatalf("active %v, paused %v", u.Active, u.Paused)
	}
	// The run had its resync, and everybody's row is at the number of the evidence: nobody waits.
	w := c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)})
	c.want(w, 200, `"released":true`)
	st := c.staffCall(c.staff, http.MethodGet, "/api/admin/native-recovery/status", "", "")
	c.want(st, 200, `"released":true`)
	if all := w.Body.String() + st.Body.String(); strings.Contains(strings.ToLower(all), "resync") {
		t.Error("asks for a second resync: ", all)
	}
}

// TestRecoveryReleaseTakesALongStatement: many open updates make a statement longer than most
// requests may be.
func TestRecoveryReleaseTakesALongStatement(t *testing.T) {
	c := newRecoveryCell(t)
	run := c.begin()
	open := map[string]string{}
	for i := range 2000 {
		open[fmt.Sprintf("somebody-with-an-open-update-%05d", i)] = "waiting"
	}
	c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, open)}), http.StatusConflict, "parts are missing")
}

// TestRecoveryRunStopsAsAWhole: once the settings have changed, the repair fits nobody. It says
// so once and not for each person. No log line holds the run's whole nonce.
func TestRecoveryRunStopsAsAWhole(t *testing.T) {
	c := newRecoveryCell(t)
	logs := &syncBuffer{}
	logger, err := logging.NewWithOutput(logs)
	if err != nil {
		t.Fatal(err)
	}
	c.srv.logger = logger
	run := c.begin()
	c.want(c.call("part", c.kid.part(run.Requests[0])), 200)
	c.want(c.call("repair", map[string]any{}), http.StatusAccepted)
	imported := logs.take()
	if !strings.Contains(imported, run.Nonce[:12]) || strings.Contains(imported, run.Nonce) {
		t.Errorf("the run in the log: %s", imported)
	}
	settings := c.srv.ssoStore.Load()
	settings.ClientID = "another-client"
	if err := c.srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	c.srv.repairRecoveryRun(t.Context())
	after := logs.take()
	if strings.Count(after, "native recovery") != 1 || !strings.Contains(after, "sign-on settings changed") {
		t.Errorf("the log: %s", after)
	}
}

// TestRecoveryRunTellsPhones: what the repair makes of each person, and what their signed-in
// phone hears. Only a removal erases it, whether the evidence or an update says so first; the
// rest wait or sign in again. A phone the restore itself removed hears the same from its note,
// and nothing but "come back later" until the hold ends.
func TestRecoveryRunTellsPhones(t *testing.T) {
	t.Run("kept", func(t *testing.T) { testRecoveryRunTellsPhones(t, false) })
	t.Run("removed by the restore", func(t *testing.T) { testRecoveryRunTellsPhones(t, true) })
}

func testRecoveryRunTellsPhones(t *testing.T, removed bool) {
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
	if removed {
		for i := range cases {
			forgetPhonesAsRestore(t, c.srv, c.user(name(i)).ID)
		}
	}
	answer := func(i int) (bool, *httptest.ResponseRecorder) {
		r := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
		r.Header.Set("X-Kypost-Device-Id", "phone-"+name(i))
		r.Header.Set("X-Kypost-Device-Secret", secret)
		_, _, ok, retry := c.srv.deviceAuthFromRequest(r)
		rec := httptest.NewRecorder()
		writeDeviceAuthFailure(rec, retry)
		return ok, rec
	}
	hears := func(i int, when, want string) {
		t.Helper()
		ok, rec := answer(i)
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
	// One update that is still open is the only thing in the way.
	w := c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, map[string]string{name(0): "waiting"})})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "an update of "+name(0)+" has not arrived") || strings.Contains(w.Body.String(), "changed since") || strings.Contains(w.Body.String(), "is not what the directory says") {
		t.Fatal(w.Code, w.Body)
	}
	if removed {
		for i := range cases {
			if ok, rec := answer(i); ok || rec.Code != http.StatusServiceUnavailable {
				t.Errorf("%+v, held: let in %v, hears %d %s", cases[i], ok, rec.Code, rec.Body)
			}
		}
	}
	if err := vol.RemoveFile(filepath.Join(c.srv.stateDir, sso.NativeRestoreHoldFile)); err != nil {
		t.Fatal(err)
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

// forgetPhonesAsRestore removes the account's phones as the restore of this kind of database does.
func forgetPhonesAsRestore(t *testing.T, srv *Server, userID string) {
	t.Helper()
	account := filepath.Join(srv.stateDir, "users", userID)
	if !dbbackend.Postgres() {
		if err := errors.Join(state.NoteRestoredPhones(t.Context(), srv.stateDir, account, userID, time.Now()), state.FenceRestoredDevices(account)); err != nil {
			t.Fatal(err)
		}
		srv.userMu.Lock()
		clear(srv.deviceIndex)
		srv.userMu.Unlock()
		return
	}
	inTx := func(dir string, work func(*sql.Tx) error) {
		t.Helper()
		db, err := dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		tx, err := db.BeginTx(t.Context(), nil)
		if err == nil {
			err = errors.Join(work(tx), tx.Commit())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	var notes []state.RevokedNativeDevice
	inTx(account, func(tx *sql.Tx) (err error) {
		notes, err = state.RestoredPhones(t.Context(), tx, userID, time.Now())
		return errors.Join(err, state.RevokeRestoredDevices(tx))
	})
	inTx(srv.stateDir, func(tx *sql.Tx) error { return state.KeepRestoredPhones(t.Context(), tx, notes) })
	if err := dbbackend.ForgetDevices(t.Context()); err != nil {
		t.Fatal(err)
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
	var longest atomic.Int64 // account transaction of this step, in ms
	step := func(what string, n int) {
		t.Logf("%-28s %8.1f s  %6.1f ms each, longest account transaction %d ms", what, time.Since(at).Seconds(), time.Since(at).Seconds()*1000/float64(max(n, 1)), longest.Swap(0))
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
		if dbbackend.Postgres() {
			go func() {
				for t.Context().Err() == nil {
					var ms int64
					if err := px.db.QueryRowContext(t.Context(), openAccountTransactions).Scan(&ms); err == nil && ms > longest.Load() {
						longest.Store(ms)
					}
					time.Sleep(50 * time.Millisecond)
				}
			}()
		}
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
