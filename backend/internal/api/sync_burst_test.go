package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func provisioned(t *testing.T, srv *Server, sub string) bool {
	t.Helper()
	_, reserved, err := srv.ssoLifecycle.NativeAssignment(srv.ssoStore.Load().IssuerURL, sub)
	if err != nil {
		t.Fatal(err)
	}
	return reserved
}

func pendingBody(t *testing.T, body []byte) (status, mailbox string) {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	status, _ = resp["status"].(string)
	mailbox, _ = resp["mailboxStatus"].(string)
	return status, mailbox
}

// finishProvisioning does the worker's part for an event acknowledged as pending: its
// inline provisioning ran out of budget (a loaded host does that) and no worker runs in
// tests. Call it before directoryStatus, which drains the body.
func finishProvisioning(t *testing.T, srv *Server, rec *httptest.ResponseRecorder, sub string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		return // directoryStatus reports it
	}
	if _, mailbox := pendingBody(t, rec.Body.Bytes()); mailbox == "pending" {
		if err := srv.reconcileNativeSubject(t.Context(), srv.ssoStore.Load().IssuerURL, sub); err != nil {
			t.Fatalf("%s: repair after a pending event: %v", sub, err)
		}
	}
}

// A burst of directory events is acknowledged without waiting for mailbox provisioning, and
// the worker then finishes every one of them.
func TestDirectoryBurstIsAcknowledgedBeforeProvisioning(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	for range inlineProvisionSlots { // every inline slot is busy
		srv.inlineProvision <- struct{}{}
	}
	const n = 12
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			sub := fmt.Sprintf("burst-%d", i)
			rec := postDirectory(t, srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
			if status, mailbox := pendingBody(t, rec.Body.Bytes()); rec.Code != 200 || status != "applied" || mailbox != "pending" {
				t.Errorf("%s: %d %s", sub, rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
	for i := range n {
		if provisioned(t, srv, fmt.Sprintf("burst-%d", i)) {
			t.Fatalf("burst-%d was provisioned inside its event", i)
		}
	}
	select {
	case <-srv.provisionKick:
	default:
		t.Fatal("the worker was not woken")
	}
	srv.repairPass(t.Context(), srv.ssoStore.Load().IssuerURL)
	for i := range n {
		if !provisioned(t, srv, fmt.Sprintf("burst-%d", i)) {
			t.Fatalf("burst-%d was not provisioned by the worker", i)
		}
	}
}

// An event that outlasts its inline budget is acknowledged as pending and left to the worker.
func TestDirectoryEventBeyondItsBudgetIsDeferred(t *testing.T) {
	fx, _ := newOrgFixture(t)
	old := inlineProvisionBudget
	inlineProvisionBudget = time.Nanosecond
	t.Cleanup(func() { inlineProvisionBudget = old })
	rec := postDirectory(t, fx.srv, testSyncKey, "user.created", "ev-slow", 1, orgUser("slow", orgA, true))
	if _, mailbox := pendingBody(t, rec.Body.Bytes()); rec.Code != 200 || mailbox != "pending" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if _, err := fx.srv.users.GetBySSOSub("slow"); !errors.Is(err, users.ErrNotFound) {
		t.Fatalf("account before the worker ran: %v", err)
	}
	fx.srv.repairPass(t.Context(), fx.srv.ssoStore.Load().IssuerURL)
	if !provisioned(t, fx.srv, "slow") {
		t.Fatal("the worker did not finish it")
	}
	if u, err := fx.srv.users.GetBySSOSub("slow"); err != nil || u.OrgID != orgA {
		t.Fatalf("account after the worker ran: %+v %v", u, err)
	}
}

// A subject whose repair keeps failing is logged once it has failed for
// stuckProvisioningAfter, as a count and an age without naming it, and no longer
// once it is provisioned.
func TestStuckProvisioningIsLogged(t *testing.T) {
	fx, logs := newOrgFixture(t)
	srv := fx.srv
	old, prevNow := inlineProvisionBudget, repairNow
	inlineProvisionBudget = time.Nanosecond
	t.Cleanup(func() { inlineProvisionBudget, repairNow = old, prevNow })
	settings := srv.ssoStore.Load()
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-waiting", 1, orgUser("waiting", orgA, true)))
	off := settings
	off.Enabled = false // every repair now fails
	if err := srv.ssoStore.Save(off); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	pass := func(after time.Duration) string {
		repairNow = func() time.Time { return start.Add(after) }
		logs.take()
		srv.repairPass(t.Context(), settings.IssuerURL)
		return logs.take()
	}
	for _, after := range []time.Duration{0, 14 * time.Minute} {
		if out := pass(after); strings.Contains(out, "provisioning stuck") {
			t.Fatalf("logged after %v: %s", after, out)
		}
	}
	// Backed off at 16 minutes, still counted from its first failure.
	if out := pass(16 * time.Minute); !strings.Contains(out, `"deferred":"1"`) || !strings.Contains(out, `"unhealthy_for_seconds":"960"`) || strings.Contains(out, "waiting") {
		t.Fatalf("stuck line: %s", out)
	}
	if err := srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	if out := pass(3 * time.Hour); strings.Contains(out, "provisioning stuck") {
		t.Fatalf("logged after it was provisioned: %s", out)
	}
	if u, err := srv.users.GetBySSOSub("waiting"); err != nil || u.OrgID != orgA {
		t.Fatalf("not provisioned: %+v %v", u, err)
	}
}

// A replayed event is a no-op: nothing is provisioned inside it, the stored state is unchanged.
func TestDirectoryReplayIsANoOp(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	for range inlineProvisionSlots {
		srv.inlineProvision <- struct{}{}
	}
	user := orgUser("replayed", orgA, true)
	first := postDirectory(t, srv, testSyncKey, "user.created", "ev-replayed", 1, user)
	if status, _ := pendingBody(t, first.Body.Bytes()); status != "applied" {
		t.Fatal(first.Body)
	}
	before, _, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, "replayed")
	if err != nil {
		t.Fatal(err)
	}
	for range inlineProvisionSlots {
		<-srv.inlineProvision // slots free: a replay that provisioned inline would now succeed
	}
	again := postDirectory(t, srv, testSyncKey, "user.created", "ev-replayed", 1, user)
	status, mailbox := pendingBody(t, again.Body.Bytes())
	if again.Code != 200 || status != "already_applied" || mailbox != "pending" {
		t.Fatalf("%d %s", again.Code, again.Body)
	}
	if provisioned(t, srv, "replayed") {
		t.Fatal("the replay provisioned the mailbox inside the event")
	}
	after, _, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, "replayed")
	if err != nil || after.Revision != before.Revision || after.Digest != before.Digest || after.EventID != before.EventID {
		t.Fatalf("the replay changed the directory state: %+v %+v %v", before, after, err)
	}
}

// Events arriving faster than the inline rate are acknowledged unprovisioned even when no
// slot is busy: one at a time, a burst would otherwise be paced by provisioning.
func TestDirectoryRapidEventsAreAcknowledgedUnprovisioned(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	srv.inlineProvisionRate = newKeyedLimiter(inlineProvisionBurst, 0) // no refill, whatever the database's speed
	const n = 40
	for i := range n {
		sub := fmt.Sprintf("rapid-%d", i)
		rec := postDirectory(t, srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", sub, rec.Code, rec.Body)
		}
	}
	inline := 0
	for i := range n {
		if provisioned(t, srv, fmt.Sprintf("rapid-%d", i)) {
			inline++
		}
	}
	if inline > inlineProvisionBurst {
		t.Fatalf("%d of %d rapid events were provisioned inside their event", inline, n)
	}
	srv.repairPass(t.Context(), srv.ssoStore.Load().IssuerURL)
	for i := range n {
		if !provisioned(t, srv, fmt.Sprintf("rapid-%d", i)) {
			t.Fatalf("rapid-%d was not provisioned by the worker", i)
		}
	}
}

// Somebody who first arrives inactive is no work for the worker; made active later, they
// are provisioned by its next pass.
func TestInactiveArrivalIsProvisionedOnceActive(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	old := inlineProvisionBudget
	inlineProvisionBudget = time.Nanosecond
	t.Cleanup(func() { inlineProvisionBudget = old })
	issuer := srv.ssoStore.Load().IssuerURL
	listed := func() bool {
		t.Helper()
		subjects, err := srv.ssoLifecycle.NativeDirectoryRepairSubjects(t.Context(), issuer, srv.users)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(subjects, "later")
	}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-later-1", 1, orgUser("later", orgA, false)))
	srv.repairPass(t.Context(), issuer)
	if listed() || provisioned(t, srv, "later") {
		t.Fatal("an inactive arrival is repair work")
	}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-later-2", 2, orgUser("later", orgA, true)))
	if !listed() {
		t.Fatal("a reactivated subject is not repair work")
	}
	srv.repairPass(t.Context(), issuer)
	if !provisioned(t, srv, "later") {
		t.Fatal("the worker did not provision a reactivated subject")
	}
}
