package api

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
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
	fx.srv.repairPass(t.Context(), fx.srv.ssoStore.Load().IssuerURL)
	if !provisioned(t, fx.srv, "slow") {
		t.Fatal("the worker did not finish it")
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
