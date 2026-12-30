package api

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// TestErasedListRepairsALostMessage: no user.erased ever arrives for a member of org A. The
// poller finds them in KyIdentity's list; their rows go, and nobody else's.
func TestErasedListRepairsALostMessage(t *testing.T) {
	x := newSharedErasure(t)
	x.srv.objects, _ = objecttest.NewFake(t, true, "testcell")
	x.srv.cells = []string{"testcell"}
	others := x.rows(orgB)
	colleague := x.orgDigest(x.a)
	bound := x.srv.ssoStore.Load()
	idp := newOrgsIdP(t)
	pointAtOrgs(t, x.srv, idp, "suite-secret")
	a, b := listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6)
	a.HomeRegion, b.HomeRegion = "testcell", "testcell"
	idp.set(0, a, b)
	idp.setErased(gone("member-a2", orgA, 1))

	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); x.srv.StartOrgPoller(ctx) }()
	stop := sync.OnceFunc(func() { cancel(); <-ended })
	defer stop()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		scopes := purgesOf(t, x.db)
		if len(scopes) == 1 && scopes[0] == (tenancy.PurgeScope{Org: orgA, Subject: "member-a2"}) {
			break
		}
		if len(scopes) != 0 || time.Now().After(deadline) {
			t.Fatal("the poller began", scopes)
		}
	}
	stop()

	check(x.orgFixture, x.srv.ssoStore.Save(bound))
	check(x.orgFixture, x.erase(t.Context()))
	check(x.orgFixture, x.srv.runPurges(t.Context(), time.Now()))
	check(x.orgFixture, x.daemon.pass(t.Context(), time.Now().Add(2*settleTime)))
	if n := x.e.Int(t, `SELECT count(*) FROM kypost_tenancy.org_purges WHERE state = 's3_objects_deleted' AND subject = 'member-a2'`); n != 1 {
		t.Error("the erasure did not finish")
	}
	if n := x.e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes WHERE mailbox_id IN ($1, $2)) + (SELECT count(*) FROM kypost_user_state.scopes WHERE scope_id IN ($1, $2))`, x.other.ID, x.other.extra); n != 0 {
		t.Errorf("%d rows of the erased member are left", n)
	}
	if _, err := x.srv.users.Get(x.other.ID); !errors.Is(err, users.ErrNotFound) {
		t.Error("the erased member's account:", err)
	}
	x.noProfile("member-a2")
	if x.rows(orgB) != others || x.orgDigest(x.b) != x.bDigest {
		t.Error("another org changed")
	}
	if x.orgDigest(x.a) != colleague {
		t.Error("a colleague changed")
	}
}
