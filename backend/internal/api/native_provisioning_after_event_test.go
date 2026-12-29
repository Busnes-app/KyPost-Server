package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// holdAllocation stops the first allocation that comes to step until release is called or this
// process stops provisioning. reached is closed once it is there.
func holdAllocation(t *testing.T, srv *Server, step string) (reached <-chan struct{}, release func()) {
	t.Helper()
	at, free, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var first, once sync.Once
	restore := sso.SetAllocationStepForTest(func(s string) error {
		if s == step {
			first.Do(func() {
				srv.provisioning.mu.Lock()
				ctx := srv.provisioning.ctx
				srv.provisioning.mu.Unlock()
				close(at)
				select {
				case <-free:
				case <-ctx.Done():
				case <-stopped:
				}
			})
		}
		return nil
	})
	t.Cleanup(func() {
		close(stopped)
		srv.stopProvisioning(context.Background())
		restore()
	})
	return at, func() { once.Do(func() { close(free) }) }
}

func shortInlineBudget(t *testing.T) {
	t.Helper()
	old := inlineProvisionBudget
	inlineProvisionBudget = 50 * time.Millisecond
	t.Cleanup(func() { inlineProvisionBudget = old })
}

func within(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatalf("%s: still waiting after a minute", what)
	}
}

// provisioningIdle waits until this process has nothing left to provision, without any worker.
func provisioningIdle(t *testing.T, srv *Server) {
	t.Helper()
	p := &srv.provisioning
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(5 * time.Millisecond) {
		p.mu.Lock()
		idle := len(p.queue) == 0 && len(srv.inlineProvision) == 0
		p.mu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("provisioning did not end")
		}
	}
}

func workerWoken(srv *Server) bool {
	select {
	case <-srv.provisionKick:
		return true
	default:
		return false
	}
}

// postUntilTaken delivers an event as the sender does: again while the answer is 503.
func postUntilTaken(t *testing.T, srv *Server, typ, id string, rev int, user map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	for {
		rec := postDirectory(t, srv, testSyncKey, typ, id, rev, user)
		if rec.Code != http.StatusServiceUnavailable {
			return rec
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func wantPending(t *testing.T, rec *httptest.ResponseRecorder, status string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got, mailbox := pendingBody(t, rec.Body.Bytes()); got != status || mailbox != "pending" {
		t.Fatalf("want %s and pending: %s", status, rec.Body)
	}
}

// ready says whether sub can use Mail: their account is bound and their mailbox admitted.
func ready(t *testing.T, srv *Server, sub string) bool {
	t.Helper()
	u, err := srv.users.GetBySSOSub(sub)
	if errors.Is(err, users.ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return requestAs(srv, u.ID, http.MethodGet, "/api/status").Code == http.StatusOK
}

// A set-up slower than the event's budget is finished by the same attempt, not by the worker.
func TestSlowProvisioningGoesOnAfterItsEvent(t *testing.T) {
	for _, step := range []string{"storage", "account"} {
		t.Run(step, func(t *testing.T) {
			fx, logs := newOrgFixture(t)
			srv := fx.srv
			workerWoken(srv)
			shortInlineBudget(t)
			reached, release := holdAllocation(t, srv, step)
			wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-slow", 1, orgUser("slow", orgA, true)), "applied")
			within(t, "the set-up", reached)
			logs.take()
			release()
			provisioningIdle(t, srv)
			if !ready(t, srv, "slow") {
				t.Fatal("not ready after the set-up went on")
			}
			if workerWoken(srv) {
				t.Fatal("the worker was needed")
			}
			out := logs.take()
			if !strings.Contains(out, "native mailbox provisioned after its event") || !strings.Contains(out, `"event_id":"ev-slow"`) || !strings.Contains(out, `"duration_ms":"`) || strings.Contains(out, "example.test") {
				t.Fatalf("log: %s", out)
			}
		})
	}
}

// Events that find no free slot, a replay among them, are provisioned as soon as one is free.
func TestProvisioningWaitsForAFreeSlot(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	workerWoken(srv)
	free := make(chan struct{})
	busy := func(context.Context, string, string) error { <-free; return nil }
	for i := range inlineProvisionSlots {
		srv.queueProvisioning(&provisionJob{reconcile: busy, issuer: "busy", subject: fmt.Sprint(i), errorText: error.Error})
	}
	const n = 6
	name := func(i int) string { return fmt.Sprintf("queued-%d", i) }
	for i := range n {
		wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-"+name(i), 1, orgUser(name(i), orgA, true)), "applied")
	}
	wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-"+name(0), 1, orgUser(name(0), orgA, true)), "already_applied")
	for i := range n {
		if provisioned(t, srv, name(i)) {
			t.Fatalf("%s was provisioned without a slot", name(i))
		}
	}
	close(free)
	provisioningIdle(t, srv)
	for i := range n {
		if !ready(t, srv, name(i)) {
			t.Fatalf("%s is not ready", name(i))
		}
	}
	if workerWoken(srv) {
		t.Fatal("the worker was needed")
	}
}

// A process that stops in the middle leaves work the next one finds.
func TestProvisioningStoppedInTheMiddleIsFinishedByTheWorker(t *testing.T) {
	for _, step := range []string{"storage", "account"} {
		t.Run(step, func(t *testing.T) {
			fx, _ := newOrgFixture(t)
			srv := fx.srv
			workerWoken(srv)
			shortInlineBudget(t)
			reached, _ := holdAllocation(t, srv, step)
			wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-cut", 1, orgUser("cut", orgA, true)), "applied")
			within(t, "the set-up", reached)
			srv.stopProvisioning(t.Context())
			if len(srv.inlineProvision) != 0 || !workerWoken(srv) {
				t.Fatal("the stop left a slot taken, or no work for the worker")
			}
			_, err := srv.users.GetBySSOSub("cut")
			if made := err == nil; made != (step == "account") {
				t.Fatalf("account after the stop: %v", err)
			}
			// Whoever still arrives is the worker's too.
			wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-after", 1, orgUser("after", orgA, true)), "applied")
			if !workerWoken(srv) || provisioned(t, srv, "after") {
				t.Fatal("a stopped process started new work")
			}
			srv.repairPass(t.Context(), srv.ssoStore.Load().IssuerURL)
			for _, sub := range []string{"cut", "after"} {
				if !ready(t, srv, sub) {
					t.Fatalf("%s is not ready after the worker's pass", sub)
				}
			}

		})
	}
}

// Somebody disabled while they wait for a slot gets no mailbox.
func TestDisabledWhileWaitingForASlot(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	free := make(chan struct{})
	busy := func(context.Context, string, string) error { <-free; return nil }
	for i := range inlineProvisionSlots {
		srv.queueProvisioning(&provisionJob{reconcile: busy, issuer: "busy", subject: fmt.Sprint(i), errorText: error.Error})
	}
	wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-left", 1, orgUser("left", orgA, true)), "applied")
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-left-2", 2, orgUser("left", orgA, false)); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	close(free)
	provisioningIdle(t, srv)
	if _, err := srv.users.GetBySSOSub("left"); !errors.Is(err, users.ErrNotFound) || provisioned(t, srv, "left") {
		t.Fatalf("a disabled person was provisioned: %v", err)
	}
}

// Somebody disabled while their set-up runs ends without access, whichever comes first.
func TestDisabledWhileProvisioningRuns(t *testing.T) {
	for _, step := range []string{"storage", "account"} {
		t.Run(step, func(t *testing.T) {
			fx, _ := newOrgFixture(t)
			srv := fx.srv
			shortInlineBudget(t)
			reached, release := holdAllocation(t, srv, step)
			wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-gone", 1, orgUser("gone", orgA, true)), "applied")
			within(t, "the set-up", reached)
			taken := make(chan struct{})
			go func() {
				defer close(taken)
				if rec := postUntilTaken(t, srv, "user.updated", "ev-gone-2", 2, orgUser("gone", orgA, false)); rec.Code != http.StatusOK {
					t.Errorf("%d %s", rec.Code, rec.Body)
				}
			}()
			time.Sleep(100 * time.Millisecond) // the event is waiting now
			release()
			within(t, "the second event", taken)
			provisioningIdle(t, srv)
			if ready(t, srv, "gone") {
				t.Fatal("a disabled person can use Mail")
			}
			issuer := srv.ssoStore.Load().IssuerURL
			if a, found, err := srv.ssoLifecycle.NativeAssignment(issuer, "gone"); err != nil || found && (a.DesiredActive || a.Revision != 2) {
				t.Fatalf("assignment %+v %v", a, err)
			}
			if u, err := srv.users.GetBySSOSub("gone"); err == nil && u.Active {
				t.Fatal("the account is still active")
			}
		})
	}
}

// An organisation deleted while its new person waits for a slot gets no mailbox any more.
func TestOrganisationDeletedWhileWaitingForASlot(t *testing.T) {
	dbbackend.RequirePostgres(t)
	px := newPurgeFixture(t)
	srv := px.srv
	mountServerDocuments(t, srv)
	free := make(chan struct{})
	busy := func(context.Context, string, string) error { <-free; return nil }
	for i := range inlineProvisionSlots {
		srv.queueProvisioning(&provisionJob{reconcile: busy, issuer: "busy", subject: fmt.Sprint(i), errorText: error.Error})
	}
	wantPending(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-late", 1, orgUser("late", orgB, true)), "applied")
	setOrg(t, px.db, orgB, "deleted", true, "{}")
	close(free)
	provisioningIdle(t, srv)
	if _, err := srv.users.GetBySSOSub("late"); !errors.Is(err, users.ErrNotFound) || provisioned(t, srv, "late") {
		t.Fatalf("provisioned in a deleted organisation: %v", err)
	}
	if err := srv.reconcileNativeSubject(t.Context(), srv.ssoStore.Load().IssuerURL, "late"); !errors.Is(err, tenancy.ErrNotServed) {
		t.Fatalf("the worker's attempt: %v", err)
	}
}

// The rules of the queue, with a stand-in for the set-up.
func TestProvisioningQueue(t *testing.T) {
	newServer := func(t *testing.T) *Server {
		fx, _ := newOrgFixture(t)
		workerWoken(fx.srv)
		return fx.srv
	}
	job := func(subject string, reconcile func(context.Context, string, string) error) *provisionJob {
		return &provisionJob{reconcile: reconcile, issuer: "i", subject: subject, eventID: "ev", errorText: error.Error}
	}
	t.Run("a lock wait is tried again", func(t *testing.T) {
		for _, busy := range []error{state.ErrFenceWait, vol.ErrLockWait, context.DeadlineExceeded} {
			srv := newServer(t)
			var runs atomic.Int32
			srv.queueProvisioning(job("a", func(context.Context, string, string) error {
				if runs.Add(1) < provisionTries {
					return fmt.Errorf("wrapped: %w", busy)
				}
				return nil
			}))
			provisioningIdle(t, srv)
			if runs.Load() != provisionTries || workerWoken(srv) {
				t.Fatalf("%v: %d runs", busy, runs.Load())
			}
		}
	})
	t.Run("not for ever, and no other error", func(t *testing.T) {
		for err, want := range map[error]int32{state.ErrFenceWait: provisionTries, sso.ErrNativeProvisioning: 1} {
			srv := newServer(t)
			var runs atomic.Int32
			srv.queueProvisioning(job("a", func(context.Context, string, string) error { runs.Add(1); return err }))
			provisioningIdle(t, srv)
			if runs.Load() != want || !workerWoken(srv) {
				t.Fatalf("%v: %d runs, want %d and then the worker", err, runs.Load(), want)
			}
		}
	})
	t.Run("a subject waits once, a full queue is the worker's", func(t *testing.T) {
		srv := newServer(t)
		srv.provisioning.max = inlineProvisionSlots + 1
		free := make(chan struct{})
		for i := range inlineProvisionSlots {
			srv.queueProvisioning(job(fmt.Sprint("busy", i), func(context.Context, string, string) error { <-free; return nil }))
		}
		srv.provisioning.mu.Lock()
		srv.provisioning.max = len(srv.provisioning.queue) + 1
		srv.provisioning.mu.Unlock()
		var runs, lost atomic.Int32
		count := func(n *atomic.Int32) func(context.Context, string, string) error {
			return func(context.Context, string, string) error { n.Add(1); return nil }
		}
		srv.queueProvisioning(job("a", count(&runs)))
		if workerWoken(srv) {
			t.Fatal("the worker was woken for a queued subject")
		}
		srv.queueProvisioning(job("b", count(&lost)))
		if !workerWoken(srv) {
			t.Fatal("nobody was told about the subject that found the queue full")
		}
		srv.provisioning.mu.Lock()
		srv.provisioning.max = provisionQueueMax
		srv.provisioning.mu.Unlock()
		srv.queueProvisioning(job("a", count(&runs)))
		close(free)
		provisioningIdle(t, srv)
		if runs.Load() != 1 || lost.Load() != 0 {
			t.Fatalf("%d runs, %d of the refused one", runs.Load(), lost.Load())
		}
	})
	t.Run("a new event does not overtake the queue", func(t *testing.T) {
		srv := newServer(t)
		var slots []func()
		for {
			release, ok := srv.provisionSlot()
			if !ok {
				break
			}
			slots = append(slots, release)
		}
		var mu sync.Mutex
		var order []string
		note := func(_ context.Context, _, subject string) error {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, subject)
			return nil
		}
		srv.queueProvisioning(job("first", note))
		srv.queueProvisioning(job("second", note))
		slots[0]() // free, and the queue has not been told yet
		if err := srv.provisionInline(t.Context(), job("new", note)); !errors.Is(err, errProvisioningDeferred) {
			t.Fatalf("the new event did not wait its turn: %v", err)
		}
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
			mu.Lock()
			got := strings.Join(order, " ")
			mu.Unlock()
			if got == "first second new" {
				break
			}
			if len(got) >= len("first second new") || time.Now().After(deadline) {
				t.Fatalf("order: %s", got)
			}
		}
		for _, release := range slots[1:] {
			release()
		}
		provisioningIdle(t, srv)
	})
	t.Run("the event reports an error that comes in time", func(t *testing.T) {
		srv := newServer(t)
		if err := srv.provisionInline(t.Context(), job("a", func(context.Context, string, string) error { return sso.ErrNativeProvisioning })); !errors.Is(err, sso.ErrNativeProvisioning) {
			t.Fatal(err)
		}
		if !workerWoken(srv) {
			t.Fatal("the worker was not woken")
		}
	})
	t.Run("a sender that hangs up does not end it", func(t *testing.T) {
		srv := newServer(t)
		ctx, hangUp := context.WithCancel(t.Context())
		free, ended := make(chan struct{}), make(chan error, 1)
		err := srv.provisionInline(ctx, job("a", func(ctx context.Context, _, _ string) error {
			hangUp()
			<-free
			ended <- ctx.Err()
			return nil
		}))
		if !errors.Is(err, errProvisioningDeferred) {
			t.Fatal(err)
		}
		close(free)
		if err := <-ended; err != nil {
			t.Fatalf("the set-up was ended with its request: %v", err)
		}
		provisioningIdle(t, srv)
	})
}

// waitingForDirectory waits until n requests wait for the directory fence. Only PostgreSQL shows
// that, and only with the documents in tables; a file lock just gets time.
func waitingForDirectory(t *testing.T, srv *Server, n int) {
	t.Helper()
	if !dbbackend.Postgres() {
		time.Sleep(100 * time.Millisecond)
		return
	}
	key, _, _, err := state.FenceKey64(srv.stateDir, vol.FenceSSOLifecycle)
	if err != nil {
		t.Fatal(err)
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(srv.stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := dbbackend.Pool(schema, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var waiting int
		if err := db.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1 AND classid::bigint = ? AND objid::bigint = ?`,
			int64(uint64(key)>>32), int64(uint64(key)&0xffffffff)).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%d requests wait for the directory fence, want %d", waiting, n)
			return
		}
	}
}

// Events that came while a set-up held the directory fence get their turn between its two steps,
// also one that ends the person's access, and the set-up then stops.
func TestDirectoryEventBetweenTheSteps(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	if dbbackend.Postgres() {
		mountServerDocuments(t, srv) // else the fence is a file lock
	}
	issuer := srv.ssoStore.Load().IssuerURL
	leaveToWorker(srv)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-new", 1, orgUser("new", orgA, true)))
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-stays", 1, orgUser("stays", orgA, true)))
	var once sync.Once
	var events sync.WaitGroup
	send := func(typ, id string, rev int, user map[string]any) {
		events.Go(func() {
			if rec := postUntilTaken(t, srv, typ, id, rev, user); rec.Code != http.StatusOK {
				t.Errorf("%s: %d %s", id, rec.Code, rec.Body)
			}
		})
	}
	restore := sso.SetAllocationStepForTest(func(step string) error {
		if step == "account" { // the fence is held here
			once.Do(func() {
				send("user.created", "ev-other", 1, orgUser("other", orgA, true))
				waitingForDirectory(t, srv, 1)
				send("user.updated", "ev-new-2", 2, orgUser("new", orgA, false))
				waitingForDirectory(t, srv, 2)
			})
		}
		return nil
	})
	defer restore()
	err := srv.reconcileNativeSubject(t.Context(), issuer, "new")
	events.Wait()
	// PostgreSQL serves whoever waits in order. A file lock does not promise that: there the
	// set-up may finish first, and the event then ends the access.
	if !errors.Is(err, sso.ErrNativeProvisioning) && (dbbackend.Postgres() || err != nil) {
		t.Fatalf("the set-up went on for a disabled person: %v", err)
	}
	if ready(t, srv, "new") {
		t.Fatal("a disabled person can use Mail")
	}
	srv.repairPass(t.Context(), issuer)
	if a, found, err := srv.ssoLifecycle.NativeAssignment(issuer, "new"); err != nil || !found || a.DesiredActive || a.Status != "applied" {
		t.Fatalf("assignment %+v %v", a, err)
	}
	if !ready(t, srv, "other") || !ready(t, srv, "stays") {
		t.Fatal("somebody else's set-up is not finished")
	}
}

// What a waiting job keeps to hide from the log is bounded, and still hides it.
func TestPersonErrorTextIsBounded(t *testing.T) {
	err := errors.New(`row (Alice Example, alice) of alice@example.test`)
	small := personErrorText([]byte(`{"userName":"alice","displayName":"Alice Example","emails":[{"value":"alice@example.test"}]}`))(err)
	if strings.Contains(strings.ToLower(small), "alice") || !strings.Contains(small, "row (") {
		t.Fatal(small)
	}
	many := `{"value":"` + strings.Repeat("x", 40) + `"},`
	big := personErrorText([]byte(`{"userName":"alice","emails":[` + strings.Repeat(many, 200) + `{"value":""}]}`))(err)
	if !strings.HasPrefix(big, "withheld") {
		t.Fatal(big)
	}
}

// An attempt that waited while another one finished the same revision has nothing left to do.
func TestAllocationFinishedByAnotherAttempt(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	settings := srv.ssoStore.Load()
	before, _, err := srv.ssoLifecycle.NativeAssignment(settings.IssuerURL, "member-a")
	if err != nil || before.Status != "applied" {
		t.Fatalf("%+v %v", before, err)
	}
	t.Cleanup(sso.SetAllocationStepForTest(func(step string) error { return fmt.Errorf("reached %s again", step) }))
	u, err := srv.ssoLifecycle.AllocateNativeAccount(t.Context(), srv.stateDir, settings.IssuerURL, "member-a", srv.nativeDomains, srv.users, nativeMailboxLimits, orgA)
	if err != nil || u.ID != fx.a.ID {
		t.Fatalf("%q %v", u.ID, err)
	}
	if after, _, err := srv.ssoLifecycle.NativeAssignment(settings.IssuerURL, "member-a"); err != nil || after != before {
		t.Fatalf("changed: %+v %+v %v", before, after, err)
	}
}
