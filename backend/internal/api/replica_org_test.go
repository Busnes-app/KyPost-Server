package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// orgReplicas is two multi-tenant servers on one PostgreSQL, with two members of org A and
// one of org B provisioned on the first.
func orgReplicas(t *testing.T) (a, b *Server, a1, a2, b1 string) {
	t.Helper()
	dbbackend.RequirePostgres(t)
	a, _ = setupSSOTestServer(t)
	a.pairingSecret = testSyncKey
	a.configPath = filepath.Join(a.configDir, "config.yaml")
	if err := config.Save(a.configPath, a.cfg); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dbA, err := tenancy.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dbA.Close() })
	a.tenancy, a.staffOrg, a.users.StaffOrg = dbA, staffOrg, staffOrg
	setOrg(t, dbA, orgA, "active", true, `{}`)
	setOrg(t, dbA, orgB, "active", true, `{}`)
	a1 = provisionMember(t, a, dbA, "replica-a1", orgA).ID
	a2 = provisionMember(t, a, dbA, "replica-a2", orgA).ID
	b1 = provisionMember(t, a, dbA, "replica-b1", orgB).ID
	b = replicaOf(t, a)
	dbB, err := tenancy.Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dbB.Close() })
	b.tenancy, b.staffOrg, b.users.StaffOrg = dbB, staffOrg, staffOrg
	a.UseSharedState(a.globalStore)
	b.UseSharedState(b.globalStore)
	return a, b, a1, a2, b1
}

// TestOrgQuotas across two replicas (MH6): an org's send caps admit the same total however
// its members' sends are spread over the servers, and refuse the next one on both.
func TestTwoReplicasShareOrgQuotas(t *testing.T) {
	a, b, a1, a2, b1 := orgReplicas(t)
	ctx, now := context.Background(), time.Now()
	setOrg(t, a.tenancy, orgA, "active", true, `{"sendPerHour":3}`)
	for i, step := range []struct {
		srv  *Server
		user string
	}{{a, a1}, {b, a2}, {b, a1}} {
		if _, err := step.srv.chargeSend(ctx, "s"+string(rune('0'+i)), step.user, []string{"r@example.org"}, now); err != nil {
			t.Fatalf("send %d of 3: %v", i+1, err)
		}
	}
	for _, srv := range []*Server{a, b} {
		if _, err := srv.chargeSend(ctx, "over-"+srv.instanceID, a2, []string{"r@example.org"}, now); !errors.Is(err, state.ErrSendQuota) {
			t.Fatalf("a fourth org send in the hour: %v", err)
		}
	}
	if _, err := b.chargeSend(ctx, "other-org", b1, []string{"r@example.org"}, now); err != nil {
		t.Fatalf("org B is not capped by A: %v", err)
	}
}

// One import or export per org at a time across replicas; another org is not held up, and a
// released or expired lease frees the org.
func TestTwoReplicasHoldOneOrgTransfer(t *testing.T) {
	a, b, a1, a2, b1 := orgReplicas(t)
	release, status, _ := a.takeOrgTransfer(a1)
	if status != 0 {
		t.Fatalf("first transfer: %d", status)
	}
	if _, status, refusal := b.takeOrgTransfer(a2); status != http.StatusConflict || refusal != orgTransferBusy {
		t.Fatalf("second transfer in the org on another replica: %d %q", status, refusal)
	}
	// The import claim takes the same lease: a member's import on B waits for A's export.
	if status, refusal, _ := b.claimImport(&importJob{State: "uploading", user: a2}); status != http.StatusConflict || refusal != orgTransferBusy {
		t.Fatalf("an import beside the org's transfer: %d %q", status, refusal)
	}
	otherRelease, status, _ := b.takeOrgTransfer(b1)
	if status != 0 {
		t.Fatalf("another org's transfer: %d", status)
	}
	otherRelease()
	release()
	release() // idempotent
	again, status, _ := b.takeOrgTransfer(a2)
	if status != 0 {
		t.Fatalf("after release: %d", status)
	}
	again()
	// A replica that died never releases; its lease runs out.
	prev := orgTransferLease
	orgTransferLease = 50 * time.Millisecond
	t.Cleanup(func() { orgTransferLease = prev })
	dead, status, _ := a.takeOrgTransfer(a1)
	if status != 0 {
		t.Fatalf("short lease: %d", status)
	}
	t.Cleanup(dead) // stops its renewal; the lease is no longer its to give back
	time.Sleep(100 * time.Millisecond)
	if again, status, _ := b.takeOrgTransfer(a2); status != 0 {
		t.Fatalf("after the dead holder's lease expired: %d", status)
	} else {
		again()
	}
}

// KyPost H9: the hosted limit holds across replicas whose clocks disagree.
// Admission reads the database's clock, so a replica two hours ahead still
// sees the hour's 20 messages and refuses the 21st.
func TestTwoReplicasShareTheSendClock(t *testing.T) {
	a, b, a1, _, _ := orgReplicas(t)
	ctx, now := context.Background(), time.Now()
	for i := range config.HostedSendQuota.MessagesPerHour {
		if _, err := a.chargeSend(ctx, "clock-"+string(rune('a'+i)), a1, []string{"r@example.org"}, now); err != nil {
			t.Fatalf("send %d: %v", i+1, err)
		}
	}
	if _, err := b.chargeSend(ctx, "clock-skewed", a1, []string{"r@example.org"}, now.Add(2*time.Hour)); !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("a replica with a fast clock admitted the 21st message: %v", err)
	}
}

// Concurrent sends for different members on two replicas at the org ceiling
// admit exactly the ceiling: the org writer lock precedes the quota snapshot.
func TestTwoReplicasOrgCeilingUnderConcurrency(t *testing.T) {
	a, b, a1, a2, _ := orgReplicas(t)
	ctx, now := context.Background(), time.Now()
	setOrg(t, a.tenancy, orgA, "active", true, `{"sendPerHour":5}`)
	var mu sync.Mutex
	admitted := 0
	var wg sync.WaitGroup
	for i := range 16 {
		srv, user := a, a1
		if i%2 == 1 {
			srv, user = b, a2
		}
		wg.Go(func() {
			_, err := srv.chargeSend(ctx, "race-"+strconv.Itoa(i), user, []string{"r@example.org"}, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				admitted++
			case !errors.Is(err, state.ErrSendQuota):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if admitted != 5 {
		t.Fatalf("%d sends admitted at an org ceiling of 5", admitted)
	}
}

func TestTwoReplicasSendWritersDoNotQueueAcrossOrgs(t *testing.T) {
	a, b, a1, a2, b1 := orgReplicas(t)
	ctx, now := t.Context(), time.Now()
	db, err := dbbackend.Open(filepath.Join(a.stateDir, "state.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SendOrg.Key(orgA)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO send_ledger (id,user_id,at,recipients) VALUES(?,?,?,1)`, "in-flight", a1, now.Unix()); err != nil {
		t.Fatal(err)
	}
	other, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := b.chargeSend(other, "org-b", b1, []string{"r@example.org"}, now); err != nil {
		t.Fatalf("org B could not commit while org A wrote: %v", err)
	}
	same, cancelSame := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancelSame()
	if _, err := b.chargeSend(same, "org-a", a2, []string{"r@example.org"}, now); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("same-org writer did not wait: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.chargeSend(ctx, "org-a", a2, []string{"r@example.org"}, now); err != nil {
		t.Fatal(err)
	}
}

func TestTwoReplicasSendCountsMembershipAtCharge(t *testing.T) {
	a, b, _, a2, _ := orgReplicas(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	setOrg(t, a.tenancy, orgA, "active", true, `{"sendPerHour":1}`)
	db, err := dbbackend.Open(filepath.Join(a.stateDir, "state.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SendOrg.Key(orgA)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var holder int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	result := make(chan error, 1)
	go func() {
		_, err := b.chargeSend(ctx, "waiting", a2, []string{"r@example.org"}, now)
		result <- err
	}()
	for {
		var waiting bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND ?=ANY(pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
			t.Fatalf("send never waited for its org: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("send finished before the org writer: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	if err := tenancy.BindUser(ctx, a.tenancy, "new-member", orgA); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO send_ledger (id,user_id,at,recipients) VALUES(?,?,?,1)`, "first", "new-member", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, state.ErrSendQuota) {
		t.Fatalf("send missed the new member's committed charge: %v", err)
	}
}
