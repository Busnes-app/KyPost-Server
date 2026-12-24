package users

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// checkIncomingKeyHolds: every hold is its own. A key change fails while any hold is
// live, a released hold never frees another's, and a hold reads the account as it is.
// a holds; b is another store (process) over the same accounts.
func checkIncomingKeyHolds(t *testing.T, a, b *Store, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := b.SetPGPIdentity(id, "AAAA1111", "1111AAAA", "pub", "enc", "generated", "now"); err != nil {
		t.Fatal(err)
	}
	u, first, err := a.HoldIncomingKey(ctx, id)
	if err != nil || u.PGPFingerprint != "AAAA1111" {
		t.Fatalf("hold: %v %q", err, u.PGPFingerprint)
	}
	_, second, err := a.HoldIncomingKey(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ClearPGPIdentity(id, nil); !errors.Is(err, ErrIncomingEncryptionPending) {
		t.Fatalf("key deleted under two holds: %v", err)
	}
	first()
	first() // idempotent: releasing twice must not free the other hold
	if _, err := b.SetPGPIdentity(id, "BBBB2222", "2222BBBB", "pub2", "enc", "generated", "now"); !errors.Is(err, ErrIncomingEncryptionPending) {
		t.Fatalf("key replaced while a hold was still live: %v", err)
	}
	second()
	if _, err := b.SetPGPIdentity(id, "BBBB2222", "2222BBBB", "pub2", "enc", "generated", "now"); err != nil {
		t.Fatalf("key still fenced after every hold ended: %v", err)
	}
	u, release, err := a.HoldIncomingKey(ctx, id)
	if err != nil || u.PGPFingerprint != "BBBB2222" {
		t.Fatalf("hold read a stale key: %v %q", err, u.PGPFingerprint)
	}
	release()
}

func TestIncomingKeyHolds(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrMigrate(context.Background(), dir, filepath.Join(dir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenExisting(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := a.Create(context.Background(), "erin", "pw-erin-testpassword", RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	checkIncomingKeyHolds(t, a, b, u.ID)
}

func TestTableIncomingKeyHolds(t *testing.T) {
	a, b, _ := accountStores(t)
	u, err := a.CreateSSOUser("holder", RoleUser, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	checkIncomingKeyHolds(t, a, b, u.ID)
}

func TestHostedIncomingKeyHoldBudget(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "00000000-0000-4000-8000-000000000001")
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv(dbbackend.EnvPoolSize, "16")
	dbbackend.FreshDatabaseForTest(t)
	a, b, _ := accountStores(t)
	create := func(name, org string) User {
		t.Helper()
		u, err := a.CreateSSOUserIssuer("https://issuer.example", name, RoleUser, name, "", "", org)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	one := create("one", "org-customer")
	two := create("two", "org-customer")
	other := create("other", "org-staff")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, release, err := a.HoldIncomingKey(ctx, one.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Hold both slots simultaneously. The second store must charge the account's
	// org, not a request tag, and release its claim if the wait is canceled.
	_, releaseOther, err := b.HoldIncomingKey(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	releaseOther()
	wait, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	tagged, busy := dbbackend.TrackBusy(dbbackend.WithOrg(wait, other.OrgID))
	_, unexpected, err := b.HoldIncomingKey(tagged, two.ID)
	if unexpected != nil {
		unexpected()
	}
	if !errors.Is(err, dbbackend.ErrPoolWait) || !busy() {
		t.Fatalf("same org bypassed its incoming-key share: %v, busy=%v", err, busy())
	}
	release()
	_, again, err := b.HoldIncomingKey(ctx, two.ID)
	if err != nil {
		t.Fatal("released hold did not free its slot:", err)
	}
	again()
}

// A key change that takes its time: the hold waits as long as its caller, not the pool's own
// lock_timeout, and says that the wait ran out.
func TestIncomingKeyHoldWaitsAsLongAsItsCaller(t *testing.T) {
	dbbackend.FreshDatabaseForTest(t)
	dbbackend.LockTimeoutForTest(t, 50*time.Millisecond)
	a, _, _ := accountStores(t)
	u, err := a.CreateSSOUserIssuer("https://issuer.example", "one", RoleUser, "one", "", "", "org-customer")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := a.accounts.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(`+holdKey+`)`, a.holdName(u.ID)); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, err := a.HoldIncomingKey(short, u.ID); !errors.Is(err, state.ErrFenceWait) {
		t.Errorf("a wait that ran out: %v", err)
	}
	if d := time.Since(start); d < 350*time.Millisecond {
		t.Errorf("gave up after %s, the caller has 400 ms", d)
	}
	time.AfterFunc(600*time.Millisecond, func() { discard(conn) })
	_, release, err := a.HoldIncomingKey(ctx, u.ID)
	if err != nil {
		t.Fatalf("a caller without a deadline: %v", err)
	}
	release()
}
