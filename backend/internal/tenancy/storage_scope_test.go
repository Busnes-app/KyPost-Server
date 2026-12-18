package tenancy

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestScopedStorageOperationsAcrossOrgs(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now()
	orgs := []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
	}
	seqs, _, err := NextStorageSeqs(ctx, db, orgs)
	if err != nil {
		t.Fatal(err)
	}
	writes := make([]GrantWrite, len(orgs))
	for i, org := range orgs {
		writes[i] = GrantWrite{
			Org: org,
			Seq: seqs[i],
			Grant: Grant{
				Used:      0,
				Ceiling:   10 << 20,
				Expires:   now.Add(GrantTTL),
				PoolBytes: 20 << 20,
			},
		}
	}
	if err := SetGrants(ctx, db, writes); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for _, org := range orgs {
		wg.Go(func() {
			for range 10 {
				ok, err := ReserveStorage(ctx, db, org, 1024, now)
				if err != nil || !ok {
					t.Errorf("ReserveStorage %s: ok=%v err=%v", org, ok, err)
					return
				}
				ans, err := ReserveMail(ctx, db, []MailReservation{{Org: org, Bytes: 512}}, now)
				if err != nil || ans != PoolMailAccept {
					t.Errorf("ReserveMail %s: ans=%v err=%v", org, ans, err)
					return
				}
				if err := ReleaseMail(ctx, db, org, 512); err != nil {
					t.Errorf("ReleaseMail %s: %v", org, err)
					return
				}
				if err := MarkStorageDirty(ctx, db, org); err != nil {
					t.Errorf("MarkStorageDirty %s: %v", org, err)
					return
				}
			}
		})
	}
	wg.Wait()

	for _, org := range orgs {
		g, err := StorageGrant(ctx, db, org)
		if err != nil {
			t.Fatal(err)
		}
		if g.Used != 10*1024 {
			t.Fatalf("org %s used=%d, want %d", org, g.Used, 10*1024)
		}
	}
}
