package tenancy

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func lookupsOf(prefix string, n int, miss bool) []KeyLookup {
	out := make([]KeyLookup, n)
	for i := range out {
		out[i] = KeyLookup{MAC: fmt.Sprintf("%s-%d", prefix, i), Miss: miss}
	}
	return out
}

func TestOrgKeyLimit(t *testing.T) {
	for accounts, want := range map[int]int{0: 50, 1: 50, 2: 100, 25: 250, 26: 300, 100: 500, 400: 1000, 1_000_000: 1000} {
		if got := orgKeyLimit(memberKeyMisses, orgKeyMisses, accounts); got != want {
			t.Errorf("%d accounts: %d misses, want %d", accounts, got, want)
		}
	}
	if got := orgKeyLimit(memberKeyLookups, orgKeyLookups, 1_000_000); got != 5000 {
		t.Errorf("largest org: %d lookups", got)
	}
}

func TestChargeKeyLookups(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, now := t.Context(), time.Now()
	charge := func(org, user string, l []KeyLookup, at time.Time, refused bool) {
		t.Helper()
		if err := ChargeKeyLookups(ctx, db, org, user, l, at); refused != errors.Is(err, ErrKeyLookupQuota) || !refused && err != nil {
			t.Fatalf("%s/%s, %d addresses: %v, want refused %t", org, user, len(l), err, refused)
		}
	}
	// Lookups: 200 a member, none recorded by a refusal, repeats free at the limit.
	charge("org-a", "ann", lookupsOf("hit", 199, false), now, false)
	charge("org-a", "ann", lookupsOf("two-more", 2, false), now, true)
	charge("org-a", "ann", lookupsOf("one-more", 1, false), now, false)
	charge("org-a", "ann", lookupsOf("over", 1, false), now, true)
	charge("org-a", "ann", lookupsOf("hit", 199, false), now, false)
	charge("org-a", "ann", append(lookupsOf("hit", 1, false), lookupsOf("one-more", 1, false)...), now, false)
	// Without recorded accounts the org's ceiling is one member's, so a colleague is refused
	// and another org is not.
	charge("org-a", "ben", lookupsOf("hit", 1, false), now, true)
	charge("org-b", "cat", lookupsOf("hit", 1, false), now, false)

	// Misses: past 50, only a new address without a key is refused. It counts towards the
	// 200 all the same, once, and a repeat stays refused.
	charge("org-c", "dee", lookupsOf("miss", 50, true), now, false)
	charge("org-c", "dee", lookupsOf("new", 1, false), now, false)
	charge("org-c", "dee", lookupsOf("tried", 140, true), now, true)
	charge("org-c", "dee", lookupsOf("tried", 1, true), now, true)
	charge("org-c", "dee", append(lookupsOf("mixed", 1, false), lookupsOf("tried", 1, true)...), now, true)
	charge("org-c", "dee", lookupsOf("tried", 1, false), now, false) // it has a key by now
	charge("org-c", "dee", lookupsOf("miss", 50, true), now, false)
	charge("org-c", "dee", lookupsOf("last", 8, false), now, false)
	charge("org-c", "dee", lookupsOf("over", 1, false), now, true)
	var rows int
	if err := db.QueryRow(`SELECT count(*) FROM key_lookups WHERE user_id = 'dee'`).Scan(&rows); err != nil || rows != memberKeyLookups {
		t.Fatal("addresses counted:", rows, err)
	}
	// Two accounts double the org's ceiling, not a member's.
	for _, id := range []string{"dee", "eve"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO user_orgs(user_id, org_id) VALUES(?, 'org-c')`, id); err != nil {
			t.Fatal(err)
		}
	}
	charge("org-c", "dee", lookupsOf("over", 1, false), now, true)
	charge("org-c", "eve", lookupsOf("new", 1, true), now, false)

	// One call may pass the member's miss limit by its size, not the org's share of it.
	for _, id := range []string{"fay", "gus"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO user_orgs(user_id, org_id) VALUES(?, 'org-d')`, id); err != nil {
			t.Fatal(err)
		}
	}
	charge("org-d", "fay", lookupsOf("miss", 150, true), now, false)
	charge("org-d", "gus", lookupsOf("miss", 1, true), now, false)

	// The window rolls, before and after the sweep.
	later := now.Add(KeyLookupWindow + time.Second)
	charge("org-c", "dee", lookupsOf("tried", 1, true), later, false)
	if err := SweepKeyLookups(ctx, db, later); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM key_lookups`).Scan(&left); err != nil || left != 1 {
		t.Fatal("rows after the sweep:", left, err)
	}
	// A removed account leaves none.
	if n, err := UserOrgRows(ctx, db, []string{"dee"}); err != nil || n != 2 {
		t.Fatal("the final check misses the account's lookups:", n, err)
	}
	if err := RemoveUserOrgs(ctx, db, []string{"dee"}); err != nil {
		t.Fatal(err)
	}
	if n, err := UserOrgRows(ctx, db, []string{"dee"}); err != nil || n != 0 {
		t.Fatal("rows after the purge:", n, err)
	}
}

// Concurrent requests of one org never pass its ceiling together.
func TestChargeKeyLookupsConcurrently(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			err := ChargeKeyLookups(t.Context(), db, "org-a", fmt.Sprintf("user-%d", i%4), lookupsOf(fmt.Sprint(i), 40, false), time.Now())
			if err == nil {
				admitted.Add(1)
			} else if !errors.Is(err, ErrKeyLookupQuota) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if admitted.Load() != 5 {
		t.Fatalf("%d of 16 calls of 40 addresses admitted under a ceiling of 200", admitted.Load())
	}
}
