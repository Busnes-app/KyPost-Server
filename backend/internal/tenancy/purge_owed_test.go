package tenancy

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Only a deleted org's own purge row takes it off the list, and a restore, which forgets
// finished purges, puts it back.
func TestDeletedOrgsToPurge(t *testing.T) {
	g := openCache(t)
	ctx := context.Background()
	now := time.Now()
	owed := func(step string, want ...string) {
		t.Helper()
		got, err := DeletedOrgsToPurge(ctx, g.DB)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: %v %v, want %v", step, got, err, want)
		}
	}
	purge := func(subject string, finish bool) {
		t.Helper()
		scope := PurgeScope{Org: orgOne, Subject: subject}
		if _, err := StartPurge(ctx, g.DB, scope, PurgeSnapshot{}, now); err != nil {
			t.Fatal(err)
		}
		if finish {
			if err := FinishPurge(ctx, g.DB, scope, now, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	status := func(s string, rev int64) {
		t.Helper()
		if err := apply(t, g, s, rev, s == "active", `{}`, now); err != nil {
			t.Fatal(err)
		}
	}
	status("active", 1)
	owed("active")
	purge("member", true)
	status("deleted", 2)
	owed("deleted, one member erased before", orgOne)
	purge("", false)
	owed("purge started")
	if live, err := LivePurges(ctx, g.DB); err != nil || !slices.Equal(live, []PurgeScope{{Org: orgOne}}) {
		t.Fatalf("a started purge is not live: %v %v", live, err)
	}
	purge("", true)
	owed("purge finished")
	if err := ForgetRestored(ctx, g.DB); err != nil {
		t.Fatal(err)
	}
	owed("restored, before the first poll")
	status("deleted", 3)
	owed("restored, polled again", orgOne)
}
