package tenancy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
)

// A member list replaces the previous one whole, deduplicated and sorted, and is capped.
func TestMailboxMembersCap(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := SetMailboxMembers(ctx, db, "mbx-a", []string{"u2", "u1", "u2"}); err != nil {
		t.Fatal(err)
	}
	if got, err := MailboxMembers(ctx, db, "mbx-a"); err != nil || !slices.Equal(got, []string{"u1", "u2"}) {
		t.Fatalf("members %v %v", got, err)
	}
	many := make([]string, MaxMailboxMembers+1)
	for i := range many {
		many[i] = fmt.Sprint("u", i)
	}
	if err := SetMailboxMembers(ctx, db, "mbx-a", many); !errors.Is(err, ErrTooManyMembers) {
		t.Fatalf("over the cap: %v", err)
	}
	if err := SetMailboxMembers(ctx, db, "mbx-a", many[:MaxMailboxMembers]); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	// A hand-over keeps the former owner beside a full list; an erased member goes from it.
	for range 2 {
		if err := KeepFormerOwner(ctx, db, "mbx-a", "owner"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := MailboxMembers(ctx, db, "mbx-a"); err != nil || len(got) != MaxMailboxMembers+1 || !slices.Contains(got, "owner") {
		t.Fatalf("with the former owner: %v %v", got, err)
	}
	if err := DropMember(ctx, db, "mbx-a", "owner", "u1"); err != nil {
		t.Fatal(err)
	}
	if got, err := MailboxMembers(ctx, db, "mbx-a"); err != nil || len(got) != MaxMailboxMembers-1 || slices.Contains(got, "owner") || slices.Contains(got, "u1") {
		t.Fatalf("after the former owner is erased: %v %v", got, err)
	}
	if err := SetMailboxMembers(ctx, db, "mbx-a", []string{"u3"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := MailboxMembers(ctx, db, "mbx-a"); !slices.Equal(got, []string{"u3"}) {
		t.Fatalf("not replaced: %v", got)
	}
	if err := PurgeImports(ctx, db, []string{"mbx-a"}); err != nil {
		t.Fatal(err)
	}
	if got, err := MailboxMembers(ctx, db, "mbx-a"); err != nil || len(got) != 0 {
		t.Fatalf("members survived the purge: %v %v", got, err)
	}
	if n, err := ImportRows(ctx, db, []string{"mbx-a"}); err != nil || n != 0 {
		t.Fatalf("the purge check counts %d rows: %v", n, err)
	}
}

// Concurrent replacements leave one whole list, never a mix of two.
func TestMailboxMembersConcurrentReplace(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	lists := [2][]string{}
	for i := range MaxMailboxMembers {
		lists[0] = append(lists[0], fmt.Sprint("a", i))
		lists[1] = append(lists[1], fmt.Sprint("b", i))
	}
	for range 20 {
		var wg sync.WaitGroup
		for _, l := range lists {
			wg.Go(func() {
				if err := SetMailboxMembers(ctx, db, "mbx-a", l); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		got, err := MailboxMembers(ctx, db, "mbx-a")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, slices.Sorted(slices.Values(lists[0]))) && !slices.Equal(got, slices.Sorted(slices.Values(lists[1]))) {
			t.Fatalf("a mixed list: %v", got)
		}
	}
}
