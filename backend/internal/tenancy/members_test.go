package tenancy

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
