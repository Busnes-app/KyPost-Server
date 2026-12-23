package state

import (
	"context"
	"testing"
)

// A message ID is claimed once; a released claim can be taken again; the org purge deletes
// a user's rows and counts them first.
func TestSealedSendRows(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: 100}
	if got, ok, err := s.ClaimSealedSend(ctx, r); !ok || got != r || err != nil {
		t.Fatal("first claim", ok, err)
	}
	if got, ok, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: "m1", UserID: "u1", Job: "j2", ExpiresAt: 100}); ok || got != r || err != nil {
		t.Fatal("second claim", ok, err)
	}
	if err := s.ReleaseSealedSend(ctx, "m1", "j2"); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 100, 10); err != nil || len(rows) != 1 || rows[0] != r {
		t.Fatal("another attempt released the claim", rows, err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 99, 10); err != nil || len(rows) != 0 {
		t.Fatal("listed before expiry", rows, err)
	}
	if n, err := s.UserRows(ctx, []string{"u1"}); err != nil || n != 1 {
		t.Fatal("purge count", n, err)
	}
	if err := s.PurgeUsers(ctx, []string{"u1"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, []string{"u1"}); err != nil || n != 0 {
		t.Fatal("purge left rows", n, err)
	}
}
