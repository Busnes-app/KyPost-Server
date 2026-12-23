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

// The sweep read an expired claim; before it deletes it, a retry takes the claim up, under a new
// job or its old one. It stays, so a third request can't take the message ID as new and send again.
func TestSweepSparesAClaimTakenUpAgain(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	for i, next := range []string{"new", "old"} {
		r := SealedSend{MessageID: "m" + next, UserID: "u1", Mailbox: "u1", Job: "old", ExpiresAt: 100}
		if _, fresh, err := s.ClaimSealedSend(ctx, r); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
		read, err := s.ExpiredSealedSends(ctx, 100, 10)
		if err != nil || len(read) != 1 || read[0] != r {
			t.Fatal(i, read, err)
		}
		if moved, err := s.MoveSealedSend(ctx, r, next, 200); err != nil || !moved {
			t.Fatal(moved, err)
		}
		if moved, err := s.MoveSealedSend(ctx, r, "third", 200); err != nil || moved {
			t.Fatal("two requests took up one claim", moved, err)
		}
		if err := s.ForgetSealedSend(ctx, read[0]); err != nil {
			t.Fatal(err)
		}
		got, fresh, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: r.MessageID, UserID: "u1", Mailbox: "u1", Job: "third", ExpiresAt: 200})
		if err != nil || fresh || got.Job != next || got.ExpiresAt != 200 {
			t.Fatal("the message ID was free again", got, fresh, err)
		}
		if err := s.ForgetSealedSend(ctx, got); err != nil {
			t.Fatal(err)
		}
		if rows, err := s.ExpiredSealedSends(ctx, 200, 10); err != nil || len(rows) != 0 {
			t.Fatal("not deleted as read", rows, err)
		}
	}
}
