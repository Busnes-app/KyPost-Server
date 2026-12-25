package state

import (
	"context"
	"sync"
	"testing"
)

// A request whose claim another one took up meanwhile, under the same job, doesn't hold it any more.
func TestSealedSendTakenUpIsNotFresh(t *testing.T) {
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: 100}
	if _, fresh, err := s.ClaimSealedSend(t.Context(), r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if moved, err := s.MoveSealedSend(t.Context(), r, r.Job, 200); err != nil || !moved {
		t.Fatal(moved, err)
	}
	if _, fresh, err := s.ClaimSealedSend(t.Context(), r); err != nil || fresh {
		t.Fatal("two requests hold one claim", fresh, err)
	}
}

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
	if err := s.ForgetSealedSend(ctx, SealedSend{MessageID: "m1", UserID: "u1", Job: "j2", ExpiresAt: 100}); err != nil {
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

// Retries that give a claim the job and expiry it already has are still told apart: one of them
// goes on, and a sweep that read the claim before that deletes nothing.
func TestSealedSendMoveWithTheSameValues(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m", UserID: "u1", Mailbox: "u1", Job: "j", ExpiresAt: 100}
	if _, fresh, err := s.ClaimSealedSend(ctx, r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	const retries = 8
	moved, errs := make([]bool, retries), make([]error, retries)
	var wg sync.WaitGroup
	for i := range retries {
		wg.Go(func() { moved[i], errs[i] = s.MoveSealedSend(ctx, r, r.Job, r.ExpiresAt) })
	}
	wg.Wait()
	won := 0
	for i := range retries {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if moved[i] {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%d of %d retries took up one claim, want 1", won, retries)
	}
	if err := s.ForgetSealedSend(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Generation = 1
	if got, fresh, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: "m", UserID: "u1", Mailbox: "u1", Job: "other", ExpiresAt: 100}); err != nil || fresh || got != r {
		t.Fatalf("after an old sweep: %+v fresh=%v %v, want %+v", got, fresh, err, r)
	}
	if err := s.ForgetSealedSend(ctx, r); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 100, 10); err != nil || len(rows) != 0 {
		t.Fatal("not deleted as read", rows, err)
	}
}
