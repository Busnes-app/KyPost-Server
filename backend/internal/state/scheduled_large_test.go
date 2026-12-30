package state

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// A large job is stored and read as it is, claimed apart from the small ones, and put off with
// each attempt to save its draft.
func TestScheduledLargeRows(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	sealed := make([]byte, 3<<20+7)
	_, _ = rand.Read(sealed)
	const small, all = 1 << 20, 1 << 30
	addScheduled(t, s, "small", "u1", 100)
	add := func(max int64) error {
		return s.AddScheduledSend(ctx, ScheduledSend{ID: "large", UserID: "u1", Mailbox: "u1", SendAt: 90, CreatedAt: 1, Sealed: sealed, Summary: []byte("sum")}, 50, max)
	}
	if err := add(int64(len(sealed))); !errors.Is(err, ErrScheduledFull) {
		t.Fatal("stored over the user's limit", err)
	}
	if err := add(all); err != nil {
		t.Fatal(err)
	}
	if err := add(all); err == nil {
		t.Fatal("one ID twice")
	}

	if row, ok, err := s.ClaimScheduledSend(ctx, 200, "", 0, small); err != nil || !ok || row.ID != "small" {
		t.Fatal("small", row, ok, err)
	}
	if row, ok, err := s.ClaimScheduledSend(ctx, 200, "", 0, small); err != nil || ok {
		t.Fatal("a second small one", row, err)
	}
	// Its user's small mail doesn't hold it up.
	row, ok, err := s.ClaimScheduledSend(ctx, 200, "", small+1, all)
	if err != nil || !ok || row.ID != "large" || row.Size != int64(len(sealed)) || row.Sealed != nil {
		t.Fatal("large", row.ID, row.Size, ok, err)
	}

	var got []byte
	read := func(p []byte) error { got = append(got, p...); return nil }
	if _, ok, err := s.GetScheduledSend(ctx, "large", read); err != nil || !ok || !bytes.Equal(got, sealed) {
		t.Fatal("read", len(got), ok, err)
	}
	stop := errors.New("stop")
	if _, _, err := s.GetScheduledSend(ctx, "large", func([]byte) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}

	for _, id := range []string{"small", "large"} {
		if moved, err := s.DelayScheduledSend(ctx, id, ScheduledSending, ScheduledReturning, "late", 0, time.Now()); err != nil || !moved {
			t.Fatal(moved, err)
		}
	}
	now := time.Now().Unix()
	if rows, err := s.ScheduledReturns(ctx, now, small+1, all); err != nil || len(rows) != 1 || rows[0].ID != "large" || rows[0].Size != int64(len(sealed)) {
		t.Fatal("large returns", rows, err)
	}
	// Both are due for the same user: the large one doesn't stand before the small one.
	if rows, err := s.ScheduledReturns(ctx, now, 0, small); err != nil || len(rows) != 1 || rows[0].ID != "small" {
		t.Fatal("small returns", rows, err)
	}
	for _, id := range []string{"small", "large"} {
		if ok, err := s.ClaimScheduledReturn(ctx, id, ""); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	if err := s.InterruptScheduledSends(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ScheduledReturns(ctx, now+60, 0, all); err != nil || len(rows) != 1 || rows[0].ID != "small" {
		t.Fatal("after a stop", rows, err)
	}
	if ok, err := s.ClaimScheduledReturn(ctx, "large", ""); err != nil || !ok { // as a cancel does
		t.Fatal(ok, err)
	}
}
