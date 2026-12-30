package mailbox

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

func shortSendWait(t *testing.T) {
	t.Helper()
	wait := sendWait
	sendWait = 50 * time.Millisecond
	t.Cleanup(func() {
		sendWait = wait
		if openingsLeft() {
			t.Error("memory was not given back")
		}
	})
}

// holds checks what ctx's pass has of openBytes and of hugeBytes.
func holds(t *testing.T, ctx context.Context, what string, open, huge int64) {
	t.Helper()
	if o := ctx.Value(sendingKey{}).(*sending); o.held != open || o.huge != huge {
		t.Errorf("%s: holds %d and %d, want %d and %d", what, o.held, o.huge, open, huge)
	}
}

func TestSendingTakesItsMemoryAndGivesItBack(t *testing.T) {
	shortSendWait(t)
	const mib = 1 << 20
	ctx, done := Sending(t.Context())
	inner, innerDone := Sending(ctx)
	must(t, SendingRoom(inner, largeOpen))
	holds(t, ctx, "a small job", 0, 0)
	must(t, SendingRoom(inner, 4*mib))
	holds(t, ctx, "a job", 12*mib, 0)
	innerDone()
	holds(t, ctx, "after the inner pass", 12*mib, 0)
	must(t, SendingRoom(ctx, 20*mib))
	holds(t, ctx, "a large job", 60*mib, 60*mib)
	must(t, SendingRoom(ctx, 4*mib))
	holds(t, ctx, "a smaller one after it", 60*mib, 60*mib)
	must(t, SendingRoom(ctx, 120*mib))
	holds(t, ctx, "the largest", hugeBytesMax, hugeBytesMax)

	ctx.Value(sendingKey{}).(*sending).size = 80 * mib
	SendingOut(ctx)
	holds(t, ctx, "on its way", 120*mib, 120*mib)
	must(t, SendingBack(ctx))
	holds(t, ctx, "back", hugeBytesMax, hugeBytesMax)
	done()
	holds(t, ctx, "at its end", 0, 0)
	if err := SendingRoom(ctx, 4*mib); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Error("a pass that ended took memory:", err)
	}
	must(t, SendingRoom(t.Context(), 4*mib)) // no pass, nothing to hold it
}

func TestSendingWaitsForMemoryWithoutAny(t *testing.T) {
	shortSendWait(t)
	const mib = 1 << 20
	ctx, done := Sending(t.Context())
	defer done()
	must(t, SendingRoom(ctx, 4*mib))
	must(t, openBytes.Acquire(t.Context(), openBytesMax-12*mib))
	if err := SendingRoom(ctx, 8*mib); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatal(err)
	}
	holds(t, ctx, "after waiting for nothing", 0, 0)
	if err := SendingRoom(SendingNow(ctx), 8*mib); !errors.Is(err, imapadapter.ErrOpenBusy) || !errors.As(err, new(needsRoom)) {
		t.Fatal("where nothing waits:", err)
	}
	small := t.Context()
	small, smallDone := Sending(small)
	must(t, SendingRoom(small, largeOpen)) // small mail goes on
	smallDone()

	// A pass runs again with memory, and never waits inside.
	runs := 0
	time.AfterFunc(10*time.Millisecond, func() { openBytes.Release(openBytesMax - 12*mib) })
	must(t, SendingPass(ctx, func(ctx context.Context) error {
		runs++
		return roomToRead(ctx, 8*mib)
	}))
	if runs != 2 {
		t.Errorf("ran %d times", runs)
	}
	holds(t, ctx, "after the pass", 24*mib, 24*mib)

	gone, cancel := context.WithCancel(ctx)
	cancel()
	must(t, openBytes.Acquire(t.Context(), openBytesMax-24*mib))
	defer openBytes.Release(openBytesMax - 24*mib)
	if err := SendingRoom(gone, 12*mib); !errors.Is(err, context.Canceled) {
		t.Error("a caller that is gone:", err)
	}
}

func TestLoadedRequestsLeaveRoomToOpenAMessage(t *testing.T) {
	shortSendWait(t)
	const mib = 1 << 20
	ctx, done, err := SendingLoaded(t.Context(), largeOpen)
	must(t, err)
	holds(t, ctx, "a small request", 0, 0)
	done()

	ctx, done, err = SendingLoaded(t.Context(), 25*mib)
	must(t, err)
	holds(t, ctx, "the largest request", loadMax, hugeBytesMax)
	// It has all of hugeBytes: the message it answers needs none, another request waits.
	opening, release := Opening(ctx)
	must(t, admit(opening, testOwner, 24*mib))
	if _, _, err := SendingLoaded(t.Context(), 25*mib); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Error("two of the largest at once:", err)
	}
	release()
	must(t, SendingRoom(ctx, 80*mib))
	holds(t, ctx, "its job", hugeBytesMax, hugeBytesMax)
	ctx.Value(sendingKey{}).(*sending).size = 40 * mib
	must(t, SendingBack(ctx))
	holds(t, ctx, "stored", 120*mib, 120*mib)
	done()

	// Two that need more than was expected of them: one waits, the other is told at once.
	first, firstDone, err := SendingLoaded(t.Context(), 4*mib)
	must(t, err)
	second, secondDone, err := SendingLoaded(t.Context(), 4*mib)
	must(t, err)
	sendWait = 10 * time.Second
	ended := make(chan error, 1)
	go func() { ended <- SendingRoom(first, 80*mib) }()
	for loadedWait.TryLock() {
		loadedWait.Unlock()
		time.Sleep(time.Millisecond)
	}
	began := time.Now()
	if err := SendingRoom(second, 80*mib); !errors.Is(err, imapadapter.ErrOpenBusy) || time.Since(began) > 5*time.Second {
		t.Errorf("the second: %v after %v", err, time.Since(began))
	}
	secondDone()
	must(t, <-ended)
	holds(t, first, "the first", hugeBytesMax, hugeBytesMax)
	firstDone()
}

func TestNeverFits(t *testing.T) {
	ctx, limit := t.Context(), int64(65<<10)
	raw := bytes.Repeat([]byte("line of it\r\n"), 5000)
	cut := raw[:SealedFits(limit)]
	if NeverFits(ctx, testOwner, raw, limit) || !NeverFits(ctx, testOwner, raw, int64(len(raw)-1)) {
		t.Error("as received, only the message's own size counts")
	}
	installTestSeal(t)
	_, pgp, _, release, err := SealFor(ctx, testOwner, raw)
	release()
	must(t, err)
	if !NeverFits(ctx, testOwner, raw, limit) || NeverFits(ctx, testOwner, cut, limit) || NeverFits(ctx, testOwner, pgp, int64(len(pgp))) {
		t.Error("encrypted, the sealed form counts, but for mail that is encrypted already")
	}
	// What is refused before it is stored would be refused by the mailbox as well.
	s := openTest(t, t.TempDir()+"/mailbox", testOwner, Limits{MessageBytes: limit, PayloadBytes: 1 << 20, Records: 10})
	over := append([]byte("From: a@outside.test\r\nSubject: s\r\n\r\n"), bytes.Repeat([]byte("line of it\r\n"), int(SealedFits(limit)/12))...)
	if !NeverFits(ctx, testOwner, over, limit) {
		t.Fatal("not refused")
	}
	if _, _, _, _, err := s.sealIncoming(ctx, over, limit); !errors.Is(err, ErrSealTooLarge) {
		t.Error("the mailbox takes it:", err)
	}
}
