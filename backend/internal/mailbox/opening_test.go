package mailbox

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// openingsLeft reports memory or accounts that no opening should hold any more.
func openingsLeft() bool {
	if !openBytes.TryAcquire(openBytesMax) {
		return true
	}
	openBytes.Release(openBytesMax)
	if !hugeBytes.TryAcquire(hugeBytesMax) {
		return true
	}
	hugeBytes.Release(hugeBytesMax)
	return len(accountOpens) != 0
}

// Large messages are opened as long as there is memory for them, for the account and for all;
// the next one waits, then answers that the server is busy. Small ones never wait.
func TestLargeOpeningsAreBounded(t *testing.T) {
	ctx, wait := t.Context(), openWait
	openWait = 50 * time.Millisecond
	t.Cleanup(func() { openWait = wait })
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	const largest = 25 << 20
	raw := func(size int) []byte {
		return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n" + strings.Repeat(strings.Repeat("long ", 12)+"\r\n", size/62))
	}
	var large, small int
	client := func(subject, mailbox string) *Client {
		s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), Owner{Issuer: testOwner.Issuer, Subject: subject, Mailbox: mailbox}, limits)
		large, small = importClient(t, s, "large", raw(largeOpen+1<<20)), importClient(t, s, "small", testRaw)
		c, err := NewClient(s, "alice@example.test")
		must(t, err)
		return c
	}
	alice, extra, bob, carol := client("alice", "a1"), client("alice", "a2"), client("bob", "b1"), client("carol", "c1")
	hold := func(c *Client, size int64) (context.Context, func()) {
		t.Helper()
		ctx, done := Opening(ctx)
		must(t, c.store.admitOpening(ctx, size))
		return ctx, done
	}
	read := func(ctx context.Context, c *Client, id int) error {
		_, err := c.FetchRawMessage(ctx, "INBOX", id)
		return err
	}
	open := func(c *Client, id int) error {
		ctx, done := Opening(ctx)
		defer done()
		return read(ctx, c, id)
	}

	held, first := hold(alice, 12<<20)
	must(t, alice.store.admitOpening(held, 12<<20)) // the same request again takes no more
	_, second := hold(extra, largeOpen+1<<20)
	_, third := hold(extra, 10<<20)
	if err := open(alice, large); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("an account over its memory: %v", err)
	}
	_, fourth := hold(bob, largest)
	busy, stop := Opening(ctx)
	if err := carol.store.admitOpening(busy, largest); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("a server full of the largest messages: %v", err)
	}
	stop()
	must(t, open(carol, large)) // the largest always leave memory for the others
	_, fifth := hold(carol, hugeOpen)
	_, sixth := hold(carol, hugeOpen)
	if err := open(carol, large); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("a server without memory: %v", err)
	}
	must(t, open(carol, small))
	must(t, read(ctx, carol, large)) // unmarked: background work has none of these limits

	// A page tells a message without memory from one that failed, and reads the others.
	bodies := func(ctx context.Context) map[int]imapadapter.MessageContent {
		t.Helper()
		got, err := carol.GetMessageBodies(ctx, "INBOX", []int{large, small})
		must(t, err)
		return got
	}
	listing, listed := Listing(ctx)
	openWait = time.Minute
	if got := bodies(listing); !got[large].Unavailable || got[large].Lost || got[small].Unavailable || got[small].Body == "" {
		t.Fatalf("a list without memory: %v", got[large])
	}

	// Who waits gets what an answer gives back, or ends with its request.
	ended, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	gone, stop := Opening(ended)
	if err := read(gone, carol, large); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a request that ended: %v", err)
	}
	stop()
	answer := make(chan error)
	go func() { answer <- open(carol, large) }()
	select {
	case err := <-answer:
		t.Fatalf("a message was opened without memory: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	Opened(held, 1<<20)
	must(t, <-answer)
	if got := bodies(listing); got[large].Unavailable || got[large].Body == "" {
		t.Fatal("a list with memory left the message out")
	}
	for _, done := range []func(){first, second, third, fourth, fifth, sixth, listed, first} {
		done()
	}
	if openingsLeft() {
		t.Fatalf("memory or %d accounts are left over", len(accountOpens))
	}
}

// Whoever loses access while an opening waits for its memory gets nothing of the message.
func TestOpeningAsksForAccessAfterItsWait(t *testing.T) {
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	id := importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+strings.Repeat(strings.Repeat("long ", 12)+"\r\n", 2*largeOpen/62)))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	for name, open := range map[string]func(context.Context) (int, error){
		"one": func(ctx context.Context) (int, error) {
			raw, err := c.FetchRawMessage(ctx, "INBOX", id)
			return len(raw), err
		},
		"page": func(ctx context.Context) (int, error) {
			got, err := c.GetMessageBodies(ctx, "INBOX", []int{id})
			return len(got), err
		},
		"headers": func(ctx context.Context) (int, error) {
			got, err := c.FetchHeaderFields(ctx, "INBOX", []int{id}, "Subject")
			return len(got), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ended.Store(false)
			ctx, done := Opening(t.Context())
			defer done()
			if n, err := open(ctx); n == 0 || err != nil {
				t.Fatalf("without a wait: %d, %v", n, err)
			}
			done()
			must(t, openBytes.Acquire(t.Context(), openBytesMax))
			go func() {
				for openBytes.TryAcquire(0) { // until the opening is in line
					time.Sleep(time.Millisecond)
				}
				ended.Store(true)
				openBytes.Release(openBytesMax)
			}()
			ctx, done = Opening(t.Context())
			defer done()
			if n, err := open(ctx); n != 0 || !errors.Is(err, ErrOwner) {
				t.Fatalf("after a wait: %d, %v", n, err)
			}
		})
	}
	if openingsLeft() {
		t.Fatal("memory is left over")
	}
}

// The same after a wait for a turn to read a large body.
func TestOpeningAsksForAccessAfterALargeRead(t *testing.T) {
	watchedBodies(t).watch(1)
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	id := importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+strings.Repeat("large text\r\n", 200_000)))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	for _, still := range []bool{true, false} {
		ended.Store(false)
		for range cap(largeReads) {
			largeReads <- struct{}{}
		}
		go func() {
			for openBytes.TryAcquire(openBytesMax) { // until the opening has its memory
				openBytes.Release(openBytesMax)
				time.Sleep(time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond) // and stands in line for its read
			ended.Store(!still)
			for range cap(largeReads) {
				<-largeReads
			}
		}()
		ctx, done := Opening(t.Context())
		raw, err := c.FetchRawMessage(ctx, "INBOX", id)
		done()
		if still && (err != nil || len(raw) == 0) || !still && (len(raw) != 0 || !errors.Is(err, ErrOwner)) {
			t.Fatalf("access %v: %d bytes, %v", still, len(raw), err)
		}
	}
}
