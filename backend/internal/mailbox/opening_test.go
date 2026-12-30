package mailbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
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

// WhileOpeningWaits takes all the memory for large messages, and gives it back once an opening
// stands in line for it and then has run.
func WhileOpeningWaits(t *testing.T, then func()) {
	t.Helper()
	must(t, openBytes.Acquire(t.Context(), openBytesMax))
	go func() {
		for openBytes.TryAcquire(0) { // until the opening is in line
			time.Sleep(time.Millisecond)
		}
		then()
		openBytes.Release(openBytesMax)
	}()
}

// OpeningHolds is the memory ctx's opening has now.
func OpeningHolds(ctx context.Context) int64 { return ctx.Value(openingKey{}).(*opening).held }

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
		"stored bytes": func(ctx context.Context) (int, error) {
			raw, err := c.GetRawMessage(ctx, "INBOX", id)
			return len(raw), err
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
			WhileOpeningWaits(t, func() { ended.Store(true) })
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

// A message that grows while its opening waits is read only once there is memory for all of it.
func TestOpeningHasMemoryForWhatItReads(t *testing.T) {
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	raw := func(size int) []byte {
		return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n" + strings.Repeat("large text\r\n", size/12))
	}
	id := importClient(t, s, "large", raw(2*largeOpen))
	_, err := s.db.Exec("INSERT INTO shared_reads(member,message_id) VALUES(?,?)", "m1", id)
	must(t, err)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	for i, read := range []func(context.Context) ([]byte, error){
		func(ctx context.Context) ([]byte, error) { return c.FetchRawMessage(ctx, "INBOX", id) },
		func(ctx context.Context) ([]byte, error) { return s.RawShared(ctx, "m1", "INBOX", int64(id)) },
	} {
		_, err = s.db.Exec("UPDATE messages SET raw=? WHERE id=?", raw(2*largeOpen), id)
		must(t, err)
		WhileOpeningWaits(t, func() {
			if _, err := s.db.Exec("UPDATE messages SET raw=? WHERE id=?", raw(5*largeOpen), id); err != nil {
				t.Error(err)
			}
		})
		ctx, done := Opening(t.Context())
		got, err := read(ctx)
		if err != nil || len(got) < 5*largeOpen-100 || OpeningHolds(ctx) < openCost*int64(len(got)) {
			t.Errorf("read %d: %d bytes with memory for %d, %v", i, len(got), OpeningHolds(ctx)/openCost, err)
		}
		done()
	}

	// A replacement reads the stored message again in its transaction, which waits for nothing.
	_, err = s.db.Exec("UPDATE messages SET raw=? WHERE id=?", raw(2*largeOpen), id)
	must(t, err)
	replacing, done := Opening(t.Context())
	old, err := c.GetRawMessage(replacing, "INBOX", id)
	must(t, err)
	_, err = s.db.Exec("UPDATE messages SET raw=? WHERE id=?", raw(5*largeOpen), id)
	must(t, err)
	if _, err := c.ReplaceRawMessageCAS(replacing, "INBOX", id, sha256Hex(old), raw(100)); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Errorf("a replacement of a message that has grown: %v", err)
	}
	_, err = s.db.Exec("UPDATE messages SET raw=? WHERE id=?", old, id)
	must(t, err)
	if _, err := c.ReplaceRawMessageCAS(replacing, "INBOX", id, sha256Hex(old), raw(2*largeOpen)); err != nil {
		t.Errorf("a replacement: %v", err)
	}
	done()

	// Who lost the grant during the wait gets nothing.
	_, err = s.db.Exec("INSERT INTO shared_reads(member,message_id) VALUES(?,?)", "m1", id)
	must(t, err)
	WhileOpeningWaits(t, func() {
		if _, err := s.db.Exec("DELETE FROM shared_reads"); err != nil {
			t.Error(err)
		}
	})
	ctx, done := Opening(t.Context())
	defer done()
	if got, err := s.RawShared(ctx, "m1", "INBOX", int64(id)); len(got) != 0 || !errors.Is(err, ErrNotFound) {
		t.Errorf("after the grant ended: %d bytes, %v", len(got), err)
	}
	done()
	if openingsLeft() {
		t.Fatal("memory is left over")
	}
}

// The wait for a turn to read a large body ends as the one for memory does, and an opening
// whose request is over takes nothing more.
func TestOpeningWaitsForALargeReadOnlySoLong(t *testing.T) {
	watchedBodies(t).watch(1)
	wait := openWait
	openWait = 50 * time.Millisecond
	t.Cleanup(func() { openWait = wait })
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	id := importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+strings.Repeat("large text\r\n", 200_000)))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	for range cap(largeReads) {
		largeReads <- struct{}{}
	}
	ctx, done := Opening(t.Context())
	if raw, err := c.FetchRawMessage(ctx, "INBOX", id); len(raw) != 0 || !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Errorf("without a turn: %d bytes, %v", len(raw), err)
	}
	done()
	ctx, done = Listing(t.Context())
	openWait = time.Hour // which a list doesn't wait
	if got, err := c.GetMessageBodies(ctx, "INBOX", []int{id}); err != nil || !got[id].Unavailable || got[id].Lost {
		t.Errorf("a list without a turn: %+v, %v", got[id], err)
	}
	openWait = 50 * time.Millisecond
	done()
	for range cap(largeReads) {
		<-largeReads
	}
	if raw, err := c.FetchRawMessage(ctx, "INBOX", id); len(raw) != 0 || !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Errorf("after the end of its request: %d bytes, %v", len(raw), err)
	}
	if openingsLeft() {
		t.Fatal("memory is left over")
	}
}

// Headers are handed on one message after the other, each once. A page leaves out a message
// that is nearly all header, which takes many times its size to read; background work reads it.
func TestHeadersAreReadInTurn(t *testing.T) {
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	raw := func(subject, more string) []byte {
		return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: " + subject + "\r\n" + more + "\r\ntext\r\n")
	}
	first := importClient(t, s, "first", raw("first", ""))
	long := importClient(t, s, "long", raw("long", strings.Repeat("X-Line: filler\r\n", maxShownHeader/16+1)))
	last := importClient(t, s, "last", raw("last", ""))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	read := func(ctx context.Context) (got []string) {
		must(t, c.EachHeader(ctx, "INBOX", []int{last, long, last + 1000, first, last}, func(_ int, lines []string) {
			got = append(got, strings.Join(lines, "|"))
		}, "Subject"))
		return got
	}
	ctx, done := Opening(t.Context())
	defer done()
	if got := strings.Join(read(ctx), ","); got != "Subject: last,Subject: first" {
		t.Errorf("for a page: %s", got)
	}
	if got := strings.Join(read(t.Context()), ","); got != "Subject: last,Subject: long,Subject: first" {
		t.Errorf("in the background: %s", got)
	}
	if content, err := c.GetMessageBodies(ctx, "INBOX", []int{long}); err != nil || !content[long].ParseError || content[long].Body != "" {
		t.Errorf("opened: %+v, %v", content[long], err)
	}
	if content, err := c.GetMessageBodies(t.Context(), "INBOX", []int{long}); err != nil || content[long].ParseError || content[long].Body == "" {
		t.Errorf("read in the background: %+v, %v", content[long], err)
	}
}

// The largest header a page reads takes a few MiB, however short its lines are.
func TestShownHeaderIsBounded(t *testing.T) {
	for _, line := range []string{"a:\n", "a:b\r\n", "\tab\r\n"} {
		start := "X: y\r\n"
		raw := []byte(start + strings.Repeat(line, (maxShownHeader-len(start)-2)/len(line)) + "\r\ntext")
		ctx, done := Opening(t.Context())
		over := slices.Concat(raw[:len(raw)-len("\r\ntext")], raw)
		if passed, _ := Passing(t.Context()); unshownHeader(passed, over) || !unshownHeader(ctx, over) {
			t.Fatalf("%q: a header over the limit is left out by a pass, or by nobody", line)
		}
		if unshownHeader(ctx, raw) {
			t.Fatalf("%q: a header under the limit is left out", line)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _, err := parseShown(ctx, raw, nil)
		runtime.ReadMemStats(&after)
		done()
		if took := after.TotalAlloc - before.TotalAlloc; err != nil || took > 24<<20 {
			t.Errorf("%q: %d KiB allocated, %v", line, took>>10, err)
		}
	}
}

// A page that is one long text is held about once while it is looked through, also when it
// comes in parts.
func TestLongTextIsHeldOnce(t *testing.T) {
	page := strings.Repeat("some words ", 5<<19/11) // 2.5 MiB, so a buffer of 4 MiB holds it
	for name, r := range map[string]io.Reader{"whole": strings.NewReader(page), "in parts": iotest.HalfReader(strings.NewReader(page))} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if PageReads(r, "not in there") {
			t.Errorf("%s: found", name)
		}
		runtime.ReadMemStats(&after)
		if took := after.TotalAlloc - before.TotalAlloc; took > 10<<20 { // the buffers of 4, 2, 1 … MiB
			t.Errorf("%s: %d KiB allocated", name, took>>10)
		}
	}
}

// Large messages are parsed one after the other; small ones and background work don't wait.
func TestLargeMessagesAreParsedInTurn(t *testing.T) {
	small := []byte("Subject: s\r\n\r\ntext\r\n")
	large := append(small[:len(small):len(small)], strings.Repeat("some words\r\n", largeOpen/12+1)...)
	ctx, done := Opening(t.Context())
	defer done()
	parse := func(ctx context.Context, raw []byte) <-chan error {
		parsed := make(chan error, 1)
		go func() {
			_, _, err := parseShown(ctx, raw, nil)
			parsed <- err
		}()
		return parsed
	}
	turn, err := ParseTurn(ctx, len(large))
	must(t, err)
	waiting, searching := parse(ctx, large), make(chan error, 1)
	go func() {
		var used int64
		found, err := bodyMatches(t.Context(), large, "body", "some words", &used)
		if err == nil && !found {
			err = errors.New("not found")
		}
		searching <- err
	}()
	must(t, <-parse(ctx, small))
	must(t, <-parse(t.Context(), large))
	select {
	case <-waiting:
		t.Error("two large messages are parsed at once")
	case <-searching:
		t.Error("a search parses a large message beside another")
	case <-time.After(50 * time.Millisecond):
	}
	// One whose request ends doesn't wait on.
	gone, cancel := context.WithCancel(ctx)
	left := parse(gone, large)
	cancel()
	select {
	case err := <-left:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("an ended request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("an ended request still waits for its turn")
	}
	if _, err := bodyMatches(gone, large, "body", "some words", new(int64)); !errors.Is(err, context.Canceled) {
		t.Errorf("an ended search: %v", err)
	}
	turn()
	must(t, <-waiting)
	must(t, <-searching)
	if !WaitedToOpen(ctx) {
		t.Error("the wait is not noted, so access isn't asked again")
	}
}

// A large message that nests too many multiparts gives its turn back at once.
func TestLargeNestedMessageGivesItsTurnBack(t *testing.T) {
	ctx, done := Opening(t.Context())
	defer done()
	nested := append(nestedMultiparts(40), strings.Repeat("some words\r\n", largeOpen/12+1)...)
	large := append([]byte("Subject: large\r\n\r\n"), strings.Repeat("some words\r\n", largeOpen/12+1)...)
	ended := make(chan error, 1)
	go func() {
		for range 3 {
			if _, _, err := parseShown(ctx, nested, nil); !errors.Is(err, imapadapter.ErrMalformedMIME) {
				ended <- fmt.Errorf("nested: %w", err)
				return
			}
			var used int64
			if _, err := bodyMatches(ctx, nested, "body", "nowhere", &used); err != nil && !errors.Is(err, imapadapter.ErrMalformedMIME) {
				ended <- fmt.Errorf("search: %w", err)
				return
			}
		}
		_, _, err := parseShown(ctx, large, nil)
		ended <- err
	}()
	select {
	case err := <-ended:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the turn is still taken")
	}
}

// Access that ends while a message waits to be parsed counts, as after the other waits.
func TestOpeningAsksForAccessAfterItsParseTurn(t *testing.T) {
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	id := importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+strings.Repeat("some words\r\n", largeOpen/12+1)))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	for name, open := range map[string]func(context.Context) error{
		"page": func(ctx context.Context) error {
			_, err := c.GetMessageBodies(ctx, "INBOX", []int{id})
			return err
		},
		"attachments": func(ctx context.Context) error {
			_, err := c.ListAttachments(ctx, "INBOX", id)
			return err
		},
	} {
		ended.Store(false)
		ctx, done := Opening(t.Context())
		must(t, open(ctx))
		turn, err := ParseTurn(ctx, 2*largeOpen)
		must(t, err)
		opened := make(chan error, 1)
		go func() { opened <- open(ctx) }()
		parseWaits(t)
		ended.Store(true)
		turn()
		if err := <-opened; !errors.Is(err, ErrOwner) {
			t.Errorf("%s: %v", name, err)
		}
		done()
	}
}

// textMail is a message with a text of about size bytes.
func textMail(size int) []byte {
	return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n" + strings.Repeat("some words\r\n", size/12))
}

// New mail is handed over in parts whose texts there is memory for. A message there is no memory
// for now is only named, and keeps neither the others nor their headers from the caller.
func TestUnreadMailComesInParts(t *testing.T) {
	wait := openWait
	t.Cleanup(func() { openWait = wait })
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, Limits{MessageBytes: 12 << 20, PayloadBytes: 80 << 20, Records: 100})
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	unread := func(ctx context.Context, after int, want ...int) {
		t.Helper()
		ctx, done := Opening(ctx)
		defer done()
		got, next, err := c.ListUnreadInbox(ctx, strconv.Itoa(after))
		must(t, err)
		ids := make([]int, len(got))
		for i, m := range got {
			ids[i], _ = strconv.Atoi(m.ID)
		}
		if !slices.Equal(ids, want) || next != strconv.Itoa(want[len(want)-1]) {
			t.Fatalf("after %d: %v up to %s, want %v", after, ids, next, want)
		}
	}
	var ids []int
	for i, size := range []int{unreadBytes + 1<<20, 3 << 20, 3 << 20, 3 << 20} {
		ids = append(ids, importClient(t, s, strconv.Itoa(i), textMail(size)))
	}
	unread(t.Context(), 0, ids[0]) // alone, although it is over the limit
	unread(t.Context(), ids[0], ids[1], ids[2])
	unread(t.Context(), ids[2], ids[3])
	// A pass keeps the headers of its page, and many short lines take many times their size.
	lines := func(n int) string { return "Subject: lines\r\n" + strings.Repeat("X:\n", n) + "\r\ntext" }
	fits := unreadBytes / (2 + imapadapter.HeaderLineRoom)
	for i, n := range []int{fits / 2, fits / 3, fits / 2, 0} {
		ids = append(ids, importClient(t, s, "lines"+strconv.Itoa(i), []byte("From: bob@example.test\r\nTo: alice@example.test\r\n"+lines(n))))
	}
	unread(t.Context(), ids[3], ids[4], ids[5])
	unread(t.Context(), ids[5], ids[6], ids[7])

	small := importClient(t, s, "small", testRaw)
	large := importClient(t, s, "large", textMail(3<<20))
	last := importClient(t, s, "last", testRaw)
	openWait = 50 * time.Millisecond
	must(t, openBytes.Acquire(t.Context(), openBytesMax))
	busy := func(ctx context.Context) {
		t.Helper()
		got, next, err := c.ListUnreadInbox(ctx, strconv.Itoa(ids[7]))
		if err != nil || len(got) != 3 || next != strconv.Itoa(last) {
			t.Fatalf("beside a message without memory: %d messages up to %s, %v", len(got), next, err)
		}
		for i, m := range got {
			if m.Busy != (i == 1) || m.Subject == "" || (m.Body == "") != m.Busy {
				t.Errorf("message %s: %+v", m.ID, m)
			}
		}
	}
	ctx, done := Passing(t.Context())
	busy(ctx)
	openWait = time.Minute // it waited once
	begun := time.Now()
	busy(ctx)
	fields, err := c.FetchHeaderFields(ctx, "", []int{small, large, last}, "Subject")
	if !errors.Is(err, imapadapter.ErrOpenBusy) || len(fields) != 2 || len(fields[small]) == 0 || len(fields[last]) == 0 {
		t.Fatalf("headers beside a message without memory: %v, %v", fields, err)
	}
	if took := time.Since(begun); took > 30*time.Second {
		t.Fatalf("a pass waited again: %s", took)
	}
	done()
	openWait = 50 * time.Millisecond
	ctx, done = Opening(t.Context())
	if fields, err := c.FetchHeaderFields(ctx, "", []int{small, large, last}, "Subject"); !errors.Is(err, imapadapter.ErrOpenBusy) || fields != nil {
		t.Fatalf("headers for a request: %v, %v", fields, err)
	}
	done()
	ctx, done = Passing(t.Context())
	got, next, err := c.ListUnreadInbox(ctx, strconv.Itoa(ids[5]))
	if err != nil || len(got) < 2 || !got[0].Busy || got[1].Busy || next != strconv.Itoa(last) {
		t.Fatalf("a header there is no memory for: %d messages up to %s, %v", len(got), next, err)
	}
	done()
	openBytes.Release(openBytesMax)
	unread(t.Context(), small, large, last)
	if openingsLeft() {
		t.Fatal("memory is left over")
	}
}

// New mail is parsed in turn as well, and access that ends during the wait counts.
func TestUnreadMailAsksForAccessAfterItsParseTurn(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100})
	importClient(t, s, "large", textMail(2*largeOpen))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	ctx, done := Opening(t.Context())
	defer done()
	turn, err := ParseTurn(ctx, 2*largeOpen)
	must(t, err)
	listed := make(chan error, 1)
	go func() {
		got, _, err := c.ListUnreadInbox(ctx, "")
		if err == nil {
			err = fmt.Errorf("%d messages", len(got))
		}
		listed <- err
	}()
	parseWaits(t)
	ended.Store(true)
	turn()
	if err := <-listed; !errors.Is(err, ErrOwner) {
		t.Fatalf("access that ended: %v", err)
	}
}

// parseWaits returns once somebody waits for a parse turn: only then does nothing more fit in.
func parseWaits(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); parsing.TryAcquire(0); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody waits for a parse turn")
		}
	}
}

// An import has all it needs before it begins, or leaves the message for later.
func TestImportingTakesItsMemoryFirst(t *testing.T) {
	wait := openWait
	openWait = 50 * time.Millisecond
	t.Cleanup(func() { openWait = wait })
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	const size = 3 << 20
	ctx, done, err := Importing(t.Context(), testOwner, size)
	must(t, err)
	held := OpeningHolds(ctx)
	if held != 2*size*openCost {
		t.Fatalf("held %d", held)
	}
	must(t, openBytes.Acquire(t.Context(), openBytesMax-held))
	must(t, s.admitOpening(ctx, 2*size)) // what follows has its memory
	done()
	must(t, openBytes.Acquire(t.Context(), held))
	if ctx, _, err := Importing(t.Context(), testOwner, size); !errors.Is(err, imapadapter.ErrOpenBusy) || ctx != nil {
		t.Fatalf("an import without memory: %v", err)
	}
	ctx, done, err = Importing(t.Context(), testOwner, largeOpen)
	must(t, err)
	done()
	if OpeningKind(ctx) != "" {
		t.Error("a small message is limited")
	}
	openBytes.Release(openBytesMax)
	if openingsLeft() {
		t.Fatal("memory is left over")
	}
}

// A message whose text is too large to be read has no match, and ends no search.
func TestSearchPassesATooLargeText(t *testing.T) {
	raw := []byte("Subject: s\r\nContent-Type: text/plain; charset=windows-1252\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + strings.Repeat(strings.Repeat("\x80", 70)+"\r\n", 10<<20/72))
	if _, err := imapadapter.ParseLargeStoredContent(raw); !errors.Is(err, mailmsg.ErrMessageTooLarge) {
		t.Fatalf("not too large: %v", err)
	}
	var used int64
	if found, err := bodyMatches(t.Context(), raw, "body", "word", &used); found || err != nil {
		t.Fatalf("%v, %v", found, err)
	}
}

// Only a small message whose lines take as much as a large message asks for memory because of them.
func TestManyLines(t *testing.T) {
	for _, c := range []struct {
		line string
		size int
		asks bool
	}{
		{"a\n", 1 << 20, true},
		{"\n", 100_000, true},
		{"a\n", 100_000, false},
		{strings.Repeat("a", 70) + "\r\n", 1 << 20, false},
		{"a\n", 1<<20 + 2, false}, // large already
	} {
		raw := []byte(strings.Repeat(c.line, c.size/len(c.line)))
		if n := ManyLines(raw); (n > hugeOpen) != c.asks || !c.asks && n != 0 {
			t.Errorf("%d bytes in lines of %d ask for %d", len(raw), len(c.line), n)
		}
	}
}
