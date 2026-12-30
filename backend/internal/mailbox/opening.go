package mailbox

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// Opening one message holds its stored bytes, their decoded copy and what the parser needs
// beside them: under openCost times its size. A message over largeOpen takes that much of
// openBytesMax before it is read, and at most accountOpenMax for one account; smaller ones
// take nothing and never wait. Those over hugeOpen take at most hugeBytesMax together, so
// that they always leave some for the others.
const (
	largeOpen      = 1 << 20
	hugeOpen       = 4 << 20
	openCost       = 5
	openBytesMax   = 280 << 20
	hugeBytesMax   = 240 << 20 // two of the largest messages at once
	accountOpenMax = 120 << 20 // one of them
)

// SmallMessage is the largest message that takes no memory here and never waits.
const SmallMessage = largeOpen

// parsing lets one message over largeOpen be parsed at a time for a page, an agent or a search.
var parsing = semaphore.NewWeighted(1)

// ParseTurn waits until no other marked request or search parses a message over largeOpen, or
// until ctx ends, which is its only error; done ends the turn. A text in another character set
// than UTF-8 can take nine times its size for the moment it is decoded, which the openings of
// two such messages have room for only one after the other.
func ParseTurn(ctx context.Context, size int) (done func(), err error) {
	if size <= largeOpen || OpeningKind(ctx) == "" {
		return func() {}, nil
	}
	if !parsing.TryAcquire(1) {
		err := parsing.Acquire(ctx, 1)
		waitEnded(ctx)
		if err != nil {
			return nil, err
		}
	}
	return func() { parsing.Release(1) }, nil
}

// openWait is how long an opening waits for its memory; a variable for the tests.
var openWait = 5 * time.Second

var (
	openBytes      = semaphore.NewWeighted(openBytesMax)
	hugeBytes      = semaphore.NewWeighted(hugeBytesMax)
	accountOpensMu sync.Mutex
	accountOpens   = map[Owner]*accountOpen{} // by Owner without Mailbox
)

type accountOpen struct {
	bytes *semaphore.Weighted
	users int // openings that hold or wait for memory
}

type openingKey struct{}

// opening is the memory one request holds for the messages it opens.
type opening struct {
	list    bool
	pass    bool        // Passing
	refused atomic.Bool // a pass was told busy once: it waits no more
	mu      sync.Mutex
	key     Owner
	account *accountOpen
	held    int64
	largest int64       // the largest message that is held for
	huge    int64       // what of held is taken from hugeBytes too
	until   time.Time   // when the wait for the message being opened ends
	closed  bool        // done was called: nothing would give back what is taken now
	waited  atomic.Bool // a wait has ended since WaitedToOpen was asked last
}

// Opening marks ctx as a request that opens a message, so that a large one is read only when
// there is memory for it, else imapadapter.ErrOpenBusy. The request holds the most any of its
// messages takes until done, which follows its answer: the answer is made of the same bytes.
// A search has a limit of its own and is not marked.
func Opening(ctx context.Context) (_ context.Context, done func()) {
	o := &opening{}
	return context.WithValue(ctx, openingKey{}, o), o.done
}

// Passing is Opening for a pass over a mailbox's new mail, which goes on behind a message there
// is no memory for: once told so it waits no more, so that a page of such messages does not
// take openWait for each.
func Passing(ctx context.Context) (_ context.Context, done func()) {
	o := &opening{pass: true}
	return context.WithValue(ctx, openingKey{}, o), o.done
}

// passing reports whether ctx is marked by Passing.
func passing(ctx context.Context) bool {
	o, ok := ctx.Value(openingKey{}).(*opening)
	return ok && o.pass
}

// Listing is Opening for a list, which shows other mail too: it never waits, and a message
// there is no memory for is Unavailable this time. done follows the reading.
func Listing(ctx context.Context) (_ context.Context, done func()) {
	o := &opening{list: true}
	return context.WithValue(ctx, openingKey{}, o), o.done
}

// Importing is Opening for the import of one message of size bytes into owner's mailbox. What
// that takes is there when it returns, so nothing waits later on, under the import's locks.
// ErrOpenBusy means that there is no room now: the message stays where it is.
func Importing(ctx context.Context, owner Owner, size int64) (_ context.Context, done func(), err error) {
	if size <= largeOpen {
		return ctx, func() {}, nil
	}
	ctx, done = Opening(ctx)
	if err := admit(ctx, owner, 2*size); err != nil { // sealed, it can be twice as large
		done()
		return nil, nil, err
	}
	return ctx, done, nil
}

// ManyLines is the size to ask Importing or ImportingNow for before raw is parsed, if raw is a small
// message whose lines take as much as a large one does; else 0.
func ManyLines(raw []byte) int64 {
	if n := int64(imapadapter.LineRoom(raw)); len(raw) <= largeOpen && n > hugeOpen {
		return n
	}
	return 0
}

// ImportingNow is Importing for whoever holds locks already: it never waits.
func ImportingNow(ctx context.Context, owner Owner, size int64) (done func(), err error) {
	ctx, done = Listing(ctx)
	if err := admit(ctx, owner, size); err != nil {
		done()
		return nil, err
	}
	return done, nil
}

// Opened says that the request holds no more than n bytes from here on, so that a slow reader
// of an answer keeps only the answer's memory from others.
func Opened(ctx context.Context, n int) {
	if o, ok := ctx.Value(openingKey{}).(*opening); ok {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.keep(int64(n))
		o.largest = 0
	}
}

// WaitedToOpen reports whether a wait of ctx's request, for memory or for its turn to read or
// parse a large body, has ended since this was asked last: whoever asked may have lost access by then.
func WaitedToOpen(ctx context.Context) bool {
	o, ok := ctx.Value(openingKey{}).(*opening)
	return ok && o.waited.Swap(false)
}

// waitEnded notes for WaitedToOpen that ctx's request has just waited.
func waitEnded(ctx context.Context) {
	if o, ok := ctx.Value(openingKey{}).(*opening); ok {
		o.waited.Store(true)
	}
}

// OpeningKind names what ctx is marked as: "opening", "listing" or nothing.
func OpeningKind(ctx context.Context) string {
	o, ok := ctx.Value(openingKey{}).(*opening)
	switch {
	case !ok:
		return ""
	case o.list:
		return "listing"
	}
	return "opening"
}

func (o *opening) keep(n int64) {
	if n < o.huge {
		hugeBytes.Release(o.huge - n)
		o.huge = n
	}
	if n < o.held {
		openBytes.Release(o.held - n)
		o.account.bytes.Release(o.held - n)
		o.held = n
	}
}

func (o *opening) done() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.keep(0)
	if o.account == nil {
		return
	}
	accountOpensMu.Lock()
	defer accountOpensMu.Unlock()
	if o.account.users--; o.account.users == 0 {
		delete(accountOpens, o.key)
	}
	o.account = nil
}

// busy is what a request hears when the wait is over.
func (o *opening) busy() error {
	o.refused.Store(o.pass)
	if o.list {
		return fmt.Errorf("%w: %w", errUnavailable, imapadapter.ErrOpenBusy)
	}
	return imapadapter.ErrOpenBusy
}

// waitEnd is when a wait that begins now is over.
func (o *opening) waitEnd() time.Time {
	if o.refused.Load() {
		return time.Now()
	}
	return time.Now().Add(openWait)
}

// openRoom is the largest body that ctx's request may read before it asks admitOpening. The
// statement that reads a body compares it with this, so one that has grown since its size was
// read stays in the database too.
func openRoom(ctx context.Context) int64 {
	if o, ok := ctx.Value(openingKey{}).(*opening); ok {
		o.mu.Lock()
		defer o.mu.Unlock()
		return max(largeOpen, o.largest)
	}
	return math.MaxInt64
}

// largeTurn takes one of largeReads. An opening waits for it no longer than for the memory of
// the same message, a list not at all.
func largeTurn(ctx context.Context) error {
	select {
	case largeReads <- struct{}{}:
		return nil
	default:
	}
	var over <-chan time.Time
	o, ok := ctx.Value(openingKey{}).(*opening)
	if ok && o.list {
		return o.busy()
	}
	if ok {
		o.mu.Lock()
		if o.until.IsZero() {
			o.until = o.waitEnd()
		}
		left := time.Until(o.until)
		o.mu.Unlock()
		timer := time.NewTimer(left)
		defer timer.Stop()
		over = timer.C
	}
	select {
	case largeReads <- struct{}{}:
		waitEnded(ctx)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-over:
		return o.busy()
	}
}

// admitOpening waits up to openWait for the memory a message of size bytes takes, when ctx is
// an Opening. One that waits for its account holds none of the server's.
func (s *Store) admitOpening(request context.Context, size int64) error {
	return admit(request, s.owner, size)
}

func admit(request context.Context, owner Owner, size int64) error {
	ctx := request
	o, ok := ctx.Value(openingKey{}).(*opening)
	if !ok || size <= largeOpen {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return o.busy()
	}
	o.until = o.waitEnd()
	more := min(size*openCost, accountOpenMax) - o.held
	if more <= 0 {
		o.largest = max(o.largest, size)
		return nil
	}
	if o.account == nil {
		o.key = Owner{Issuer: owner.Issuer, Subject: owner.Subject}
		accountOpensMu.Lock()
		if o.account = accountOpens[o.key]; o.account == nil {
			o.account = &accountOpen{bytes: semaphore.NewWeighted(accountOpenMax)}
			accountOpens[o.key] = o.account
		}
		o.account.users++
		accountOpensMu.Unlock()
	}
	takes := []take{{o.account.bytes, more}, {openBytes, more}}
	huge := size > hugeOpen && !loadedHuge(request)
	if huge {
		takes = []take{takes[0], {hugeBytes, o.held + more - o.huge}, takes[1]}
	}
	if !o.list {
		wait, cancel := context.WithDeadline(ctx, o.until)
		defer cancel()
		ctx = wait
	}
	for i, t := range takes {
		if t.from.TryAcquire(t.n) {
			continue
		}
		if !o.list {
			err := t.from.Acquire(ctx, t.n)
			waitEnded(ctx)
			if err == nil {
				continue
			}
		}
		for _, t := range takes[:i] {
			t.from.Release(t.n)
		}
		if !o.list && request.Err() != nil {
			return request.Err()
		}
		return o.busy()
	}
	o.held += more
	o.largest = max(o.largest, size)
	if huge {
		o.huge = o.held
	}
	return nil
}

// take is an amount of memory and the limit it comes from.
type take struct {
	from *semaphore.Weighted
	n    int64
}
