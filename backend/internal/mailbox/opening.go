package mailbox

import (
	"context"
	"fmt"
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
	mu      sync.Mutex
	key     Owner
	account *accountOpen
	held    int64
	huge    int64       // what of held is taken from hugeBytes too
	waited  atomic.Bool // a wait has ended since waitedToOpen was asked last
}

// Opening marks ctx as a request that opens a message, so that a large one is read only when
// there is memory for it, else imapadapter.ErrOpenBusy. The request holds the most any of its
// messages takes until done, which follows its answer: the answer is made of the same bytes.
// A search has a limit of its own and is not marked.
func Opening(ctx context.Context) (_ context.Context, done func()) {
	o := &opening{}
	return context.WithValue(ctx, openingKey{}, o), o.done
}

// Listing is Opening for a list, which shows other mail too: it never waits, and a message
// there is no memory for is Unavailable this time. done follows the reading.
func Listing(ctx context.Context) (_ context.Context, done func()) {
	o := &opening{list: true}
	return context.WithValue(ctx, openingKey{}, o), o.done
}

// Opened says that the request holds no more than n bytes from here on, so that a slow reader
// of an answer keeps only the answer's memory from others.
func Opened(ctx context.Context, n int) {
	if o, ok := ctx.Value(openingKey{}).(*opening); ok {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.keep(int64(n))
	}
}

// waitedToOpen reports whether a wait of ctx's request, for memory or for its turn to read a
// large body, has ended since this was asked last.
func waitedToOpen(ctx context.Context) bool {
	o, ok := ctx.Value(openingKey{}).(*opening)
	return ok && o.waited.Swap(false)
}

// waitEnded notes for waitedToOpen that ctx's request has just waited.
func waitEnded(ctx context.Context) {
	if o, ok := ctx.Value(openingKey{}).(*opening); ok {
		o.waited.Store(true)
	}
}

// OpeningKind names what ctx is marked as: "opening", "listing" or nothing; for api's tests.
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

// admitOpening waits up to openWait for the memory a message of size bytes takes, when ctx is
// an Opening. One that waits for its account holds none of the server's.
func (s *Store) admitOpening(request context.Context, size int64) error {
	ctx := request
	o, ok := ctx.Value(openingKey{}).(*opening)
	if !ok || size <= largeOpen {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	more := min(size*openCost, accountOpenMax) - o.held
	if more <= 0 {
		return nil
	}
	if o.account == nil {
		o.key = Owner{Issuer: s.owner.Issuer, Subject: s.owner.Subject}
		accountOpensMu.Lock()
		if o.account = accountOpens[o.key]; o.account == nil {
			o.account = &accountOpen{bytes: semaphore.NewWeighted(accountOpenMax)}
			accountOpens[o.key] = o.account
		}
		o.account.users++
		accountOpensMu.Unlock()
	}
	takes := []take{{o.account.bytes, more}, {openBytes, more}}
	if size > hugeOpen {
		takes = []take{takes[0], {hugeBytes, o.held + more - o.huge}, takes[1]}
	}
	if !o.list {
		wait, cancel := context.WithTimeout(ctx, openWait)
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
		switch {
		case o.list:
			return fmt.Errorf("%w: %w", errUnavailable, imapadapter.ErrOpenBusy)
		case request.Err() != nil:
			return request.Err()
		}
		return imapadapter.ErrOpenBusy
	}
	o.held += more
	if size > hugeOpen {
		o.huge = o.held
	}
	return nil
}

// take is an amount of memory and the limit it comes from.
type take struct {
	from *semaphore.Weighted
	n    int64
}

// admitInline is admitOpening for a store that keeps bodies in their rows, where reading the
// row is reading the message: it asks for the size first.
func (s *Store) admitInline(ctx context.Context, folder string, id int64) error {
	if _, ok := ctx.Value(openingKey{}).(*opening); !ok || s.objects != nil {
		return nil
	}
	sizes, err := s.bodySizes(ctx, folder, []int64{id})
	if err != nil {
		return err
	}
	return s.admitOpening(ctx, sizes[id])
}
