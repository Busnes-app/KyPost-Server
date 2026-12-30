package mailbox

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// A large message to be sent is in memory as its JSON, and once more, base64 twice, while it is
// stored: under sendCost times its stored size. It takes that much of the memory that opening
// and receiving share (opening.go) before it is read or decoded, those over hugeSend at most
// hugeBytesMax together. Jobs up to largeOpen take nothing and never wait.
const (
	sendCost = 3
	hugeSend = hugeOpen * openCost

	// A request with a message is read, made into the message and its copy for Sent, and those
	// are stored as a job or, with a draft, for later: that takes loadCost times its size. Until
	// then the largest take only loadMax, which leaves room to open the message they answer.
	loadCost = 15
	loadMax  = openBytesMax - accountOpenMax
)

// sendWait is how long a send waits for its memory; a variable for the tests.
var sendWait = 30 * time.Second

// loadedWait is held by the request that waits for hugeBytes while it holds some.
var loadedWait sync.Mutex

type sendingKey struct{}

type sendingNowKey struct{}

// sending is the memory one pass over a job holds, and the job, which is read once.
type sending struct {
	mu         sync.Mutex
	held, huge int64
	closed     bool
	loaded     bool   // SendingLoaded
	id         string // namespace and ID of the job held here; "" without one
	head       []byte // of its envelope, with the nonce no other sealing has
	size       int64
	job        OutboundJob
}

// Sending marks ctx as a pass over one outgoing message: its memory is held, and it is read
// once, until done. A mark within another one is part of it.
func Sending(ctx context.Context) (_ context.Context, done func()) {
	if _, ok := ctx.Value(sendingKey{}).(*sending); ok {
		return ctx, func() {}
	}
	o := &sending{}
	return context.WithValue(ctx, sendingKey{}, o), func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.closed = true
		o.keep(0)
	}
}

// SendingLoaded is Sending for a request that is about to read a message of size bytes, as its
// client sent it, into memory and to store what it makes of it. It waits, up to sendWait, for the
// memory of that, and holds it until SendingBack or done, as the message is there until then.
func SendingLoaded(ctx context.Context, size int64) (_ context.Context, done func(), err error) {
	ctx, done = Sending(ctx)
	if size <= largeOpen {
		return ctx, done, nil
	}
	o := ctx.Value(sendingKey{}).(*sending)
	n := min(size*loadCost, hugeBytesMax)
	huge := int64(0)
	if n > hugeSend {
		huge = n
	}
	o.mu.Lock()
	err = o.wait(ctx, min(n, loadMax), huge)
	o.loaded = err == nil
	o.mu.Unlock()
	if err != nil {
		done()
		return nil, nil, err
	}
	return ctx, done, nil
}

// loadedHuge reports whether ctx's request has a large message in memory, for which it took
// its part of hugeBytes: a message it opens needs none of its own.
func loadedHuge(ctx context.Context) bool {
	o, ok := ctx.Value(sendingKey{}).(*sending)
	if !ok {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.loaded && o.huge > 0
}

// SendingNow marks ctx as one in which nothing waits for memory: under locks others wait for,
// and where other mail goes first.
func SendingNow(ctx context.Context) context.Context {
	return context.WithValue(ctx, sendingNowKey{}, true)
}

// SendingRoom waits until there is memory for a job of size bytes, sealed. Whoever holds some
// for a smaller one gives it back first, so that nobody waits for memory with memory, but for
// a request of SendingLoaded, whose part of hugeBytes is there already, or one of them at a
// time. The error is imapadapter.ErrOpenBusy when there is none, or ctx's.
func SendingRoom(ctx context.Context, size int64) error {
	o, ok := ctx.Value(sendingKey{}).(*sending)
	if !ok {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.take(size) {
		return nil
	}
	if o.closed {
		return imapadapter.ErrOpenBusy
	}
	if ctx.Value(sendingNowKey{}) != nil {
		return needsRoom{size}
	}
	n := sendRoom(size)
	if !o.loaded {
		o.keep(0)
	} else if n > hugeSend && n > o.huge { // more than SendingLoaded expected: many recipients
		if !loadedWait.TryLock() {
			return imapadapter.ErrOpenBusy // so that the other one gets this one's memory
		}
		defer loadedWait.Unlock()
	}
	huge := int64(0)
	if n > hugeSend {
		huge = n
	}
	return o.wait(ctx, n, huge)
}

// wait waits until o holds n bytes, huge of them from hugeBytes.
func (o *sending) wait(ctx context.Context, n, huge int64) error {
	wait, cancel := context.WithTimeout(ctx, sendWait)
	defer cancel()
	huge = max(huge-o.huge, 0)
	if huge > 0 && hugeBytes.Acquire(wait, huge) != nil {
		return busyOr(ctx)
	}
	if n > o.held {
		if openBytes.Acquire(wait, n-o.held) != nil {
			hugeBytes.Release(huge)
			return busyOr(ctx)
		}
		o.held = n
	}
	o.huge += huge
	return nil
}

func busyOr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return imapadapter.ErrOpenBusy
}

// SendingOut says that the message is on its way: until its end is known, however slow the
// other server is, only the job and what is made of one message are held.
func SendingOut(ctx context.Context) {
	if o, ok := ctx.Value(sendingKey{}).(*sending); ok {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.keepRoom(o.size * 3 / 2)
	}
}

// SendingBack takes back what SendingOut gave, to go on with the same job. It may wait, and the
// job is read again then, so the caller holds none of it.
func SendingBack(ctx context.Context) error {
	o, ok := ctx.Value(sendingKey{}).(*sending)
	if !ok {
		return nil
	}
	o.mu.Lock()
	size := o.size
	if o.loaded {
		o.loaded = false
		o.keepRoom(sendRoom(size))
	}
	o.mu.Unlock()
	return SendingRoom(ctx, size)
}

// sendRoom is the memory a job of size bytes takes.
func sendRoom(size int64) int64 {
	if size <= largeOpen {
		return 0
	}
	return min(size*sendCost, hugeBytesMax)
}

// take takes the memory for a job of size bytes unless somebody else has it or waits for it.
func (o *sending) take(size int64) bool {
	n := sendRoom(size)
	if n <= o.held {
		return true
	}
	if o.closed {
		return false
	}
	huge := int64(0)
	if n > hugeSend {
		huge = max(n-o.huge, 0)
	}
	if huge > 0 && !hugeBytes.TryAcquire(huge) {
		return false
	}
	if !openBytes.TryAcquire(n - o.held) {
		if huge > 0 {
			hugeBytes.Release(huge)
		}
		return false
	}
	o.held, o.huge = n, o.huge+huge
	return true
}

// keep holds no more than n bytes from here on. Without memory for it the job is forgotten.
func (o *sending) keep(n int64) {
	if n == 0 {
		o.id, o.head, o.job = "", nil, OutboundJob{}
	}
	o.keepRoom(n)
}

func (o *sending) keepRoom(n int64) {
	for _, h := range []struct {
		from *semaphore.Weighted
		held *int64
	}{{hugeBytes, &o.huge}, {openBytes, &o.held}} {
		if n < *h.held {
			h.from.Release(*h.held - n)
			*h.held = n
		}
	}
}

// needsRoom is the ErrOpenBusy of a job that was not read: there was no memory for size bytes.
type needsRoom struct{ size int64 }

func (needsRoom) Error() string { return imapadapter.ErrOpenBusy.Error() }
func (needsRoom) Unwrap() error { return imapadapter.ErrOpenBusy }

// SendingPass runs fn, which may read or queue jobs, as a pass (Sending). Nothing waits inside a
// transaction or under a lock: where there is no memory for a job, fn ends with an error that
// says so, having changed nothing, and runs again once there is.
func SendingPass(ctx context.Context, fn func(context.Context) error) error {
	ctx, done := Sending(ctx)
	defer done()
	for {
		err := fn(ctx)
		var need needsRoom
		if !errors.As(err, &need) {
			return err
		}
		if err := SendingRoom(ctx, need.size); err != nil {
			return err
		}
	}
}

// heldJob is the job of ctx's pass if it is the one sealed as raw says, of which only the head
// is needed.
func (s *Store) heldJob(ctx context.Context, id string, raw []byte, size int64) *OutboundJob {
	o, ok := ctx.Value(sendingKey{}).(*sending)
	if !ok || len(raw) < envelopeHead {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.id != s.namespace+"/"+id || o.size != size || !bytes.Equal(o.head, raw[:envelopeHead]) {
		return nil
	}
	job := o.job
	job.Deliveries = slices.Clone(job.Deliveries)
	return &job
}

// roomToRead takes the memory for a job of size bytes, without waiting. A ctx without a mark
// takes none.
func roomToRead(ctx context.Context, size int64) error {
	o, ok := ctx.Value(sendingKey{}).(*sending)
	if !ok {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.id, o.head, o.job = "", nil, OutboundJob{} // what is read now takes its place
	if o.take(size) {
		return nil
	}
	return needsRoom{size}
}

// holdJob keeps job, sealed as raw says, for the rest of ctx's pass.
func (s *Store) holdJob(ctx context.Context, id string, raw []byte, size int64, job OutboundJob) {
	if o, ok := ctx.Value(sendingKey{}).(*sending); ok && size > largeOpen {
		o.mu.Lock()
		defer o.mu.Unlock()
		if !o.closed && o.held > 0 {
			o.id, o.head, o.size, o.job = s.namespace+"/"+id, bytes.Clone(raw[:envelopeHead]), size, job
			o.job.Deliveries = slices.Clone(job.Deliveries)
		}
	}
}
