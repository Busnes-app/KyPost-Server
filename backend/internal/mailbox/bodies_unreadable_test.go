package mailbox

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// objectPath is the bucket path of message id's body.
func objectPath(t *testing.T, s *Store, id int) string {
	t.Helper()
	var object string
	must(t, s.db.QueryRow("SELECT object FROM bodies WHERE message_id=?", id).Scan(&object))
	return "/b/" + s.bodyPrefix + object
}

// One body the bucket does not give costs that message only: a page keeps the others, the
// poller hands over the mail before it, and a search that gets that far says it is incomplete.
func TestOneUnreadableBody(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	b.watchFree()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	var uids []int // oldest first
	for i := range 6 {
		id, err := s.Append(ctx, "INBOX", strings.NewReader(fmt.Sprintf("From: a%d@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\nX-Mark: m\r\n\r\nneedle%d %s", i, i, strings.Repeat("filler ", 1500))), false)
		must(t, err)
		uids = append(uids, int(id))
	}
	_, err := s.db.Exec("UPDATE messages SET seen=0")
	must(t, err)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	bad := uids[2]
	b.deny(objectPath(t, s, bad))

	bodies, err := c.GetMessageBodies(ctx, "INBOX", uids)
	if err != nil || len(bodies) != 6 {
		t.Fatalf("page: %d of 6 messages: %v", len(bodies), err)
	}
	for i, uid := range uids {
		if got := bodies[uid]; got.Unavailable != (uid == bad) || (uid != bad) != strings.Contains(got.Body, fmt.Sprintf("needle%d ", i)) {
			t.Errorf("page: message %d: unavailable %v, body %.20q", uid, got.Unavailable, got.Body)
		}
	}
	// Headers decide threads and rules, so missing ones are an error, never left out.
	if _, err := c.FetchHeaderFields(ctx, "INBOX", uids, "X-Mark"); !errors.Is(err, errUnavailable) {
		t.Errorf("headers with one unreadable: %v", err)
	}

	mail, next, err := c.ListUnreadInbox(ctx, "")
	if err != nil || len(mail) != 2 || next != strconv.Itoa(uids[1]) {
		t.Errorf("poller: %d messages, checkpoint %s: %v", len(mail), next, err)
	}
	if mail, next, err := c.ListUnreadInbox(ctx, next); !errors.Is(err, errUnavailable) || len(mail) != 0 || next != strconv.Itoa(uids[1]) {
		t.Errorf("poller at the unreadable message: %d messages, checkpoint %s: %v", len(mail), next, err)
	}

	// Newest first: the four read together are uids 5 to 2, and the first already fills the page.
	if got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 1, 0); err != nil || len(got) != 1 || got[0].UID != uids[5] {
		t.Errorf("search for one: %v: %v", got, err)
	}
	// Past the unreadable one it returns the other matches and says that some are missing.
	if got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 6, 0); !errors.Is(err, imapadapter.ErrIncomplete) || !errors.Is(err, errUnavailable) || len(got) != 5 {
		t.Errorf("search past the unreadable body: %d matches: %v", len(got), err)
	}

	// A page of older bodies in the bucket with newer ones that the rows hold, and an unknown
	// message, which is left out.
	for i := range 2 {
		id, err := s.Append(ctx, "INBOX", strings.NewReader(fmt.Sprintf("From: b@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\n\r\ninrow%d", i)), false)
		must(t, err)
		uids = append(uids, int(id))
	}
	page := append(slices.Clone(uids), 1<<30)
	marked := func(name string, want int) {
		t.Helper()
		b.watchFree()
		bodies, err := c.GetMessageBodies(ctx, "INBOX", page)
		if err != nil || len(bodies) != len(uids) {
			t.Fatalf("%s: %d of %d messages: %v", name, len(bodies), len(uids), err)
		}
		for i, uid := range uids {
			if bodies[uid].Unavailable != (i < want) || i >= want && bodies[uid].Body == "" {
				t.Errorf("%s: message %d: unavailable %v, body %.20q", name, i, bodies[uid].Unavailable, bodies[uid].Body)
			}
		}
	}
	// Objects that are gone for good are answers: five of them do not cost the sixth.
	b.mu.Lock()
	b.denied = nil
	b.mu.Unlock()
	for _, uid := range uids[:5] {
		path := objectPath(t, s, uid)
		b.mu.Lock()
		delete(b.objects, path)
		b.mu.Unlock()
	}
	marked("five lost objects", 5)
	if len(b.asked) != 6 {
		t.Errorf("%d objects asked for, want all 6", len(b.asked))
	}
	// A bucket that does not answer is not asked for every message of the page.
	b.mu.Lock()
	b.dead = true
	b.mu.Unlock()
	marked("dead bucket", 6)
	if len(b.asked) != maxUnanswered {
		t.Errorf("%d objects of a dead bucket asked for, want %d", len(b.asked), maxUnanswered)
	}
	b.watchFree()
	if got, err := c.SearchMessages(ctx, "INBOX", "all", "a3@", 50, 0); !errors.Is(err, imapadapter.ErrIncomplete) || len(got) != 1 {
		t.Errorf("search by sender in a dead bucket: %d matches: %v", len(got), err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.GetMessageBodies(stopped, "INBOX", uids); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that left: %v", err)
	}
}

// Look-ahead stays within 8 MiB and the caller's budget, by stored size, and large bodies of
// the whole process are read four at a time.
func TestLargeBodiesAreReadWithinBounds(t *testing.T) {
	ctx := context.Background()
	b := watchedBodies(t)
	b.watchFree()
	limits := Limits{MessageBytes: 4 << 20, PayloadBytes: 64 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	add := func(size int) int64 {
		id, err := s.Append(ctx, "INBOX", strings.NewReader("From: a@outside.test\r\nTo: alice@example.test\r\n\r\n"+strings.Repeat(strings.Repeat("x", 62)+"\r\n", size>>6)), false)
		must(t, err)
		return id
	}
	var large, small []int64
	for range 6 {
		large, small = append(large, add(3<<20)), append(small, add(64<<10))
	}
	// peak reads ids in order; the first reads wait until want are in flight together.
	peak := func(ids []int64, room int64, want int) int {
		t.Helper()
		b.watch(want)
		read := s.readAhead(ctx, "INBOX", ids, mailmsg.MaxInboundMessageBytes, nil)
		for i := range ids {
			if raw, err := read(i, room); err != nil || len(raw) == 0 {
				t.Fatalf("body %d: %d bytes: %v", i, len(raw), err)
			}
		}
		return b.peak
	}
	if got := peak(large, batchBytes, 2); got != 2 {
		t.Errorf("%d bodies of 3 MiB at once, want the 2 that fit in 8 MiB", got)
	}
	if got := peak(small, batchBytes, 4); got != 4 {
		t.Errorf("%d small bodies at once, want 4", got)
	}
	if got := peak(small, 150<<10, 2); got != 2 {
		t.Errorf("%d bodies of 64 KiB with 150 KiB of budget left, want 2", got)
	}

	b.watch(4)
	var wg sync.WaitGroup
	for _, id := range slices.Concat(large, large) {
		wg.Go(func() {
			if _, err := s.Raw(ctx, "INBOX", id); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if b.peak != 4 {
		t.Errorf("%d large reads at once in the process, want 4", b.peak)
	}
}

func (b *watchedBucket) deny(path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.denied == nil {
		b.denied = map[string]bool{}
	}
	b.denied[path] = true
}

// watchFree is watch with no read waiting for another.
func (b *watchedBucket) watchFree() { b.watch(1) }
