package mailbox

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// A text that cannot be read costs its message only: the runs after it go past it, and look at
// it last.
func TestSearchGoesOnPastUnreadableTexts(t *testing.T) {
	ctx := context.Background()
	b, s, c, ids := lossMailbox(t, 8) // oldest first
	uids := func(run SearchRun) []int {
		var out []int
		for _, o := range run.Found {
			out = append(out, o.UID)
		}
		return out
	}
	free := func() {
		b.mu.Lock()
		b.denied, b.dead = nil, false
		b.mu.Unlock()
	}
	search := func(limit int, from SearchPoint) (SearchRun, error) {
		b.watchFree()
		return c.SearchFrom(ctx, "INBOX", "body", "needle", limit, from)
	}

	b.deny(objectPath(t, s, ids[6]))
	run, err := search(3, SearchPoint{})
	if !errors.Is(err, imapadapter.ErrIncomplete) || !slices.Equal(uids(run), []int{ids[7], ids[5], ids[4]}) || run.Next == nil || !slices.Equal(run.Next.Again, []int64{int64(ids[6])}) {
		t.Fatalf("first run: %+v, next %+v: %v", uids(run), run.Next, err)
	}
	run, err = search(200, *run.Next)
	if !errors.Is(err, imapadapter.ErrIncomplete) || !slices.Equal(uids(run), []int{ids[3], ids[2], ids[1], ids[0]}) || run.Next == nil {
		t.Fatalf("second run: %+v, next %+v: %v", uids(run), run.Next, err)
	}
	last := *run.Next
	free()
	if run, err = search(200, last); err != nil || !slices.Equal(uids(run), []int{ids[6]}) || run.Next != nil {
		t.Fatalf("the text is back: %+v, next %+v: %v", uids(run), run.Next, err)
	}
	must(t, s.Move(ctx, "INBOX", int64(ids[6]), "Archive"))
	if run, err = search(200, last); err != nil || len(run.Found) != 0 || !slices.Equal(run.Gone, []int64{int64(ids[6])}) || run.Next != nil {
		t.Fatalf("the message left: %+v, gone %v, next %+v: %v", uids(run), run.Gone, run.Next, err)
	}
	must(t, s.Move(ctx, "Archive", int64(ids[6]), "INBOX"))

	// After too many texts without an answer the others are not asked for: the next run begins
	// with them.
	b.mu.Lock()
	b.dead = true
	b.mu.Unlock()
	run, err = search(200, SearchPoint{})
	if !errors.Is(err, imapadapter.ErrIncomplete) || len(run.Found) != 0 || run.Next == nil || len(run.Next.Again) != maxUnanswered || run.Next.Below != int64(ids[8-maxUnanswered]) {
		t.Fatalf("no answers: %+v, next %+v: %v", uids(run), run.Next, err)
	}
	free()
	run, err = search(200, *run.Next)
	if got := uids(run); err != nil || len(got) != 8 || run.Next != nil {
		t.Fatalf("answers again: %+v, next %+v: %v", got, run.Next, err)
	}

	// Texts that take all the time of a run: each run gets past one of them.
	limit := searchTime
	defer func() { searchTime = limit }()
	searchTime = 300 * time.Millisecond
	at := SearchPoint{}
	for i := range 3 {
		b.watch(99) // no read ends
		run, err = c.SearchFrom(ctx, "INBOX", "body", "needle", 200, at)
		if !errors.Is(err, imapadapter.ErrIncomplete) || run.Next == nil || run.Next.Below != int64(ids[7-i]) || len(run.Next.Again) != i+1 {
			t.Fatalf("slow run %d: next %+v: %v", i, run.Next, err)
		}
		at = *run.Next
	}
	searchTime = limit
	if run, err = search(200, at); err != nil || len(run.Found) != 8 || run.Next != nil {
		t.Fatalf("after the slow runs: %+v, next %+v: %v", uids(run), run.Next, err)
	}

	// With no room to note another one, the point stays before it.
	w := searchWalk{follow: true}
	for id := range int64(maxSearchAgain + 1) {
		w.unread(id + 1)
		w.pass(id+1, func(id int64) { w.at.Below = id })
	}
	if !w.held || w.at.Below != maxSearchAgain || len(w.at.Again) != maxSearchAgain {
		t.Fatalf("a full list: held %v, point %+v", w.held, w.at)
	}
}
