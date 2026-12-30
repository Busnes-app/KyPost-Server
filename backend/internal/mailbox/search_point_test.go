package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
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

	// One found before whose text changed and could not be read at first.
	run, err = search(1, SearchPoint{})
	if err != nil || !slices.Equal(uids(run), []int{ids[7]}) || run.Next == nil {
		t.Fatalf("before the text changes: %+v, next %+v: %v", uids(run), run.Next, err)
	}
	raw, err := c.GetRawMessage(ctx, "INBOX", ids[7])
	must(t, err)
	sum := sha256.Sum256(raw)
	_, err = c.ReplaceRawMessageCAS(ctx, "INBOX", ids[7], hex.EncodeToString(sum[:]), bytes.ReplaceAll(raw, []byte("needle"), []byte("other")))
	must(t, err)
	b.deny(objectPath(t, s, ids[7]))
	run, err = search(200, *run.Next)
	if !errors.Is(err, imapadapter.ErrIncomplete) || len(run.Gone) != 0 || run.Next == nil || !slices.Equal(run.Next.Again, []int64{int64(ids[7])}) {
		t.Fatalf("the new text is away: %+v, next %+v: %v", run, run.Next, err)
	}
	free()
	if run, err = search(200, *run.Next); err != nil || !slices.Equal(run.Gone, []int64{int64(ids[7])}) || run.Next != nil {
		t.Fatalf("the new text is no match: %+v, next %+v: %v", run, run.Next, err)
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

// A text that no run can search is named once and passed, before and after others.
func TestSearchEndsPastTextsOverTheBudget(t *testing.T) {
	ctx := context.Background()
	_, s, c, ids := lossMailbox(t, 2)
	add := func(size int) int64 {
		t.Helper()
		id, err := s.Append(ctx, "INBOX", strings.NewReader("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\n\r\n"+strings.Repeat("needle ", size/7)), false)
		must(t, err)
		return id
	}
	large, parsed := add(900_000), add(300_000) // over it as stored, and together with its text
	last := int64(appendLoss(t, s, 3))
	defer func() { searchBudget = batchBytes }()
	searchBudget = 500_000

	var found, tooLarge []int64
	at, runs := SearchPoint{}, 0
	for more := true; more; runs++ {
		run, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 200, at)
		if err != nil && !errors.Is(err, imapadapter.ErrIncomplete) || runs > 8 {
			t.Fatalf("run %d: %+v: %v", runs, run, err)
		}
		for _, o := range run.Found {
			found = append(found, int64(o.UID))
		}
		tooLarge = append(tooLarge, run.TooLarge...)
		if more = run.Next != nil; more {
			at = *run.Next
		}
	}
	if !slices.Equal(found, []int64{last, int64(ids[1]), int64(ids[0])}) || !slices.Equal(tooLarge, []int64{parsed, large}) {
		t.Fatalf("after %d runs: found %v, too large %v", runs, found, tooLarge)
	}
}

// A run names a bounded number of messages that left, and the next goes on after them.
func TestSearchBoundsWhatLeft(t *testing.T) {
	ctx := context.Background()
	_, s, c, ids := lossMailbox(t, 6)
	defer func(n int) { maxSearchGone = n }(maxSearchGone)
	run, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 5, SearchPoint{})
	if err != nil || len(run.Found) != 5 || run.Next == nil {
		t.Fatalf("first run: %+v: %v", run, err)
	}
	// The same ones over and over on the first page of changes, another on the second.
	for i := range 100 {
		for _, id := range ids[2:4] {
			must(t, s.Update(ctx, "INBOX", int64(id), i%2 == 0, false, nil))
		}
	}
	for _, id := range ids[2:5] {
		must(t, s.Move(ctx, "INBOX", int64(id), "Archive"))
	}
	maxSearchGone = 1000
	whole, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 5, *run.Next)
	if err != nil || !slices.Equal(whole.Gone, []int64{int64(ids[2]), int64(ids[3]), int64(ids[4])}) || whole.Next != nil {
		t.Fatalf("both pages in one run: %+v: %v", whole, err)
	}
	maxSearchGone = 2
	run, err = c.SearchFrom(ctx, "INBOX", "body", "needle", 5, *run.Next)
	if err != nil || !slices.Equal(run.Gone, []int64{int64(ids[2]), int64(ids[3])}) || len(run.Found) != 0 || run.Next == nil {
		t.Fatalf("second run: %+v: %v", run, err)
	}
	maxSearchGone = 1000
	run, err = c.SearchFrom(ctx, "INBOX", "body", "needle", 5, *run.Next)
	if got := fmt.Sprint(run.Gone); err != nil || !strings.Contains(got, fmt.Sprint(ids[4])) || len(run.Found) != 1 || run.Next != nil {
		t.Fatalf("third run: %+v: %v", run, err)
	}
}

// With storage away, matches by their row are found past the place where a run stops. One of
// them that changes is taken back like any other.
func TestSearchTakesBackWhatItFoundAhead(t *testing.T) {
	ctx := context.Background()
	b, s, c, ids := lossMailbox(t, 8)
	b.watchFree()
	b.mu.Lock()
	b.dead = true
	b.mu.Unlock()
	run, err := c.SearchFrom(ctx, "INBOX", "all", "a0@outside", 200, SearchPoint{})
	if !errors.Is(err, imapadapter.ErrIncomplete) || len(run.Found) != 1 || run.Found[0].UID != ids[0] || run.Next == nil || run.Next.Below <= int64(ids[0]) {
		t.Fatalf("first run: %+v, next %+v: %v", run, run.Next, err)
	}
	b.mu.Lock()
	b.dead = false
	b.mu.Unlock()
	b.watchFree()
	_, err = s.db.Exec("UPDATE messages SET sender='other@outside.test' WHERE id=?", ids[0]) // as a replacement would
	must(t, err)
	must(t, s.Update(ctx, "INBOX", int64(ids[0]), true, false, nil))
	run, err = c.SearchFrom(ctx, "INBOX", "sender", "a0@outside", 200, *run.Next)
	if err != nil || len(run.Found) != 0 || !slices.Contains(run.Gone, int64(ids[0])) || run.Next != nil {
		t.Fatalf("second run: %+v, next %+v: %v", run, run.Next, err)
	}
}

// When the mailbox goes back in time during a run, nothing the run said before that is left.
func TestSearchStartsAnewWhenTheMailboxWentBack(t *testing.T) {
	ctx := context.Background()
	_, s, c, ids := lossMailbox(t, 6)
	run, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 5, SearchPoint{})
	if err != nil || run.Next == nil {
		t.Fatalf("first run: %+v: %v", run, err)
	}
	for _, id := range ids[4:] {
		must(t, s.Update(ctx, "INBOX", int64(id), true, true, nil))
	}
	defer func() { searchFetched = nil }()
	searchFetched = func([]int64) {
		searchFetched = nil
		for _, q := range []string{"UPDATE messages SET folder='Archive' WHERE id=" + fmt.Sprint(ids[5]), "DELETE FROM changes WHERE revision>1"} {
			_, err := s.db.ExecContext(ctx, q)
			must(t, err)
		}
	}
	// The sender of the last message matches, and the text of the one before it is read.
	run, err = c.SearchFrom(ctx, "INBOX", "all", "a5@", 200, *run.Next)
	if err != nil || run.Continued || len(run.Found)+len(run.Gone) != 0 || run.Next != nil {
		t.Fatalf("second run: %+v: %v", run, err)
	}
}
