package mailbox_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

func TestSearchGoesOnShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	testSearchGoesOn(t, sharedStore(t, "mbxA"))

	// The changes of a message erased long ago no longer name its folder.
	ctx := context.Background()
	s := sharedStore(t, "mbxB")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	importMsg(t, s, "e1", "s", "needle")
	id := importMsg(t, s, "e2", "s", "needle")
	first, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 1, mailbox.SearchPoint{})
	if err != nil || first.Next == nil || len(first.Found) != 1 || first.Found[0].UID != int(id) {
		t.Fatalf("first run: %+v, %v", first, err)
	}
	if err := s.Delete(ctx, "INBOX", id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.changes SET folder = '' WHERE org_id = $1 AND mailbox_id = 'mbxB' AND message_id = $2`, org, id); err != nil {
		t.Fatal(err)
	}
	if run, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 1, *first.Next); err != nil || !slices.Equal(run.Gone, []int64{id}) || len(run.Found) != 1 {
		t.Fatalf("after the erasure: %+v, %v", run, err)
	}
}

func TestSearchGoesOn(t *testing.T) {
	s, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner("mbxA"), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	testSearchGoesOn(t, s)
}

// testSearchGoesOn searches in runs, as a page does that adds each run to what it shows.
func testSearchGoesOn(t *testing.T, s *mailbox.Store) {
	ctx := context.Background()
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mails := 0
	add := func(body string) int64 {
		mails++
		return importMsg(t, s, fmt.Sprintf("d%d", mails), "s", body)
	}
	var shown []int64
	var point mailbox.SearchPoint
	// run is one run; it reports whether another can follow.
	run := func(limit int) bool {
		t.Helper()
		got, err := c.SearchFrom(ctx, "INBOX", "body", "needle", limit, point)
		do(err)
		if !got.Continued {
			shown = nil
		}
		var found []int64
		for _, o := range got.Found {
			if slices.Contains(found, int64(o.UID)) || slices.Contains(got.Gone, int64(o.UID)) {
				t.Fatalf("message %d twice in one run: found %v, gone %v", o.UID, found, got.Gone)
			}
			found = append(found, int64(o.UID))
		}
		shown = slices.DeleteFunc(shown, func(id int64) bool { return slices.Contains(found, id) || slices.Contains(got.Gone, id) })
		shown = append(shown, found...)
		point = mailbox.SearchPoint{}
		if got.Next == nil {
			return false
		}
		point = *got.Next
		return true
	}
	want := func(name string, ids ...int64) {
		t.Helper()
		if !slices.Equal(shown, ids) {
			t.Fatalf("%s: shown %v, want %v", name, shown, ids)
		}
	}

	a, b, x, d, e := add("needle"), add("needle"), add("other"), add("needle"), add("needle")
	// Nothing changes: each match once, newest first, and an end.
	for i, id := range []int64{e, d, b, a} {
		if !run(1) || shown[i] != id || len(shown) != i+1 {
			t.Fatalf("run %d: %v", i, shown)
		}
	}
	if run(1) {
		t.Fatal("no end after the last message")
	}
	want("the whole folder", e, d, b, a)

	// Between two runs: one arrives, one shown is erased, one ahead is moved out, one shown is
	// moved out, and one with an old ID is moved in, which a point by ID alone would pass.
	do(s.Move(ctx, "INBOX", d, "Archive"))
	run(1)
	want("the first run", e)
	do(s.Move(ctx, "Archive", d, "INBOX"))
	run(1)
	want("moved in ahead of the point", e, d)
	n := add("needle")
	do(s.Delete(ctx, "INBOX", e))
	do(s.Move(ctx, "INBOX", a, "Archive"))
	run(1)
	want("an arrival and an erased one", d, n)
	do(s.Move(ctx, "INBOX", d, "Trash"))
	run(1)
	want("one that left", n, b)
	do(s.Move(ctx, "Trash", d, "INBOX"))
	do(s.Update(ctx, "INBOX", x, true, false, nil))
	for run(1) {
	}
	want("one that came back", n, b, d)

	// One found before whose text no longer matches.
	change := func(folder string, id int64, body string) {
		t.Helper()
		raw, err := c.GetRawMessage(ctx, folder, int(id))
		do(err)
		sum := sha256.Sum256(raw)
		_, err = c.ReplaceRawMessageCAS(ctx, folder, int(id), hex.EncodeToString(sum[:]), msg("s", body))
		do(err)
	}
	point = mailbox.SearchPoint{}
	run(2)
	want("before the text changes", n, d)
	change("INBOX", d, "other")
	run(1)
	want("the text changed", n, b)
	change("INBOX", d, "needle")

	// During the run that reaches the end: one below its place changes, one found leaves, one
	// arrives, and one is moved in that the run has passed.
	point = mailbox.SearchPoint{}
	run(1)
	want("before the last run", n)
	during := func(fn func()) {
		var stop func()
		stop = mailbox.OnSearchFetchForTest(func([]int64) {
			stop()
			fn()
		})
	}
	var late int64
	during(func() {
		do(s.Move(ctx, "INBOX", n, "Archive"))
		late = add("needle")
	})
	if run(10) {
		t.Fatal("no end, though all was looked at")
	}
	want("changes during the last run", late, d, b)
	during(func() {
		do(s.Move(ctx, "Archive", n, "INBOX"))
		change("INBOX", late, "other")
	})
	point = mailbox.SearchPoint{}
	if run(10) {
		t.Fatal("no end of a single run")
	}
	want("changes during the only run", n, d, b)

	// A point that this mailbox never gave out starts anew.
	point = mailbox.SearchPoint{After: 1 << 40, Below: 2}
	run(10)
	want("a point ahead of the mailbox", n, d, b)
	if _, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 1, mailbox.SearchPoint{Below: -1}); err == nil {
		t.Fatal("a point out of range was taken")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := c.SearchFrom(stopped, "INBOX", "body", "needle", 1, mailbox.SearchPoint{Below: d}); !errors.Is(err, context.Canceled) || got.Next != nil {
		t.Fatalf("a caller that left: %+v, %v", got, err)
	}

	// Whatever happens between the runs, the last one leaves what a new search finds.
	random := rand.New(rand.NewPCG(1, 2))
	where := map[int64]string{a: "Archive", b: "INBOX", x: "INBOX", d: "INBOX", n: "INBOX", late: "INBOX"}
	disturb := func() {
		ids := make([]int64, 0, len(where))
		for id := range where {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		id := ids[random.IntN(len(ids))]
		text := []string{"needle", "other"}[random.IntN(2)]
		switch random.IntN(7) {
		case 0, 1:
			where[add(text)] = "INBOX"
		case 2:
			if len(ids) > 5 {
				do(s.Delete(ctx, where[id], id))
				delete(where, id)
			}
		case 3:
			do(s.Update(ctx, where[id], id, random.IntN(2) == 0, random.IntN(2) == 0, nil))
		case 4:
			change(where[id], id, text)
		default:
			to := []string{"INBOX", "INBOX", "Archive"}[random.IntN(3)]
			do(s.Move(ctx, where[id], id, to))
			where[id] = to
		}
	}
	for round := range 40 {
		point = mailbox.SearchPoint{}
		changes := 20
		stop := mailbox.OnSearchFetchForTest(func([]int64) {
			if changes > 0 && random.IntN(3) == 0 {
				changes--
				disturb()
			}
		})
		for run(1 + random.IntN(3)) {
			for range random.IntN(4) {
				if changes > 0 {
					changes--
					disturb()
				}
			}
		}
		stop()
		slices.Sort(shown)
		fresh, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 200, 0)
		do(err)
		var all []int64
		for _, o := range fresh {
			all = append(all, int64(o.UID))
		}
		slices.Sort(all)
		if !slices.Equal(shown, all) {
			t.Fatalf("round %d: shown %v, a new search finds %v", round, shown, all)
		}
	}
}
