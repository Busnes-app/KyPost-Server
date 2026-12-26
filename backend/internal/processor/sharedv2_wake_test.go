package processor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// wakeFake is the database and the mailbox pass the wake loop sees.
type wakeFake struct {
	mu        sync.Mutex
	unsettled []mailbox.DirtyMailbox // what the next listings return
	listErr   int                    // how many listings fail next
	snoozed   []state.ScopeRef
	result    map[string]passResult // per mailbox; absent means clean
	all       []mailbox.MailboxRef
	visits    []string // "mailbox@seconds" for each pass
	settled   []mailbox.DirtyMailbox
	start     time.Time
}

func (f *wakeFake) wake(t *testing.T) (*sharedWake, *bytes.Buffer) {
	var logs bytes.Buffer
	w := newSharedWake(slog.New(slog.NewTextHandler(&logs, nil)), 4, func(_ context.Context, m mailbox.MailboxRef) (passResult, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.visits = append(f.visits, m.Mailbox+"@"+time.Since(f.start).String())
		return f.result[m.Mailbox], nil
	}, func(_ context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []mailbox.MailboxRef
		for _, m := range f.all {
			if m.Org > after.Org || m.Org == after.Org && m.Mailbox > after.Mailbox {
				out = append(out, m)
			}
		}
		return out[:min(len(out), limit)], nil
	})
	w.unsettled = func(_ context.Context, after mailbox.DirtyMailbox, limit int) ([]mailbox.DirtyMailbox, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.listErr > 0 {
			f.listErr--
			return nil, errors.New("connection refused")
		}
		// sys_unsettled_mailboxes: a keyset page on (dirty_seq, org, mailbox).
		key := func(d mailbox.DirtyMailbox) string {
			return fmt.Sprintf("%020d/%s/%s", d.Seq, d.Org, d.Mailbox)
		}
		out := slices.Clone(f.unsettled)
		slices.SortFunc(out, func(a, b mailbox.DirtyMailbox) int { return strings.Compare(key(a), key(b)) })
		if after != (mailbox.DirtyMailbox{}) {
			out = slices.DeleteFunc(out, func(d mailbox.DirtyMailbox) bool { return key(d) <= key(after) })
		}
		return out[:min(len(out), limit)], nil
	}
	w.snoozes = func(context.Context, time.Time, state.ScopeRef, int) ([]state.ScopeRef, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.snoozed), nil
	}
	w.settle = func(_ context.Context, d mailbox.DirtyMailbox) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.settled = append(f.settled, d)
		f.unsettled = slices.DeleteFunc(f.unsettled, func(u mailbox.DirtyMailbox) bool { return u.MailboxRef == d.MailboxRef && u.Seq <= d.Seq })
		return nil
	}
	return w, &logs
}

// runWake runs w for d of fake time and stops it.
func runWake(w *sharedWake, d time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.run(ctx)
		close(done)
	}()
	time.Sleep(d)
	synctest.Wait()
	cancel()
	<-done
}

func (f *wakeFake) snapshot() ([]string, []mailbox.DirtyMailbox) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.visits), slices.Clone(f.settled)
}

func ref(m string) mailbox.MailboxRef { return mailbox.MailboxRef{Org: "o", Mailbox: m} }

// The first tick runs at once. A clean pass settles at the sequence listed
// before it; a pass that left work is not settled and is retried after a
// growing backoff, never twice at once.
func TestSharedWakeSettlesOnlyCleanPasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), result: map[string]passResult{"b": passFailed},
			unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 7}, {MailboxRef: ref("b"), Seq: 9}}}
		w, _ := f.wake(t)
		runWake(w, 11*time.Second)
		visits, settled := f.snapshot()
		if !slices.Equal(settled, []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 7}}) {
			t.Fatalf("settled %v", settled)
		}
		// b fails at 0s (backoff 5s), at 5s (10s), next due at 15s.
		if want := []string{"a@0s", "b@0s", "b@5s"}; !slices.Equal(sortVisits(visits), sortVisits(want)) {
			t.Fatalf("visits %v, want %v", visits, want)
		}
	})
}

// A pass that only waits backs off like a failed one, but newer mail does not wait for it. A
// pass that handed over mail comes again at once. Neither settles.
func TestSharedWakeWaitingAndMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), result: map[string]passResult{"w": passWaiting, "m": passMore},
			unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("w"), Seq: 4}, {MailboxRef: ref("m"), Seq: 5}}}
		w, _ := f.wake(t)
		go func() {
			time.Sleep(6 * time.Second) // w waits until 15s now
			f.mu.Lock()
			defer f.mu.Unlock()
			f.unsettled[0].Seq = 9
			f.result["m"] = passClean
		}()
		runWake(w, 9*time.Second)
		visits, settled := f.snapshot()
		if want := []string{"w@0s", "w@5s", "w@7.5s", "m@0s", "m@2.5s", "m@5s", "m@7.5s"}; !slices.Equal(sortVisits(visits), sortVisits(want)) {
			t.Fatalf("visits %v, want %v", visits, want)
		}
		if !slices.Equal(settled, []mailbox.DirtyMailbox{{MailboxRef: ref("m"), Seq: 5}}) {
			t.Fatalf("settled %v", settled)
		}
	})
}

// An owed pass is made though nothing changed, and stays owed until one is clean. hurry ends
// the backoff.
func TestSharedWakeOwedPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), result: map[string]passResult{"b": passFailed}}
		w, _ := f.wake(t)
		w.owe(ref("a"))
		w.owe(ref("b"))
		go func() {
			time.Sleep(6 * time.Second) // b failed at 0s and 5s, next due at 15s
			if passes, failed, owed := w.counts(); passes != 3 || failed != 0 || owed != 1 {
				t.Errorf("%d passes, %d errors, %d owed", passes, failed, owed)
			}
			f.mu.Lock()
			f.result["b"] = passClean
			f.mu.Unlock()
			w.hurry()
		}()
		runWake(w, 20*time.Second)
		visits, settled := f.snapshot()
		if want := []string{"a@0s", "b@0s", "b@5s", "b@7.5s"}; !slices.Equal(sortVisits(visits), sortVisits(want)) || len(settled) != 0 {
			t.Fatalf("visits %v, want %v; settled %v", visits, want, settled)
		}
		if _, _, owed := w.counts(); owed != 0 {
			t.Fatalf("%d still owed", owed)
		}
	})
}

// The tick owes a pass to the accounts whose documents or record changed: after a restart to
// those changed since the last tick with nothing owed, plus a margin. It does not vouch for a
// mailbox that stays unsettled.
func TestSharedTickOwesChangedAccounts(t *testing.T) {
	p, _ := newTickTestPoller(t, nil)
	p.cfg.Scan.IntervalSeconds = 60
	global, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = global.Close() })
	p.globalStore = global
	native := func(id string) users.User {
		return users.User{ID: id, OrgID: "o", Active: true, NativeMailboxSource: "ledger"}
	}
	off := native("off")
	off.Active = false
	all := []users.User{native("a"), native("b"), native("c"), off}
	extras := map[string][]string{"c": {"cx"}}
	revisions := map[string][2]int64{"a": {10, 3}, "b": {4500, 3}, "c": {5200, 3}, "off": {9000, 3}}
	f := &wakeFake{unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("cx"), Seq: 1}}}
	w, _ := f.wake(t)
	tick := func(owed int, wantOwed, wantMissed []string) {
		t.Helper()
		clear(w.owed)
		missed, cut, err := p.tickShared(t.Context(), w, all, extras, owed, revisions)
		if err != nil || cut {
			t.Fatal(cut, err)
		}
		var got, gone []string
		for m := range w.owed {
			got = append(got, m.Mailbox)
		}
		for id := range missed {
			gone = append(gone, id)
		}
		if slices.Sort(got); !slices.Equal(got, wantOwed) || !slices.Equal(gone, wantMissed) {
			t.Fatalf("owed %v, want %v; missed %v, want %v", got, wantOwed, gone, wantMissed)
		}
	}
	saved := func(want [2]int64) {
		t.Helper()
		if got, err := global.PolledRevisions(); err != nil || got != want {
			t.Fatalf("saved %v, want %v: %v", got, want, err)
		}
	}
	if err := global.SetPolledRevisions([2]int64{5000, 2000}); err != nil {
		t.Fatal(err)
	}
	tick(0, []string{"b", "c", "cx"}, []string{"c"}) // after a restart; nobody knows how long cx has waited
	tick(3, nil, []string{"c"})
	saved([2]int64{5000, 2000}) // passes are still owed
	revisions = map[string][2]int64{"a": {10, 7}, "b": {4500, 3}, "c": {5200, 3}}
	f.unsettled = []mailbox.DirtyMailbox{{MailboxRef: ref("b"), Seq: 2}}
	tick(0, []string{"a"}, nil) // b came just now
	saved([2]int64{5200, 3})
	p.shared.since[ref("b")] = time.Now().Add(-4 * time.Minute)
	tick(0, nil, []string{"b"})
	saved([2]int64{5200, 7})
}

func sortVisits(v []string) []string {
	v = slices.Clone(v)
	slices.Sort(v)
	return v
}

// A listing that fails dispatches and settles nothing, logs, and backs off
// (5 s, 10 s, 20 s); the first listing that succeeds dispatches as usual.
func TestSharedWakeListErrorSettlesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), listErr: 3, unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 3}}}
		w, logs := f.wake(t)
		runWake(w, 34*time.Second)
		visits, settled := f.snapshot()
		// Fails at 0s, 5s, 15s; succeeds at 35s, after the window.
		if len(visits) != 0 || len(settled) != 0 {
			t.Fatalf("visits %v, settled %v during listing errors", visits, settled)
		}
		if n := strings.Count(logs.String(), "nothing dispatched or settled"); n != 3 {
			t.Fatalf("%d error logs, want 3:\n%s", n, logs)
		}
		if !strings.Contains(logs.String(), "interval=20s") {
			t.Fatalf("backoff did not grow:\n%s", logs)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), listErr: 3, unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 3}}}
		w, _ := f.wake(t)
		runWake(w, 36*time.Second)
		if visits, settled := f.snapshot(); !slices.Equal(visits, []string{"a@35s"}) || len(settled) != 1 {
			t.Fatalf("after recovery: visits %v, settled %v", visits, settled)
		}
	})
}

// A due snooze passes its mailbox without settling it; a mailbox both
// unsettled and snoozed is passed once.
func TestSharedWakeSnoozeIsPassedNotSettled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), snoozed: []state.ScopeRef{{Org: "o", Scope: "s"}, {Org: "o", Scope: "a"}},
			unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 4}}}
		w, _ := f.wake(t)
		runWake(w, time.Second)
		visits, settled := f.snapshot()
		if !slices.Equal(sortVisits(visits), []string{"a@0s", "s@0s"}) || !slices.Equal(settled, []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 4}}) {
			t.Fatalf("visits %v, settled %v", visits, settled)
		}
	})
}

// The safety net visits every mailbox, paced at first for a full cell, then
// for the count it listed, within a floor and a ceiling, and settles nothing.
func TestSharedWakeSafetyNetPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), all: []mailbox.MailboxRef{ref("a"), ref("b"), ref("c")}}
		w, _ := f.wake(t)
		pace := safetyNetPass / safetyNetCell
		runWake(w, 3*pace+safetyNetPaceMax+time.Second)
		visits, settled := f.snapshot()
		// Three mailboxes would pace at 5 h / 3; the ceiling keeps it at a minute.
		want := []string{"a@" + pace.String(), "b@" + (2 * pace).String(), "c@" + (3 * pace).String(), "a@" + (3*pace + safetyNetPaceMax).String()}
		if !slices.Equal(visits, want) || len(settled) != 0 {
			t.Fatalf("visits %v (want %v), settled %v", visits, want, settled)
		}
	})
	if got := safetyNetPace(1 << 30); got != safetyNetPaceMin {
		t.Fatalf("a huge cell paces at %v, want the floor %v", got, safetyNetPaceMin)
	}
}

// A pass that finds every mailbox in flight still counts them: the next pass
// is paced for the count listed, not for zero (which paced five hours a
// mailbox).
func TestSharedWakeSafetyNetCountsBusyMailboxes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now()}
		for i := range 400 {
			f.all = append(f.all, ref(fmt.Sprintf("m%03d", i)))
		}
		w, _ := f.wake(t)
		for _, m := range f.all {
			w.inflight[m] = true // every mailbox busy for the first pass
		}
		first := 400 * (safetyNetPass / safetyNetCell)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			w.safetyNet(ctx)
			close(done)
		}()
		time.Sleep(first + time.Second) // the first pass has listed all 400, visited none
		synctest.Wait()
		w.mu.Lock()
		clear(w.inflight)
		w.mu.Unlock()
		next := safetyNetPass / 400
		time.Sleep(next)
		synctest.Wait()
		cancel()
		<-done
		visits, _ := f.snapshot()
		if want := "m000@" + (first + next).String(); len(visits) != 1 || visits[0] != want {
			t.Fatalf("visits %v, want [%s]", visits, want)
		}
	})
}

// Work goes out as soon as a worker is free, not once per tick: 200 passes of
// 50 ms on 4 workers finish in about 2.5 s.
func TestSharedWakeHandsOutAsWorkersFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now()}
		for i := range 200 {
			f.unsettled = append(f.unsettled, mailbox.DirtyMailbox{MailboxRef: ref(fmt.Sprintf("m%03d", i)), Seq: int64(i + 1)})
		}
		w, _ := f.wake(t)
		process := w.process
		w.process = func(ctx context.Context, m mailbox.MailboxRef) (passResult, error) {
			time.Sleep(50 * time.Millisecond)
			return process(ctx, m)
		}
		runWake(w, 3*time.Second)
		if _, settled := f.snapshot(); len(settled) != 200 {
			t.Fatalf("%d of 200 settled in 3 s", len(settled))
		}
	})
}

// A page's organisations take turns: one with a single row at the end of a
// page behind another's 900 is passed in the first round, not after them.
func TestSharedWakeSharesBetweenOrganisations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now()}
		for i := range 900 {
			f.unsettled = append(f.unsettled, mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: "big", Mailbox: fmt.Sprintf("b%03d", i)}, Seq: int64(i + 1)})
		}
		f.unsettled = append(f.unsettled, mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: "small", Mailbox: "s"}, Seq: 901})
		w, _ := f.wake(t)
		process := w.process
		w.process = func(ctx context.Context, m mailbox.MailboxRef) (passResult, error) {
			time.Sleep(50 * time.Millisecond)
			return process(ctx, m)
		}
		runWake(w, 60*time.Millisecond)
		// A visit is logged when its 50 ms pass ends: the first round ends at 50 ms.
		if visits, _ := f.snapshot(); !slices.Contains(visits, "s@50ms") {
			t.Fatalf("the small organisation waited behind the big one: %v", visits)
		}
	})
}

// A backlog spread evenly over its organisations drains in unsettled mailboxes
// × time per pass / workers; a row that fails once waits for its backoff and at
// most one restart of the walk more (spec §3.2). That holds however fast new
// mail arrives: here it arrives faster than it can be passed, so the walk never
// reaches the end of the set. The pass times are
// simulated (fake clock): this proves the formula, not how long a real pass
// takes. The last case is the one the cutover needs, 5,000 in under a minute.
func TestSharedWakeBacklogDrainsAtTheFormula(t *testing.T) {
	for _, c := range []struct {
		n, workers int
		pass       time.Duration
		drain      time.Duration // the spec's table
	}{
		{1000, 4, 50 * time.Millisecond, 12500 * time.Millisecond},
		{1000, 4, 200 * time.Millisecond, 50 * time.Second},
		{5000, 4, 50 * time.Millisecond, 62500 * time.Millisecond},
		{5000, 4, 200 * time.Millisecond, 250 * time.Second},
		{5000, 22, 200 * time.Millisecond, 46 * time.Second},
	} {
		t.Run(fmt.Sprintf("%d at %v on %d", c.n, c.pass, c.workers), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { wakeBacklog(t, c.n, c.workers, c.pass, c.drain) })
		})
	}
}

func wakeBacklog(t *testing.T, n, workers int, pass, drain time.Duration) {
	f := &wakeFake{start: time.Now()}
	for i := range n {
		f.unsettled = append(f.unsettled, mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: fmt.Sprintf("o%02d", i%20), Mailbox: fmt.Sprintf("old%04d", i)}, Seq: int64(i + 1)})
	}
	w, _ := f.wake(t)
	w.workers = workers
	process := w.process
	failed := map[string]bool{}
	w.process = func(ctx context.Context, m mailbox.MailboxRef) (passResult, error) {
		time.Sleep(pass)
		// Every 101st old row (so not all in one organisation) fails its first
		// pass: it backs off while the walk moves on, and only a restart of the
		// walk comes back to it.
		if i, err := strconv.Atoi(strings.TrimPrefix(m.Mailbox, "old")); err == nil && i%101 == 100 {
			f.mu.Lock()
			first := !failed[m.Mailbox]
			failed[m.Mailbox] = true
			f.mu.Unlock()
			if first {
				return passFailed, nil
			}
		}
		return process(ctx, m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	streamed := make(chan struct{})
	go func() { // a fifth more new mailboxes than can be passed
		defer close(streamed)
		seq := int64(n)
		for i := 0; ctx.Err() == nil; i++ {
			time.Sleep(pass * 5 / 6 / time.Duration(workers))
			seq++
			f.mu.Lock()
			f.unsettled = append(f.unsettled, mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: fmt.Sprintf("o%02d", i%20), Mailbox: fmt.Sprintf("new%06d", i)}, Seq: seq})
			f.mu.Unlock()
		}
	}()
	bound := drain + drain/50 + backoffFor(1, wakeMailboxMax) + wakeRestart // a fiftieth for the second passes
	runWake(w, bound)
	cancel()
	<-streamed
	visits, _ := f.snapshot()
	passed := map[string]bool{}
	for _, v := range visits {
		passed[strings.SplitN(v, "@", 2)[0]] = true
	}
	for i := range n {
		if m := fmt.Sprintf("old%04d", i); !passed[m] {
			t.Fatalf("backlog row %s not passed within %v (%d passes in all)", m, bound, len(visits))
		}
	}
}

// The worker count follows the connection pool and is refused beyond the half
// of it that transactions may hold.
func TestWakeWorkerCount(t *testing.T) {
	for _, c := range []struct {
		pool, set string
		want      int // 0: refused
	}{
		{"", "", 4}, {"4", "", 2}, {"88", "", 22}, {"1000", "", 32},
		{"44", "22", 22}, {"", "1", 1}, {"", "9", 0}, {"", "0", 0}, {"", "four", 0}, {"3", "", 0},
	} {
		t.Setenv(dbbackend.EnvPoolSize, c.pool)
		t.Setenv(EnvWakeWorkers, c.set)
		if n, err := wakeWorkerCount(); n != c.want || (err != nil) != (c.want == 0) {
			t.Errorf("pool %q, workers %q: %d, %v; want %d", c.pool, c.set, n, err, c.want)
		}
	}
}
