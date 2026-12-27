package mailbox_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// TestB4SharedBurstAndIdle is the spec's B4 harness (§7.1 PR 3): a
// concurrent burst of mailbox preparations, then an idle observation of the
// O(1) sweep discovery over every prepared mailbox. It runs only with
// KYPOST_BENCH_SHARED=1 and a PostgreSQL 18 test database.
//
//	KYPOST_BENCH_ACCOUNTS (default 1000)   accounts in the burst
//	KYPOST_BENCH_WORKERS  (default 64)     concurrent preparations
//	KYPOST_BENCH_IDLE     (default 60s)    idle observation; B4 is 10m
//	KYPOST_BENCH_TICK     (default 2s)     idle discovery round interval
//	KYPOST_BENCH_STRICT=1                  also assert B4's latency targets
//
// Any error or uncertain (fence-wait) preparation fails. Idle, every
// discovery query runs once a tick, 15 times as often as the fastest
// production sweep (the 30 s outbox ticker), so the measured rate bounds the
// real one; it must stay under 10 database transactions a second. A round
// costs the same whatever the mailbox count: each of its five queries is one
// transaction plus the pool's session reset when the connection is returned
// (pgdialect), so ten, and each pooled connection reused after more than 1 s
// idle first runs pgxpool's "-- ping" health check, one transaction more.
// The round's queries alternate between two connections (a release resets
// its connection while the next query takes the other), so at a tick over
// 1 s that is two pings: twelve a round, as a statement log of the idle
// window shows. Without STRICT the latency figures are reported,
// labelled "scaled": a shared test host is not the B4 machine.
func TestB4SharedBurstAndIdle(t *testing.T) {
	if os.Getenv("KYPOST_BENCH_SHARED") != "1" {
		t.Skip("set KYPOST_BENCH_SHARED=1 to run the B4 harness")
	}
	accounts, workers := envInt(t, "KYPOST_BENCH_ACCOUNTS", 1000), envInt(t, "KYPOST_BENCH_WORKERS", 64)
	idle, every := envDuration(t, "KYPOST_BENCH_IDLE", time.Minute), envDuration(t, "KYPOST_BENCH_TICK", 2*time.Second)
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	limits := mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}

	// Burst: every account's primary mailbox, workers at a time, as a
	// directory sync does. Ten orgs share them.
	latencies := make([]time.Duration, accounts)
	var mu sync.Mutex
	var failed, uncertain int
	var firstErr error
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				id := fmt.Sprintf("u%05d", i)
				start := time.Now()
				_, err := mailbox.PrepareShared(ctx, fmt.Sprintf("org%d", i%10), mailbox.Owner{Issuer: "https://id.example.test", Subject: "s" + id, Mailbox: id}, limits, true)
				latencies[i] = time.Since(start)
				if err != nil {
					mu.Lock()
					if errors.Is(err, state.ErrFenceWait) {
						uncertain++
					} else {
						failed++
					}
					firstErr = cmp.Or(firstErr, err)
					mu.Unlock()
				}
			}
		})
	}
	burst := time.Now()
	for i := range accounts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(burst)
	slices.Sort(latencies)
	pct := func(p float64) time.Duration { return latencies[min(len(latencies)-1, int(float64(len(latencies))*p))] }
	t.Logf("B4 burst (scaled: %d accounts, %d workers, shared test host): %s total, p50 %s, p95 %s, p99 %s, max %s; %d failed, %d uncertain",
		accounts, workers, elapsed.Round(time.Millisecond), pct(0.50), pct(0.95), pct(0.99), latencies[len(latencies)-1], failed, uncertain)
	if failed+uncertain > 0 {
		t.Fatalf("%d preparations failed and %d were uncertain; first: %v", failed, uncertain, firstErr)
	}
	if os.Getenv("KYPOST_BENCH_STRICT") == "1" && (pct(0.95) >= 2*time.Millisecond || pct(0.99) >= 50*time.Millisecond) {
		t.Errorf("B4 latency: p95 %s (target < 2ms), p99 %s (target < 50ms)", pct(0.95), pct(0.99))
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.mailboxes`); n != int64(accounts) {
		t.Fatalf("%d mailboxes prepared, want %d", n, accounts)
	}

	// Idle: one discovery round of every O(1) sweep per tick.
	orgs := make([]string, 10)
	for i := range orgs {
		orgs[i] = fmt.Sprintf("org%d", i)
	}
	round := func() {
		now := time.Now()
		for _, err := range []error{
			second(mailbox.OrgUsageShared(ctx, orgs)),
			second(mailbox.PendingOutboxShared(ctx, now, mailbox.MailboxRef{}, 1000)),
			second(mailbox.UnsettledMailboxesShared(ctx, mailbox.DirtyMailbox{}, 1000)),
			second(mailbox.DueBodyTombstonesShared(ctx, now, mailbox.MailboxRef{}, 1000)),
			second(state.DueSnoozesShared(ctx, now, state.ScopeRef{}, 1000)),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// Settle the burst's tables first, so autovacuum does not run inside
	// the window: its transactions count in the same statistics.
	if _, err := e.Super.Exec(ctx, `VACUUM (ANALYZE)`); err != nil {
		t.Fatal(err)
	}
	// Committed transactions of this database, once every backend's
	// pending statistics have flushed (at most 10 s after it went idle).
	xacts := func() int64 {
		time.Sleep(11 * time.Second)
		return e.Int(t, `SELECT xact_commit + xact_rollback FROM pg_catalog.pg_stat_database WHERE datname = pg_catalog.current_database()`)
	}
	// The database's own background work (autovacuum visits, statistics)
	// counts too, so an equal window with no rounds is measured first and
	// subtracted: what remains is the discovery's own calls.
	quietStart := xacts()
	time.Sleep(idle)
	before := xacts()
	baseline := before - quietStart
	start, rounds := time.Now(), 0
	tick := time.NewTicker(every)
	for ; time.Since(start) < idle; <-tick.C {
		round()
		rounds++
	}
	tick.Stop()
	window := time.Since(start)
	calls := xacts() - before - baseline
	rate := float64(calls) / window.Seconds()
	t.Logf("B4 idle (scaled: %s at a %s tick over %d mailboxes, shared test host): %d transactions in %d rounds (%d background subtracted), %.2f/s",
		window.Round(time.Second), every, accounts, calls, rounds, baseline, rate)
	if rate >= 10 {
		t.Errorf("idle rate %.2f transactions/s, B4 target < 10", rate)
	}
	// Twelve expected (two per query, plus a ping per connection), and one of
	// slack for background the quiet window did not match.
	if per := float64(calls) / float64(rounds); per > 13 {
		t.Errorf("%.2f transactions per discovery round, want two per query and two pings (12)", per)
	}
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("%s=%q: want a positive integer", name, v)
	}
	return n
}

func envDuration(t *testing.T, name string, def time.Duration) time.Duration {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		t.Fatalf("%s=%q: want a positive duration", name, v)
	}
	return d
}

func second[T any](_ T, err error) error { return err }
