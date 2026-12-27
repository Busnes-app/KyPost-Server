package app

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

func quietLogger(t *testing.T) *logging.Logger {
	t.Helper()
	logger, err := logging.NewWithOutput(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return logger
}

// Shutdown waits for a sweeper to finish work it was doing when canceled, so
// nothing it writes can land after the process has moved on.
func TestRunSweepersWaitsForInFlightWork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var finished atomic.Bool
	wait := runSweepers(ctx, quietLogger(t), time.Minute, func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // work that outlives the cancel
		finished.Store(true)
	})
	cancel()
	wait()
	if !finished.Load() {
		t.Fatal("wait returned before the sweeper finished")
	}
}

// A sweeper that never returns cannot hold shutdown past the drain bound.
func TestRunSweepersDrainIsBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stuck := make(chan struct{})
	defer close(stuck)
	wait := runSweepers(ctx, quietLogger(t), 50*time.Millisecond, func(context.Context) { <-stuck })
	cancel()
	start := time.Now()
	wait()
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("wait took %v despite a 50ms drain bound", took)
	}
}

// shortenHealthCheck makes monitorHealth restart after one second unhealthy.
func shortenHealthCheck(t *testing.T) {
	t.Setenv("UNHEALTHY_RESTART_SECONDS", "1")
	prev := healthCheckInterval
	healthCheckInterval = 10 * time.Millisecond
	t.Cleanup(func() { healthCheckInterval = prev })
}

// A health-triggered restart drains an in-flight sweeper, as SIGTERM does,
// instead of exiting under it.
func TestHealthRestartWaitsForInFlightSweeper(t *testing.T) {
	shortenHealthCheck(t)
	svc := health.NewService()
	svc.MarkUnhealthy("imap unreachable for all users")

	ctx, restart := context.WithCancelCause(context.Background())
	defer restart(nil)
	var finished atomic.Bool
	wait := runSweepers(ctx, quietLogger(t), time.Minute, func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // a claimed scheduled send finishing
		finished.Store(true)
	})
	go monitorHealth(ctx, quietLogger(t), svc, healthCheckInterval, restart)

	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("monitorHealth never triggered shutdown")
	}
	wait()
	if !finished.Load() {
		t.Fatal("shutdown returned before the sweeper finished")
	}
	if err := healthRestart(ctx); !errors.Is(err, errUnhealthy) {
		t.Fatalf("healthRestart = %v, want errUnhealthy", err)
	}
}

// Calling wait before ctx is canceled must wait for cancellation before starting the
// shutdown drain timer, never evicting live sweepers after drain elapses.
func TestRunSweepersWaitsForCancelBeforeDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	var finished atomic.Bool
	wait := runSweepers(ctx, logger, 50*time.Millisecond, func(ctx context.Context) {
		<-ctx.Done()
		finished.Store(true)
	})
	returned := make(chan struct{})
	go func() {
		wait()
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatalf("wait returned while ctx was still live (logs: %s)", logs.String())
	case <-time.After(150 * time.Millisecond):
	}
	if strings.Contains(logs.String(), "background sweepers still running at shutdown") {
		t.Fatalf("drain timeout logged while live: %s", logs.String())
	}
	cancel()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not return after cancel")
	}
	if !finished.Load() {
		t.Fatal("sweeper did not observe cancel before wait returned")
	}
	if strings.Contains(logs.String(), "background sweepers still running at shutdown") {
		t.Fatalf("unexpected shutdown timeout log: %s", logs.String())
	}
}

// The elected api-sweepers owner stays elected past 2*sweeperDrain while owned is live,
// never logs a shutdown drain timeout while running, and releases the role cleanly on cancel.
func TestStartBackgroundSweepersHoldsRolePastDrain(t *testing.T) {
	oldDrain := sweeperDrain
	sweeperDrain = 50 * time.Millisecond
	t.Cleanup(func() { sweeperDrain = oldDrain })

	d := newGracefulShutdownTestDeps(t)
	var logs syncBuffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	d.logger = logger
	srv := newAPIServer(d, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := startBackgroundSweepers(ctx, srv, d)
	defer func() {
		cancel()
		wait()
	}()

	roleHeld := func() bool {
		won, err := d.store.WithLock(context.Background(), "role:"+worker.RoleAPISweepers, func(context.Context) error {
			return nil
		})
		if err != nil {
			t.Fatalf("probe role lock: %v", err)
		}
		return !won
	}

	deadline := time.Now().Add(10 * time.Second)
	for !roleHeld() {
		if time.Now().After(deadline) {
			t.Fatal("startBackgroundSweepers never acquired api-sweepers role")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Wait past election grace plus 3*sweeperDrain; role must remain continuously held.
	time.Sleep(electionOptions().Grace + 3*sweeperDrain)
	if !roleHeld() {
		t.Fatalf("api-sweepers role dropped while ctx was live (logs: %s)", logs.String())
	}
	if strings.Contains(logs.String(), "background sweepers still running at shutdown") {
		t.Fatalf("drain timeout logged while api-sweepers was live: %s", logs.String())
	}

	cancel()
	done := make(chan struct{})
	go func() {
		wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("startBackgroundSweepers did not drain after cancel")
	}
	if roleHeld() {
		t.Fatal("api-sweepers role remained held after cancel and wait")
	}
}

// Each elected job runs once however many drain periods pass: a role given up while the
// process lives is won again after the election retry and starts a second set, which on
// SQLite joins the first.
func TestStartBackgroundSweepersStartsEachJobOnce(t *testing.T) {
	oldDrain := sweeperDrain
	sweeperDrain = 50 * time.Millisecond
	t.Cleanup(func() { sweeperDrain = oldDrain })

	d := newGracefulShutdownTestDeps(t)
	srv := newAPIServer(d, nil)
	ctx, cancel := context.WithCancel(context.Background())
	wait := startBackgroundSweepers(ctx, srv, d)
	defer func() {
		cancel()
		wait()
	}()

	// Jobs that return at once in this setup (native mail, SES, hosted) are not listed.
	jobs := []string{
		"StartPickupSweeper", "StartContactPhotoSweeper", "StartContactsTombstoneSweeper",
		"StartEnvelopeSweeper", "StartVersionMonitor", "StartAgentTokenSweeper",
	}
	running := func(job string) int {
		buf := make([]byte, 1<<20)
		for {
			n := runtime.Stack(buf, true)
			if n < len(buf) {
				// The call frame; "created by" lines carry no opening bracket after the name.
				return strings.Count(string(buf[:n]), "api.(*Server)."+job+"(")
			}
			buf = make([]byte, 2*len(buf))
		}
	}

	// Past the election retry, so a role given up after the first drain would be held again.
	o := electionOptions()
	time.Sleep(o.Grace + o.Retry + 20*sweeperDrain)
	for _, job := range jobs {
		if n := running(job); n != 1 {
			t.Errorf("%s runs %d times, want once", job, n)
		}
	}
}
