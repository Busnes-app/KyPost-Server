package processor

import (
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func TestDaemonHeartbeatContinuesDuringBlockedTick(t *testing.T) {
	prevHeartbeat := daemonHeartbeatInterval
	daemonHeartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { daemonHeartbeatInterval = prevHeartbeat })

	mail := &blockingMailbox{entered: make(chan struct{}, 1)}
	p, user := newTickTestPoller(t, mail)
	p.cfg.Scan.IntervalSeconds = 1
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	// The injected client still uses the ordinary configured-mailbox selection.
	if err := os.WriteFile(p.userIMAPConfigPath(user.ID), []byte("test client"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.globalStore = store
	p.Start()
	t.Cleanup(func() {
		p.Stop()
		done := make(chan struct{})
		go func() { p.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("shutdown did not join the blocked tick and health publisher")
		}
		_ = store.Close()
	})
	select {
	case <-mail.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled tick did not enter the blocking mailbox")
	}
	if _, ok := health.DecodeDaemonReport(store.DaemonHealth()); !ok {
		t.Fatal("missing eager daemon report")
	}
	// A live heartbeat must carry an observed failure, not invent a healthy state.
	p.health.MarkUnhealthy("test mailbox failure")
	p.health.RecordClassifierFailure()
	// A heartbeat already on its way may still store the state from before. One that
	// shows both failures was written after them, and while the tick is blocked.
	deadline := time.Now().Add(daemonHeartbeatInterval + 5*time.Second)
	for time.Now().Before(deadline) {
		report, valid := health.DecodeDaemonReport(store.DaemonHealth())
		if valid && !report.PollingHealthy && report.ClassifierFailing {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no heartbeat reported the failures during the long poll tick; the last report: %s", store.DaemonHealth())
}

// A tick that hangs after a good one must not keep reporting the good one's verdict.
func TestDaemonHealthReportsAStuckTick(t *testing.T) {
	prevHeartbeat := daemonHeartbeatInterval
	daemonHeartbeatInterval = 20 * time.Millisecond
	t.Cleanup(func() { daemonHeartbeatInterval = prevHeartbeat })
	mail := &blockingMailbox{entered: make(chan struct{}, 1)}
	p, user := newTickTestPoller(t, mail)
	p.cfg.Scan.IntervalSeconds = 1
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	if err := os.WriteFile(p.userIMAPConfigPath(user.ID), []byte("test client"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.globalStore = store
	p.health.MarkHealthy() // the last finished tick was good
	p.Start()
	t.Cleanup(func() { p.Stop(); p.Wait(); _ = store.Close() })
	select {
	case <-mail.entered:
	case <-time.After(time.Minute):
		t.Fatal("the tick did not reach the mailbox")
	}
	age := func(d time.Duration) {
		p.pollWorkMu.Lock()
		defer p.pollWorkMu.Unlock()
		if len(p.pollWork) != 1 {
			t.Fatalf("%d pieces in progress, want the mailbox", len(p.pollWork))
		}
		for _, w := range p.pollWork {
			w.since = time.Now().Add(-d)
		}
	}
	// served waits for a report begun after the last change: the first to arrive may have been
	// under way before it, the next can't have been, since one publisher writes them in turn.
	served := func() health.Status {
		for range 2 {
			if err := store.SetDaemonHealth(""); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(time.Minute); store.DaemonHealth() == ""; time.Sleep(daemonHeartbeatInterval) {
				if time.Now().After(deadline) {
					t.Fatal("no report from the daemon")
				}
			}
		}
		return health.MergeDaemonReport(health.Status{Healthy: true}, store.DaemonHealth(), time.Now())
	}
	age(tickTimeout + time.Minute)
	if st := served(); !st.Healthy {
		t.Fatalf("a long scan is reported as stuck: %v", st.FailureReason)
	}
	age(pollStuckAfter + time.Minute)
	if st := served(); st.Healthy || st.DaemonStale || len(st.FailureReason) != 1 {
		t.Fatalf("a stuck tick is reported healthy=%v stale=%v %v", st.Healthy, st.DaemonStale, st.FailureReason)
	}
	if !p.health.GetStatus().Healthy {
		t.Fatal("the report changed the daemon's own health, which restarts it")
	}
}
