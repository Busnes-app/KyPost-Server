package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// receiving serve --tls says how it is on the pod's loopback only (docs/RECEIVING_SETUP.md,
// "Health"): a probe runs curl inside the container, so no other port is open.
const (
	receivingRspamdPing = "http://127.0.0.1:11333/ping"
	receivingCheckEvery = 2 * time.Second
	receivingPoolWait   = 10 * time.Second // a ping queues for a connection like any command
	// A database failover ends in this time: twice the 30 s that Patroni lets a dead leader's
	// lease run by default. All replicas share the database, so one that left the Service for
	// it would leave with all others.
	receivingDatabaseAway = 60*time.Second + receivingCheckEvery
	// Rspamd is the pod's own, so its loss takes out this pod alone.
	receivingRspamdAway = 3 * receivingCheckEvery
	// No command runs longer than 30 seconds, so with every worker busy for this long and none
	// done, they hang.
	receivingStuckAfter = 2 * time.Minute
)

// receivingHealthAddress is fixed: the manifests name it. Tests take a free port.
var receivingHealthAddress = "127.0.0.1:2601"

// receivingHealth is what the probes read. Nothing is checked while one waits: with a pool of
// a few connections, a check with a probe's patience would fail from load alone.
type receivingHealth struct {
	workers int

	mu       sync.Mutex
	busy     int
	full     time.Time // since when every worker is busy and none has finished
	told     bool      // the log has this hang
	serving  bool
	database time.Time // when each last answered
	rspamd   time.Time // stays zero without Rspamd
	scans    bool
}

func (h *receivingHealth) enter() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.busy++; h.busy >= h.workers {
		h.full = time.Now()
	}
}

func (h *receivingHealth) leave() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.busy--
	h.full, h.told = time.Time{}, false
}

func (h *receivingHealth) setServing(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.serving = on
}

// live asks neither the database nor Rspamd: a restart would bring back neither.
func (h *receivingHealth) live() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.full.IsZero() || time.Since(h.full) < receivingStuckAfter {
		return true
	}
	if !h.told {
		h.told = true
		slog.Error("every receiving worker hangs; /livez now asks for a restart", "actor", "receiving-tls", "task_id", "native-receiving", "count", h.workers)
	}
	return false
}

func (h *receivingHealth) ready() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.serving && time.Since(h.database) < receivingDatabaseAway && (!h.scans || time.Since(h.rspamd) < receivingRspamdAway)
}

// keep notes in at each time check succeeds, until ctx ends. A check that hangs or fails notes
// nothing.
func (h *receivingHealth) keep(ctx context.Context, at *time.Time, timeout time.Duration, check func(context.Context) error) {
	tick := time.NewTicker(receivingCheckEvery)
	defer tick.Stop()
	for {
		one, cancel := context.WithTimeout(ctx, timeout)
		err := check(one)
		cancel()
		if err == nil {
			h.mu.Lock()
			*at = time.Now()
			h.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (h *receivingHealth) handler() http.Handler {
	mux := http.NewServeMux()
	answer := func(path string, ok func() bool) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if !ok() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "no\n")
				return
			}
			_, _ = io.WriteString(w, "ok\n")
		})
	}
	answer("/livez", h.live)
	answer("/readyz", h.ready)
	return mux
}

// listen answers probes on address until stop is called.
func (h *receivingHealth) listen(address string) (stop func(), err error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: h.handler(), ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}
	go func() { _ = srv.Serve(ln) }()
	return func() { _ = srv.Close() }, nil
}

func pingReceivingRspamd(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("rspamd is not ready")
	}
	return nil
}
