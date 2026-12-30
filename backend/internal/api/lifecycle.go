package api

import (
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"

	"bytes"
	"context"
	"errors"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// readinessTTL caps database load from probes: concurrent probes share one ping a second.
const readinessTTL = time.Second

// readinessPingTimeout is how long a ping may take before the server reports unready.
const readinessPingTimeout = time.Second

// readiness caches the last store ping. The mutex is held across the ping, so a burst of
// probes waits for one result instead of starting one ping each.
type readiness struct {
	mu      sync.Mutex
	checked time.Time
	ready   bool
	ping    func(context.Context) error          // the global store's Ping; tests count it
	clock   func(context.Context) (int64, error) // the global store's NowMillis; tests shift it

	// Hosted: when a server last synced with KyIdentity, by this process's clock (zero: not
	// read yet), and when that was read.
	synced, syncRead time.Time
	clocksApart      bool // the database's clock and this server's, at that read
}

// orgSyncLate is how long no server may have synced with KyIdentity before /readyz says so.
// The poll runs every minute; members are refused only after tenancy.StaleAfter.
const orgSyncLate = 5 * time.Minute

// orgSyncReadEvery spaces the reads of the last sync's time: every replica is probed each second.
const orgSyncReadEvery = 30 * time.Second

// StartDraining turns /readyz to 503 and refuses new backup deposits, drills and exports,
// while every other route keeps serving, so a proxy stops routing here before the listener
// closes.
func (s *Server) StartDraining() { s.draining.Store(true) }

// handleLivez says the process serves. It never touches the database or the daemon report:
// a database outage is /readyz's business, and restarting every replica would not end it.
func (s *Server) handleLivez(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz says whether to route requests here: not while draining, and not when the
// global state store does not answer a ping within readinessPingTimeout (on PostgreSQL the
// ping also fails on a read-only standby). A hosted server adds tenancy_sync "failing", for
// monitoring, when no server has synced with KyIdentity for orgSyncLate, and where customers'
// own domains are on, customer_domains "clocks_differ" while those can't send from here because
// of it. It still serves.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.draining.Load() && s.storeReady(r.Context()) {
		body := map[string]string{"status": "ready"}
		if s.orgSyncFailing() {
			body["tenancy_sync"] = "failing"
		}
		if s.domainClocksApart() {
			body["customer_domains"] = "clocks_differ"
		}
		writeJSON(w, http.StatusOK, body)
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unready"})
}

func (s *Server) storeReady(ctx context.Context) bool {
	s.ready.mu.Lock()
	defer s.ready.mu.Unlock()
	if !s.ready.checked.IsZero() && time.Since(s.ready.checked) < readinessTTL {
		return s.ready.ready
	}
	// Detached from the probe so one probe hanging up does not mark the server unready. The
	// ping runs on its own goroutine: the timeout decides, not the driver's own give-up.
	ping, cancel := context.WithTimeout(context.WithoutCancel(ctx), readinessPingTimeout)
	defer cancel()
	res := make(chan error, 1)
	go func() {
		switch {
		case s.ready.ping != nil:
			res <- s.ready.ping(ping)
		case s.globalStore == nil:
			res <- errors.New("no global state store")
		default:
			res <- s.globalStore.Ping(ping)
		}
	}()
	select {
	case err := <-res:
		s.ready.ready = err == nil
	case <-ping.Done():
		s.ready.ready = false
	}
	if s.ready.ready && s.multiTenant() && time.Since(s.ready.syncRead) >= orgSyncReadEvery {
		s.readOrgSync(ping)
	}
	s.ready.checked = time.Now()
	return s.ready.ready
}

// orgSyncFailing reports whether no server is known to have synced for orgSyncLate. Call it
// after storeReady, which reads the time.
func (s *Server) orgSyncFailing() bool {
	s.ready.mu.Lock()
	defer s.ready.mu.Unlock()
	return s.multiTenant() && time.Since(s.ready.synced) >= orgSyncLate
}

// domainClocksApart reports whether customers' own domains send nothing from this server because
// its clock and the database's differ too much. Call it after storeReady, which reads both.
func (s *Server) domainClocksApart() bool {
	s.ready.mu.Lock()
	defer s.ready.mu.Unlock()
	return s.domainKey != nil && s.ready.clocksApart
}

// readOrgSync notes when a server last synced with KyIdentity, by the database's clock. What
// cannot be read changes nothing and is read again with the next ping, so it counts as failing
// once the last answer is orgSyncLate old.
func (s *Server) readOrgSync(ctx context.Context) {
	synced, apart := make(chan time.Time, 1), make(chan bool, 1)
	go func() {
		defer close(synced)
		clock := s.ready.clock // the caller holds the lock and may be gone, but nothing sets it
		if clock == nil {
			clock = s.globalStore.NowMillis
		}
		now, err := clock(ctx)
		if err != nil {
			return
		}
		apart <- time.Until(time.UnixMilli(now)).Abs() > tenancy.ClocksApart
		at, err := tenancy.LastPoll(ctx, s.tenancy)
		if err != nil {
			return
		}
		age := time.UnixMilli(now).Sub(at)
		if age < -orgSyncLate { // by a clock that says nothing
			age = orgSyncLate
		}
		synced <- time.Now().Add(-age) // never: centuries ago
	}()
	select {
	case at, ok := <-synced:
		if ok {
			s.ready.synced, s.ready.syncRead = at, time.Now()
		}
	case <-ctx.Done():
	}
	select {
	case s.ready.clocksApart = <-apart: // sent before synced is, or closes
	default:
	}
}

// requestDeadline bounds every ordinary request. It is far below the listener's 10-minute
// WriteTimeout (sized for streamed downloads), so the 503 always reaches the client. Without
// it a frozen database holds requests open with no limit. A 503 after it does not prove the
// request had no effect: the handler may still finish once the database answers.
var requestDeadline = 14 * time.Second

// longRoute is a path prefix the deadline does not cover, with the budget its slow work
// already has. The docs' proxy-timeout table lists each with a timeout above that budget.
type longRoute struct {
	prefix string
	budget time.Duration
	reason string
}

// longRoutes are the named exemptions. Their database calls are not bounded by the deadline
// either. TestLongRoutesAreExactlyTheNamedExemptions pins this list against the docs.
var longRoutes = []longRoute{
	{"/api/admin/backup/", 16 * time.Minute, "depositBudget: snapshot, seal and upload, drill or export a capsule"},
	{"/api/export", 10 * time.Minute, "mail export streams a whole mailbox (the listener's WriteTimeout)"},
	{"/api/contacts/export", 10 * time.Minute, "address book export streams (the listener's WriteTimeout)"},
	{"/api/mail/", 10 * time.Minute, "IMAP commands (45 s each), native sends (45 s connect and TLS, 45 s SMTP, 30 s finalization), streamed attachments"},
	{"/api/inbox", 10 * time.Minute, "IMAP listing and actions (45 s per command)"},
	{"/api/rules/run", 10 * time.Minute, "applies rules over IMAP (45 s per command)"},
	{"/api/import", 10 * time.Minute, "mail import uploads and IMAP listings (2 min fetch)"},
	{"/api/imap/", 2 * time.Minute, "IMAP account test (10 s dial, 45 s per command)"},
	{"/api/contacts/import", 2 * time.Minute, "address book upload"},
	{"/api/contacts/*/photo", 2 * time.Minute, "contact photo upload (5 MiB)"},
	{"/api/native/contact-book", uploadReadDeadline, "native encrypted contact snapshots and photos"},
	{"/api/contact-book", 2 * time.Minute, "encrypted contact snapshots and photos"},
	{"/api/contact-book/", 2 * time.Minute, "encrypted contact photos"},
	{"/api/kydrive/", 2 * time.Minute, "KyDrive upload and fetch budgets"},
	{"/api/pgp/pickup", 2 * time.Minute, "pickup upload"},
	{"/api/admin/native-recovery/repair", 10 * time.Minute, "ends credentials account by account; stops 30 s after the last finished step (the listener's WriteTimeout)"},
	{"/api/admin/native-recovery/release", 10 * time.Minute, "reads every restored mailbox and account store before it opens anything (nativeReleaseTime)"},
	{"/api/admin/native-recovery/", 2 * time.Minute, "recovery evidence upload and checks (1 min)"},
	{"/api/admin/mail-relay", time.Minute, "relay TLS and AUTH check, DKIM and deliverability DNS (30 s)"},
	{"/api/admin/mail-domain", time.Minute, "domain proof DNS lookups (30 s)"},
	{"/api/admin/mail-domains", time.Minute, "added domains' proof DNS lookups (30 s)"},
	{"/api/admin/mail/poll-now", 2 * time.Minute, "runs one poll tick over IMAP"},
	{"/mcp", 2 * time.Minute, "agent tools read and act on mail over IMAP"},
}

// longRouteFor is the exemption covering p, if any: a prefix covers itself and the paths
// below it, never a longer name (/api/export, not /api/exports); a "*" is one path segment.
func longRouteFor(p string) (longRoute, bool) {
	for _, l := range longRoutes {
		if strings.Contains(l.prefix, "*") {
			if ok, _ := path.Match(l.prefix, p); ok {
				return l, true
			}
			continue
		}
		base := strings.TrimSuffix(l.prefix, "/")
		if p == base || strings.HasPrefix(p, base+"/") {
			return l, true
		}
	}
	return longRoute{}, false
}

// withDeadline answers 503 JSON when next has not answered within d. Like
// http.TimeoutHandler, the handler writes into a buffer sent when it returns in time and
// discarded otherwise; its context ends at d, so store and outbound calls stop. It sits
// inside withSecurityHeaders, so the 503 carries every security header.
func withDeadline(next http.Handler, d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, long := longRouteFor(r.URL.Path); long {
			next.ServeHTTP(w, r)
			return
		}
		answerWithin(next, d, func(w http.ResponseWriter) {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "request_timeout",
				"error": brand.Name() + " could not finish this request in time. It may still take effect; check before retrying."})
		}).ServeHTTP(w, r)
	})
}

// answerWithin ends next's context after d and answers with late, whether or not next has
// returned. What next holds, it holds until it does.
func answerWithin(next http.Handler, d time.Duration, late func(http.ResponseWriter)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		tw := &bufferedWriter{h: http.Header{}, rc: http.NewResponseController(w), outer: w}
		done, panicked := make(chan struct{}), make(chan any, 1)
		go func() {
			defer func() {
				if p := recover(); p != nil {
					panicked <- p
				}
			}()
			next.ServeHTTP(tw, r.WithContext(ctx))
			close(done)
		}()
		select {
		case p := <-panicked:
			panic(p)
		case <-done:
			tw.mu.Lock()
			defer tw.mu.Unlock()
			if !tw.wroteHeader {
				tw.code, tw.sent = http.StatusOK, tw.h.Clone()
			}
			for k, v := range tw.sent {
				w.Header()[k] = v
			}
			w.WriteHeader(tw.code)
			_, _ = w.Write(tw.buf.Bytes())
		case <-ctx.Done():
			tw.mu.Lock()
			defer tw.mu.Unlock()
			tw.timedOut = true
			late(w)
		}
	})
}

type bufferedWriter struct {
	// rc is the real connection's controller: an upload route still extends its read
	// deadline through it (withUploadDeadline). Nothing else reaches the connection.
	rc *http.ResponseController
	// outer only hears why a request failed.
	outer http.ResponseWriter
	mu    sync.Mutex
	h     http.Header
	// sent is h as it stood at WriteHeader: as with net/http, later changes are not sent.
	sent                  http.Header
	buf                   bytes.Buffer
	code                  int
	wroteHeader, timedOut bool
}

func (tw *bufferedWriter) Header() http.Header { return tw.h }

func (tw *bufferedWriter) noteFailure(err error) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if !tw.timedOut {
		failed(tw.outer, err)
	}
}

func (tw *bufferedWriter) SetReadDeadline(t time.Time) error { return tw.rc.SetReadDeadline(t) }

func (tw *bufferedWriter) Write(p []byte) (int, error) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.timedOut {
		return 0, http.ErrHandlerTimeout
	}
	if !tw.wroteHeader {
		tw.wroteHeader, tw.code, tw.sent = true, http.StatusOK, tw.h.Clone()
	}
	return tw.buf.Write(p)
}

func (tw *bufferedWriter) WriteHeader(code int) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if !tw.timedOut && !tw.wroteHeader {
		tw.wroteHeader, tw.code, tw.sent = true, code, tw.h.Clone()
	}
}

// refuseWhileDraining answers 503 to new backup work once StartDraining was called.
func (s *Server) refuseWhileDraining(w http.ResponseWriter) bool {
	if !s.draining.Load() {
		return false
	}
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "draining", "error": "this replica is shutting down; try again"})
	return true
}
