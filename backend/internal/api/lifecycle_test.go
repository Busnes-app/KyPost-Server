package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func probe(srv *Server, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

// AC1: /livez never touches the database; /readyz follows the store and draining; both are
// no-store and HEAD matches GET.
func TestLivezAndReadyz(t *testing.T) {
	srv := newTestServer(t)
	for _, path := range []string{"/livez", "/readyz"} {
		get, head := probe(srv, http.MethodGet, path), probe(srv, http.MethodHead, path)
		if get.Code != http.StatusOK || head.Code != get.Code {
			t.Fatalf("%s: GET %d HEAD %d", path, get.Code, head.Code)
		}
		if get.Header().Get("Cache-Control") != "no-store" || head.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s is cacheable", path)
		}
	}
	if err := srv.globalStore.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := probe(srv, http.MethodGet, "/livez"); rec.Code != http.StatusOK {
		t.Fatalf("/livez with the database closed: %d", rec.Code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for probe(srv, http.MethodGet, "/readyz").Code != http.StatusServiceUnavailable {
		if time.Now().After(deadline) {
			t.Fatal("/readyz still ready 2 s after the database closed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var body map[string]string
	_ = json.Unmarshal(probe(srv, http.MethodGet, "/readyz").Body.Bytes(), &body)
	if len(body) != 1 || body["status"] != "unready" {
		t.Fatalf("/readyz body says more than a status word: %v", body)
	}
}

func TestReadyzStopsAnsweringReadyWhileDraining(t *testing.T) {
	srv := newTestServer(t)
	srv.StartDraining()
	if rec := probe(srv, http.MethodGet, "/readyz"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz while draining: %d", rec.Code)
	}
	if rec := probe(srv, http.MethodGet, "/livez"); rec.Code != http.StatusOK {
		t.Fatalf("/livez while draining: %d", rec.Code)
	}
}

// TestReadyzNamesAFailingOrgSync: a hosted server says when nobody has synced with KyIdentity
// for five minutes by the database's clock, or ever, and goes on serving. A self-hosted one has
// nothing to sync.
func TestReadyzNamesAFailingOrgSync(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, ctx := fx.srv, t.Context()
	now := func() time.Time {
		ms, err := srv.globalStore.NowMillis(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return time.UnixMilli(ms)
	}
	const ready, failing = `{"status":"ready"}`, `{"status":"ready","tenancy_sync":"failing"}`
	says := func(when, want string) {
		t.Helper()
		if rec := probe(srv, http.MethodGet, "/readyz"); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Fatalf("%s: %d %s, want %s", when, rec.Code, rec.Body, want)
		}
	}
	synced := func(at time.Time) {
		t.Helper()
		if _, err := srv.tenancy.Exec(`DELETE FROM org_poll`); err != nil {
			t.Fatal(err)
		}
		if !at.IsZero() {
			if err := tenancy.MarkPolled(ctx, srv.tenancy, at); err != nil {
				t.Fatal(err)
			}
		}
		srv.ready = readiness{}
	}
	synced(time.Time{})
	says("never synced", failing)
	synced(now().Add(-orgSyncLate + 30*time.Second))
	says("synced 4.5 minutes ago", ready)
	synced(now().Add(-orgSyncLate - time.Second))
	says("synced 5 minutes ago", failing)
	synced(now().Add(time.Hour))
	says("synced in an hour", failing)

	// The time goes on between two reads, and with a table that cannot be read.
	synced(now())
	says("synced now", ready)
	if _, err := srv.tenancy.Exec(`ALTER TABLE org_poll RENAME TO org_poll_away`); err != nil {
		t.Fatal(err)
	}
	srv.ready.checked, srv.ready.syncRead = time.Time{}, time.Time{}
	says("one read failed", ready)
	srv.ready.checked, srv.ready.synced = time.Time{}, srv.ready.synced.Add(-orgSyncLate)
	says("not readable for 5 minutes", failing)

	if _, err := srv.tenancy.Exec(`ALTER TABLE org_poll_away RENAME TO org_poll`); err != nil {
		t.Fatal(err)
	}

	// Customers' own domains can't send while the clocks differ; mail elsewhere can.
	const differ = `{"customer_domains":"clocks_differ","status":"ready"}`
	for _, c := range []struct {
		off  time.Duration
		want string
	}{{4 * time.Minute, ready}, {6 * time.Minute, differ}, {-6 * time.Minute, differ}, {0, ready}} {
		synced(now().Add(c.off))
		srv.ready.clock = func(ctx context.Context) (int64, error) {
			ms, err := srv.globalStore.NowMillis(ctx)
			return ms + c.off.Milliseconds(), err
		}
		srv.domainKey = nil
		says("customers' domains off", ready)
		srv.domainKey = make([]byte, 32)
		says("clocks "+c.off.String()+" apart", c.want)
	}
	srv.ready.checked, srv.ready.syncRead, srv.ready.clocksApart = time.Time{}, time.Time{}, true
	says("in step again", ready)
	if _, err := srv.tenancy.Exec(`DROP TABLE org_poll`); err != nil {
		t.Fatal(err)
	}
	srv.ready.checked, srv.ready.syncRead = time.Time{}, time.Time{}
	srv.ready.clock = func(context.Context) (int64, error) { return now().Add(time.Hour).UnixMilli(), nil }
	says("clocks an hour apart, the sync not readable", differ)

	srv.tenancy, srv.domainKey = nil, nil // a self-hosted server never has that key
	says("self-hosted", ready)
}

// A hung ping reports unready within its timeout, and concurrent probes share one ping a second.
func TestReadyzPingsAtMostOncePerSecond(t *testing.T) {
	srv := newTestServer(t)
	var pings atomic.Int32
	srv.ready.ping = func(context.Context) error { pings.Add(1); return nil }
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { probe(srv, http.MethodGet, "/readyz") })
	}
	wg.Wait()
	if n := pings.Load(); n != 1 {
		t.Fatalf("50 concurrent probes cost %d pings, want 1", n)
	}
	srv.ready = readiness{ping: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
	start := time.Now()
	if rec := probe(srv, http.MethodGet, "/readyz"); rec.Code != http.StatusServiceUnavailable || time.Since(start) > 2*time.Second {
		t.Fatalf("hung ping: %d after %v", rec.Code, time.Since(start))
	}
}

func deadlineServer(d time.Duration, h http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/stall", h)
	mux.HandleFunc("/api/mail/stall", h)
	return withSecurityHeaders(withDeadline(mux, d), func() string { return "default-src 'self'" }, func() string { return "" })
}

// AC3: a handler that ignores its context, and a store call that honours it, both answer 503
// JSON at the deadline with every security header.
func TestStalledRequestAnswersAtTheDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	for name, h := range map[string]http.HandlerFunc{
		"ignores its context": func(http.ResponseWriter, *http.Request) { <-release },
		"store honours it":    func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		rec := httptest.NewRecorder()
		start := time.Now()
		deadlineServer(200*time.Millisecond, h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stall", nil))
		if took := time.Since(start); rec.Code != http.StatusServiceUnavailable || took > time.Second {
			t.Fatalf("%s: %d after %v", name, rec.Code, took)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "request_timeout" {
			t.Fatalf("%s: body %q", name, rec.Body.String())
		}
		for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy"} {
			if rec.Header().Get(h) == "" {
				t.Errorf("%s: the deadline's 503 lacks %s", name, h)
			}
		}
	}
	// A long route keeps its own budget.
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		deadlineServer(100*time.Millisecond, func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mail/stall", nil))
		close(done)
	}()
	<-done
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a long route was cut at the deadline: %d", rec.Code)
	}
}

// Every route that extends its read deadline for an upload is exempt from the request
// deadline too; otherwise a slow upload is cut at 14 s however long it may read.
func TestEveryUploadRouteKeepsItsBudget(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`mux\.HandleFunc\("(?:[A-Z]+ )?([^"]+)", withUploadDeadline\(`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 6 {
		t.Fatalf("found %d upload routes; the pattern no longer matches server.go", len(routes))
	}
	for _, m := range routes {
		p := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(m[1], "x")
		if _, ok := longRouteFor(p); !ok {
			t.Errorf("%s extends its upload deadline but is cut at the request deadline", m[1])
		}
	}
	for p, want := range map[string]bool{
		"/api/export": true, "/api/export/folders": true, "/api/exports": false,
		"/api/admin/mail-domains/x/verify": true, "/api/contacts/x/photo": true,
		"/api/contacts/x/y/photo": false, "/api/contacts/x/photos": false,
		"/api/contact-book/photos": true, "/dav/alice/contacts/card.vcf": false,
	} {
		if _, ok := longRouteFor(p); ok != want {
			t.Errorf("longRouteFor(%q) = %v, want %v", p, ok, want)
		}
	}
}

// A 5 MiB contact photo arriving slowly finishes past the request deadline; the same body
// on an ordinary route is cut.
func TestSlowPhotoUploadOutlivesTheDeadline(t *testing.T) {
	const size = 5 << 20
	var got atomic.Int64
	srv := httptest.NewServer(withDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
		w.WriteHeader(http.StatusNoContent)
	}), 200*time.Millisecond))
	defer srv.Close()
	upload := func(path string) int {
		body, write := io.Pipe()
		go func() {
			chunk := make([]byte, size/10)
			for range 10 {
				time.Sleep(80 * time.Millisecond) // 800 ms in all, four times the deadline
				if _, err := write.Write(chunk); err != nil {
					return
				}
			}
			_ = write.Close()
		}()
		resp, err := http.Post(srv.URL+path, "image/jpeg", body)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := upload("/api/contacts/abc/photo"); code != http.StatusNoContent || got.Load() != size {
		t.Fatalf("slow photo upload: %d after %d bytes", code, got.Load())
	}
	for _, path := range []string{nativeBookPath, nativeBookPath + "/photos"} {
		if code := upload(path); code != http.StatusNoContent || got.Load() != size {
			t.Fatalf("slow upload %s: %d after %d bytes", path, code, got.Load())
		}
	}
	if code := upload("/api/contacts/abc/note"); code != http.StatusServiceUnavailable {
		t.Fatalf("the same slow body on an ordinary route: %d, want the deadline's 503", code)
	}
}

// The deadline sits below the listener's WriteTimeout, so its 503 always reaches the client.
func TestRequestDeadlineFitsTheWriteTimeout(t *testing.T) {
	srv := newTestServer(t)
	srv.Prepare()
	if requestDeadline <= 0 || requestDeadline >= srv.httpServer.WriteTimeout {
		t.Fatalf("requestDeadline %v must be below WriteTimeout %v", requestDeadline, srv.httpServer.WriteTimeout)
	}
	if requestDeadline != 14*time.Second {
		t.Fatalf("requestDeadline = %v; the docs and proxy table say 14 s", requestDeadline)
	}
}

// The exemption list is exactly the docs' proxy-timeout table, and every proxy timeout there
// exceeds its route's budget.
func TestLongRoutesAreExactlyTheNamedExemptions(t *testing.T) {
	b, err := os.ReadFile("../../../docs/RUNNING.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+)` \\| ([0-9]+ (?:s|min)) \\| ([0-9]+ (?:s|min)) \\|")
	parse := func(v string) time.Duration {
		n, unit, _ := strings.Cut(v, " ")
		d, _ := time.ParseDuration(n + map[string]string{"s": "s", "min": "m"}[unit])
		return d
	}
	docs := map[string][2]time.Duration{}
	for _, m := range row.FindAllStringSubmatch(string(b), -1) {
		docs[m[1]] = [2]time.Duration{parse(m[2]), parse(m[3])}
	}
	if len(docs) != len(longRoutes) {
		t.Errorf("docs list %d long routes, the code %d", len(docs), len(longRoutes))
	}
	for _, l := range longRoutes {
		d, ok := docs[l.prefix]
		switch {
		case !ok:
			t.Errorf("%s is missing from the proxy-timeout table in docs/RUNNING.md", l.prefix)
		case d[0] != l.budget:
			t.Errorf("%s: docs budget %v, code %v", l.prefix, d[0], l.budget)
		case d[1] <= l.budget:
			t.Errorf("%s: proxy timeout %v does not exceed its budget %v", l.prefix, d[1], l.budget)
		}
		if l.reason == "" {
			t.Errorf("%s has no reason", l.prefix)
		}
	}
}

// AC2: once draining, new deposits, drills and exports answer 503 and nothing starts.
func TestDrainingRefusesNewBackupWork(t *testing.T) {
	srv := newTestServer(t)
	srv.backup, _ = backup.New(backup.Dirs{Config: srv.configDir, State: srv.stateDir, Secret: srv.configDir}, config.BackupConfig{Keep: 1}, srv.globalStore, "test")
	const password = "long-password-for-backup"
	admin, err := srv.users.Create(context.Background(), "drain-admin", password, users.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := mintSessionForTest(srv, admin.ID)
	srv.StartDraining()
	for _, path := range []string{"run", "drill", "export-capsule"} {
		raw, _ := json.Marshal(map[string]any{"authSecret": authSecretFor(srv, password)})
		req := httptest.NewRequest(http.MethodPost, "/api/admin/backup/"+path, bytes.NewReader(raw))
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "draining") {
			t.Errorf("%s while draining: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

// AC20: an unreadable backup status answers 503, never paired:false or key_pinned:false.
func TestUnreadableBackupStatusIsNotUnpaired(t *testing.T) {
	srv := newTestServer(t)
	srv.backup, _ = backup.New(backup.Dirs{Config: srv.configDir, State: srv.stateDir, Secret: srv.configDir}, config.BackupConfig{Keep: 1}, srv.globalStore, "test")
	admin, err := srv.users.Create(context.Background(), "status-admin", "long-password-for-backup", users.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := mintSessionForTest(srv, admin.ID)
	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/admin/backup/status", nil)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := get(); rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	_ = srv.globalStore.Close()
	rec := get()
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "paired") || strings.Contains(rec.Body.String(), "keyId") {
		t.Fatalf("unreadable status: %d %s", rec.Code, rec.Body.String())
	}
}
