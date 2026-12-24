package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// A sign-in pays once: the login route spends one start token and the callback
// redeems the issued state, not the login-params budget. The next start is refused
// with a Retry-After.
func TestSSOSignInIsChargedOnce(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	srv.ssoStartLimiter = newKeyedLimiter(1, 0)
	srv.loginParamsLimiter = newKeyedLimiter(0, 0)

	if rec := runSSOFlow(t, srv, idp, nil, false); rec.Code != http.StatusFound {
		t.Fatalf("callback answered %d, want 302: charged a second time", rec.Code)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil)
	req.Host = ssoTestHost
	srv.handleSSOLogin(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("spent start answered %d with Retry-After %q, want 429 with one", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// The state cookie is the client's to write, so a state the login route never
// issued still pays at the callback.
func TestSSOCallbackChargesAnUnissuedState(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	srv.loginParamsLimiter = newKeyedLimiter(0, 0)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=c&state=forged", nil)
	req.Host = ssoTestHost
	req.AddCookie(&http.Cookie{Name: ssoCookieName, Value: "forged|verifier|nonce|login"})
	srv.handleSSOCallback(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("forged state answered %d, want 429", rec.Code)
	}
}

func (s *issuedSSOStates) taken(state string, now time.Time) bool {
	_, ok := s.take(state, now)
	return ok
}

// issue reserves a slot for client and commits state into it, as handleSSOLogin does.
func (s *issuedSSOStates) issue(state, client string, now time.Time) error {
	slot, err := s.reserve(client, now)
	if err == nil {
		err = s.commit(slot, state, issuedState{Fence: 1, Since: 1}, now, issuedSSOStateTTL)
	}
	return err
}

func TestIssuedSSOStatesAreSingleUseAndExpire(t *testing.T) {
	var s issuedSSOStates
	now := time.Now()
	_ = s.issue("a", "c", now)
	_ = s.issue("b", "c", now)
	if !s.taken("a", now) || s.taken("a", now) {
		t.Fatal("an issued state did not redeem exactly once")
	}
	if s.taken("b", now.Add(issuedSSOStateTTL+time.Second)) {
		t.Fatal("an expired state redeemed")
	}
	if s.taken("never", now) {
		t.Fatal("an unissued state redeemed")
	}
	if len(s.counts) != 0 {
		t.Fatalf("taken states left counts %v", s.counts)
	}
}

// One address holds at most perClient sign-ins in flight; a redeemed or expired one
// frees its slot, and another address is unaffected.
func TestIssuedSSOStatesCapEachAddress(t *testing.T) {
	s := issuedSSOStates{perClient: 3}
	now := time.Now()
	for i := range 3 {
		if err := s.issue(fmt.Sprint("s", i), "office", now); err != nil {
			t.Fatalf("start %d refused: %v", i+1, err)
		}
	}
	if _, err := s.reserve("office", now); !errors.Is(err, errSSOAddressBusy) {
		t.Fatalf("fourth in-flight start from one address: %v, want errSSOAddressBusy", err)
	}
	if err := s.issue("e0", "elsewhere", now); err != nil {
		t.Fatalf("another address refused: %v", err)
	}
	s.taken("s0", now)
	if err := s.issue("s3", "office", now); err != nil {
		t.Fatalf("a redeemed state did not free its slot: %v", err)
	}
	if err := s.issue("s4", "office", now.Add(issuedSSOStateTTL+time.Second)); err != nil {
		t.Fatalf("expired states did not free their slots: %v", err)
	}
}

// A distributed fill cannot evict in-flight sign-ins: once the ledger is full new
// starts are refused (503), and every state already issued still redeems.
func TestIssuedSSOStatesFullRefusesAndKeepsInFlight(t *testing.T) {
	s := issuedSSOStates{perClient: 600}
	now := time.Now()
	for i := range 200 {
		if err := s.issue(fmt.Sprint("office-", i), "office", now); err != nil {
			t.Fatalf("office start %d refused: %v", i, err)
		}
	}
	// Ten office starts are still between reserve and commit when the fill arrives.
	var pending []ssoReservation
	for i := range 10 {
		slot, err := s.reserve("office", now)
		if err != nil {
			t.Fatalf("in-flight office start %d refused: %v", i, err)
		}
		pending = append(pending, slot)
	}
	for i := 210; i < issuedSSOStateCap; i++ {
		client := fmt.Sprint("flood-", i%1000)
		if err := s.issue(fmt.Sprint("flood-", i), client, now); err != nil {
			t.Fatalf("fill %d refused early: %v", i, err)
		}
	}
	for i := range 3 {
		if _, err := s.reserve(fmt.Sprint("newcomer-", i), now.Add(time.Second)); !errors.Is(err, errSSOPendingFull) {
			t.Fatalf("start into a full ledger: %v, want errSSOPendingFull", err)
		}
	}
	for i, slot := range pending {
		if err := s.commit(slot, fmt.Sprint("office-late-", i), issuedState{Fence: 1, Since: 1}, now, issuedSSOStateTTL); err != nil {
			t.Fatal(err)
		}
		if !s.taken(fmt.Sprint("office-late-", i), now.Add(time.Minute)) {
			t.Fatalf("office start %d reserved before the fill lost its slot", i)
		}
	}
	for i := range 200 {
		if !s.taken(fmt.Sprint("office-", i), now.Add(time.Minute)) {
			t.Fatalf("in-flight office sign-in %d was evicted by the fill", i)
		}
	}
}

// The start handler answers the ledger's refusals: 429 for one busy address, 503
// with Retry-After when full, before any state cookie is written.
func TestSSOStartRefusedWhenInFlightIsFull(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	start := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil)
		req.Host = ssoTestHost
		srv.handleSSOLogin(rec, req)
		return rec
	}
	srv.ssoStates.perClient = 1
	if rec := start(); rec.Code != http.StatusFound {
		t.Fatalf("first start: %d %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	rec := start()
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("busy address: %d, Retry-After %q, cookies %d; want 429, one, none", rec.Code, rec.Header().Get("Retry-After"), len(rec.Result().Cookies()))
	}
	srv.ssoStates.perClient = issuedSSOStateCap + 1
	for i := len(srv.ssoStates.at); i < issuedSSOStateCap; i++ {
		if err := srv.ssoStates.issue(fmt.Sprint("fill-", i), fmt.Sprint("c", i), time.Now()); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	rec = start()
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("full ledger: %d, Retry-After %q; want 503 with one", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// The ledger keys an address by the rotating keyed hash only: no raw address is held.
func TestSSOStartKeepsNoAddress(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil)
	req.Host = ssoTestHost
	req.RemoteAddr = "198.51.100.7:4000"
	srv.handleSSOLogin(httptest.NewRecorder(), req)
	for _, e := range srv.ssoStates.at {
		if !strings.HasPrefix(e.client, "iph_") || strings.Contains(e.client, "198.51.100.7") {
			t.Fatalf("ledger client %q is not an ephemeral hash", e.client)
		}
	}
	if len(srv.ssoStates.at) != 1 {
		t.Fatalf("ledger holds %d states, want 1", len(srv.ssoStates.at))
	}
}

// reserve checks the caps and takes the slot under one lock: however many starts race,
// one address never holds more than perClient and the ledger never more than its cap.
func TestIssuedSSOStatesConcurrentStartsNeverPassCaps(t *testing.T) {
	race := func(s *issuedSSOStates, n int, client func(int) string) int {
		var wg sync.WaitGroup
		var admitted atomic.Int64
		gate := make(chan struct{})
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				if slot, err := s.reserve(client(i), time.Now()); err == nil {
					admitted.Add(1)
					if err := s.commit(slot, fmt.Sprint("st-", i), issuedState{Fence: 1, Since: 1}, time.Now(), issuedSSOStateTTL); err != nil {
						t.Error(err)
					}
				}
			}()
		}
		close(gate)
		wg.Wait()
		return int(admitted.Load())
	}
	one := &issuedSSOStates{perClient: 600}
	if got := race(one, 2_000, func(int) string { return "office" }); got != 600 {
		t.Fatalf("2,000 racing starts from one address admitted %d, want exactly 600", got)
	}
	all := &issuedSSOStates{perClient: 600}
	if got := race(all, issuedSSOStateCap+5_000, func(i int) string { return fmt.Sprint("c", i%100) }); got != issuedSSOStateCap {
		t.Fatalf("%d racing starts admitted %d, want exactly %d", issuedSSOStateCap+5_000, got, issuedSSOStateCap)
	}
	if n := len(all.at) + len(all.held); n != issuedSSOStateCap {
		t.Fatalf("ledger holds %d, want %d", n, issuedSSOStateCap)
	}
}

// A start that fails after reserving (here: no external URL, so startSSOFlow refuses)
// gives its slot back: an address is never locked out by its own failed starts.
func TestSSOStartReleasesSlotWhenStartFails(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	srv.ssoStates.perClient = 1
	start := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil)
		req.Host = ssoTestHost
		srv.handleSSOLogin(rec, req)
		return rec
	}
	base := srv.serverBaseURL
	srv.serverBaseURL = ""
	for i := range 3 {
		if rec := start(); rec.Code != http.StatusBadGateway {
			t.Fatalf("failing start %d answered %d, want 502 (not 429: a failed start's slot was kept)", i+1, rec.Code)
		}
	}
	if n := len(srv.ssoStates.at) + len(srv.ssoStates.held) + len(srv.ssoStates.counts); n != 0 {
		t.Fatalf("failed starts left %d ledger entries", n)
	}
	srv.serverBaseURL = base
	if rec := start(); rec.Code != http.StatusFound {
		t.Fatalf("start after failures answered %d, want 302", rec.Code)
	}
}

// recordingRows is a sharedRows that keeps every write, for inspecting what leaves
// the replica.
type recordingRows struct {
	mu   sync.Mutex
	puts []struct{ key, owner, data string }
}

func (r *recordingRows) PutChallenge(_ context.Context, key, owner string, data []byte, _ int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.puts = append(r.puts, struct{ key, owner, data string }{key, owner, string(data)})
	return nil
}
func (*recordingRows) Challenge(context.Context, string) ([]byte, bool, error) {
	return nil, false, nil
}
func (*recordingRows) SwapChallenge(context.Context, string, []byte, []byte) (bool, error) {
	return false, nil
}
func (*recordingRows) TakeChallenge(context.Context, string, []byte) (bool, error) { return false, nil }
func (*recordingRows) UserChallenges(context.Context, string, string) (map[string][]byte, error) {
	return nil, errors.New("not kept")
}
func (*recordingRows) DropUserChallenges(context.Context, string, string) error { return nil }

// In shared mode the sso-state row is the state alone: no owner, no address and no
// address hash.
func TestSSOStateSharedRowCarriesNoAddress(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	rows := &recordingRows{}
	srv.ssoStates.shared = rows
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil)
	req.Host = ssoTestHost
	req.RemoteAddr = "198.51.100.7:4000"
	rec := httptest.NewRecorder()
	srv.handleSSOLogin(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("start answered %d", rec.Code)
	}
	if len(rows.puts) != 1 {
		t.Fatalf("shared writes = %d, want 1", len(rows.puts))
	}
	p := rows.puts[0]
	hash := srv.limiterAddr(req)
	if !strings.HasPrefix(p.key, "sso-state:") || p.owner != "" || !regexp.MustCompile(`^\{"fence":1,"since":[0-9]{13}\}$`).MatchString(p.data) {
		t.Fatalf("sso-state row = %+v, want key sso-state:<state>, no owner, data only when it began", p)
	}
	for _, field := range []string{p.key, p.owner, p.data} {
		if strings.Contains(field, "198.51.100") || strings.Contains(field, hash) || strings.Contains(field, "iph_") {
			t.Fatalf("sso-state row field %q carries the address or its hash", field)
		}
	}
}

// Moving SSO starts onto their own per-address meter leaves every password and
// credential cap where it was, at its exact boundary, even after one address has spent
// its whole SSO start allowance.
func TestCredentialCapsUnchangedBySSOStarts(t *testing.T) {
	srv, _ := setupSSOTestServer(t)
	// Frozen clocks: refill during a slow run must not blur a boundary.
	freezeLimiters(srv.ssoStartLimiter, srv.loginParamsLimiter, srv.loginRateLimiter)
	from := func(addr string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/login-params?username=alice", nil)
		req.RemoteAddr = addr + ":4000"
		return req
	}
	office := from("198.51.100.20")
	for _, route := range []string{"sso-login", "sso-route", "sso-config"} {
		for i := range config.DefaultSSOStartPerMinute {
			if srv.ssoStartLimited(httptest.NewRecorder(), office, route) {
				t.Fatalf("%s start %d refused under its %d", route, i+1, config.DefaultSSOStartPerMinute)
			}
		}
		if !srv.ssoStartLimited(httptest.NewRecorder(), office, route) {
			t.Fatalf("%s start %d admitted past its %d", route, config.DefaultSSOStartPerMinute+1, config.DefaultSSOStartPerMinute)
		}
	}
	// login-params: 30 per address, untouched by the SSO starts above.
	for i := range loginParamsBurst {
		rec := httptest.NewRecorder()
		srv.handleLoginParams(rec, office)
		if rec.Code != http.StatusOK {
			t.Fatalf("login-params %d answered %d, want 200", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	srv.handleLoginParams(rec, office)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login-params %d answered %d, want 429", loginParamsBurst+1, rec.Code)
	}
	// Native sign-on and the unissued callback share that per-address bucket.
	if !srv.ssoRateLimited(httptest.NewRecorder(), office) {
		t.Fatal("credential SSO step admitted from an address past its login-params budget")
	}
	if srv.ssoRateLimited(httptest.NewRecorder(), from("198.51.100.21")) {
		t.Fatal("credential SSO step refused from a fresh address")
	}
	// The instance-wide password-derivation budget: 15 attempts.
	for i := range loginRateBurst {
		if ok, _, _ := srv.loginRateLimiter.reserve(loginRateLimitKey, loginKDFReserveSeconds); !ok {
			t.Fatalf("password attempt %d refused under the instance budget of %d", i+1, loginRateBurst)
		}
	}
	if ok, _, _ := srv.loginRateLimiter.reserve(loginRateLimitKey, loginKDFReserveSeconds); ok {
		t.Fatalf("password attempt %d admitted past the instance budget", loginRateBurst+1)
	}
	// Per-account strikes (3) and per-address strikes (50).
	for name, c := range map[string]struct {
		l   *failureLockout
		max int
	}{"account": {srv.loginLockout, loginMaxFailures}, "address": {srv.loginIPLockout, loginIPMaxFailures}} {
		for i := range c.max {
			if ok, _, _ := c.l.tryAttempt("k"); !ok {
				t.Fatalf("%s strike %d refused under %d", name, i+1, c.max)
			}
		}
		if ok, _, _ := c.l.tryAttempt("k"); ok {
			t.Fatalf("%s strike %d admitted past %d", name, c.max+1, c.max)
		}
	}
}
