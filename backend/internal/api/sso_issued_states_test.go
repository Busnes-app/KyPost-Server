package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

func TestIssuedSSOStatesAreSingleUseAndExpire(t *testing.T) {
	var s issuedSSOStates
	now := time.Now()
	s.add("a", "c", now)
	s.add("b", "c", now)
	if !s.take("a", now) || s.take("a", now) {
		t.Fatal("an issued state did not redeem exactly once")
	}
	if s.take("b", now.Add(issuedSSOStateTTL+time.Second)) {
		t.Fatal("an expired state redeemed")
	}
	if s.take("never", now) {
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
		if err := s.admit("office", now); err != nil {
			t.Fatalf("start %d refused: %v", i+1, err)
		}
		s.add(fmt.Sprint("s", i), "office", now)
	}
	if err := s.admit("office", now); !errors.Is(err, errSSOAddressBusy) {
		t.Fatalf("fourth in-flight start from one address: %v, want errSSOAddressBusy", err)
	}
	if err := s.admit("elsewhere", now); err != nil {
		t.Fatalf("another address refused: %v", err)
	}
	s.take("s0", now)
	if err := s.admit("office", now); err != nil {
		t.Fatalf("a redeemed state did not free its slot: %v", err)
	}
	if err := s.admit("office", now.Add(issuedSSOStateTTL+time.Second)); err != nil {
		t.Fatalf("expired states did not free their slots: %v", err)
	}
}

// A distributed fill cannot evict in-flight sign-ins: once the ledger is full new
// starts are refused (503), and every state already issued still redeems.
func TestIssuedSSOStatesFullRefusesAndKeepsInFlight(t *testing.T) {
	s := issuedSSOStates{perClient: 600}
	now := time.Now()
	for i := range 200 {
		s.add(fmt.Sprint("office-", i), "office", now)
	}
	for i := 200; i < issuedSSOStateCap; i++ {
		client := fmt.Sprint("flood-", i%1000)
		if err := s.admit(client, now); err != nil {
			t.Fatalf("fill %d refused early: %v", i, err)
		}
		s.add(fmt.Sprint("flood-", i), client, now)
	}
	if err := s.admit("newcomer", now.Add(time.Second)); !errors.Is(err, errSSOPendingFull) {
		t.Fatalf("start into a full ledger: %v, want errSSOPendingFull", err)
	}
	for i := range 200 {
		if !s.take(fmt.Sprint("office-", i), now.Add(time.Minute)) {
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
		srv.ssoStates.add(fmt.Sprint("fill-", i), fmt.Sprint("c", i), time.Now())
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
