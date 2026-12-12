package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func setupFencedNativeSSOServer(t *testing.T, nUsers, withPGPCount int) (*Server, *ssotest.IdP, []string) {
	t.Helper()
	s := newDirectoryTestServer(t)
	s.EnableNativeMail()
	s.serverBaseURL = "http://" + ssoTestHost

	idp := ssotest.New(t, "kypost-test")
	idp.KySignOn = true
	prev := sso.SetTransport(idp.Transport())
	t.Cleanup(func() { sso.SetTransport(prev) })

	if err := s.ssoStore.Save(sso.SSOSettings{
		Enabled:       true,
		IssuerURL:     idp.URL(),
		ClientID:      idp.ClientID,
		ClientSecret:  "test-secret",
		AutoProvision: false,
		KySignOn:      true,
	}); err != nil {
		t.Fatalf("save sso settings: %v", err)
	}
	if _, err := s.nativeDomains.Configure(context.Background(), "example.test", idp.URL()); err != nil {
		t.Fatalf("configure native domain: %v", err)
	}
	s.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := s.nativeDomains.Read()
		return []string{d.RecordValue()}, err
	})
	if dbbackend.Postgres() {
		s.shared = s.globalStore
		for _, root := range []string{s.configDir, s.stateDir} {
			vol.FenceRootForTest(t, root, state.VolFence(s.stateDir))
		}
	}

	subs := make([]string, 0, nUsers)
	for i := range nUsers {
		sub := fmt.Sprintf("sub-run21-%02d", i)
		user := scimUser(sub, fmt.Sprintf("user%02d", i), true)
		user["emails"] = []map[string]any{{"value": fmt.Sprintf("user%02d@example.test", i), "primary": true}}
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", fmt.Sprintf("ev-create-%02d", i), 1, user))
		u, err := s.users.GetBySSOSubIssuer(idp.URL(), sub)
		if err != nil || u.NativeMailboxSource == "" {
			t.Fatalf("provision %s: u=%+v err=%v", sub, u, err)
		}
		if i < withPGPCount {
			completeKeySetup(t, s, u.ID)
		}
		subs = append(subs, sub)
	}
	return s, idp, subs
}

func runSSOFlowWithClaims(t *testing.T, srv *Server, idp *ssotest.IdP, claims map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	loginRec := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "/api/auth/sso/login", nil)
	loginReq.Host = ssoTestHost
	srv.handleSSOLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("handleSSOLogin: %d %s", loginRec.Code, loginRec.Body.String())
	}
	authorizeURL := loginRec.Header().Get("Location")
	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == ssoCookieName {
			stateCookie = c
			break
		}
	}
	if stateCookie == nil {
		t.Fatal("missing sso state cookie")
	}
	code, st := idp.AuthorizeFor(t, authorizeURL, claims)
	cbURL := "/api/auth/sso/callback?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(st)
	cbRec := httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodGet, cbURL, nil)
	cbReq.Host = ssoTestHost
	cbReq.AddCookie(stateCookie)
	srv.handleSSOCallback(cbRec, cbReq)
	return cbRec
}

func pgXactCount(t *testing.T) int64 {
	t.Helper()
	db, err := sql.Open("pgx", os.Getenv(dbbackend.EnvTestURL))
	if err != nil {
		t.Fatalf("open pg stats: %v", err)
	}
	defer db.Close()
	_, _ = db.Exec(`SELECT pg_stat_clear_snapshot()`)
	var n int64
	if err := db.QueryRow(`SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()`).Scan(&n); err != nil {
		t.Fatalf("pg_stat_database: %v", err)
	}
	return n
}

// TestSSOCallbackConcurrentSharedDirectoryFence proves two existing-user SSO
// callbacks enter the fenced resolve/mint section simultaneously rather than
// serializing on an exclusive fence:sso-lifecycle lock.
func TestSSOCallbackConcurrentSharedDirectoryFence(t *testing.T) {
	lowered := defaultEncryptionPolicy
	defaultEncryptionPolicy = shippedEncryptionPolicy
	t.Cleanup(func() { defaultEncryptionPolicy = lowered })

	srv, idp, subs := setupFencedNativeSSOServer(t, 2, 2)

	var inFlight, maxInFlight atomic.Int32
	bothIn := make(chan struct{})
	var closeOnce sync.Once
	srv.ssoCallbackAfterResolve = func() {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= 2 {
			closeOnce.Do(func() { close(bothIn) })
		}
		select {
		case <-bothIn:
		case <-time.After(1500 * time.Millisecond):
		}
		inFlight.Add(-1)
	}

	var wg sync.WaitGroup
	var recs [2]*httptest.ResponseRecorder
	start := time.Now()
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			recs[idx] = runSSOFlowWithClaims(t, srv, idp, map[string]any{
				"sub": subs[idx], "preferred_username": fmt.Sprintf("user%02d", idx), "sid": fmt.Sprintf("sid-con-%d", idx), "roles": []string{},
			})
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	srv.ssoCallbackAfterResolve = nil

	for i, rec := range recs {
		if rec.Code != http.StatusFound || sessionCookieFrom(rec) == nil {
			t.Fatalf("callback %d failed: status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("SSO callbacks serialized on directory fence: maxInFlight=%d elapsed=%s", maxInFlight.Load(), elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("PGP-enabled native SSO sign-in stalled (%s); expected <2s without fence self-deadlock", elapsed)
	}
	// Verify KeySetupGate was NOT wrongly tripped by encryptionSetupFor.
	if st := meSetup(t, srv, sessionCookieFrom(recs[0])); st.Required || !st.IncomingEnabled {
		t.Fatalf("PGP-enabled native account /api/auth/me setup = %+v, want required=false incomingEnabled=true", st)
	}
}

// TestSSOCallbackSharedFenceStillSerializesOffboarding proves that taking the
// directory fence shared on existing-user SSO sign-in still strictly serializes
// with directory offboarding (ApplyDirectory takes the fence exclusive): an
// offboarding starting mid-callback waits for mintSession to finish, then
// deactivates the account and revokes the newly minted session.
func TestSSOCallbackSharedFenceStillSerializesOffboarding(t *testing.T) {
	srv, idp, subs := setupFencedNativeSSOServer(t, 1, 0)
	sub := subs[0]

	inCallback := make(chan struct{})
	releaseCallback := make(chan struct{})
	srv.ssoCallbackAfterResolve = func() {
		close(inCallback)
		<-releaseCallback
	}

	cbDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		cbDone <- runSSOFlowWithClaims(t, srv, idp, map[string]any{
			"sub": sub, "preferred_username": "user00", "sid": "sid-offboard", "roles": []string{},
		})
	}()

	<-inCallback
	offboardDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		u := scimUser(sub, "user00", false)
		u["emails"] = []map[string]any{{"value": "user00@example.test", "primary": true}}
		offboardDone <- postDirectory(t, srv, testSyncKey, "user.updated", "ev-offboard-race", 2, u)
	}()

	// ApplyDirectory MUST wait while the callback holds the shared directory fence.
	select {
	case rec := <-offboardDone:
		t.Fatalf("offboarding bypassed callback's shared directory fence: %d %s", rec.Code, rec.Body.String())
	case <-time.After(150 * time.Millisecond):
	}

	close(releaseCallback)
	cbRec := <-cbDone
	offRec := <-offboardDone
	if got := directoryStatus(t, offRec); got != "applied" {
		t.Fatalf("offboard status = %q", got)
	}
	if c := sessionCookieFrom(cbRec); c != nil && sessionAlive(srv, c) {
		t.Fatal("session minted during concurrent offboarding survived revocation")
	}
}

// TestSSOCallbackSharedFenceStillSerializesBackchannelLogout proves that a
// back-channel logout arriving while an existing-user SSO callback holds the
// shared directory fence blocks on RecordLogout (exclusive) until mintSession
// commits, then kills the session in its post-record sweep.
func TestSSOCallbackSharedFenceStillSerializesBackchannelLogout(t *testing.T) {
	srv, idp, subs := setupFencedNativeSSOServer(t, 1, 0)
	sub := subs[0]

	inCallback := make(chan struct{})
	releaseCallback := make(chan struct{})
	srv.ssoCallbackAfterResolve = func() {
		close(inCallback)
		<-releaseCallback
	}

	cbDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		cbDone <- runSSOFlowWithClaims(t, srv, idp, map[string]any{
			"sub": sub, "preferred_username": "user00", "sid": "sid-logout-race", "roles": []string{},
		})
	}()

	<-inCallback
	logoutDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		logoutDone <- postLogout(srv, logoutForm(idp.LogoutToken(t, sub, "sid-logout-race", nil)))
	}()

	// RecordLogout takes the directory fence exclusive and must wait for the callback.
	select {
	case rec := <-logoutDone:
		t.Fatalf("backchannel logout bypassed callback's shared directory fence: %d %s", rec.Code, rec.Body.String())
	case <-time.After(150 * time.Millisecond):
	}

	close(releaseCallback)
	cbRec := <-cbDone
	loRec := <-logoutDone
	if loRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", loRec.Code, loRec.Body.String())
	}
	if c := sessionCookieFrom(cbRec); c != nil && sessionAlive(srv, c) {
		t.Fatal("session minted during concurrent backchannel logout survived")
	}
}

// TestSSOCallbackAutoProvisionUpgradeRechecksDirectory proves that if a
// directory offboarding lands in the exact window between releasing the shared
// directory fence and acquiring the exclusive fence for auto-provisioning, the
// post-upgrade directory check refuses with 403 and provisions no account.
func TestSSOCallbackAutoProvisionUpgradeRechecksDirectory(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	srv.pairingSecret = testSyncKey
	const sub = "upgrade-race-sub"
	srv.ssoCallbackBeforeProvisionUpgrade = func() {
		rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-upgrade-offboard", 1, scimUser(sub, "upgrade-user", false))
		if got := directoryStatus(t, rec); got != "applied" {
			t.Errorf("offboard during upgrade gap: %d %s", rec.Code, rec.Body.String())
		}
	}
	rec := runSSOFlowWithClaims(t, srv, idp, map[string]any{
		"sub": sub, "preferred_username": "upgrade-user", "sid": "sid-upgrade", "roles": []string{},
	})
	if rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Fatalf("offboarded subject during upgrade gap: status=%d cookie=%v body=%s", rec.Code, sessionCookieFrom(rec), rec.Body.String())
	}
	if _, err := srv.users.GetBySSOSub(sub); err == nil {
		t.Fatal("an account was auto-provisioned for a subject offboarded during the fence upgrade window")
	}
}

// TestHandleMeEnforcesRestoreHoldAndUserStoreStillValidatesStorage proves:
//  1. /api/auth/me still refuses held native accounts (authenticated: false).
//  2. /api/auth/me reads subscriberId without full mailbox.db validation.
//  3. userStore still runs full ValidateNativeUserStorage and refuses damaged
//     mailbox storage even after handleMe warmed s.userStores.
func TestHandleMeEnforcesRestoreHoldAndUserStoreStillValidatesStorage(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "removes local mailbox.db file to simulate storage corruption")
	srv, idp, subs := setupFencedNativeSSOServer(t, 1, 1)
	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), subs[0])
	if err != nil {
		t.Fatal(err)
	}
	cookie := sessionCookieFrom(runSSOFlowWithClaims(t, srv, idp, map[string]any{
		"sub": subs[0], "preferred_username": "user00", "sid": "sid-hold", "roles": []string{},
	}))
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	// Mint a subscriber ID via userStore, then verify handleMe returns it.
	st, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantSub, err := st.GetOrCreateSubscriberID()
	if err != nil || wantSub == "" {
		t.Fatalf("GetOrCreateSubscriberID: %q %v", wantSub, err)
	}

	checkMe := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(cookie)
		srv.handleMe(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/api/auth/me: %d %s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode /api/auth/me: %v", err)
		}
		return body
	}

	if body := checkMe(); body["authenticated"] != true || body["subscriberId"] != wantSub {
		t.Fatalf("healthy /api/auth/me = %v, want subscriberId=%q", body, wantSub)
	}

	// Corrupt mailbox.db while state.db is cached in s.userStores: userStore MUST
	// still refuse via ValidateNativeUserStorage.
	mailboxDB := filepath.Join(srv.stateDir, "users", u.ID, "mailbox", "mailbox.db")
	if err := os.Remove(mailboxDB); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.userStore(u.ID); err == nil {
		t.Fatal("userStore accepted a native account with missing mailbox.db")
	}

	// Placing a restore hold MUST make /api/auth/me answer authenticated:false.
	if err := os.WriteFile(filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile), []byte("hold"), 0o600); err != nil {
		t.Fatal(err)
	}
	if body := checkMe(); body["authenticated"] != false {
		t.Fatalf("held native account /api/auth/me = %v, want authenticated=false", body)
	}
}

// TestAcquireUserStoreReleasesUserMuAndCoalesces proves cold store construction
// runs outside s.userMu (never blocking other users) and coalesces concurrent
// misses for the same user into a single construct() call.
func TestAcquireUserStoreReleasesUserMuAndCoalesces(t *testing.T) {
	var mu sync.Mutex
	cache := map[string]*int{}
	lastSeen := map[string]time.Time{}
	var flights map[userStoreFlightKey]*userStoreFlight

	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	var callsA atomic.Int32

	var wg sync.WaitGroup
	var gotA [2]*int
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, err := acquireUserStore(&mu, cache, lastSeen, &flights, "state", "user-a", func() (*int, error) {
				if callsA.Add(1) == 1 {
					close(enteredA)
				}
				<-releaseA
				x := 42
				return &x, nil
			}, true)
			if err != nil {
				t.Errorf("user-a %d: %v", idx, err)
			}
			gotA[idx] = v
		}(i)
	}

	<-enteredA
	// While user-a's construct() is blocked, user-b MUST succeed immediately without blocking on mu.
	doneB := make(chan error, 1)
	go func() {
		_, err := acquireUserStore(&mu, cache, lastSeen, &flights, "state", "user-b", func() (*int, error) {
			y := 99
			return &y, nil
		}, true)
		doneB <- err
	}()
	select {
	case err := <-doneB:
		if err != nil {
			t.Fatalf("user-b failed: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseA)
		t.Fatal("user-b blocked behind user-a's construct() — s.userMu was held across I/O")
	}

	close(releaseA)
	wg.Wait()
	if callsA.Load() != 1 {
		t.Fatalf("concurrent cold misses for user-a called construct %d times, want 1", callsA.Load())
	}
	if gotA[0] == nil || gotA[0] != gotA[1] {
		t.Fatalf("coalesced callers got different instances: %p vs %p", gotA[0], gotA[1])
	}
}

// TestRepairPassBackoffScheduleAndRevisionReset proves repairPass backs off
// permanently refused subjects (5m -> 15m -> 1h) at the same (revision, digest),
// skips them inside the backoff window, and resets immediately when a new
// directory revision arrives.
func TestRepairPassBackoffScheduleAndRevisionReset(t *testing.T) {
	srv := newNativeRuntimeServer(t)
	issuer := srv.ssoStore.Load().IssuerURL

	now := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	prevNow := repairNow
	repairNow = func() time.Time { return now }
	t.Cleanup(func() { repairNow = prevNow })

	sub := "refused-backoff-sub"
	bad := scimUser(sub, "refused-user", true)
	bad["emails"] = []map[string]any{{"value": "refused@unconfigured.invalid", "primary": true}}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-bad-1", 1, bad))

	// First repairPass attempts reconciliation and records 5m backoff (attempts=1).
	srv.repairPass(context.Background(), issuer)
	raw, ok := srv.repairBackoff.Load(repairBackoffKey(issuer, sub))
	if !ok {
		t.Fatal("repairPass did not record backoff for ErrNativeProvisioning")
	}
	entry := raw.(repairBackoffEntry)
	if entry.attempts != 1 || !entry.nextRetry.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("pass 1 backoff = %+v, want attempts=1 nextRetry=%s", entry, now.Add(5*time.Minute))
	}

	// 1 minute later (still inside 5m): second repairPass MUST skip without advancing attempts.
	now = now.Add(time.Minute)
	srv.repairPass(context.Background(), issuer)
	raw, _ = srv.repairBackoff.Load(repairBackoffKey(issuer, sub))
	if got := raw.(repairBackoffEntry); got.attempts != 1 {
		t.Fatalf("pass inside 5m window retried: %+v", got)
	}

	// Past 5m: retries and advances to 15m (attempts=2).
	now = now.Add(5 * time.Minute)
	srv.repairPass(context.Background(), issuer)
	raw, _ = srv.repairBackoff.Load(repairBackoffKey(issuer, sub))
	if got := raw.(repairBackoffEntry); got.attempts != 2 || !got.nextRetry.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("pass after 5m backoff = %+v, want attempts=2 nextRetry=%s", got, now.Add(15*time.Minute))
	}

	// Past 15m: retries and advances to 1h cap (attempts=3).
	now = now.Add(15 * time.Minute)
	srv.repairPass(context.Background(), issuer)
	raw, _ = srv.repairBackoff.Load(repairBackoffKey(issuer, sub))
	if got := raw.(repairBackoffEntry); got.attempts != 3 || !got.nextRetry.Equal(now.Add(time.Hour)) {
		t.Fatalf("pass after 15m backoff = %+v, want attempts=3 nextRetry=%s", got, now.Add(time.Hour))
	}

	// Still inside the 1h window, deliver a NEW revision with a valid domain address:
	// backoff MUST reset immediately on the very next repairPass.
	// Simulate another replica receiving the webhook by applying directly to ssoLifecycle
	// without going through this Server's inline handler.
	good := scimUser(sub, "refused-user", true)
	good["emails"] = []map[string]any{{"value": "fixed@example.test", "primary": true}}
	// Use postDirectory with DNS temporarily broken so it lands as revision 2 pending,
	// then restore DNS and run repairPass while still inside the 1h window.
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, errors.New("dns temp") })
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-good-2", 2, good))
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := srv.nativeDomains.Read()
		return []string{d.RecordValue()}, err
	})

	now = now.Add(time.Minute) // still 59m before previous nextRetry!
	srv.repairPass(context.Background(), issuer)
	if u, err := srv.users.GetBySSOSubIssuer(issuer, sub); err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("new revision did not immediately reset backoff and provision account: u=%+v err=%v", u, err)
	}
	if _, still := srv.repairBackoff.Load(repairBackoffKey(issuer, sub)); still {
		t.Fatal("backoff entry was not cleared after successful repair")
	}
}

// TestRepairPassBackoffRecordsFailedVersionNotNewerRevision verifies that when
// a correcting directory revision commits while an older failure is being
// recorded, the backoff binds to the failed version rather than the newer one
// so the next repairPass resets immediately instead of skipping for 5 minutes.
func TestRepairPassBackoffRecordsFailedVersionNotNewerRevision(t *testing.T) {
	srv := newNativeRuntimeServer(t)
	issuer := srv.ssoStore.Load().IssuerURL

	now := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	prevNow := repairNow
	repairNow = func() time.Time { return now }
	t.Cleanup(func() { repairNow = prevNow })

	sub := "refused-race-sub"
	bad := scimUser(sub, "race-user", true)
	bad["emails"] = []map[string]any{{"value": "race@unconfigured.invalid", "primary": true}}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-race-1", 1, bad))

	// Run reconciliation for revision 1 and capture the failed version it observed.
	domainGen, err := srv.repairDomainGeneration()
	if err != nil {
		t.Fatalf("repairDomainGeneration: %v", err)
	}
	rctx, sink := withRepairVersionSink(context.Background())
	err = srv.reconcileNativeSubject(rctx, issuer, sub)
	if err == nil || !sink.ok || sink.ver.Revision != 1 {
		t.Fatalf("expected revision-1 failure, got sink=%+v err=%v", sink, err)
	}

	// Before backoff is recorded, revision 2 (corrected address) commits concurrently
	// (with DNS temporarily unavailable so it remains pending for repairPass).
	good := scimUser(sub, "race-user", true)
	good["emails"] = []map[string]any{{"value": "race-fixed@example.test", "primary": true}}
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, errors.New("dns temp") })
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-race-2", 2, good))
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := srv.nativeDomains.Read()
		return []string{d.RecordValue()}, err
	})

	// Now record backoff for the revision-1 failure that just finished.
	srv.recordRepairBackoff(issuer, sub, sink.ver, domainGen)

	// Immediately run repairPass (still inside revision 1's 5m window): because
	// backoff was recorded against revision 1, revision 2 MUST NOT be skipped.
	now = now.Add(time.Second)
	srv.repairPass(context.Background(), issuer)
	if u, err := srv.users.GetBySSOSubIssuer(issuer, sub); err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("revision 2 was wrongly skipped by revision 1's backoff: u=%+v err=%v", u, err)
	}
}

// TestRun21ConcurrentSSOCallbacksHandleMeAndRepairPassPostgres is the integrated
// PostgreSQL concurrency + latency proof for Run 21 (post 17369):
// simultaneous SSO callbacks, concurrent GET /api/auth/me calls, and repairPass
// with permanently refused subjects under real Postgres advisory fences.
func TestRun21ConcurrentSSOCallbacksHandleMeAndRepairPassPostgres(t *testing.T) {
	dbbackend.RequirePostgres(t)

	lowered := defaultEncryptionPolicy
	defaultEncryptionPolicy = shippedEncryptionPolicy
	t.Cleanup(func() { defaultEncryptionPolicy = lowered })

	srv, idp, subs := setupFencedNativeSSOServer(t, 8, 8)
	issuer := srv.ssoStore.Load().IssuerURL

	// Add 3 permanently refused subjects (unconfigured domain -> ErrNativeProvisioning).
	for i := range 3 {
		sub := fmt.Sprintf("sub-refused-%02d", i)
		user := scimUser(sub, fmt.Sprintf("refused%02d", i), true)
		user["emails"] = []map[string]any{{"value": fmt.Sprintf("refused%02d@unconfigured.invalid", i), "primary": true}}
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", fmt.Sprintf("ev-refused-%02d", i), 1, user))
	}

	// 1. Concurrent SSO callbacks for all 8 PGP-enabled native users.
	ssoLatencies := make([]time.Duration, len(subs))
	cookies := make([]*http.Cookie, len(subs))
	var ssoFenceErrs atomic.Int32
	var ssoWg sync.WaitGroup
	ssoStart := time.Now()
	for i, sub := range subs {
		ssoWg.Add(1)
		go func(idx int, subject string) {
			defer ssoWg.Done()
			t0 := time.Now()
			rec := runSSOFlowWithClaims(t, srv, idp, map[string]any{
				"sub": subject, "preferred_username": fmt.Sprintf("user%02d", idx), "sid": fmt.Sprintf("sid-con-%02d", idx), "roles": []string{},
			})
			ssoLatencies[idx] = time.Since(t0)
			if rec.Code != http.StatusFound {
				if strings.Contains(rec.Body.String(), "fence") {
					ssoFenceErrs.Add(1)
				}
				t.Errorf("concurrent SSO callback %d: status=%d body=%s", idx, rec.Code, rec.Body.String())
				return
			}
			cookies[idx] = sessionCookieFrom(rec)
		}(i, sub)
	}
	ssoWg.Wait()
	ssoElapsed := time.Since(ssoStart)
	slices.Sort(ssoLatencies)
	t.Logf("METRIC sso_8_concurrent elapsed=%s p50=%s max=%s fence_errs=%d",
		ssoElapsed, ssoLatencies[len(ssoLatencies)/2], ssoLatencies[len(ssoLatencies)-1], ssoFenceErrs.Load())

	if ssoFenceErrs.Load() != 0 {
		t.Fatalf("got %d fence errors during concurrent SSO sign-in", ssoFenceErrs.Load())
	}
	if ssoLatencies[len(ssoLatencies)-1] > 2*time.Second {
		t.Fatalf("concurrent SSO callback max latency %s > 2s", ssoLatencies[len(ssoLatencies)-1])
	}

	// Warm /api/auth/me once per user (cold open runs outside s.userMu).
	for i, c := range cookies {
		if c == nil {
			t.Fatalf("missing cookie for user %d", i)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		srv.handleMe(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("warm /api/auth/me %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	// 2. Concurrent GET /api/auth/me (8 users x 10 calls = 80) + simultaneous repairPass!
	// First repairPass populates backoff; second runs concurrently with handleMe & SSO.
	x1 := pgXactCount(t)
	t1 := time.Now()
	srv.repairPass(context.Background(), issuer)
	d1 := time.Since(t1)
	dx1 := pgXactCount(t) - x1

	const meCallsPerUser = 10
	meLatencies := make([]time.Duration, len(cookies)*meCallsPerUser)
	xBefore := pgXactCount(t)
	startMe := time.Now()
	var mixWg sync.WaitGroup
	// Run repairPass concurrently while handleMe and another SSO callback execute.
	mixWg.Add(1)
	var d2 time.Duration
	go func() {
		defer mixWg.Done()
		t2 := time.Now()
		srv.repairPass(context.Background(), issuer)
		d2 = time.Since(t2)
	}()
	for uIdx, c := range cookies {
		mixWg.Add(1)
		go func(u int, cookie *http.Cookie) {
			defer mixWg.Done()
			for j := range meCallsPerUser {
				t0 := time.Now()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
				req.AddCookie(cookie)
				srv.handleMe(rec, req)
				meLatencies[u*meCallsPerUser+j] = time.Since(t0)
				if rec.Code != http.StatusOK {
					t.Errorf("/api/auth/me failed: %d", rec.Code)
				}
			}
		}(uIdx, c)
	}
	mixWg.Wait()
	meElapsed := time.Since(startMe)
	xDelta := pgXactCount(t) - xBefore
	slices.Sort(meLatencies)
	p50 := meLatencies[len(meLatencies)/2]
	p95 := meLatencies[len(meLatencies)*95/100]
	pMax := meLatencies[len(meLatencies)-1]
	t.Logf("METRIC handleMe calls=%d elapsed=%s p50=%s p95=%s max=%s pg_xacts=%d xacts_per_call=%.1f",
		len(meLatencies), meElapsed, p50, p95, pMax, xDelta, float64(xDelta)/float64(len(meLatencies)))
	t.Logf("METRIC repairPass pass1=%s(xacts=%d) pass2_concurrent=%s", d1, dx1, d2)

	if p95 >= 100*time.Millisecond {
		t.Fatalf("handleMe p95=%s, want < 100ms", p95)
	}
	// Verify repairPass pass 2 skipped all 3 permanently refused subjects (attempts stayed 1).
	for i := range 3 {
		sub := fmt.Sprintf("sub-refused-%02d", i)
		raw, ok := srv.repairBackoff.Load(repairBackoffKey(issuer, sub))
		if !ok {
			t.Fatalf("missing backoff entry for %s", sub)
		}
		if got := raw.(repairBackoffEntry); got.attempts != 1 {
			t.Fatalf("repairPass pass 2 retried backed-off subject %s (attempts=%d, want 1)", sub, got.attempts)
		}
	}
}

// TestRepairPassBackoffClearedAcrossReplicasByDomainRoutes proves that a domain
// configure or verify handled by one Server instance (through either the
// singular /api/admin/mail-domain* or plural /api/admin/mail-domains* routes)
// clears the repair backoff held by a separate provisioning Server instance
// sharing the same storage, while failed verifications and routine background
// proof refreshes do not.
func TestRepairPassBackoffClearedAcrossReplicasByDomainRoutes(t *testing.T) {
	srvA := newNativeRuntimeServer(t)
	if dbbackend.Postgres() {
		srvA.shared = srvA.globalStore
		for _, root := range []string{srvA.configDir, srvA.stateDir} {
			vol.FenceRootForTest(t, root, state.VolFence(srvA.stateDir))
		}
	}
	issuer := srvA.ssoStore.Load().IssuerURL

	const password = "long-password-for-replica-domains"
	admin, err := srvA.users.Create(context.Background(), "replica-domain-admin", password, users.RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	srvB := replicaOf(t, srvA)
	srvB.EnableNativeMail()
	if dbbackend.Postgres() {
		srvB.shared = srvB.globalStore
	}

	var dnsMu sync.Mutex
	dnsFail := map[string]bool{}
	makeLookup := func(store *sso.NativeDomainStore) func(context.Context, string) ([]string, error) {
		return func(_ context.Context, name string) ([]string, error) {
			set, err := store.ReadSet()
			if err != nil {
				return nil, err
			}
			dnsMu.Lock()
			defer dnsMu.Unlock()
			for _, d := range set.Domains {
				if name == d.RecordName()+"." {
					if dnsFail[d.Domain] {
						return nil, nil
					}
					return []string{d.RecordValue()}, nil
				}
			}
			return nil, nil
		}
	}
	srvA.nativeDomains.SetLookupForTest(makeLookup(srvA.nativeDomains))
	srvB.nativeDomains.SetLookupForTest(makeLookup(srvB.nativeDomains))

	tokenB, csrfB := mintSessionForTest(srvB, admin.ID)
	authSecretB := userAuthSecret(srvB, admin.ID, password)
	callB := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: tokenB})
		req.Header.Set("X-CSRF-Token", csrfB)
		w := httptest.NewRecorder()
		srvB.routes().ServeHTTP(w, req)
		return w
	}

	now := time.Date(2026, 12, 12, 7, 0, 0, 0, time.UTC)
	prevNow := repairNow
	repairNow = func() time.Time { return now }
	t.Cleanup(func() { repairNow = prevNow })

	ctx := context.Background()

	// 1. Singular configure (PUT /api/admin/mail-domain) on srvB clears backoff on srvA.
	if err := srvA.nativeDomains.RetireDomain(ctx, "example.test", srvA.stateDir, filepath.Join(srvA.configDir, "absent-relay.key")); err != nil {
		t.Fatalf("retire founding domain: %v", err)
	}
	subSingCfg := "sub-replica-sing-cfg"
	u1 := scimUser(subSingCfg, "sing-cfg", true)
	u1["emails"] = []map[string]any{{"value": "scfg@example.test", "primary": true}}
	directoryStatus(t, postDirectory(t, srvA, testSyncKey, "user.created", "ev-rep-scfg", 1, u1))

	srvA.repairPass(ctx, issuer)
	if _, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subSingCfg)); !ok {
		t.Fatal("expected backoff on srvA for retired founding domain")
	}
	now = now.Add(time.Minute) // inside 5m backoff window
	if w := callB(http.MethodPut, "/api/admin/mail-domain", fmt.Sprintf(`{"domain":"example.test","authSecret":%q}`, authSecretB)); w.Code != http.StatusOK {
		t.Fatalf("srvB PUT /api/admin/mail-domain: %d %s", w.Code, w.Body.String())
	}
	srvA.repairPass(ctx, issuer)
	singCfgUser, err := srvA.users.GetBySSOSubIssuer(issuer, subSingCfg)
	if err != nil || singCfgUser.NativeMailboxSource == "" {
		t.Fatalf("singular configure on srvB did not clear srvA backoff: user=%+v err=%v", singCfgUser, err)
	}

	// 2. Singular verify (POST /api/admin/mail-domain/verify) on srvB clears backoff on srvA
	// even while example.test is already established and inside the nativeProofReuse window.
	subSingVer := "sub-replica-sing-ver"
	u2 := scimUser(subSingVer, "sing-ver", true)
	u2["emails"] = []map[string]any{{"value": "sver@example.test", "primary": true}}
	origSSO := srvA.ssoStore.Load()
	disabledSSO := origSSO
	disabledSSO.Enabled = false
	if err := srvA.ssoStore.Save(disabledSSO); err != nil {
		t.Fatalf("disable sso: %v", err)
	}
	directoryStatus(t, postDirectory(t, srvA, testSyncKey, "user.created", "ev-rep-sver", 1, u2))
	srvA.repairPass(ctx, issuer)
	if _, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subSingVer)); !ok {
		t.Fatal("expected backoff on srvA for subSingVer")
	}
	if err := srvA.ssoStore.Save(origSSO); err != nil {
		t.Fatalf("re-enable sso: %v", err)
	}
	now = now.Add(time.Minute) // still inside 5m backoff window
	// Without a domain repair, srvA still skips the backed-off subject.
	srvA.repairPass(ctx, issuer)
	if _, err := srvA.users.GetBySSOSubIssuer(issuer, subSingVer); err == nil {
		t.Fatal("srvA unexpectedly reconciled backed-off subject before repair")
	}
	if w := callB(http.MethodPost, "/api/admin/mail-domain/verify", fmt.Sprintf(`{"authSecret":%q}`, authSecretB)); w.Code != http.StatusOK {
		t.Fatalf("srvB POST /api/admin/mail-domain/verify: %d %s", w.Code, w.Body.String())
	}
	srvA.repairPass(ctx, issuer)
	if u, err := srvA.users.GetBySSOSubIssuer(issuer, subSingVer); err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("singular verify on srvB did not clear srvA backoff: user=%+v err=%v", u, err)
	}

	// 3. Plural configure (POST /api/admin/mail-domains) on srvB clears backoff on srvA.
	subPlurCfg := "sub-replica-plur-cfg"
	u3 := scimUser(subPlurCfg, "plur-cfg", true)
	u3["emails"] = []map[string]any{{"value": "pcfg@second.test", "primary": true}}
	directoryStatus(t, postDirectory(t, srvA, testSyncKey, "user.created", "ev-rep-pcfg", 1, u3))

	srvA.repairPass(ctx, issuer)
	if _, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subPlurCfg)); !ok {
		t.Fatal("expected backoff on srvA for unconfigured second.test")
	}
	now = now.Add(time.Minute) // inside 5m backoff window
	if w := callB(http.MethodPost, "/api/admin/mail-domains", fmt.Sprintf(`{"domain":"second.test","authSecret":%q}`, authSecretB)); w.Code != http.StatusOK {
		t.Fatalf("srvB POST /api/admin/mail-domains: %d %s", w.Code, w.Body.String())
	}
	srvA.repairPass(ctx, issuer)
	if u, err := srvA.users.GetBySSOSubIssuer(issuer, subPlurCfg); err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("plural configure on srvB did not clear srvA backoff: user=%+v err=%v", u, err)
	}

	// 4. Plural verify (POST /api/admin/mail-domains/{domain}/verify) on srvB clears backoff on srvA,
	// while a failed verify does not.
	subPlurVer := "sub-replica-plur-ver"
	u4 := scimUser(subPlurVer, "plur-ver", true)
	u4["emails"] = []map[string]any{{"value": "pver@second.test", "primary": true}}
	if err := srvA.ssoStore.Save(disabledSSO); err != nil {
		t.Fatalf("disable sso: %v", err)
	}
	directoryStatus(t, postDirectory(t, srvA, testSyncKey, "user.created", "ev-rep-pver", 1, u4))
	srvA.repairPass(ctx, issuer)
	if _, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subPlurVer)); !ok {
		t.Fatal("expected backoff on srvA for subPlurVer")
	}
	if err := srvA.ssoStore.Save(origSSO); err != nil {
		t.Fatalf("re-enable sso: %v", err)
	}
	now = now.Add(time.Minute) // inside 5m backoff window
	// Failed verification on srvB MUST NOT clear backoff on srvA.
	dnsMu.Lock()
	dnsFail["second.test"] = true
	dnsMu.Unlock()
	if w := callB(http.MethodPost, "/api/admin/mail-domains/second.test/verify", fmt.Sprintf(`{"authSecret":%q}`, authSecretB)); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on failed verify, got %d %s", w.Code, w.Body.String())
	}
	dnsMu.Lock()
	dnsFail["second.test"] = false
	dnsMu.Unlock()
	srvA.repairPass(ctx, issuer)
	if _, err := srvA.users.GetBySSOSubIssuer(issuer, subPlurVer); err == nil {
		t.Fatal("failed verify on srvB cleared srvA backoff")
	}
	// Successful plural verify on srvB MUST clear backoff on srvA.
	if w := callB(http.MethodPost, "/api/admin/mail-domains/second.test/verify", fmt.Sprintf(`{"authSecret":%q}`, authSecretB)); w.Code != http.StatusOK {
		t.Fatalf("srvB POST /api/admin/mail-domains/second.test/verify: %d %s", w.Code, w.Body.String())
	}
	srvA.repairPass(ctx, issuer)
	if u, err := srvA.users.GetBySSOSubIssuer(issuer, subPlurVer); err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("plural verify on srvB did not clear srvA backoff: user=%+v err=%v", u, err)
	}

	// 5. Routine background VerifyDomain refresh on an already-established domain
	// MUST NOT clear backoff for permanently refused subjects (Run 21 invariant).
	subBad := "sub-replica-still-bad"
	uBad := scimUser(subBad, "still-bad", true)
	uBad["emails"] = []map[string]any{{"value": "bad@unconfigured.invalid", "primary": true}}
	directoryStatus(t, postDirectory(t, srvA, testSyncKey, "user.created", "ev-rep-bad", 1, uBad))
	srvA.repairPass(ctx, issuer)
	if _, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subBad)); !ok {
		t.Fatal("expected backoff on srvA for unconfigured.invalid")
	}
	if _, err := srvB.nativeDomains.VerifyDomain(ctx, "example.test"); err != nil {
		t.Fatalf("routine VerifyDomain: %v", err)
	}
	now = now.Add(time.Minute)
	srvA.repairPass(ctx, issuer)
	raw, ok := srvA.repairBackoff.Load(repairBackoffKey(issuer, subBad))
	if !ok || raw.(repairBackoffEntry).attempts != 1 {
		t.Fatalf("routine VerifyDomain reset repair backoff: ok=%v entry=%+v", ok, raw)
	}
}
