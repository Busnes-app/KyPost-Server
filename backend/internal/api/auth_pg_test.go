package api

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func seedSharedSSOSession(t *testing.T, srv *Server, u users.User, exportOnly bool) string {
	t.Helper()
	epoch, err := srv.currentSSOEpoch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	idle, _ := srv.sessionLifetimes(Session{ExportOnly: exportOnly})
	tok := "tok-pg-" + u.ID + "-" + time.Now().Format("150405.000000000")
	sess := Session{
		UserID:         u.ID,
		IssuedAt:       now,
		ExpiresAt:      now.Add(idle),
		CSRFToken:      "csrf-" + u.ID,
		SSOKySignOn:    true,
		SSOEpoch:       epoch,
		ExportOnly:     exportOnly,
		CeilingVersion: hostedSessionCeilingVersion,
		SSO: sso.SessionIdentity{
			Issuer:   u.SSOIssuer,
			Subject:  u.SSOSub,
			ClientID: "kypost-client",
		},
	}
	if err := srv.putSharedSession(context.Background(), tok, sess); err != nil {
		t.Fatal(err)
	}
	return tok
}

func callMeJSON(t *testing.T, srv *Server, tok string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Pattern = "GET /api/auth/me"
	req.AddCookie(&http.Cookie{Name: "kypost_session", Value: tok})
	rec := httptest.NewRecorder()
	srv.handleMe(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /api/auth/me body: %v (%s)", err, rec.Body.String())
	}
	return rec.Code, body
}

// TestAuthSnapshotPGParity verifies exact behavioral parity between the
// coalesced PostgreSQL read-only auth snapshot and the unbatched path across
// normal /api/auth/me responses, settings, outbound policy, revocations,
// restore holds, stale/suspended orgs, export-only sessions, and degraded
// tenancy tables for staff accounts.
func TestAuthSnapshotPGParity(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	mountServerDocuments(t, srv)
	srv.UseSharedState(srv.globalStore)

	if !srv.canBatchAuthPG() {
		t.Fatal("expected canBatchAuthPG() to be true on multi-tenant PG table fixture")
	}

	// Enable outbound scanning so FilePolicyFromSnapshot is exercised alongside handleMe.
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")

	// Save non-default user settings for fx.a to verify encrypted table document decoding.
	settingsPath := srv.userSettingsPath(fx.a.ID)
	custom := config.DefaultUserSettings()
	custom.EncryptIncoming = false
	if err := config.SaveUserSettings(settingsPath, custom); err != nil {
		t.Fatal(err)
	}
	// Mint a subscriber ID so both cold and warm userStore paths return a concrete value.
	st, err := srv.userStore(fx.a.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantSubID, err := st.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatal(err)
	}

	tok := seedSharedSSOSession(t, srv, fx.a.User, false)

	// 1. Warm userStore parity against unbatched path.
	codeBatched, bodyBatched := callMeJSON(t, srv, tok)
	if codeBatched != http.StatusOK || bodyBatched["authenticated"] != true {
		t.Fatalf("batched /api/auth/me = %d %v", codeBatched, bodyBatched)
	}
	srv.disableAuthBatchPG = true
	codeUnbatched, bodyUnbatched := callMeJSON(t, srv, tok)
	srv.disableAuthBatchPG = false
	if codeUnbatched != http.StatusOK {
		t.Fatalf("unbatched /api/auth/me = %d %v", codeUnbatched, bodyUnbatched)
	}
	if !reflect.DeepEqual(bodyBatched, bodyUnbatched) {
		t.Fatalf("batched vs unbatched /api/auth/me mismatch:\nbatched:   %#v\nunbatched: %#v", bodyBatched, bodyUnbatched)
	}
	if bodyBatched["subscriberId"] != wantSubID {
		t.Fatalf("subscriberId = %v, want %q", bodyBatched["subscriberId"], wantSubID)
	}
	if _, ok := bodyBatched["keyring"]; !ok {
		t.Fatalf("expected keyring scope in /api/auth/me: %#v", bodyBatched)
	}
	if _, ok := bodyBatched["outboundFiles"]; !ok {
		t.Fatalf("expected outboundFiles in /api/auth/me when scanning enabled: %#v", bodyBatched)
	}

	// 2. Cold userStore fallback parity (evict userStore from in-memory cache).
	srv.userMu.Lock()
	delete(srv.userStores, fx.a.ID)
	srv.userMu.Unlock()
	codeCold, bodyCold := callMeJSON(t, srv, tok)
	if codeCold != http.StatusOK || !reflect.DeepEqual(bodyCold, bodyUnbatched) {
		t.Fatalf("cold userStore /api/auth/me mismatch: code=%d got=%#v want=%#v", codeCold, bodyCold, bodyUnbatched)
	}

	// 3. A stale org cache answers 503 on both paths and keeps the session (matching
	// TestOrgStatusOnEverySurface); it works again once the cache is fresh.
	staleTime := time.Now().Add(-tenancy.StaleAfter - time.Hour).Unix()
	if _, err := srv.tenancy.Exec(`UPDATE orgs SET polled_at = ? WHERE id = ?`, staleTime, orgA); err != nil {
		t.Fatal(err)
	}
	for _, unbatched := range []bool{false, true} {
		srv.disableAuthBatchPG = unbatched
		if code, body := callMeJSON(t, srv, tok); code != http.StatusServiceUnavailable {
			t.Fatalf("stale org (unbatched %v): status=%d body=%#v, want 503", unbatched, code, body)
		}
	}
	srv.disableAuthBatchPG = false
	setOrg(t, srv.tenancy, orgA, suitedir.OrgActive, true, `{}`)
	codeAfterStale, bodyAfterStale := callMeJSON(t, srv, tok)
	if codeAfterStale != http.StatusOK || bodyAfterStale["authenticated"] != true {
		t.Fatalf("session lost to a stale org cache: status=%d body=%#v", codeAfterStale, bodyAfterStale)
	}

	// 4. Restore hold drops the session immediately.
	holdDoc := vol.OpenDocument(filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile))
	if err := holdDoc.Replace([]byte(`{"epoch":"hold-test"}`)); err != nil {
		t.Fatal(err)
	}
	codeHold, bodyHold := callMeJSON(t, srv, tok)
	if codeHold != http.StatusOK || bodyHold["authenticated"] != false {
		t.Fatalf("under restore hold: status=%d body=%#v, want authenticated=false", codeHold, bodyHold)
	}
	if err := holdDoc.Remove(); err != nil {
		t.Fatal(err)
	}
	// Session must have been dropped on disk/PG.
	codeAfterHold, bodyAfterHold := callMeJSON(t, srv, tok)
	if codeAfterHold != http.StatusOK || bodyAfterHold["authenticated"] != false {
		t.Fatalf("dropped session survived after hold cleared: %d %#v", codeAfterHold, bodyAfterHold)
	}

	// 5. Bumped sso_epoch immediately drops an older SSO session (even if the
	// session row itself was inserted concurrently under the prior epoch).
	prevEpoch, err := srv.currentSSOEpoch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.shared.EndSSOSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	tokEpoch := "tok-stale-epoch-" + fx.a.ID
	staleSess := Session{
		UserID:         fx.a.ID,
		IssuedAt:       time.Now(),
		ExpiresAt:      time.Now().Add(hostedSessionIdleTimeout),
		CSRFToken:      "csrf-stale-epoch",
		SSOKySignOn:    true,
		SSOEpoch:       prevEpoch,
		CeilingVersion: hostedSessionCeilingVersion,
		SSO:            sso.SessionIdentity{Issuer: fx.a.SSOIssuer, Subject: fx.a.SSOSub, ClientID: "kypost-client"},
	}
	staleData, err := encodeSession(staleSess)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.shared.PutSession(context.Background(), sessionHash(tokEpoch), fx.a.ID, fx.a.SSOSub, staleData, staleSess.ExpiresAt.UnixMilli(), state.SessionFence{Revocations: math.MaxUint64}); err != nil {
		t.Fatal(err)
	}
	codeEpoch, bodyEpoch := callMeJSON(t, srv, tokEpoch)
	if codeEpoch != http.StatusOK || bodyEpoch["authenticated"] != false {
		t.Fatalf("stale sso_epoch: status=%d body=%#v, want authenticated=false", codeEpoch, bodyEpoch)
	}

	// 6. Export-only session on deletion_scheduled org: refused on a non-export route
	// (GET /api/inbox, keeping session), accepted on export routes (GET /api/auth/me).
	setOrg(t, srv.tenancy, orgB, suitedir.OrgDeletionScheduled, true, `{}`)
	tokExport := seedSharedSSOSession(t, srv, fx.b.User, true)
	reqNonExp := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
	reqNonExp.Pattern = "GET /api/inbox"
	reqNonExp.AddCookie(&http.Cookie{Name: "kypost_session", Value: tokExport})
	if _, ok, err := srv.currentUser(reqNonExp); err != nil || ok {
		t.Fatalf("export-only on GET /api/inbox: ok=%v err=%v, want false nil", ok, err)
	}
	codeExpMe, bodyExpMe := callMeJSON(t, srv, tokExport)
	if codeExpMe != http.StatusOK || bodyExpMe["authenticated"] != true || bodyExpMe["exportOnly"] != true {
		t.Fatalf("export-only on /api/auth/me: %d %#v, want authenticated=true exportOnly=true", codeExpMe, bodyExpMe)
	}
	// A stale cache keeps the export-only session too: 503 on both paths, then it works.
	if _, err := srv.tenancy.Exec(`UPDATE orgs SET polled_at = ? WHERE id = ?`, staleTime, orgB); err != nil {
		t.Fatal(err)
	}
	for _, unbatched := range []bool{false, true} {
		srv.disableAuthBatchPG = unbatched
		if code, body := callMeJSON(t, srv, tokExport); code != http.StatusServiceUnavailable {
			t.Fatalf("export-only, stale org (unbatched %v): status=%d body=%#v, want 503", unbatched, code, body)
		}
	}
	srv.disableAuthBatchPG = false
	setOrg(t, srv.tenancy, orgB, suitedir.OrgDeletionScheduled, true, `{}`)
	if code, body := callMeJSON(t, srv, tokExport); code != http.StatusOK || body["exportOnly"] != true {
		t.Fatalf("export-only session lost to a stale org cache: %d %#v", code, body)
	}

	// 7. A suspended org refuses its session at once and keeps it, on both paths; a deleted
	// one, or an export KyIdentity no longer allows, ends it.
	tokSusp := seedSharedSSOSession(t, srv, fx.a.User, false)
	for _, unbatched := range []bool{false, true} {
		srv.disableAuthBatchPG = unbatched
		setOrg(t, srv.tenancy, orgA, suitedir.OrgSuspended, true, `{}`)
		if code, body := callMeJSON(t, srv, tokSusp); code != http.StatusForbidden || body["code"] != "org_not_active" {
			t.Fatalf("suspended org (unbatched %v): %d %#v, want 403 org_not_active", unbatched, code, body)
		}
		setOrg(t, srv.tenancy, orgA, suitedir.OrgActive, true, `{}`)
		if code, body := callMeJSON(t, srv, tokSusp); code != http.StatusOK || body["authenticated"] != true {
			t.Fatalf("resumed org (unbatched %v): %d %#v", unbatched, code, body)
		}
		setOrg(t, srv.tenancy, orgA, suitedir.OrgDeleted, true, `{}`)
		if code, body := callMeJSON(t, srv, seedSharedSSOSession(t, srv, fx.a.User, false)); code != http.StatusOK || body["authenticated"] != false {
			t.Fatalf("deleted org (unbatched %v): %d %#v", unbatched, code, body)
		}
		setOrg(t, srv.tenancy, orgB, suitedir.OrgSuspended, true, `{}`)
		if code, body := callMeJSON(t, srv, seedSharedSSOSession(t, srv, fx.b.User, true)); code != http.StatusOK || body["authenticated"] != false {
			t.Fatalf("export not allowed (unbatched %v): %d %#v", unbatched, code, body)
		}
		setOrgExport(t, srv.tenancy, orgB, suitedir.OrgSuspended, true, `{}`, true)
		if code, body := callMeJSON(t, srv, seedSharedSSOSession(t, srv, fx.b.User, true)); code != http.StatusOK || body["exportOnly"] != true {
			t.Fatalf("suspended, export allowed (unbatched %v): %d %#v", unbatched, code, body)
		}
	}
	srv.disableAuthBatchPG = false
	setOrg(t, srv.tenancy, orgA, suitedir.OrgActive, true, `{}`)

	// 8. A deactivated user's session ends at once, on both paths, even while the
	// org cache is stale: a confirmed state wins.
	tokDeact := seedSharedSSOSession(t, srv, fx.other.User, false)
	tokDeact2 := seedSharedSSOSession(t, srv, fx.other.User, false)
	if _, err := srv.users.Deactivate(fx.other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tenancy.Exec(`UPDATE orgs SET polled_at = ?`, staleTime); err != nil {
		t.Fatal(err)
	}
	for i, tk := range []string{tokDeact, tokDeact2} {
		srv.disableAuthBatchPG = i == 1
		req := httptest.NewRequest(http.MethodGet, "/api/contacts", nil)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: tk})
		rec := httptest.NewRecorder()
		srv.withAuth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("deactivated user, stale cache (unbatched %v): %d, want 401", i == 1, rec.Code)
		}
		if code, body := callMeJSON(t, srv, tk); code != http.StatusOK || body["authenticated"] != false {
			t.Fatalf("deactivated user's session survived: %d %#v", code, body)
		}
	}
	srv.disableAuthBatchPG = false
	setOrg(t, srv.tenancy, orgA, suitedir.OrgActive, true, `{}`)
	setOrg(t, srv.tenancy, orgB, suitedir.OrgActive, true, `{}`)

	// 9. Staff org remains served via 42P01 fallback when tenancy.orgs is unavailable.
	staffUser, err := srv.users.CreateSSOUserIssuer(srv.ssoStore.Load().IssuerURL, "staffop", users.RoleAdmin, "staff-sub-1", "staffop", "staff@example.test", staffOrg)
	if err != nil {
		t.Fatal(err)
	}
	tokStaff := seedSharedSSOSession(t, srv, staffUser, false)
	if _, err := srv.tenancy.Exec(`ALTER TABLE orgs RENAME TO unavailable_orgs`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = srv.tenancy.Exec(`ALTER TABLE unavailable_orgs RENAME TO orgs`) }()
	codeStaff, bodyStaff := callMeJSON(t, srv, tokStaff)
	if codeStaff != http.StatusOK || bodyStaff["authenticated"] != true {
		t.Fatalf("staff org with unavailable orgs table: %d %#v, want authenticated=true", codeStaff, bodyStaff)
	}
}

// TestHandleMePGCoalescedRoundTrips asserts that warm GET /api/auth/me and
// currentUser on multi-tenant PostgreSQL execute in exactly 1 shared pool
// borrow per request (vs 10+ unbatched) and logs before/after latency.
func TestHandleMePGCoalescedRoundTrips(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fx, _ := newOrgFixture(t)
	srv := fx.srv
	mountServerDocuments(t, srv)
	srv.UseSharedState(srv.globalStore)

	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:11333/checkv2")

	st, err := srv.userStore(fx.a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetOrCreateSubscriberID(); err != nil {
		t.Fatal(err)
	}
	tok := seedSharedSSOSession(t, srv, fx.a.User, false)

	// Warm caches/prepared statements.
	if code, body := callMeJSON(t, srv, tok); code != http.StatusOK || body["authenticated"] != true {
		t.Fatalf("warmup /api/auth/me: %d %#v", code, body)
	}

	const N = 40
	measure := func(disableBatch bool) (acquiresPerReq float64, p50, p95 time.Duration) {
		srv.disableAuthBatchPG = disableBatch
		defer func() { srv.disableAuthBatchPG = false }()
		lat := make([]time.Duration, N)
		before := dbbackend.SharedAcquireCountForTest()
		for i := range N {
			start := time.Now()
			code, body := callMeJSON(t, srv, tok)
			lat[i] = time.Since(start)
			if code != http.StatusOK || body["authenticated"] != true {
				t.Fatalf("disableBatch=%v iter %d: %d %#v", disableBatch, i, code, body)
			}
		}
		after := dbbackend.SharedAcquireCountForTest()
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		return float64(after-before) / float64(N), lat[N/2], lat[(N*95)/100]
	}

	unbatchedAcq, unbatchedP50, unbatchedP95 := measure(true)
	batchedAcq, batchedP50, batchedP95 := measure(false)

	t.Logf("GET /api/auth/me (PG18 table mode, N=%d): unbatched=%.1f acquires/req (p50=%v p95=%v) -> batched=%.1f acquires/req (p50=%v p95=%v)",
		N, unbatchedAcq, unbatchedP50, unbatchedP95, batchedAcq, batchedP50, batchedP95)

	if batchedAcq != 1.0 {
		t.Fatalf("batched GET /api/auth/me acquires/req = %.2f, want exactly 1.0", batchedAcq)
	}
	if unbatchedAcq <= batchedAcq {
		t.Fatalf("expected unbatched acquires/req (%.2f) > batched (%.2f)", unbatchedAcq, batchedAcq)
	}

	// Also assert currentUser alone executes in exactly 1 pool acquire per request.
	beforeCU := dbbackend.SharedAcquireCountForTest()
	for i := range N {
		req := httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil)
		req.Pattern = "GET /api/mailboxes"
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: tok})
		if _, ok, err := srv.currentUser(req); err != nil || !ok {
			t.Fatalf("currentUser iter %d: ok=%v err=%v", i, ok, err)
		}
	}
	afterCU := dbbackend.SharedAcquireCountForTest()
	if got := float64(afterCU-beforeCU) / float64(N); got != 1.0 {
		t.Fatalf("batched currentUser acquires/req = %.2f, want exactly 1.0", got)
	}
}
