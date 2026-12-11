package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func openStateDBForTest(t *testing.T, stateDir string) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(stateDir, "state.db")
	var (
		db  *sql.DB
		err error
	)
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(dbPath, "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("open state db %s: %v", dbPath, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestHostedWebSessionCeiling(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)

	before := time.Now()
	rec := signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-web-1",
		"roles":              []string{},
		"org_id":             orgA,
	})
	cookie := sessionCookieFrom(rec)
	if rec.Code != http.StatusFound || cookie == nil {
		t.Fatalf("multi sign-in: %d cookie=%v", rec.Code, cookie)
	}
	if cookie.MaxAge <= 0 || cookie.MaxAge > int((24*time.Hour).Seconds()) {
		t.Fatalf("hosted kypost_session MaxAge = %d, want in (0, %d]", cookie.MaxAge, int((24 * time.Hour).Seconds()))
	}
	if cookie.Expires.IsZero() || cookie.Expires.After(before.Add(24*time.Hour+10*time.Second)) {
		t.Fatalf("hosted kypost_session Expires = %v, want <= +24h", cookie.Expires)
	}

	sess, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession: ok=%v err=%v", ok, err)
	}
	if got := sess.ExpiresAt.Sub(sess.IssuedAt); got > 8*time.Hour+time.Second || got < 8*time.Hour-time.Second {
		t.Fatalf("hosted initial idle window = %v, want 8h", got)
	}

	// Sliding idle: active after 1h slides ExpiresAt forward to ~now+8h.
	now := time.Now()
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-1 * time.Hour)
		cur.ExpiresAt = now.Add(7 * time.Hour)
		return true
	}); err != nil {
		t.Fatalf("changeSession slide setup: %v", err)
	}
	if !sessionAlive(srv, cookie) {
		t.Fatal("session within 8h idle and 24h abs was rejected")
	}
	slid, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession after slide: ok=%v err=%v", ok, err)
	}
	if slid.ExpiresAt.Before(now.Add(8*time.Hour - 5*time.Second)) {
		t.Fatalf("idle window did not slide: ExpiresAt=%v, want ~now+8h", slid.ExpiresAt)
	}

	// Sliding clamp: at hour 20, ExpiresAt clamps at IssuedAt+24h (not now+8h = hour 28).
	issued20h := now.Add(-20 * time.Hour)
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.IssuedAt = issued20h
		cur.ExpiresAt = now.Add(2 * time.Hour)
		return true
	}); err != nil {
		t.Fatalf("changeSession clamp setup: %v", err)
	}
	if !sessionAlive(srv, cookie) {
		t.Fatal("session at 20h (< 24h abs) was rejected")
	}
	clamped, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession after clamp: ok=%v err=%v", ok, err)
	}
	hardCap := issued20h.Add(24 * time.Hour)
	if clamped.ExpiresAt.After(hardCap.Add(time.Second)) {
		t.Fatalf("slid ExpiresAt=%v exceeded 24h absolute cap %v", clamped.ExpiresAt, hardCap)
	}
	// Repeated requests after clamping must be a no-op write (no exclusive lock / DB write
	// once ExpiresAt is already at IssuedAt+24h), unless another field needs cleanup.
	clampedProbe := clamped
	if srv.advanceSessionOnActivity(&clampedProbe, now.Add(time.Hour)) {
		t.Fatalf("clamped session reported a write on repeated activity: before=%v after=%v", clamped.ExpiresAt, clampedProbe.ExpiresAt)
	}
	if written, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		return srv.advanceSessionOnActivity(cur, now.Add(time.Hour))
	}); err != nil || written {
		t.Fatalf("clamped session wrote on repeated activity: written=%v err=%v", written, err)
	}
	if !sessionAlive(srv, cookie) {
		t.Fatal("repeated request on clamped hosted session was rejected")
	}
	afterRepeat, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession after repeat: ok=%v err=%v", ok, err)
	}
	if !afterRepeat.ExpiresAt.Equal(clamped.ExpiresAt) {
		t.Fatalf("clamped ExpiresAt drifted across repeated request: before=%v after=%v", clamped.ExpiresAt, afterRepeat.ExpiresAt)
	}
	// An expired unclaimed keyring binding on a clamped session still triggers cleanup.
	clampedWithBinding := clamped
	clampedWithBinding.KeyringBinding = &keyringhandoff.Binding{}
	clampedWithBinding.KeyringBindingAt = now.Add(-keyringhandoff.BindingTTL - time.Second)
	if !srv.advanceSessionOnActivity(&clampedWithBinding, now) || clampedWithBinding.KeyringBinding != nil {
		t.Fatal("expired unclaimed keyring binding was not cleared on clamped session")
	}

	// Absolute cap at 24h boundary: even with ExpiresAt in the future, must fail.
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-24 * time.Hour)
		cur.ExpiresAt = now.Add(2 * time.Hour)
		return true
	}); err != nil {
		t.Fatalf("changeSession abs setup: %v", err)
	}
	if sessionAlive(srv, cookie) {
		t.Fatal("hosted session at 24h absolute boundary was still accepted")
	}

	// Idle cap at 8h boundary: fresh IssuedAt, ExpiresAt at now -> rejected.
	rec2 := signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-web-2",
		"roles":              []string{},
		"org_id":             orgA,
	})
	cookie2 := sessionCookieFrom(rec2)
	if _, err := srv.changeSession(context.Background(), cookie2.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-8 * time.Hour)
		cur.ExpiresAt = now
		return true
	}); err != nil {
		t.Fatalf("changeSession idle setup: %v", err)
	}
	if sessionAlive(srv, cookie2) {
		t.Fatal("hosted session at 8h idle boundary was still accepted")
	}

	// Single-tenant behaviour stays unchanged: no cookie MaxAge/Expires, 24h idle / 7d max.
	singleSrv, singleIdP := setupSSOTestServer(t)
	singleIdP.SetClaims(map[string]any{"sub": "solo", "preferred_username": "solo", "sid": "sid-solo", "roles": []string{}})
	singleRec := runSSOFlow(t, singleSrv, singleIdP, nil, false)
	singleCookie := sessionCookieFrom(singleRec)
	if singleCookie == nil {
		t.Fatal("single-tenant sign-in minted no cookie")
	}
	if singleCookie.MaxAge != 0 || !singleCookie.Expires.IsZero() {
		t.Fatalf("single-tenant cookie changed: MaxAge=%d Expires=%v, want 0/zero", singleCookie.MaxAge, singleCookie.Expires)
	}
	if _, err := singleSrv.changeSession(context.Background(), singleCookie.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-36 * time.Hour)
		cur.ExpiresAt = now.Add(20 * time.Hour)
		return true
	}); err != nil {
		t.Fatalf("single changeSession: %v", err)
	}
	if !sessionAlive(singleSrv, singleCookie) {
		t.Fatal("single-tenant session at 36h was rejected; single-tenant must keep 24h/7d")
	}
}

func TestHostedExportOnlySessionOneHourCap(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	setOrg(t, db, orgA, "deletion_scheduled", true, `{}`)

	before := time.Now()
	rec := signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-exp-1",
		"roles":              []string{},
		"org_id":             orgA,
		"export_only":        true,
	})
	cookie := sessionCookieFrom(rec)
	if rec.Code != http.StatusFound || cookie == nil {
		t.Fatalf("export-only sign-in: %d cookie=%v", rec.Code, cookie)
	}
	if cookie.MaxAge <= 0 || cookie.MaxAge > int(time.Hour.Seconds()) {
		t.Fatalf("export-only cookie MaxAge = %d, want in (0, 3600]", cookie.MaxAge)
	}
	if cookie.Expires.IsZero() || cookie.Expires.After(before.Add(time.Hour+10*time.Second)) {
		t.Fatalf("export-only cookie Expires = %v, want <= +1h", cookie.Expires)
	}

	sess, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession: ok=%v err=%v", ok, err)
	}
	if got := sess.ExpiresAt.Sub(sess.IssuedAt); got > time.Hour+time.Second || got < time.Hour-time.Second {
		t.Fatalf("export-only lifetime = %v, want 1h", got)
	}

	// Active at 30m: allowed on /api/mailboxes and must NOT slide past IssuedAt+1h.
	now := time.Now()
	issued30m := now.Add(-30 * time.Minute)
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.IssuedAt = issued30m
		cur.ExpiresAt = issued30m.Add(time.Hour)
		return true
	}); err != nil {
		t.Fatalf("changeSession: %v", err)
	}
	callMailboxes := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return w.Code
	}
	if code := callMailboxes(); code == http.StatusUnauthorized {
		t.Fatalf("export-only /api/mailboxes at 30m: got 401, want admitted")
	}
	after, _, _ := srv.lookupSession(context.Background(), cookie.Value)
	if after.ExpiresAt.After(issued30m.Add(time.Hour + time.Second)) {
		t.Fatalf("export-only session slid past 1h cap: %v", after.ExpiresAt)
	}

	// At 1h boundary: rejected even if ExpiresAt were pushed out.
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-time.Hour)
		cur.ExpiresAt = now.Add(30 * time.Minute)
		return true
	}); err != nil {
		t.Fatalf("changeSession 1h: %v", err)
	}
	if code := callMailboxes(); code != http.StatusUnauthorized {
		t.Fatalf("export-only /api/mailboxes at 1h boundary: got %d, want 401", code)
	}
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie)
	meW := httptest.NewRecorder()
	srv.routes().ServeHTTP(meW, meReq)
	if strings.Contains(meW.Body.String(), `"exportOnly":true`) || strings.Contains(meW.Body.String(), `"authenticated":true`) {
		t.Fatalf("export-only /api/auth/me after 1h boundary still authenticated: %s", meW.Body)
	}
}

func TestHostedNativeDeviceCeilingAndBackchannelLogout(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	srv.pairingSecret = "test-pairing-secret-for-ceiling"
	srv.serverBaseURL = "https://mail.example.test"

	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), "alice")
	if err != nil {
		t.Fatalf("GetBySSOSubIssuer: %v", err)
	}
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatalf("userStore: %v", err)
	}
	subID, err := store.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatalf("subscriberID: %v", err)
	}
	srv.userMu.Lock()
	srv.subIndex[subID] = u.ID
	srv.userMu.Unlock()

	pairDirectWithSSO := func(pushTok string, ssoID *sso.SessionIdentity) (string, string) {
		t.Helper()
		pt, _, err := srv.mintPairingTokenWithSSO(subID, pairingPurposeNativeDevice, time.Minute, true, ssoID)
		if err != nil {
			t.Fatalf("mintPairingTokenWithSSO: %v", err)
		}
		body, _ := json.Marshal(map[string]any{
			"subscriberId": subID,
			"pairingToken": pt,
			"deviceToken":  pushTok,
			"platform":     "android",
			"deviceName":   "Pixel",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.handleNotificationNativeRegister(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("register(%s): %d %s", pushTok, w.Code, w.Body)
		}
		var out struct {
			DeviceID     string `json:"deviceId"`
			DeviceSecret string `json:"deviceSecret"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.DeviceID == "" || out.DeviceSecret == "" {
			t.Fatalf("decode register(%s): %v %s", pushTok, err, w.Body)
		}
		return out.DeviceID, out.DeviceSecret
	}
	authDevice := func(id, secret string) bool {
		req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
		setDeviceHeaders(req, id, secret)
		_, _, ok, _ := srv.deviceAuthFromRequest(req)
		return ok
	}

	// Newly paired hosted device gets 14d idle / 30d hard cap and slides on activity (clamped at hard cap).
	clientID := srv.ssoStore.Load().ClientID
	sso1 := &sso.SessionIdentity{Issuer: idp.URL(), ClientID: clientID, Subject: "alice", SessionID: "sid-dev-1", IssuedAt: time.Now().UTC().Truncate(time.Second)}
	dev1ID, dev1Sec := pairDirectWithSSO("fcm-token-dev-1", sso1)
	dev1, found, err := store.GetNativeDevice(dev1ID)
	if err != nil || !found {
		t.Fatalf("GetNativeDevice(%s): found=%v err=%v", dev1ID, found, err)
	}
	nowUnix := time.Now().UTC().Unix()
	if got := dev1.ExpiresAt - nowUnix; got < int64((14*24*time.Hour-time.Minute)/time.Second) || got > int64((14*24*time.Hour+time.Minute)/time.Second) {
		t.Fatalf("hosted device initial idle delta = %ds, want ~14d", got)
	}
	if got := dev1.HardExpiresAt - nowUnix; got < int64((30*24*time.Hour-time.Minute)/time.Second) || got > int64((30*24*time.Hour+time.Minute)/time.Second) {
		t.Fatalf("hosted device initial hard delta = %ds, want ~30d", got)
	}

	// Slide idle window and clamp to HardExpiresAt (at day 25, idle clamps to +5d hard cap, not +14d).
	uDB := openStateDBForTest(t, srv.userStateDir(u.ID))
	hardIn5d := time.Now().UTC().Add(5 * 24 * time.Hour).Unix()
	idleIn1d := time.Now().UTC().Add(24 * time.Hour).Unix()
	if _, err := uDB.Exec(`UPDATE native_devices SET expires_at = ?, hard_expires_at = ? WHERE device_id = ?`, idleIn1d, hardIn5d, dev1ID); err != nil {
		t.Fatalf("update dev1 clamp: %v", err)
	}
	if !authDevice(dev1ID, dev1Sec) {
		t.Fatal("device within 14d idle / 30d hard was rejected")
	}
	dev1After, _, _ := store.GetNativeDevice(dev1ID)
	if dev1After.ExpiresAt != hardIn5d {
		t.Fatalf("slid ExpiresAt = %d, want clamped hard cap %d", dev1After.ExpiresAt, hardIn5d)
	}

	// Exact 14d idle boundary: expires_at == now -> rejected.
	if _, err := uDB.Exec(`UPDATE native_devices SET expires_at = ?, hard_expires_at = ? WHERE device_id = ?`,
		time.Now().UTC().Unix(), time.Now().UTC().Add(10*24*time.Hour).Unix(), dev1ID); err != nil {
		t.Fatalf("update dev1 idle boundary: %v", err)
	}
	if authDevice(dev1ID, dev1Sec) {
		t.Fatal("hosted device at 14d idle boundary was still accepted")
	}

	// Exact 30d hard boundary: hard_expires_at == now (even with expires_at in future) -> rejected.
	if _, err := uDB.Exec(`UPDATE native_devices SET expires_at = ?, hard_expires_at = ? WHERE device_id = ?`,
		time.Now().UTC().Add(10*24*time.Hour).Unix(), time.Now().UTC().Unix(), dev1ID); err != nil {
		t.Fatalf("update dev1 hard boundary: %v", err)
	}
	if authDevice(dev1ID, dev1Sec) {
		t.Fatal("hosted device at 30d hard boundary was still accepted")
	}

	// Restore dev1 to live window and pair dev2 under sid-dev-2, then test SSO back-channel logout.
	if _, err := uDB.Exec(`UPDATE native_devices SET expires_at = ?, hard_expires_at = ? WHERE device_id = ?`,
		time.Now().UTC().Add(14*24*time.Hour).Unix(), time.Now().UTC().Add(30*24*time.Hour).Unix(), dev1ID); err != nil {
		t.Fatalf("restore dev1: %v", err)
	}
	sso2 := &sso.SessionIdentity{Issuer: idp.URL(), ClientID: clientID, Subject: "alice", SessionID: "sid-dev-2", IssuedAt: time.Now().UTC().Truncate(time.Second)}
	dev2ID, dev2Sec := pairDirectWithSSO("fcm-token-dev-2", sso2)
	if !authDevice(dev1ID, dev1Sec) || !authDevice(dev2ID, dev2Sec) {
		t.Fatal("expected both dev1 and dev2 live before logout")
	}

	// Back-channel logout for sid-dev-1 revokes ONLY dev1, leaving dev2 intact.
	if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-dev-1", func(c map[string]any) { c["org_id"] = orgA }))); rec.Code != http.StatusOK {
		t.Fatalf("sid-dev-1 logout: %d %s", rec.Code, rec.Body)
	}
	if authDevice(dev1ID, dev1Sec) {
		t.Fatal("dev1 survived back-channel logout for sid-dev-1")
	}
	if !authDevice(dev2ID, dev2Sec) {
		t.Fatal("dev2 was wrongly revoked by sid-dev-1 logout")
	}

	// In-flight pairing token for already-logged-out sid-dev-1 must be refused on register.
	ptLoggedOut, _, err := srv.mintPairingTokenWithSSO(subID, pairingPurposeNativeDevice, time.Minute, true, sso1)
	if err != nil {
		t.Fatal(err)
	}
	regBody, _ := json.Marshal(map[string]any{"subscriberId": subID, "pairingToken": ptLoggedOut, "deviceToken": "fcm-token-late", "platform": "android"})
	regW := httptest.NewRecorder()
	srv.handleNotificationNativeRegister(regW, httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", strings.NewReader(string(regBody))))
	if regW.Code != http.StatusUnauthorized {
		t.Fatalf("register with logged-out SSO pairing token: %d, want 401", regW.Code)
	}

	// Subject-wide back-channel logout revokes dev2 as well.
	time.Sleep(1100 * time.Millisecond)
	if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "", func(c map[string]any) { c["org_id"] = orgA }))); rec.Code != http.StatusOK {
		t.Fatalf("subject-wide logout: %d %s", rec.Code, rec.Body)
	}
	if authDevice(dev2ID, dev2Sec) {
		t.Fatal("dev2 survived subject-wide back-channel logout")
	}

	// Pre-existing legacy hosted devices without expires_at/hard_expires_at fall back to RegisteredAt+30d / UpdatedAt+14d.
	seedLegacy := func(id string, regAgo, updAgo time.Duration) string {
		t.Helper()
		secret := "secret-" + id
		now := time.Now().UTC()
		if err := store.UpsertNativeDeviceByID(state.NativeDevice{
			DeviceID:   id,
			Platform:   "android",
			PushToken:  "tok-" + id,
			UserID:     u.ID,
			SecretHash: users.HashDeviceSecret(secret),
		}); err != nil {
			t.Fatalf("seed legacy %s: %v", id, err)
		}
		if _, err := uDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ?, expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`,
			now.Add(-regAgo).Format(time.RFC3339), now.Add(-updAgo).Format(time.RFC3339), id); err != nil {
			t.Fatalf("backdate legacy %s: %v", id, err)
		}
		srv.userMu.Lock()
		srv.deviceIndex[id] = u.ID
		srv.userMu.Unlock()
		return secret
	}
	if authDevice("dev-old-abs", seedLegacy("dev-old-abs", 31*24*time.Hour, time.Hour)) {
		t.Fatal("legacy hosted native device > 30d absolute was still accepted")
	}
	if authDevice("dev-old-idle", seedLegacy("dev-old-idle", 20*24*time.Hour, 15*24*time.Hour)) {
		t.Fatal("legacy hosted native device > 14d idle was still accepted")
	}
	if !authDevice("dev-fresh", seedLegacy("dev-fresh", 5*24*time.Hour, 24*time.Hour)) {
		t.Fatal("active legacy hosted native device within 14d/30d was rejected")
	}

	// Single-tenant device aged 100d / 100d idle stays accepted (unchanged).
	singleSrv := newTestServer(t)
	su, err := singleSrv.users.Create(context.Background(), "single-dev-user", "single-dev-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create single user: %v", err)
	}
	sDeviceID, singleSecret := pairNativeDevice(t, singleSrv, su.ID, "dev-single-old")
	oldTS := time.Now().UTC().Add(-100 * 24 * time.Hour).Format(time.RFC3339)
	sDB := openStateDBForTest(t, singleSrv.userStateDir(su.ID))
	if _, err := sDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ? WHERE device_id = ?`, oldTS, oldTS, sDeviceID); err != nil {
		t.Fatalf("backdate single device: %v", err)
	}
	sReq := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(sReq, sDeviceID, singleSecret)
	if _, _, ok, _ := singleSrv.deviceAuthFromRequest(sReq); !ok {
		t.Fatal("single-tenant native device aged 100d was rejected; single-tenant must stay unchanged")
	}
}

func TestHostedAgentTokenCeilingBackfillAndRenew(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	rec := signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-agent-1",
		"roles":              []string{},
		"org_id":             orgA,
	})
	cookie := sessionCookieFrom(rec)
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), "alice")
	if err != nil {
		t.Fatalf("user: %v", err)
	}

	// Seed two legacy tokens (expires_at = 0): one 120d old (gets now+90d), one 30d old (gets created_at+90d = now+60d).
	oldID, _, oldHash, err := newAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	midID, _, midHash, err := newAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := srv.globalStore.CreateAgentToken(context.Background(), state.AgentToken{
		ID:        oldID,
		UserID:    u.ID,
		Label:     "LegacyOld",
		Hash:      oldHash,
		Scope:     state.AgentScopeRead,
		CreatedAt: now.Add(-120 * 24 * time.Hour).Unix(),
	}, maxAgentTokensPerUser); err != nil {
		t.Fatalf("seed legacy old token: %v", err)
	}
	_ = srv.globalStore.TouchAgentToken(context.Background(), oldID, now.Add(-time.Hour).Unix())
	if err := srv.globalStore.CreateAgentToken(context.Background(), state.AgentToken{
		ID:        midID,
		UserID:    u.ID,
		Label:     "LegacyMid",
		Hash:      midHash,
		Scope:     state.AgentScopeRead,
		CreatedAt: now.Add(-30 * 24 * time.Hour).Unix(),
	}, maxAgentTokensPerUser); err != nil {
		t.Fatalf("seed legacy mid token: %v", err)
	}

	// GET /api/agent-tokens backfills both cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/agent-tokens", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/agent-tokens: %d %s", w.Code, w.Body)
	}
	var listResp struct {
		Tokens []struct {
			ID        string     `json:"id"`
			ExpiresAt *time.Time `json:"expiresAt"`
			Expired   bool       `json:"expired"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	byID := map[string]struct {
		exp     *time.Time
		expired bool
	}{}
	for _, tok := range listResp.Tokens {
		byID[tok.ID] = struct {
			exp     *time.Time
			expired bool
		}{tok.ExpiresAt, tok.Expired}
	}
	if got := byID[oldID]; got.exp == nil || got.expired || got.exp.Sub(now) < 89*24*time.Hour || got.exp.Sub(now) > 91*24*time.Hour {
		t.Fatalf("legacy 120d token backfill = %+v, want ~now+90d & not expired", got)
	}
	if got := byID[midID]; got.exp == nil || got.expired || got.exp.Sub(now) < 59*24*time.Hour || got.exp.Sub(now) > 61*24*time.Hour {
		t.Fatalf("legacy 30d token backfill = %+v, want ~now+60d & not expired", got)
	}

	// Seed an actively-used token that HAS reached its 90d absolute expiry: /mcp must refuse 401,
	// yet the row stays visible in GET /api/agent-tokens with expired=true so the user sees why.
	expID, expRaw, expHash, err := newAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.globalStore.CreateAgentToken(context.Background(), state.AgentToken{
		ID:        expID,
		UserID:    u.ID,
		Label:     "ExpiredActive",
		Hash:      expHash,
		Scope:     state.AgentScopeRead,
		CreatedAt: now.Add(-91 * 24 * time.Hour).Unix(),
		ExpiresAt: now.Add(-time.Minute).Unix(),
	}, maxAgentTokensPerUser); err != nil {
		t.Fatalf("seed expired token: %v", err)
	}
	_ = srv.globalStore.TouchAgentToken(context.Background(), expID, now.Add(-time.Hour).Unix())

	callMCP := func(bearer string) int {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("Content-Type", "application/json")
		rw := httptest.NewRecorder()
		srv.routes().ServeHTTP(rw, r)
		return rw.Code
	}
	if code := callMCP(expRaw); code != http.StatusUnauthorized {
		t.Fatalf("absolute-expired hosted kp_ token on /mcp: got %d, want 401", code)
	}
	// Still listed with expired=true.
	req2 := httptest.NewRequest(http.MethodGet, "/api/agent-tokens", nil)
	req2.AddCookie(cookie)
	w2 := httptest.NewRecorder()
	srv.routes().ServeHTTP(w2, req2)
	if !strings.Contains(w2.Body.String(), `"id":"`+expID+`"`) || !strings.Contains(w2.Body.String(), `"expired":true`) {
		t.Fatalf("expired hosted token disappeared or missing expired=true: %s", w2.Body)
	}

	// Renew rotates secret and resets expiry to now+90d; old secret stays 401, new secret works.
	// Use a password-capable multi-tenant user or local step-up on a multi-tenant server.
	uPass := "alice-stepup-pass-long"
	if _, err := srv.users.SetPassword(context.Background(), u.ID, uPass, false, nil); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	// Switch session off KySignOn so confirmActor verifies authSecret directly in this unit test.
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.SSOKySignOn = false
		return true
	}); err != nil {
		t.Fatal(err)
	}
	sess, _, _ := srv.lookupSession(context.Background(), cookie.Value)
	renewBody, _ := json.Marshal(map[string]any{"authSecret": testAuthSecret(srv, u.Username, uPass)})
	renewReq := httptest.NewRequest(http.MethodPost, "/api/agent-tokens/"+expID+"/renew", strings.NewReader(string(renewBody)))
	renewReq.AddCookie(cookie)
	renewReq.AddCookie(&http.Cookie{Name: "csrf_token", Value: sess.CSRFToken})
	renewReq.Header.Set("X-CSRF-Token", sess.CSRFToken)
	renewReq.Header.Set("Content-Type", "application/json")
	renewW := httptest.NewRecorder()
	srv.routes().ServeHTTP(renewW, renewReq)
	if renewW.Code != http.StatusOK {
		t.Fatalf("POST /api/agent-tokens/{id}/renew: %d %s", renewW.Code, renewW.Body)
	}
	var renewed struct {
		Token      string `json:"token"`
		AgentToken struct {
			ID        string     `json:"id"`
			ExpiresAt *time.Time `json:"expiresAt"`
			Expired   bool       `json:"expired"`
		} `json:"agentToken"`
	}
	if err := json.Unmarshal(renewW.Body.Bytes(), &renewed); err != nil || renewed.Token == "" || renewed.Token == expRaw {
		t.Fatalf("renew response invalid: err=%v body=%s", err, renewW.Body)
	}
	if renewed.AgentToken.Expired || renewed.AgentToken.ExpiresAt == nil || renewed.AgentToken.ExpiresAt.Sub(now) < 89*24*time.Hour {
		t.Fatalf("renewed expiresAt invalid: %+v", renewed.AgentToken)
	}
	if code := callMCP(expRaw); code != http.StatusUnauthorized {
		t.Fatalf("old secret after renew: got %d, want 401", code)
	}
	if code := callMCP(renewed.Token); code == http.StatusUnauthorized {
		t.Fatalf("new renewed secret on /mcp: got 401, want admitted")
	}

	// Single-tenant token created 120d ago (used 1h ago) has no expiresAt and stays accepted on /mcp.
	singleSrv := newTestServer(t)
	su, err := singleSrv.users.Create(context.Background(), "single-agent", "single-agent-password", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	sTok, _ := mintSessionForTest(singleSrv, su.ID)
	sID, sRaw, sHash, err := newAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := singleSrv.globalStore.CreateAgentToken(context.Background(), state.AgentToken{
		ID:        sID,
		UserID:    su.ID,
		Label:     "SingleOld",
		Hash:      sHash,
		Scope:     state.AgentScopeRead,
		CreatedAt: now.Add(-120 * 24 * time.Hour).Unix(),
	}, maxAgentTokensPerUser); err != nil {
		t.Fatal(err)
	}
	_ = singleSrv.globalStore.TouchAgentToken(context.Background(), sID, now.Add(-time.Hour).Unix())
	sListReq := httptest.NewRequest(http.MethodGet, "/api/agent-tokens", nil)
	sListReq.AddCookie(&http.Cookie{Name: "kypost_session", Value: sTok})
	sListW := httptest.NewRecorder()
	singleSrv.routes().ServeHTTP(sListW, sListReq)
	if strings.Contains(sListW.Body.String(), `"expiresAt"`) || strings.Contains(sListW.Body.String(), `"expired"`) {
		t.Fatalf("single-tenant agent token list gained hosted expiry fields: %s", sListW.Body)
	}
	sMCPReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	sMCPReq.Header.Set("Authorization", "Bearer "+sRaw)
	sMCPReq.Header.Set("Content-Type", "application/json")
	sMCPW := httptest.NewRecorder()
	singleSrv.routes().ServeHTTP(sMCPW, sMCPReq)
	if sMCPW.Code == http.StatusUnauthorized {
		t.Fatalf("single-tenant active 120d agent token was rejected on /mcp: %d %s", sMCPW.Code, sMCPW.Body)
	}
}

func TestHostedCardDAVPasswordCeilingAndBackfill(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	cookie := sessionCookieFrom(signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-dav-1",
		"roles":              []string{},
		"org_id":             orgA,
	}))
	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), "alice")
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	rawPass := "legacy-carddav-secret-123456"
	hash, err := users.HashPassword(context.Background(), rawPass)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	now := time.Now().UTC()

	// 1) Legacy file 120d old without expiresAt -> backfilled to now+90d (never silently invalid).
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: now.Add(-120 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("writeDAVPassword: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/contacts/dav-password", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/contacts/dav-password: %d %s", w.Code, w.Body)
	}
	var got struct {
		Configured bool   `json:"configured"`
		ExpiresAt  string `json:"expiresAt"`
		Expired    bool   `json:"expired"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode dav status: %v", err)
	}
	if !got.Configured || got.ExpiresAt == "" || got.Expired {
		t.Fatalf("hosted legacy CardDAV backfill status = %+v, want configured + non-empty expiresAt + not expired", got)
	}
	expTime, err := time.Parse(time.RFC3339, got.ExpiresAt)
	if err != nil || expTime.Sub(now) < 89*24*time.Hour || expTime.Sub(now) > 91*24*time.Hour {
		t.Fatalf("legacy CardDAV backfilled expiresAt = %q (err=%v), want ~now+90d", got.ExpiresAt, err)
	}

	// 2) Legacy file 30d old without expiresAt -> backfilled to created_at+90d (~now+60d) and authenticates on /dav/.
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("writeDAVPassword 30d: %v", err)
	}
	srv.davCredentials.invalidateUser(u.Username)
	davReq := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davReq.SetBasicAuth(u.Username, rawPass)
	davW := httptest.NewRecorder()
	srv.routes().ServeHTTP(davW, davReq)
	if davW.Code == http.StatusUnauthorized {
		t.Fatalf("active 30d legacy hosted CardDAV password rejected on /dav/: %d", davW.Code)
	}
	pf, exists, err := srv.readDAVPassword(u.ID)
	if err != nil || !exists || pf.ExpiresAt == "" {
		t.Fatalf("30d legacy CardDAV password not backfilled on auth: exists=%v err=%v pf=%+v", exists, err, pf)
	}
	exp30, err := time.Parse(time.RFC3339, pf.ExpiresAt)
	if err != nil || exp30.Sub(now) < 59*24*time.Hour || exp30.Sub(now) > 61*24*time.Hour {
		t.Fatalf("30d legacy CardDAV backfilled expiresAt = %q, want ~now+60d", pf.ExpiresAt)
	}

	// 3) Expired CardDAV password must be rejected on /dav/ with 401 and reported expired=true on GET.
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: now.Add(-100 * 24 * time.Hour).Format(time.RFC3339),
		ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("write expired dav: %v", err)
	}
	srv.davCredentials.invalidateUser(u.Username)
	davReq2 := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davReq2.SetBasicAuth(u.Username, rawPass)
	davW2 := httptest.NewRecorder()
	srv.routes().ServeHTTP(davW2, davReq2)
	if davW2.Code != http.StatusUnauthorized {
		t.Fatalf("expired hosted CardDAV password: got %d, want 401", davW2.Code)
	}
	reqExp := httptest.NewRequest(http.MethodGet, "/api/contacts/dav-password", nil)
	reqExp.AddCookie(cookie)
	wExp := httptest.NewRecorder()
	srv.routes().ServeHTTP(wExp, reqExp)
	if !strings.Contains(wExp.Body.String(), `"expired":true`) {
		t.Fatalf("GET /api/contacts/dav-password for expired password missing expired=true: %s", wExp.Body)
	}

	// 4) Single-tenant CardDAV password aged 120d omits expiresAt/expired and stays accepted.
	singleSrv := newTestServer(t)
	su, err := singleSrv.users.Create(context.Background(), "single-dav", "single-dav-password", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	sTok, _ := mintSessionForTest(singleSrv, su.ID)
	if err := singleSrv.writeDAVPassword(su.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: now.Add(-120 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	sGet := httptest.NewRequest(http.MethodGet, "/api/contacts/dav-password", nil)
	sGet.AddCookie(&http.Cookie{Name: "kypost_session", Value: sTok})
	sGetW := httptest.NewRecorder()
	singleSrv.routes().ServeHTTP(sGetW, sGet)
	if strings.Contains(sGetW.Body.String(), `"expiresAt"`) || strings.Contains(sGetW.Body.String(), `"expired"`) {
		t.Fatalf("single-tenant dav-password status gained hosted expiry fields: %s", sGetW.Body)
	}
	sDav := httptest.NewRequest("PROPFIND", "/dav/"+su.Username+"/contacts/", nil)
	sDav.SetBasicAuth(su.Username, rawPass)
	sDavW := httptest.NewRecorder()
	singleSrv.routes().ServeHTTP(sDavW, sDav)
	if sDavW.Code == http.StatusUnauthorized {
		t.Fatalf("single-tenant 120d CardDAV password rejected: %d", sDavW.Code)
	}
}
