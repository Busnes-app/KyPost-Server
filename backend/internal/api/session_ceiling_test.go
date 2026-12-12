package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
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

	// Seed an unused legacy token created 120d ago (idle limit already passed 30d ago):
	// backfill sets expires_at = now+90d, yet GET /api/agent-tokens must still mark it expired
	// because its idle deadline (revokeAfter) has already passed.
	idleOldID, _, idleOldHash, err := newAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.globalStore.CreateAgentToken(context.Background(), state.AgentToken{
		ID:        idleOldID,
		UserID:    u.ID,
		Label:     "LegacyIdleExpired",
		Hash:      idleOldHash,
		Scope:     state.AgentScopeRead,
		CreatedAt: now.Add(-120 * 24 * time.Hour).Unix(),
	}, maxAgentTokensPerUser); err != nil {
		t.Fatalf("seed legacy idle-expired token: %v", err)
	}

	// GET /api/agent-tokens backfills cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/agent-tokens", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/agent-tokens: %d %s", w.Code, w.Body)
	}
	var listResp struct {
		Tokens []struct {
			ID          string     `json:"id"`
			RevokeAfter time.Time  `json:"revokeAfter"`
			ExpiresAt   *time.Time `json:"expiresAt"`
			Expired     bool       `json:"expired"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	byID := map[string]struct {
		revokeAfter time.Time
		exp         *time.Time
		expired     bool
	}{}
	for _, tok := range listResp.Tokens {
		byID[tok.ID] = struct {
			revokeAfter time.Time
			exp         *time.Time
			expired     bool
		}{tok.RevokeAfter, tok.ExpiresAt, tok.Expired}
	}
	if got := byID[oldID]; got.exp == nil || got.expired || got.exp.Sub(now) < 89*24*time.Hour || got.exp.Sub(now) > 91*24*time.Hour {
		t.Fatalf("legacy 120d token backfill = %+v, want ~now+90d & not expired", got)
	}
	if got := byID[midID]; got.exp == nil || got.expired || got.exp.Sub(now) < 59*24*time.Hour || got.exp.Sub(now) > 61*24*time.Hour {
		t.Fatalf("legacy 30d token backfill = %+v, want ~now+60d & not expired", got)
	}
	if got := byID[idleOldID]; got.exp == nil || !got.expired || !got.revokeAfter.Before(now) {
		t.Fatalf("unused 120d legacy token = %+v, want expired=true and revokeAfter < now", got)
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

	// 4) Dormant legacy password created 120d before migration, first accessed >90d after migration:
	// must be rejected on /dav/ and reported expired=true on GET without extending expiresAt.
	migrationTime := now.Truncate(time.Second)
	afterGrace := migrationTime.Add(91 * 24 * time.Hour)
	srv.davNow = func() time.Time { return afterGrace }
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: migrationTime.Add(-120 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("write dormant 120d dav: %v", err)
	}
	srv.davCredentials.invalidateUser(u.Username)
	davDormant := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davDormant.SetBasicAuth(u.Username, rawPass)
	davDormantW := httptest.NewRecorder()
	srv.routes().ServeHTTP(davDormantW, davDormant)
	if davDormantW.Code != http.StatusUnauthorized {
		t.Fatalf("dormant 120d legacy CardDAV password accessed 91d after migration: got %d, want 401", davDormantW.Code)
	}
	pfDormant, existsDormant, err := srv.readDAVPassword(u.ID)
	if err != nil || !existsDormant {
		t.Fatalf("readDAVPassword dormant: exists=%v err=%v", existsDormant, err)
	}
	if pfDormant.ExpiresAt != "" {
		expDormant, err := time.Parse(time.RFC3339, pfDormant.ExpiresAt)
		if err != nil || expDormant.After(migrationTime.Add(90*24*time.Hour+time.Minute)) {
			t.Fatalf("dormant legacy CardDAV password extended expiresAt to %q (migration=%v)", pfDormant.ExpiresAt, migrationTime)
		}
	}
	reqDormant := httptest.NewRequest(http.MethodGet, "/api/contacts/dav-password", nil)
	reqDormant.AddCookie(cookie)
	wDormant := httptest.NewRecorder()
	srv.routes().ServeHTTP(wDormant, reqDormant)
	if wDormant.Code != http.StatusOK {
		t.Fatalf("GET /api/contacts/dav-password for dormant expired password: %d %s", wDormant.Code, wDormant.Body)
	}
	var gotDormant struct {
		Configured bool   `json:"configured"`
		ExpiresAt  string `json:"expiresAt"`
		Expired    bool   `json:"expired"`
	}
	if err := json.Unmarshal(wDormant.Body.Bytes(), &gotDormant); err != nil {
		t.Fatalf("decode dormant dav status: %v", err)
	}
	if !gotDormant.Configured || !gotDormant.Expired || gotDormant.ExpiresAt == "" {
		t.Fatalf("GET dormant expired CardDAV status = %+v, want configured+expired+expiresAt", gotDormant)
	}
	expDormantUI, err := time.Parse(time.RFC3339, gotDormant.ExpiresAt)
	if err != nil || expDormantUI.After(migrationTime.Add(90*24*time.Hour+time.Minute)) {
		t.Fatalf("GET dormant expired CardDAV expiresAt = %q, want anchored to migration+90d (~%v)", gotDormant.ExpiresAt, migrationTime.Add(90*24*time.Hour))
	}

	// 5) Dormant legacy password created 30d before migration, first accessed 61d after migration
	// (past createdAt+90d = migration+60d): must be rejected without extending expiry.
	after61d := migrationTime.Add(61 * 24 * time.Hour)
	srv.davNow = func() time.Time { return after61d }
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: migrationTime.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("write dormant 30d dav: %v", err)
	}
	srv.davCredentials.invalidateUser(u.Username)
	davDormant30 := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davDormant30.SetBasicAuth(u.Username, rawPass)
	davDormant30W := httptest.NewRecorder()
	srv.routes().ServeHTTP(davDormant30W, davDormant30)
	if davDormant30W.Code != http.StatusUnauthorized {
		t.Fatalf("dormant 30d legacy CardDAV password accessed 61d after migration: got %d, want 401", davDormant30W.Code)
	}
	pfDormant30, existsDormant30, err := srv.readDAVPassword(u.ID)
	if err != nil || !existsDormant30 {
		t.Fatalf("readDAVPassword dormant 30d: exists=%v err=%v", existsDormant30, err)
	}
	if pfDormant30.ExpiresAt != "" {
		exp30Dormant, err := time.Parse(time.RFC3339, pfDormant30.ExpiresAt)
		if err != nil || exp30Dormant.After(migrationTime.Add(60*24*time.Hour+time.Minute)) {
			t.Fatalf("dormant 30d legacy CardDAV extended expiresAt to %q (want <= migration+60d)", pfDormant30.ExpiresAt)
		}
	}

	// 6) Legacy password created 120d before migration accessed 10d after migration (within grace):
	// accepted and backfilled to migration+90d (NOT now+90d = migration+100d), then rejected at 91d
	// even without clearing the in-memory credential cache.
	day10 := migrationTime.Add(10 * 24 * time.Hour)
	srv.davNow = func() time.Time { return day10 }
	if err := srv.writeDAVPassword(u.ID, davPasswordFile{
		Hash:      hash,
		CreatedAt: migrationTime.Add(-120 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("write grace 120d dav: %v", err)
	}
	srv.davCredentials.invalidateUser(u.Username)
	davGrace := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davGrace.SetBasicAuth(u.Username, rawPass)
	davGraceW := httptest.NewRecorder()
	srv.routes().ServeHTTP(davGraceW, davGrace)
	if davGraceW.Code == http.StatusUnauthorized {
		t.Fatalf("120d legacy CardDAV password accessed 10d after migration rejected: %d", davGraceW.Code)
	}
	pfGrace, existsGrace, err := srv.readDAVPassword(u.ID)
	if err != nil || !existsGrace || pfGrace.ExpiresAt == "" {
		t.Fatalf("120d legacy CardDAV password not backfilled at day 10: exists=%v err=%v pf=%+v", existsGrace, err, pfGrace)
	}
	expGrace, err := time.Parse(time.RFC3339, pfGrace.ExpiresAt)
	if err != nil || expGrace.Sub(migrationTime) < 89*24*time.Hour || expGrace.Sub(migrationTime) > 90*24*time.Hour+time.Minute {
		t.Fatalf("120d legacy CardDAV accessed at day 10 got expiresAt=%q, want migration+90d (~%v), not now+90d", pfGrace.ExpiresAt, migrationTime.Add(90*24*time.Hour))
	}
	srv.davNow = func() time.Time { return afterGrace }
	davPostGrace := httptest.NewRequest("PROPFIND", "/dav/"+u.Username+"/contacts/", nil)
	davPostGrace.SetBasicAuth(u.Username, rawPass)
	davPostGraceW := httptest.NewRecorder()
	srv.routes().ServeHTTP(davPostGraceW, davPostGrace)
	if davPostGraceW.Code != http.StatusUnauthorized {
		t.Fatalf("120d legacy CardDAV password still accepted at day 91 (cached or uncached): got %d, want 401", davPostGraceW.Code)
	}
	srv.davNow = time.Now

	// 6b) Persisted migration epoch stays immutable across restarts and is never written in single-tenant mode.
	ep1, okEp1, err := srv.globalStore.HostedCardDAVCeilingEpoch(context.Background())
	if err != nil || !okEp1 {
		t.Fatalf("HostedCardDAVCeilingEpoch: ok=%v err=%v", okEp1, err)
	}
	ep2, err := srv.globalStore.EnsureHostedCardDAVCeilingEpoch(context.Background(), migrationTime.Add(50*24*time.Hour))
	if err != nil || !ep2.Equal(ep1) {
		t.Fatalf("EnsureHostedCardDAVCeilingEpoch mutated epoch: got %v, want %v (err=%v)", ep2, ep1, err)
	}

	// 7) Single-tenant CardDAV password aged 120d omits expiresAt/expired and stays accepted.
	singleSrv := newTestServer(t)
	if _, okSingleEp, err := singleSrv.globalStore.HostedCardDAVCeilingEpoch(context.Background()); err != nil || okSingleEp {
		t.Fatalf("single-tenant install unexpectedly persisted CardDAV ceiling epoch: ok=%v err=%v", okSingleEp, err)
	}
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

func TestHostedLegacySessionCeiling(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)

	seedLegacySession := func(token string, sess Session) *http.Cookie {
		t.Helper()
		if srv.shared != nil {
			_ = srv.dropSession(context.Background(), token)
			if err := srv.putSharedSession(context.Background(), token, sess); err != nil {
				t.Fatalf("putSharedSession(%s): %v", token, err)
			}
		} else {
			srv.sessMu.Lock()
			srv.sessions[token] = sess
			srv.sessMu.Unlock()
		}
		return &http.Cookie{Name: "kypost_session", Value: token}
	}

	now := time.Now()
	baseSSO := sso.SessionIdentity{Issuer: idp.URL(), ClientID: srv.ssoStore.Load().ClientID, Subject: "alice", SessionID: "sid-legacy", IssuedAt: now.Add(-15 * time.Hour)}
	epoch, err := srv.currentSSOEpoch(context.Background())
	if err != nil {
		t.Fatalf("currentSSOEpoch: %v", err)
	}

	// 1) Pre-upgrade hosted session idle for 9h (retaining old 24h idle ExpiresAt = IssuedAt+24h = now+15h) must be rejected.
	cIdle9h := seedLegacySession("legacy-idle-9h", Session{
		UserID: u.ID, IssuedAt: now.Add(-9 * time.Hour), ExpiresAt: now.Add(15 * time.Hour),
		CSRFToken: "csrf-1", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if sessionAlive(srv, cIdle9h) {
		t.Fatal("retained hosted session with 24h idle deadline was still accepted after 9 inactive hours")
	}
	if _, ok, _ := srv.lookupSession(context.Background(), cIdle9h.Value); ok {
		t.Fatal("expired retained hosted session was not dropped")
	}

	// 2) Pre-upgrade hosted session minted 15h ago, last active 9h ago (ExpiresAt = now+15h) must be rejected.
	cSlid9h := seedLegacySession("legacy-slid-9h", Session{
		UserID: u.ID, IssuedAt: now.Add(-15 * time.Hour), ExpiresAt: now.Add(15 * time.Hour),
		CSRFToken: "csrf-2", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	reqOf := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqOf.AddCookie(cSlid9h)
	if _, _, ok := srv.sessionOf(reqOf); ok {
		t.Fatal("sessionOf accepted retained hosted session after 9 inactive hours")
	}
	if sessionAlive(srv, cSlid9h) {
		t.Fatal("retained hosted session (minted 15h ago, last active 9h ago) was still accepted")
	}

	// 3) Pre-upgrade hosted session at exact 8h inactive boundary (IssuedAt = now-8h, ExpiresAt = now+16h) must be rejected.
	cIdle8h := seedLegacySession("legacy-idle-8h", Session{
		UserID: u.ID, IssuedAt: now.Add(-8 * time.Hour), ExpiresAt: now.Add(16 * time.Hour),
		CSRFToken: "csrf-3", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if sessionAlive(srv, cIdle8h) {
		t.Fatal("retained hosted session at exact 8h idle boundary was still accepted")
	}

	// 4) Active pre-upgrade hosted session (minted 12h ago, last active 2h ago -> old ExpiresAt = now+22h)
	// must stay accepted AND shorten/clamp its stored ExpiresAt down to ~now+8h (within the 24h absolute cap).
	cActive := seedLegacySession("legacy-active-2h", Session{
		UserID: u.ID, IssuedAt: now.Add(-12 * time.Hour), ExpiresAt: now.Add(22 * time.Hour),
		CSRFToken: "csrf-4", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if !sessionAlive(srv, cActive) {
		t.Fatal("retained hosted session active 2h ago (12h old) was wrongly rejected")
	}
	afterActive, ok, err := srv.lookupSession(context.Background(), cActive.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession active legacy: ok=%v err=%v", ok, err)
	}
	if afterActive.ExpiresAt.After(now.Add(8*time.Hour + 5*time.Second)) {
		t.Fatalf("retained hosted session ExpiresAt was not clamped to 8h idle: got %v, want <= %v", afterActive.ExpiresAt, now.Add(8*time.Hour))
	}

	// 5) Active pre-upgrade hosted session at hour 20 (last active 2h ago -> old ExpiresAt = now+22h)
	// must clamp ExpiresAt to IssuedAt+24h (now+4h), preserving the 24h absolute cap.
	issued20h := now.Add(-20 * time.Hour)
	cClampAbs := seedLegacySession("legacy-clamp-abs", Session{
		UserID: u.ID, IssuedAt: issued20h, ExpiresAt: now.Add(22 * time.Hour),
		CSRFToken: "csrf-5", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if !sessionAlive(srv, cClampAbs) {
		t.Fatal("retained hosted session at hour 20 (active 2h ago) was wrongly rejected")
	}
	afterClamp, ok, err := srv.lookupSession(context.Background(), cClampAbs.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession clamped legacy: ok=%v err=%v", ok, err)
	}
	hardCap := issued20h.Add(24 * time.Hour)
	if afterClamp.ExpiresAt.After(hardCap.Add(time.Second)) {
		t.Fatalf("retained hosted session ExpiresAt = %v exceeded 24h absolute cap %v", afterClamp.ExpiresAt, hardCap)
	}

	// 6) Pre-upgrade hosted session past 24h absolute cap (25h old, active 1h ago) must be rejected.
	cPastAbs := seedLegacySession("legacy-past-abs", Session{
		UserID: u.ID, IssuedAt: now.Add(-25 * time.Hour), ExpiresAt: now.Add(23 * time.Hour),
		CSRFToken: "csrf-6", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if sessionAlive(srv, cPastAbs) {
		t.Fatal("retained hosted session past 24h absolute cap was still accepted")
	}

	// 6b) Pre-upgrade ExportOnly session minted 30m ago with old 24h ExpiresAt clamps to IssuedAt+1h.
	setOrg(t, db, orgA, "deletion_scheduled", true, `{}`)
	issued30m := now.Add(-30 * time.Minute)
	cExportLegacy := seedLegacySession("legacy-export-30m", Session{
		UserID: u.ID, IssuedAt: issued30m, ExpiresAt: now.Add(23*time.Hour + 30*time.Minute),
		CSRFToken: "csrf-6b", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO, ExportOnly: true,
	})
	expReq := httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil)
	expReq.AddCookie(cExportLegacy)
	expW := httptest.NewRecorder()
	srv.routes().ServeHTTP(expW, expReq)
	if expW.Code == http.StatusUnauthorized {
		t.Fatalf("legacy export-only session at 30m was wrongly rejected: %d", expW.Code)
	}
	afterExp, ok, err := srv.lookupSession(context.Background(), cExportLegacy.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession legacy export-only: ok=%v err=%v", ok, err)
	}
	if afterExp.ExpiresAt.After(issued30m.Add(time.Hour+time.Second)) || afterExp.CeilingVersion < hostedSessionCeilingVersion {
		t.Fatalf("legacy export-only session not clamped/versioned: ExpiresAt=%v CeilingVersion=%d", afterExp.ExpiresAt, afterExp.CeilingVersion)
	}
	setOrg(t, db, orgA, "active", true, `{}`)

	// 7) Single-tenant session with 24h idle deadline stays accepted after 9 inactive hours.
	singleSrv, singleIdP := setupSSOTestServer(t)
	singleIdP.SetClaims(map[string]any{"sub": "solo-legacy", "preferred_username": "solo_legacy", "sid": "sid-solo-legacy", "roles": []string{}})
	singleRec := runSSOFlow(t, singleSrv, singleIdP, nil, false)
	singleCookie := sessionCookieFrom(singleRec)
	if _, err := singleSrv.changeSession(context.Background(), singleCookie.Value, func(cur *Session) bool {
		cur.IssuedAt = now.Add(-9 * time.Hour)
		cur.ExpiresAt = now.Add(15 * time.Hour)
		return true
	}); err != nil {
		t.Fatalf("single changeSession: %v", err)
	}
	if !sessionAlive(singleSrv, singleCookie) {
		t.Fatal("single-tenant session after 9 inactive hours was rejected; single-tenant must keep 24h idle")
	}
}

func TestScheduledNativeSendRejectsExpiredLegacyDevice(t *testing.T) {
	ctx := context.Background()
	srv := newNativeRuntimeServer(t)
	db := makeMultiTenant(t, srv)
	u := provisionMember(t, srv, db, "alice", orgA)

	keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(srv.configDir, "native-relay.json"), keyPath, mailmsg.DomainRelay{
		Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "operator-login", Password: "operator-secret",
	}); err != nil {
		t.Fatal(err)
	}
	a, _, err := srv.nativeMailAssignment(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(srv.userStateDir(u.ID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	key, err := cryptutil.LoadKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	uDB := openStateDBForTest(t, srv.userStateDir(u.ID))

	// Schedule a native send as a legacy hosted device, then backdate its timestamps
	// while keeping expires_at=0 and hard_expires_at=0 (the pre-upgrade DB shape).
	scheduleWithLegacyDevice := func(devID string, at time.Time) (rowID, secret string) {
		t.Helper()
		secret = "secret-" + devID
		now := time.Now().UTC()
		if err := store.UpsertNativeDeviceByID(state.NativeDevice{
			DeviceID:   devID,
			Platform:   "android",
			PushToken:  "push-" + devID,
			UserID:     u.ID,
			SecretHash: users.HashDeviceSecret(secret),
		}); err != nil {
			t.Fatalf("seed %s: %v", devID, err)
		}
		if _, err := uDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ?, expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`,
			now.Add(-24*time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339), devID); err != nil {
			t.Fatalf("init legacy %s: %v", devID, err)
		}
		srv.userMu.Lock()
		srv.deviceIndex[devID] = u.ID
		srv.userMu.Unlock()

		raw, _ := json.Marshal(map[string]any{
			"to": "visible@outside.test", "subject": "legacy scheduled " + devID, "body": "native body",
			"sendAt": at.Format(time.RFC3339),
		})
		req := httptest.NewRequest(http.MethodPost, "/api/mail/send", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		setDeviceHeaders(req, devID, secret)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return scheduledID(t, w), secret
	}

	at := sendTime()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name  string
		devID string
		regTS string
		updTS string
	}{
		{
			name:  "idle-expired legacy hosted device (>14d)",
			devID: "legacy-sched-idle",
			regTS: now.Add(-20 * 24 * time.Hour).Format(time.RFC3339),
			updTS: now.Add(-15 * 24 * time.Hour).Format(time.RFC3339),
		},
		{
			name:  "hard-expired legacy hosted device (>30d)",
			devID: "legacy-sched-hard",
			regTS: now.Add(-31 * 24 * time.Hour).Format(time.RFC3339),
			updTS: now.Add(-time.Hour).Format(time.RFC3339),
		},
		{
			name:  "untimestamped legacy hosted device fails closed",
			devID: "legacy-sched-empty",
			regTS: "",
			updTS: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, _ := scheduleWithLegacyDevice(tc.devID, at)
			// Reset expiry columns to 0 (simulating an upgraded legacy row that never re-authenticated
			// or was backdated before dispatch) with the expired timestamps.
			if _, err := uDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ?, expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`,
				tc.regTS, tc.updTS, tc.devID); err != nil {
				t.Fatalf("backdate %s: %v", tc.devID, err)
			}
			dev, ok, err := store.GetNativeDevice(tc.devID)
			if err != nil || !ok {
				t.Fatalf("GetNativeDevice(%s): ok=%v err=%v", tc.devID, ok, err)
			}
			job := mailbox.OutboundJob{DeviceID: dev.DeviceID, DeviceWitness: state.NativeDeviceWitness(dev)}
			if err := sso.DeviceAuthorityCurrent(u, job, dev, now); !errors.Is(err, sso.ErrNativeOutboundStale) {
				t.Fatalf("DeviceAuthorityCurrent(%s) = %v, want ErrNativeOutboundStale", tc.devID, err)
			}

			srv.sweepScheduledSends(ctx, clockAt(at))
			if _, _, _, err := box.ReadOutbound(ctx, key, id); err == nil {
				t.Fatalf("%s: expired legacy hosted device queued mail to outbox", tc.name)
			}
			row, _, err := srv.globalStore.GetScheduledSend(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if row.Status != "returned" || row.Reason != reasonDevice || row.Sealed != nil {
				t.Fatalf("%s: scheduled row = %+v, want returned with %q", tc.name, row, reasonDevice)
			}
		})
	}

	// Active legacy hosted device (within 14d idle & 30d hard, expires_at=0/hard_expires_at=0) still dispatches when due,
	// and a send scheduled 20 days ahead by that same legacy device is rejected once past its 14d idle ceiling.
	idFresh, _ := scheduleWithLegacyDevice("legacy-sched-fresh", at)
	if _, err := uDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ?, expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`,
		now.Add(-5*24*time.Hour).Format(time.RFC3339), now.Add(-24*time.Hour).Format(time.RFC3339), "legacy-sched-fresh"); err != nil {
		t.Fatal(err)
	}
	srv.sweepScheduledSends(ctx, clockAt(at))
	if row, _, _ := srv.globalStore.GetScheduledSend(ctx, idFresh); row.Status != "queued" {
		t.Fatalf("active legacy hosted device scheduled send = %+v, want queued", row)
	}

	at20d := now.Add(20 * 24 * time.Hour).Truncate(time.Second)
	idFuture, _ := scheduleWithLegacyDevice("legacy-sched-future", at20d)
	// Restore zero expiry columns so dispatch relies on the legacy RegisteredAt/UpdatedAt fallback.
	if _, err := uDB.Exec(`UPDATE native_devices SET expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`, "legacy-sched-future"); err != nil {
		t.Fatal(err)
	}
	srv.sweepScheduledSends(ctx, clockAt(at20d))
	if _, _, _, err := box.ReadOutbound(ctx, key, idFuture); err == nil {
		t.Fatal("future scheduled send from legacy hosted device entered outbox past 14d idle limit")
	}
	if row, _, _ := srv.globalStore.GetScheduledSend(ctx, idFuture); row.Status != "returned" || row.Reason != reasonDevice || row.Sealed != nil {
		t.Fatalf("future scheduled send from legacy hosted device = %+v, want returned with %q", row, reasonDevice)
	}

	// Single-tenant device with expires_at=0/hard_expires_at=0 and 100d-old timestamps stays uncapped.
	single := newNativeScheduled(t)
	sDevID, sDevSec := pairNativeDevice(t, single.s, single.u.ID, "single-legacy-phone")
	sStore, err := single.s.userStore(single.u.ID)
	if err != nil {
		t.Fatal(err)
	}
	sDB := openStateDBForTest(t, single.s.userStateDir(single.u.ID))
	oldTS := now.Add(-100 * 24 * time.Hour).Format(time.RFC3339)
	if _, err := sDB.Exec(`UPDATE native_devices SET registered_at = ?, updated_at = ?, expires_at = 0, hard_expires_at = 0 WHERE device_id = ?`,
		oldTS, oldTS, sDevID); err != nil {
		t.Fatal(err)
	}
	sID := single.schedule(t, "/api/mail/send", map[string]any{
		"to": "visible@outside.test", "subject": "single legacy", "body": "native body", "sendAt": at.Format(time.RFC3339),
	}, func(r *http.Request) { setDeviceHeaders(r, sDevID, sDevSec) })
	sDev, _, _ := sStore.GetNativeDevice(sDevID)
	if err := sso.DeviceAuthorityCurrent(single.u, mailbox.OutboundJob{DeviceID: sDev.DeviceID, DeviceWitness: state.NativeDeviceWitness(sDev)}, sDev, now); err != nil {
		t.Fatalf("single-tenant legacy device rejected by DeviceAuthorityCurrent: %v", err)
	}
	single.s.sweepScheduledSends(ctx, clockAt(at))
	if row, _, _ := single.s.globalStore.GetScheduledSend(ctx, sID); row.Status != "queued" {
		t.Fatalf("single-tenant legacy device scheduled send = %+v, want queued", row)
	}
}

func TestHostedPairingRequiresLiveSSOSession(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	srv.pairingSecret = "test-pairing-secret-for-sso-session-check"
	srv.serverBaseURL = "https://mail.example.test"

	uPass := "alice-pairing-stepup-pass"
	if _, err := srv.users.SetPassword(context.Background(), u.ID, uPass, false, nil); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}

	signInAlice := func(sid string) (*http.Cookie, Session) {
		t.Helper()
		rec := signInRecorder(t, srv, idp, map[string]any{
			"sub":                "alice",
			"preferred_username": "u_alice",
			"sid":                sid,
			"roles":              []string{},
			"org_id":             orgA,
		})
		c := sessionCookieFrom(rec)
		if rec.Code != http.StatusFound || c == nil {
			t.Fatalf("signIn(%s): %d cookie=%v", sid, rec.Code, c)
		}
		sess, ok, err := srv.lookupSession(context.Background(), c.Value)
		if err != nil || !ok {
			t.Fatalf("lookupSession(%s): ok=%v err=%v", sid, ok, err)
		}
		return c, sess
	}

	// 1) Session deleted between withAuth middleware and pairing token minting must be refused
	// even if confirmActor succeeds against the account credential.
	cookieGone, sessGone := signInAlice("sid-pair-gone")
	bodyCred, _ := json.Marshal(map[string]any{"authSecret": testAuthSecret(srv, u.Username, uPass)})
	reqGone := httptest.NewRequest(http.MethodPost, "/api/notifications/pairing", bytes.NewReader(bodyCred))
	reqGone.Header.Set("Content-Type", "application/json")
	reqGone.Header.Set("X-CSRF-Token", sessGone.CSRFToken)
	reqGone.AddCookie(cookieGone)
	wGone := httptest.NewRecorder()
	srv.withAuth(withActionDigest(func(w http.ResponseWriter, r *http.Request) {
		if err := srv.dropSession(r.Context(), cookieGone.Value); err != nil {
			t.Fatalf("dropSession: %v", err)
		}
		srv.handleNotificationPairing(w, r)
	}))(wGone, reqGone)
	if wGone.Code != http.StatusUnauthorized || strings.Contains(wGone.Body.String(), `"pairingToken"`) {
		t.Fatalf("pairing after session vanished between middleware and minting: got %d %s, want 401 with no pairingToken", wGone.Code, wGone.Body)
	}

	// 2) A live hosted session without an SSO identity must also be refused before minting.
	cookieNoSSO, sessNoSSO := signInAlice("sid-pair-nosso")
	if _, err := srv.changeSession(context.Background(), cookieNoSSO.Value, func(cur *Session) bool {
		cur.SSO = sso.SessionIdentity{}
		cur.SSOKySignOn = false
		cur.SteppedUpAt = time.Now()
		return true
	}); err != nil {
		t.Fatalf("changeSession nosso: %v", err)
	}
	reqNoSSO := httptest.NewRequest(http.MethodPost, "/api/notifications/pairing", strings.NewReader(`{"pageStepUp":true}`))
	reqNoSSO.Header.Set("Content-Type", "application/json")
	reqNoSSO.Header.Set("X-CSRF-Token", sessNoSSO.CSRFToken)
	reqNoSSO.AddCookie(cookieNoSSO)
	wNoSSO := httptest.NewRecorder()
	srv.routes().ServeHTTP(wNoSSO, reqNoSSO)
	if wNoSSO.Code != http.StatusUnauthorized || strings.Contains(wNoSSO.Body.String(), `"pairingToken"`) {
		t.Fatalf("pairing on hosted session without SSO identity: got %d %s, want 401 with no pairingToken", wNoSSO.Code, wNoSSO.Body)
	}

	// 3) Live SSO-bound hosted session with fresh page step-up mints a token carrying that SSO
	// identity, and a pending device registered from it is dropped by SID back-channel logout.
	cookieLive, sessLive := signInAlice("sid-pair-live")
	if _, err := srv.changeSession(context.Background(), cookieLive.Value, func(cur *Session) bool {
		cur.SteppedUpAt = time.Now()
		return true
	}); err != nil {
		t.Fatalf("changeSession live: %v", err)
	}
	reqLive := httptest.NewRequest(http.MethodPost, "/api/notifications/pairing", strings.NewReader(`{"pageStepUp":true}`))
	reqLive.Header.Set("Content-Type", "application/json")
	reqLive.Header.Set("X-CSRF-Token", sessLive.CSRFToken)
	reqLive.AddCookie(cookieLive)
	wLive := httptest.NewRecorder()
	srv.routes().ServeHTTP(wLive, reqLive)
	if wLive.Code != http.StatusOK {
		t.Fatalf("pairing on live SSO session: got %d %s, want 200", wLive.Code, wLive.Body)
	}
	var paired struct {
		SubscriberID string `json:"subscriberId"`
		PairingToken string `json:"pairingToken"`
	}
	if err := json.Unmarshal(wLive.Body.Bytes(), &paired); err != nil || paired.PairingToken == "" {
		t.Fatalf("decode pairing response: err=%v body=%s", err, wLive.Body)
	}
	claims, err := srv.decodeAndVerifyPairingToken(paired.PairingToken, pairingPurposeNativeDevice, time.Now())
	if err != nil {
		t.Fatalf("decodeAndVerifyPairingToken: %v", err)
	}
	if claims.SSO == nil || claims.SSO.Subject != "alice" || claims.SSO.SessionID != "sid-pair-live" || claims.SSO.Issuer != idp.URL() {
		t.Fatalf("pairing token SSO claims = %+v, want alice/sid-pair-live", claims.SSO)
	}
	regBody, _ := json.Marshal(map[string]any{
		"subscriberId": paired.SubscriberID,
		"pairingToken": paired.PairingToken,
		"deviceToken":  "fcm-token-pending-sid",
		"platform":     "android",
		"deviceName":   "Pixel Pending",
	})
	regW := httptest.NewRecorder()
	srv.handleNotificationNativeRegister(regW, httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", bytes.NewReader(regBody)))
	if regW.Code != http.StatusAccepted {
		t.Fatalf("register pending device: got %d %s, want 202", regW.Code, regW.Body)
	}
	if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-pair-live", func(c map[string]any) { c["org_id"] = orgA }))); rec.Code != http.StatusOK {
		t.Fatalf("sid-pair-live logout: %d %s", rec.Code, rec.Body)
	}
	srv.pairingMu.Lock()
	remaining, err := srv.pendingForUser(u.ID, time.Now().UTC())
	srv.pairingMu.Unlock()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("pending devices after SID logout = %d (err=%v), want 0", len(remaining), err)
	}
}

func TestHostedLegacySessionMigrationPreservesShorterExpiry(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)

	seedLegacy := func(token string, sess Session) *http.Cookie {
		t.Helper()
		if srv.shared != nil {
			_ = srv.dropSession(context.Background(), token)
			if err := srv.putSharedSession(context.Background(), token, sess); err != nil {
				t.Fatalf("putSharedSession(%s): %v", token, err)
			}
		} else {
			srv.sessMu.Lock()
			srv.sessions[token] = sess
			srv.sessMu.Unlock()
		}
		return &http.Cookie{Name: "kypost_session", Value: token}
	}

	now := time.Now().Truncate(time.Second)
	baseSSO := sso.SessionIdentity{Issuer: idp.URL(), ClientID: srv.ssoStore.Load().ClientID, Subject: "alice", SessionID: "sid-short", IssuedAt: now.Add(-time.Hour)}
	epoch, err := srv.currentSSOEpoch(context.Background())
	if err != nil {
		t.Fatalf("currentSSOEpoch: %v", err)
	}

	// 1) Legacy session (CeilingVersion == 0) with a shorter ExpiresAt (now+2h < now+8h):
	// versioning must keep min(cur.ExpiresAt, next) instead of stretching it to now+8h.
	shortExp := now.Add(2 * time.Hour)
	cShort := seedLegacy("legacy-short-2h", Session{
		UserID: u.ID, IssuedAt: now.Add(-time.Hour), ExpiresAt: shortExp,
		CSRFToken: "csrf-short-1", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if !sessionAlive(srv, cShort) {
		t.Fatal("legacy session with 2h remaining was wrongly rejected")
	}
	afterShort, ok, err := srv.lookupSession(context.Background(), cShort.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession short legacy: ok=%v err=%v", ok, err)
	}
	if afterShort.CeilingVersion != hostedSessionCeilingVersion {
		t.Fatalf("short legacy CeilingVersion = %d, want %d", afterShort.CeilingVersion, hostedSessionCeilingVersion)
	}
	if afterShort.ExpiresAt.After(shortExp) {
		t.Fatalf("short legacy ExpiresAt stretched from %v to %v on migration", shortExp, afterShort.ExpiresAt)
	}

	// 2) Legacy session (CeilingVersion == 0) just under now+8h (within slide granularity):
	// versioning must also keep the existing shorter ExpiresAt rather than stretching to now+8h.
	nearExp := now.Add(hostedSessionIdleTimeout - 2*time.Minute)
	cNear := seedLegacy("legacy-short-near", Session{
		UserID: u.ID, IssuedAt: now.Add(-2 * time.Minute), ExpiresAt: nearExp,
		CSRFToken: "csrf-short-2", SSOKySignOn: true, SSOEpoch: epoch, SSO: baseSSO,
	})
	if !sessionAlive(srv, cNear) {
		t.Fatal("legacy session near 8h limit was wrongly rejected")
	}
	afterNear, ok, err := srv.lookupSession(context.Background(), cNear.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession near legacy: ok=%v err=%v", ok, err)
	}
	if afterNear.CeilingVersion != hostedSessionCeilingVersion {
		t.Fatalf("near legacy CeilingVersion = %d, want %d", afterNear.CeilingVersion, hostedSessionCeilingVersion)
	}
	if afterNear.ExpiresAt.After(nearExp) {
		t.Fatalf("near legacy ExpiresAt stretched from %v to %v on migration", nearExp, afterNear.ExpiresAt)
	}
}

func TestHostedPairingRejectsMissingSSOBinding(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	srv.pairingSecret = "test-pairing-secret-missing-sso-binding"
	srv.serverBaseURL = "https://mail.example.test"

	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatalf("userStore: %v", err)
	}
	subID, err := store.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatalf("GetOrCreateSubscriberID: %v", err)
	}
	srv.userMu.Lock()
	srv.subIndex[subID] = u.ID
	srv.userMu.Unlock()

	clientID := srv.ssoStore.Load().ClientID
	registerWith := func(name string, direct bool, ssoID *sso.SessionIdentity) *httptest.ResponseRecorder {
		t.Helper()
		pt, _, err := srv.mintPairingTokenWithSSO(subID, pairingPurposeNativeDevice, time.Minute, direct, ssoID)
		if err != nil {
			t.Fatalf("mintPairingTokenWithSSO(%s): %v", name, err)
		}
		body, _ := json.Marshal(map[string]any{
			"subscriberId": subID,
			"pairingToken": pt,
			"deviceToken":  "fcm-tok-" + name,
			"platform":     "android",
			"deviceName":   "Pixel " + name,
		})
		rec := httptest.NewRecorder()
		srv.handleNotificationNativeRegister(rec, httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", bytes.NewReader(body)))
		return rec
	}

	// 1) Direct and non-direct pairing tokens with nil, incomplete, or mismatched SSO claims must be refused.
	for _, tc := range []struct {
		name   string
		direct bool
		ssoID  *sso.SessionIdentity
	}{
		{name: "direct-nil-sso", direct: true, ssoID: nil},
		{name: "pending-nil-sso", direct: false, ssoID: nil},
		{name: "missing-client-id", direct: true, ssoID: &sso.SessionIdentity{Issuer: idp.URL(), Subject: "alice", SessionID: "sid-1"}},
		{name: "missing-issuer", direct: true, ssoID: &sso.SessionIdentity{ClientID: clientID, Subject: "alice", SessionID: "sid-2"}},
		{name: "wrong-subject", direct: true, ssoID: &sso.SessionIdentity{Issuer: idp.URL(), ClientID: clientID, Subject: "bob", SessionID: "sid-3"}},
		{name: "wrong-issuer", direct: true, ssoID: &sso.SessionIdentity{Issuer: "https://other-idp.example", ClientID: clientID, Subject: "alice", SessionID: "sid-4"}},
	} {
		rec := registerWith(tc.name, tc.direct, tc.ssoID)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("register(%s): got %d %s, want 401", tc.name, rec.Code, rec.Body)
		}
	}
	if devs, err := store.ListNativeDevicesStrict(); err != nil || len(devs) != 0 {
		t.Fatalf("native devices persisted after rejected registrations = %d (err=%v), want 0", len(devs), err)
	}
	srv.pairingMu.Lock()
	pending, err := srv.pendingForUser(u.ID, time.Now().UTC())
	srv.pairingMu.Unlock()
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending devices held after rejected registrations = %d (err=%v), want 0", len(pending), err)
	}

	// 2) Pending approvals seeded without a complete matching SSO identity must be rejected (410) and dropped.
	recSignIn := signInRecorder(t, srv, idp, map[string]any{
		"sub":                "alice",
		"preferred_username": "u_alice",
		"sid":                "sid-approve-check",
		"roles":              []string{},
		"org_id":             orgA,
	})
	cookie := sessionCookieFrom(recSignIn)
	sess, ok, err := srv.lookupSession(context.Background(), cookie.Value)
	if err != nil || !ok {
		t.Fatalf("lookupSession: ok=%v err=%v", ok, err)
	}
	if _, err := srv.changeSession(context.Background(), cookie.Value, func(cur *Session) bool {
		cur.SteppedUpAt = time.Now()
		return true
	}); err != nil {
		t.Fatalf("changeSession step-up: %v", err)
	}
	for _, tc := range []struct {
		id    string
		ssoID *sso.SessionIdentity
	}{
		{id: "pending-nil-sso", ssoID: nil},
		{id: "pending-incomplete-sso", ssoID: &sso.SessionIdentity{Issuer: idp.URL(), Subject: "alice"}},
		{id: "pending-wrong-sub", ssoID: &sso.SessionIdentity{Issuer: idp.URL(), ClientID: clientID, Subject: "bob"}},
	} {
		now := time.Now().UTC()
		srv.pairingMu.Lock()
		err := srv.pendingPut(pendingDevice{
			OwnerID:      u.ID,
			SubscriberID: subID,
			Device: state.NativeDevice{
				DeviceID:   tc.id,
				Platform:   "android",
				PushToken:  "push-" + tc.id,
				UserID:     u.ID,
				SecretHash: users.HashDeviceSecret("secret-" + tc.id),
			},
			ApprovalCode: "123456",
			RequestedAt:  now,
			ExpiresAt:    now.Add(5 * time.Minute),
			SSO:          tc.ssoID,
		})
		srv.pairingMu.Unlock()
		if err != nil {
			t.Fatalf("pendingPut(%s): %v", tc.id, err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/notifications/native/pending/"+tc.id+"/approve", nil)
		req.AddCookie(cookie)
		req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		if w.Code != http.StatusGone {
			t.Fatalf("approve(%s): got %d %s, want 410", tc.id, w.Code, w.Body)
		}
	}
	if devs, err := store.ListNativeDevicesStrict(); err != nil || len(devs) != 0 {
		t.Fatalf("native devices persisted after rejected approvals = %d (err=%v), want 0", len(devs), err)
	}
	srv.pairingMu.Lock()
	remaining, err := srv.pendingForUser(u.ID, time.Now().UTC())
	srv.pairingMu.Unlock()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("pending entries remaining after rejected approvals = %d (err=%v), want 0", len(remaining), err)
	}
}

func TestHostedLegacyDeviceRefusedAfterSSOLinkRevocation(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)

	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), "alice")
	if err != nil {
		t.Fatalf("GetBySSOSubIssuer: %v", err)
	}
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatalf("userStore: %v", err)
	}
	const (
		devID     = "dev-legacy-sso-revoke"
		devSecret = "secret-dev-legacy-sso-revoke"
	)
	if err := store.UpsertNativeDeviceByID(state.NativeDevice{
		DeviceID:   devID,
		Platform:   "android",
		PushToken:  "tok-" + devID,
		UserID:     u.ID,
		SecretHash: users.HashDeviceSecret(devSecret),
	}); err != nil {
		t.Fatalf("seed legacy device: %v", err)
	}
	srv.userMu.Lock()
	srv.deviceIndex[devID] = u.ID
	srv.userMu.Unlock()

	authPull := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
		setDeviceHeaders(req, devID, devSecret)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return w.Code
	}
	if code := authPull(); code != http.StatusOK {
		t.Fatalf("legacy device before SSO link revocation: status = %d, want 200", code)
	}

	if err := srv.users.RevokeSSOLink(u.ID); err != nil {
		t.Fatalf("RevokeSSOLink: %v", err)
	}
	if code := authPull(); code != http.StatusUnauthorized {
		t.Fatalf("legacy hosted device after SSO link revocation: status = %d, want 401", code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, devID, devSecret)
	if _, _, ok, _ := srv.deviceAuthFromRequest(req); ok {
		t.Fatal("deviceAuthFromRequest accepted legacy hosted device after SSO link revocation")
	}
}
