package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func openTestStateDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	var (
		db  *sql.DB
		err error
	)
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(path, dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = sql.Open("sqlite", path)
	}
	if err != nil {
		t.Fatalf("open state db %s: %v", path, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

const (
	nativeTestBaseURL    = "https://mail.example.test"
	nativeTestAssetLinks = `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func nativeMultiSSOServer(t *testing.T) (*Server, *ssotest.IdP, *sql.DB) {
	t.Helper()
	srv, idp, db := multiSSOServer(t)
	srv.serverBaseURL = nativeTestBaseURL
	srv.androidAssetLinks = nativeTestAssetLinks
	return srv, idp, db
}

type nativeStartResult struct {
	AuthorizeURL string `json:"authorize_url"`
	State        string `json:"state"`
}

type nativeExchangeResult struct {
	SubscriberID        string `json:"subscriberId"`
	DeviceID            string `json:"deviceId"`
	DeviceSecret        string `json:"deviceSecret"`
	SetupToken          string `json:"setupToken"`
	SetupTokenExpiresAt string `json:"setupTokenExpiresAt"`
	UserID              string `json:"userId"`
	OrgID               string `json:"orgId"`
	HandoffExpected     bool   `json:"handoffExpected"`
	ExpiresAt           string `json:"expiresAt"`
	HardExpiresAt       string `json:"hardExpiresAt"`
}

func nativePostJSON(srv *Server, path, ip string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.RemoteAddr = ip
	}
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

func nativeErrorCode(rec *httptest.ResponseRecorder) string {
	var out struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Code != "" {
		return out.Code
	}
	return out.Error
}

func nativeStartAndExchange(t *testing.T, srv *Server, idp *ssotest.IdP, claims map[string]any, pk, ip string) (nativeExchangeResult, *httptest.ResponseRecorder) {
	t.Helper()
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	startRec := nativePostJSON(srv, "/api/auth/native/oidc/start", ip, map[string]any{
		"keyring_pk":            pk,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	if startRec.Code != http.StatusOK {
		t.Fatalf("native start failed: %d %s", startRec.Code, startRec.Body)
	}
	var started nativeStartResult
	if err := json.Unmarshal(startRec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}
	idp.SetClaims(claims)
	code, st := idp.Authorize(t, started.AuthorizeURL)
	if st != started.State {
		t.Fatalf("authorize state %q != %q", st, started.State)
	}
	exRec := nativePostJSON(srv, "/api/auth/native/oidc/exchange", ip, map[string]any{
		"code":          code,
		"state":         st,
		"code_verifier": verifier,
		"keyring_pk":    pk,
		"device_name":   "Pixel 9",
		"app_version":   "1.2.3",
	})
	var out nativeExchangeResult
	_ = json.Unmarshal(exRec.Body.Bytes(), &out)
	return out, exRec
}

func nativeDeviceRequest(srv *Server, method, path, deviceID, deviceSecret string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(headerDeviceID, deviceID)
	req.Header.Set(headerDeviceSecret, deviceSecret)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

func nativeSetupRequest(srv *Server, method, path, setupToken string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if len(raw) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+setupToken)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

// TestNativeStartAndExchangeFullFlow verifies the complete native Android keyring flow:
// POST /start (storing only SHA-256(keyring_pk)) -> POST /exchange (minting durable SSO
// device + narrow kyp_setup_... token, no cookies) -> POST /api/auth/sso/keyring-binding
// (single-use 60s, 10/min limit) -> two-stage PGP client + PQC first write -> GET /api/pgp/bootstrap.
func TestNativeStartAndExchangeFullFlow(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	// Wire a verified native mail domain so provisionMember assigns alice@example.test,
	// letting stage 1 (POST /api/pgp/identity/pqc) validate the v6 certificate's UID.
	srv.EnableNativeMail()
	if _, err := srv.nativeDomains.Configure(context.Background(), "example.test", idp.URL()); err != nil {
		t.Fatal(err)
	}
	srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, err := srv.nativeDomains.Read()
		return []string{d.RecordValue()}, err
	})
	suiteRT := ssotest.SuiteEmailDomains(t, idp.URL(), idp.ClientID, "test-secret", "example.test")
	prevRT := sso.SetTransport(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.Path, "/api/suite/") || strings.HasPrefix(req.URL.Path, "/oauth/suite/") || strings.Contains(req.URL.Path, "email-domains") {
			return suiteRT.RoundTrip(req)
		}
		return idp.Transport().RoundTrip(req)
	}))
	t.Cleanup(func() { sso.SetTransport(prevRT) })
	u := provisionMember(t, srv, db, "alice", orgA)
	const address = "alice@example.test"
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))

	pk := testKeyringPK(t)
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	startRec := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.10:1234", map[string]any{
		"keyring_pk":            pk,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	if startRec.Code != http.StatusOK || startRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("start: %d %v %s", startRec.Code, startRec.Header(), startRec.Body)
	}
	var started nativeStartResult
	if err := json.Unmarshal(startRec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	authU, err := url.Parse(started.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	q := authU.Query()
	if q.Get("redirect_uri") != nativeTestBaseURL+nativeCallbackPath ||
		q.Get("keyring_pk") != pk ||
		q.Get("code_challenge") != challenge ||
		q.Get("code_challenge_method") != "S256" ||
		len(q.Get("state")) != 64 || len(q.Get("nonce")) != 64 {
		t.Fatalf("unexpected authorize URL query: %v", q)
	}

	// Verify DB stores ONLY SHA-256(keyring_pk), never the 1,622-char raw keyring_pk.
	var storedHash string
	if err := globalDB.QueryRow(`SELECT keyring_pk_hash FROM sso_native_flows WHERE state = ?`, started.State).Scan(&storedHash); err != nil {
		t.Fatalf("query sso_native_flows: %v", err)
	}
	if storedHash != sha256Hex(pk) || strings.Contains(storedHash, pk) || len(storedHash) != 64 {
		t.Fatalf("stored keyring_pk_hash = %q, want 64-hex SHA-256", storedHash)
	}

	claims := hostedClaims(true)
	claims["sid"] = "sid-alice-1"
	idp.SetClaims(claims)
	code, st := idp.Authorize(t, started.AuthorizeURL)
	exRec := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.10:1234", map[string]any{
		"code":          code,
		"state":         st,
		"code_verifier": verifier,
		"keyring_pk":    pk,
		"device_name":   "Pixel 9",
	})
	if exRec.Code != http.StatusOK || exRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("exchange: %d %s", exRec.Code, exRec.Body)
	}
	if len(exRec.Result().Cookies()) != 0 {
		t.Fatalf("native exchange must never set cookies, got %v", exRec.Result().Cookies())
	}
	var ex nativeExchangeResult
	if err := json.Unmarshal(exRec.Body.Bytes(), &ex); err != nil {
		t.Fatal(err)
	}
	if ex.DeviceID == "" || ex.DeviceSecret == "" || !strings.HasPrefix(ex.SetupToken, nativeSetupTokenPrefix) ||
		ex.UserID != u.ID || ex.OrgID != orgA || !ex.HandoffExpected {
		t.Fatalf("unexpected exchange payload: %+v", ex)
	}

	// Verify NativeDevice SSO metadata and 14d/30d limits on disk.
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok, err := uStore.GetNativeDevice(ex.DeviceID)
	if err != nil || !ok {
		t.Fatalf("GetNativeDeviceStrict: ok=%v err=%v", ok, err)
	}
	if dev.SSOIssuer != idp.URL() || dev.SSOClientID != idp.ClientID || dev.SSOSubject != "alice" || dev.SSOSID != "sid-alice-1" {
		t.Fatalf("unexpected native device SSO fields: %+v", dev)
	}
	setupExpiry, err := time.Parse(time.RFC3339, ex.SetupTokenExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	issued := setupExpiry.Add(-5 * time.Minute)
	idle, hard := issued.Add(14*24*time.Hour), issued.Add(30*24*time.Hour)
	if dev.ExpiresAt != idle.Unix() || dev.HardExpiresAt != hard.Unix() ||
		ex.ExpiresAt != idle.Format(time.RFC3339) || ex.HardExpiresAt != hard.Format(time.RFC3339) {
		t.Fatalf("native expiry: stored %d/%d, response %s/%s, want %v/%v", dev.ExpiresAt, dev.HardExpiresAt, ex.ExpiresAt, ex.HardExpiresAt, idle, hard)
	}

	// Claim binding via narrow setup token.
	bindRec := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", ex.SetupToken, nil)
	var b keyringhandoff.Binding
	if bindRec.Code != http.StatusOK || bindRec.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(bindRec.Body.Bytes(), &b) != nil ||
		!b.HandoffExpected || b.Issuer != idp.URL() || b.OrgID != orgA || b.UserID != "alice" ||
		b.ClientID != idp.ClientID || b.RedirectURI != nativeTestBaseURL+nativeCallbackPath ||
		b.Code != code || b.KeyringPK != pk || b.Nonce == "" {
		t.Fatalf("binding claim: %d %s", bindRec.Code, bindRec.Body)
	}
	// Replay must 404.
	if replay := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", ex.SetupToken, nil); replay.Code != http.StatusNotFound {
		t.Fatalf("replayed binding = %d, want 404", replay.Code)
	}
	// 10/min per-credential rate limit on POST /api/auth/sso/keyring-binding.
	var saw429 bool
	for range 12 {
		r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", ex.SetupToken, nil)
		if r.Code == http.StatusTooManyRequests && r.Header().Get("Retry-After") != "" {
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected 429 with Retry-After on POST /api/auth/sso/keyring-binding after 10/min")
	}

	// Stage 0: POST /api/pgp/identity/client under kyp_setup_... allowance.
	v4ID, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	stage0 := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", ex.SetupToken, map[string]any{
		"publicKey":        v4ID.ArmoredPublicKey,
		"wrapped":          keyringEnvelope(),
		"source":           "generated",
		"expectedRevision": 0,
	})
	if stage0.Code != http.StatusOK {
		t.Fatalf("stage 0 client key write: %d %s", stage0.Code, stage0.Body)
	}
	var s0Resp struct {
		Fingerprint string `json:"fingerprint"`
		PGPRevision uint64 `json:"pgpRevision"`
	}
	if err := json.Unmarshal(stage0.Body.Bytes(), &s0Resp); err != nil {
		t.Fatal(err)
	}

	// Stage 1: POST /api/pgp/identity/pqc under the same two-stage allowance.
	v6Pub, err := pgpmailtest.GenerateV6PublicKey("Alice", address, true)
	if err != nil {
		t.Fatal(err)
	}
	v6Info, err := pgpmail.InspectPQCKey(v6Pub)
	if err != nil {
		t.Fatal(err)
	}
	v4Info, err := pgpmail.InspectPublicKey(v4ID.ArmoredPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	stage1 := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/pqc", ex.SetupToken, map[string]any{
		"expectedRevision":    s0Resp.PGPRevision,
		"expectedFingerprint": s0Resp.Fingerprint,
		"publicKeyV6":         v6Pub,
		"wrapped":             keyringEnvelope(),
		"recoveryEnvelope":    keyringEnvelope(),
		"keyring": users.PGPKeyringState{
			Version:             2,
			MaterialGeneration:  1,
			PrimaryFingerprints: []string{s0Resp.Fingerprint, v6Info.Fingerprint},
			KeyFingerprints:     append(v4Info.KeyFingerprints, v6Info.KeyFingerprints...),
		},
	})
	if stage1.Code != http.StatusOK {
		t.Fatalf("stage 1 pqc key write: %d %s", stage1.Code, stage1.Body)
	}

	// Allowance is now spent: another write with kyp_setup_... gets 403 step_up_required.
	again := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", ex.SetupToken, map[string]any{
		"publicKey":        v4ID.ArmoredPublicKey,
		"wrapped":          keyringEnvelope(),
		"source":           "generated",
		"expectedRevision": 2,
	})
	if again.Code != http.StatusForbidden || nativeErrorCode(again) != "step_up_required" {
		t.Fatalf("post-spend write = %d %s, want 403 step_up_required", again.Code, again.Body)
	}

	// GET /api/pgp/bootstrap with the paired native device credentials returns the keyring envelope and v6 key.
	boot := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil)
	if boot.Code != http.StatusOK {
		t.Fatalf("bootstrap with native device: %d %s", boot.Code, boot.Body)
	}
	var bootOut struct {
		WrappedPrivateKey string `json:"wrappedPrivateKey"`
		PublicKeyV6       string `json:"publicKeyV6"`
	}
	if err := json.Unmarshal(boot.Body.Bytes(), &bootOut); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(bootOut.WrappedPrivateKey, keyringEnvelopePrefix) || bootOut.PublicKeyV6 == "" {
		t.Fatalf("unexpected bootstrap payload: %+v", bootOut)
	}
}

// TestNativeStartRateLimit: the pure start admits an office behind one address (200 Android
// users from one IPv4 address and from one IPv6 /64), refuses a flood past 300/min per address
// with 429 + Retry-After while another address still starts, and the exchange, which
// registers a device, stays at 20/min per address.
func TestNativeStartRateLimit(t *testing.T) {
	srv, _, _ := nativeMultiSSOServer(t)
	frozen := time.Now()
	srv.nativeStartLimiter.now = func() time.Time { return frozen } // no refill mid-burst
	srv.nativeExchangeLimiter.now = srv.nativeStartLimiter.now
	pk := testKeyringPK(t)
	_, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "S256"}

	for _, tc := range []struct {
		name      string
		office    func(i int) string
		unrelated string
	}{
		{"ipv4", func(int) string { return "198.51.100.20:1000" }, "198.51.100.21:1000"},
		{"ipv6 /64", func(i int) string { return fmt.Sprintf("[2001:db8:aaaa:1::%x]:1000", i+1) }, "[2001:db8:aaaa:2::1]:1000"},
	} {
		t.Run("start/"+tc.name, func(t *testing.T) {
			for i := range 200 {
				if r := nativePostJSON(srv, "/api/auth/native/oidc/start", tc.office(i), body); r.Code != http.StatusOK {
					t.Fatalf("office user %d: got %d %s", i, r.Code, r.Body)
				}
			}
			for i := 200; i < nativeStartRateBurst; i++ {
				if r := nativePostJSON(srv, "/api/auth/native/oidc/start", tc.office(i), body); r.Code != http.StatusOK {
					t.Fatalf("start %d: got %d %s", i, r.Code, r.Body)
				}
			}
			over := nativePostJSON(srv, "/api/auth/native/oidc/start", tc.office(nativeStartRateBurst), body)
			if over.Code != http.StatusTooManyRequests || over.Header().Get("Retry-After") == "" {
				t.Fatalf("flood = %d hdr=%v body=%s, want 429+Retry-After", over.Code, over.Header(), over.Body)
			}
			if other := nativePostJSON(srv, "/api/auth/native/oidc/start", tc.unrelated, body); other.Code != http.StatusOK {
				t.Fatalf("unrelated address blocked: %d %s", other.Code, other.Body)
			}
		})
	}

	// Exchange: 20/min per address (an IPv6 /64), unchanged.
	exBody := map[string]any{"code": "c", "state": strings.Repeat("a", 64), "code_verifier": strings.Repeat("v", 43), "keyring_pk": pk}
	for i := range nativeOIDCRateBurst {
		r := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "[2001:db8:bbbb:1::1]:9999", exBody)
		if r.Code != http.StatusNotFound {
			t.Fatalf("exchange %d: got %d %s, want 404", i, r.Code, r.Body)
		}
	}
	overEx := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "[2001:db8:bbbb:1::2]:9999", exBody)
	if overEx.Code != http.StatusTooManyRequests || overEx.Header().Get("Retry-After") == "" {
		t.Fatalf("exchange over limit = %d hdr=%v, want 429+Retry-After", overEx.Code, overEx.Header())
	}
}

// TestNativeFlowsKeepNoAddress: stored flows hold no address, prefix or address hash; one
// address's in-flight flows are capped (429) without touching another address; at the table
// cap new starts get 503 + Retry-After and an in-flight flow is never evicted: it still
// exchanges.
func TestNativeFlowsKeepNoAddress(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	srv.nativeStartLimiter = nil
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	pk := testKeyringPK(t)

	// One real flow in flight from an IPv4 office address.
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "S256"}
	startRec := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.30:1", body)
	if startRec.Code != http.StatusOK {
		t.Fatalf("start: %d %s", startRec.Code, startRec.Body)
	}
	var started nativeStartResult
	if err := json.Unmarshal(startRec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < nativeFlowsPerClient; i++ {
		if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.30:1", body); r.Code != http.StatusOK {
			t.Fatalf("in-flight %d: got %d %s", i, r.Code, r.Body)
		}
	}
	if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.30:1", body); r.Code != http.StatusTooManyRequests || r.Header().Get("Retry-After") == "" {
		t.Fatalf("past the per-address in-flight cap: %d %v", r.Code, r.Header())
	}
	if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "[2001:db8:30:1::5]:1", body); r.Code != http.StatusOK {
		t.Fatalf("another address: %d %s", r.Code, r.Body)
	}

	rows, err := globalDB.Query(`SELECT state, nonce, code_challenge, keyring_pk_hash, redirect_uri, prefix_leaf, prefix_mid, prefix_agg FROM sso_native_flows`)
	if err != nil {
		t.Fatal(err)
	}
	stored := 0
	for rows.Next() {
		var cols [8]string
		if err := rows.Scan(&cols[0], &cols[1], &cols[2], &cols[3], &cols[4], &cols[5], &cols[6], &cols[7]); err != nil {
			t.Fatal(err)
		}
		row := strings.Join(cols[:], "|")
		for _, trace := range []string{"198.51.100", "2001:db8:30", "v4:", "v6:", "iph_"} {
			if strings.Contains(row, trace) {
				t.Fatalf("stored flow holds %q: %s", trace, row)
			}
		}
		stored++
	}
	if err := rows.Close(); err != nil || stored != nativeFlowsPerClient+1 {
		t.Fatalf("stored %d flows (%v), want %d", stored, err, nativeFlowsPerClient+1)
	}

	// At the table cap a new start is refused with 503, and no pending flow is evicted.
	t.Cleanup(func() { state.NativeFlowMaxRowsForTest.Store(0) })
	state.NativeFlowMaxRowsForTest.Store(int64(stored))
	full := nativePostJSON(srv, "/api/auth/native/oidc/start", "203.0.113.9:1", body)
	if full.Code != http.StatusServiceUnavailable || full.Header().Get("Retry-After") == "" || nativeErrorCode(full) != "too_many_pending" {
		t.Fatalf("at the table cap: %d %v %s, want 503 too_many_pending", full.Code, full.Header(), full.Body)
	}
	var count int
	if err := globalDB.QueryRow(`SELECT COUNT(*) FROM sso_native_flows`).Scan(&count); err != nil || count != stored {
		t.Fatalf("rows after refusal = %d (%v), want %d", count, err, stored)
	}

	// The first flow still completes, and frees its address slot.
	idp.SetClaims(hostedClaims(true))
	code, st := idp.Authorize(t, started.AuthorizeURL)
	exRec := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": code, "state": st, "code_verifier": verifier, "keyring_pk": pk,
	})
	if exRec.Code != http.StatusOK {
		t.Fatalf("in-flight exchange at cap: %d %s", exRec.Code, exRec.Body)
	}
	state.NativeFlowMaxRowsForTest.Store(0)
	if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.30:1", body); r.Code != http.StatusOK {
		t.Fatalf("start after the exchange freed a slot: %d %s", r.Code, r.Body)
	}
}

// TestNativeFlowLedgerRefusesInsteadOfEvicting: the in-memory ledger caps each address, each
// aggregate and the whole ledger, keeps every entry it admitted, reports whether the aggregate
// was light, and frees slots on release, expiry and the sweep.
func TestNativeFlowLedgerRefusesInsteadOfEvicting(t *testing.T) {
	var l nativeFlowLedger
	now := time.Unix(1_700_000_000, 0)
	reserve := func(flow, client, agg string, at time.Time) (bool, error) {
		return l.reserve(flow, client, agg, at, nativeFlowLedgerCap, 1)
	}
	for i := range nativeFlowsPerClient {
		light, err := reserve(fmt.Sprintf("office-%d", i), "iph_office", "agg_office", now)
		if err != nil {
			t.Fatalf("office %d: %v", i, err)
		}
		if light != (i == 0) {
			t.Fatalf("office %d: light = %v", i, light)
		}
	}
	if _, err := reserve("office-over", "iph_office", "agg_office", now); !errors.Is(err, errNativeAddressBusy) {
		t.Fatalf("past the per-address cap: %v", err)
	}
	l.release("office-0")
	if _, err := reserve("office-again", "iph_office", "agg_office", now); err != nil {
		t.Fatalf("after release: %v", err)
	}
	for i := nativeFlowsPerClient; i < nativeFlowLedgerCap; i++ {
		if _, err := reserve(fmt.Sprintf("flood-%d", i), fmt.Sprintf("iph_%d", i), fmt.Sprintf("agg_%d", i), now); err != nil {
			t.Fatalf("flood %d: %v", i, err)
		}
	}
	if _, err := reserve("late", "iph_late", "agg_late", now); !errors.Is(err, errNativePendingFull) {
		t.Fatalf("full ledger: %v", err)
	}
	if _, ok := l.at["office-1"]; !ok || l.counts["iph_office"] != nativeFlowsPerClient || l.aggs["agg_office"] != nativeFlowsPerClient {
		t.Fatal("a full ledger evicted an in-flight flow")
	}
	if _, err := reserve("late", "iph_late", "agg_late", now.Add(state.NativeFlowTTL)); err != nil {
		t.Fatalf("after the TTL: %v", err)
	}
	if len(l.at) != 1 {
		t.Fatalf("expired entries left: %d", len(l.at)-1)
	}
	l.sweep(now.Add(2 * state.NativeFlowTTL))
	if len(l.at) != 0 || len(l.counts) != 0 || len(l.aggs) != 0 {
		t.Fatalf("the sweep left %d entries, %d addresses, %d aggregates", len(l.at), len(l.counts), len(l.aggs))
	}

	// The aggregate cap binds across addresses.
	for i := range 3 {
		if _, err := l.reserve(fmt.Sprintf("net-%d", i), fmt.Sprintf("iph_net_%d", i), "agg_net", now, 3, 1); err != nil {
			t.Fatalf("aggregate flow %d: %v", i, err)
		}
	}
	if _, err := l.reserve("net-over", "iph_net_over", "agg_net", now, 3, 1); !errors.Is(err, errNativeAggregateBusy) {
		t.Fatalf("past the aggregate cap: %v", err)
	}
}

// Each replica holds its share of a fleet-wide quota, so the shares of every live replica sum
// to about the quota.
func TestNativeShareDividesAcrossReplicas(t *testing.T) {
	var s Server
	for _, tc := range []struct{ replicas, quota, share int }{{0, 1000, 1000}, {1, 1000, 1000}, {3, 1000, 334}, {4, 1000, 250}, {4, 1, 1}} {
		s.nativeReplicas.Store(int32(tc.replicas))
		if got := s.nativeShare(tc.quota); got != tc.share {
			t.Fatalf("%d replicas, quota %d: share %d, want %d", tc.replicas, tc.quota, got, tc.share)
		}
	}
}

// TestNativeAggregateFillLeavesRoom: one IPv4 /24 or IPv6 /48 fills at most its quota, so an
// unrelated address still starts; once the table reaches its reserve only light aggregates
// start; nothing is evicted, and a flow started first still exchanges.
func TestNativeAggregateFillLeavesRoom(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	srv.nativeStartLimiter = nil
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	t.Cleanup(func() { state.NativeFlowMaxRowsForTest.Store(0) })
	state.NativeFlowMaxRowsForTest.Store(100) // aggregate quota 10, light below 1, reserve 20
	aggQuota, _ := state.NativeFlowQuotas()
	pk := testKeyringPK(t)
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "S256"}
	start := func(ip string) *httptest.ResponseRecorder {
		return nativePostJSON(srv, "/api/auth/native/oidc/start", ip, body)
	}
	rows := func() int {
		t.Helper()
		var n int
		if err := globalDB.QueryRow(`SELECT COUNT(*) FROM sso_native_flows`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := start("198.51.100.1:1")
	if first.Code != http.StatusOK {
		t.Fatalf("first start: %d %s", first.Code, first.Body)
	}
	var started nativeStartResult
	if err := json.Unmarshal(first.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		member    func(i int) string
		unrelated string
	}{
		{"ipv4 /24", func(i int) string { return fmt.Sprintf("198.51.100.%d:1", i+1) }, "203.0.113.5:1"},
		{"ipv6 /48", func(i int) string { return fmt.Sprintf("[2001:db8:7:%x::1]:1", i+1) }, "[2001:db8:8::1]:1"},
	} {
		from := 0
		if tc.name == "ipv4 /24" {
			from = 1 // the first flow is already in this /24
		}
		for i := from; i < aggQuota; i++ {
			if r := start(tc.member(i)); r.Code != http.StatusOK {
				t.Fatalf("%s member %d: %d %s", tc.name, i, r.Code, r.Body)
			}
		}
		if r := start(tc.member(aggQuota)); r.Code != http.StatusTooManyRequests || r.Header().Get("Retry-After") == "" {
			t.Fatalf("%s past its quota: %d %v %s", tc.name, r.Code, r.Header(), r.Body)
		}
		if r := start(tc.unrelated); r.Code != http.StatusOK {
			t.Fatalf("%s: an unrelated address was refused: %d %s", tc.name, r.Code, r.Body)
		}
	}

	// A heavy aggregate under its quota, then fresh aggregates up to the reserve.
	for i := range 5 {
		if r := start(fmt.Sprintf("198.19.0.%d:1", i+1)); r.Code != http.StatusOK {
			t.Fatalf("heavy aggregate %d: %d %s", i, r.Code, r.Body)
		}
	}
	for i := 0; rows() < 80; i++ {
		if r := start(fmt.Sprintf("198.18.%d.%d:1", i/aggQuota, i%aggQuota+1)); r.Code != http.StatusOK {
			t.Fatalf("filling to the reserve, start %d: %d %s", i, r.Code, r.Body)
		}
	}
	if r := start("198.19.0.6:1"); r.Code != http.StatusServiceUnavailable || nativeErrorCode(r) != "too_many_pending" {
		t.Fatalf("a heavy aggregate in the reserve: %d %s, want 503 too_many_pending", r.Code, r.Body)
	}
	if r := start("192.0.2.7:1"); r.Code != http.StatusOK {
		t.Fatalf("a light aggregate in the reserve: %d %s", r.Code, r.Body)
	}
	if n := rows(); n != 81 {
		t.Fatalf("rows = %d, want 81: nothing evicted, one light start in the reserve", n)
	}

	idp.SetClaims(hostedClaims(true))
	code, st := idp.Authorize(t, started.AuthorizeURL)
	if r := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.1:1", map[string]any{
		"code": code, "state": st, "code_verifier": verifier, "keyring_pk": pk,
	}); r.Code != http.StatusOK {
		t.Fatalf("the first flow did not exchange: %d %s", r.Code, r.Body)
	}
	probe := httptest.NewRequest(http.MethodPost, "/", nil)
	probe.RemoteAddr = "198.51.100.1:1"
	srv.nativeFlows.mu.Lock()
	held := srv.nativeFlows.aggs[srv.nativeAggregate(probe)]
	srv.nativeFlows.mu.Unlock()
	if held != aggQuota-1 {
		t.Fatalf("the /24 holds %d flows after the exchange, want %d", held, aggQuota-1)
	}
}

// TestNativeExchangeVerification verifies spec §10.2 row 11 negative checks: PKCE mismatch,
// swapped keyring_pk, invalid_grant -> 400 code_expired, expired/replayed state -> 404,
// org mismatch -> 502, malformed requests -> 400/415, and zero devices minted on refusal.
func TestNativeExchangeVerification(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	begin := func() (nativeStartResult, string, string) {
		t.Helper()
		verifier, challenge, err := sso.GeneratePKCE()
		if err != nil {
			t.Fatal(err)
		}
		r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.30:1", map[string]any{
			"keyring_pk":            pk,
			"code_challenge":        challenge,
			"code_challenge_method": "S256",
		})
		if r.Code != http.StatusOK {
			t.Fatalf("start: %d %s", r.Code, r.Body)
		}
		var s nativeStartResult
		_ = json.Unmarshal(r.Body.Bytes(), &s)
		code, _ := idp.Authorize(t, s.AuthorizeURL)
		return s, verifier, code
	}

	otherVerifier, _, _ := sso.GeneratePKCE()
	otherPK := testKeyringPK(t)

	// 1. Wrong PKCE verifier -> 400, flow consumed so replay -> 404.
	s1, _, c1 := begin()
	idp.SetClaims(hostedClaims(true))
	r := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c1, "state": s1.State, "code_verifier": otherVerifier, "keyring_pk": pk,
	})
	if r.Code != http.StatusBadRequest || nativeErrorCode(r) != "invalid_request" {
		t.Fatalf("wrong verifier: %d %s", r.Code, r.Body)
	}
	if rep := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c1, "state": s1.State, "code_verifier": otherVerifier, "keyring_pk": pk,
	}); rep.Code != http.StatusNotFound {
		t.Fatalf("replay after wrong verifier: %d, want 404", rep.Code)
	}

	// 2. Swapped keyring_pk -> 400, flow consumed.
	s2, v2, c2 := begin()
	r = nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c2, "state": s2.State, "code_verifier": v2, "keyring_pk": otherPK,
	})
	if r.Code != http.StatusBadRequest || nativeErrorCode(r) != "invalid_request" {
		t.Fatalf("swapped keyring_pk: %d %s", r.Code, r.Body)
	}

	// 3. IdP returns invalid_grant -> 400 code_expired.
	s3, v3, c3 := begin()
	idp.TokenError = "invalid_grant"
	r = nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c3, "state": s3.State, "code_verifier": v3, "keyring_pk": pk,
	})
	idp.TokenError = ""
	if r.Code != http.StatusBadRequest || nativeErrorCode(r) != "code_expired" {
		t.Fatalf("invalid_grant: %d %s, want 400 code_expired", r.Code, r.Body)
	}

	// 4. Expired flow (>18 min) -> 404.
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	s4, v4, c4 := begin()
	if _, err := globalDB.Exec(`UPDATE sso_native_flows SET expires_at = 1 WHERE state = ?`, s4.State); err != nil {
		t.Fatal(err)
	}
	if r := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c4, "state": s4.State, "code_verifier": v4, "keyring_pk": pk,
	}); r.Code != http.StatusNotFound {
		t.Fatalf("expired flow: %d, want 404", r.Code)
	}

	// 5. keyring_handoff org mismatch -> 502.
	s5, v5, c5 := begin()
	badClaims := hostedClaims(true)
	badClaims["keyring_handoff"] = map[string]any{"org_id": "org-other", "delivered": true}
	idp.SetClaims(badClaims)
	if r := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.30:1", map[string]any{
		"code": c5, "state": s5.State, "code_verifier": v5, "keyring_pk": pk,
	}); r.Code != http.StatusBadGateway {
		t.Fatalf("keyring org mismatch: %d %s, want 502", r.Code, r.Body)
	}

	// 6. Malformed requests on start (400/415/405).
	_, chal, _ := sso.GeneratePKCE()
	for name, body := range map[string]any{
		"bad pk":       map[string]any{"keyring_pk": "AAAA", "code_challenge": chal, "code_challenge_method": "S256"},
		"plain method": map[string]any{"keyring_pk": pk, "code_challenge": chal, "code_challenge_method": "plain"},
		"bad chal":     map[string]any{"keyring_pk": pk, "code_challenge": "short", "code_challenge_method": "S256"},
		"extra field":  map[string]any{"keyring_pk": pk, "code_challenge": chal, "code_challenge_method": "S256", "extra": 1},
	} {
		if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.31:1", body); r.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s, want 400", name, r.Code, r.Body)
		}
	}
	formReq := httptest.NewRequest(http.MethodPost, "/api/auth/native/oidc/start", strings.NewReader("keyring_pk=x"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form content-type: got %d, want 415", formRec.Code)
	}

	// Zero devices minted across all failures.
	if st, err := srv.userStore(u.ID); err == nil {
		if devs, _ := st.ListNativeDevicesStrict(); len(devs) != 0 {
			t.Fatalf("refused exchanges minted %d devices", len(devs))
		}
	}
}

// TestNativeSetupTokenScopeAndDeliveredGate verifies spec §10.2 row 12:
// delivered=false and missing-claim block first key write (403 step_up_required, never
// falling through to requirePGPStepUp), kyp_setup_... is rejected on every route outside
// its 3 endpoints (both Bearer and cookie), expires after 5 min, and export_only / admin /
// logout-fenced exchanges are refused.
func TestNativeSetupTokenScopeAndDeliveredGate(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	// 1. delivered=false -> binding claims, but PGP write is refused 403 step_up_required.
	exNoDel, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(false), pk, "198.51.100.40:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange delivered=false: %d %s", rec.Code, rec.Body)
	}
	if bRec := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", exNoDel.SetupToken, nil); bRec.Code != http.StatusOK {
		t.Fatalf("claim binding delivered=false: %d %s", bRec.Code, bRec.Body)
	}
	v4ID, _ := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	clientBody := map[string]any{"publicKey": v4ID.ArmoredPublicKey, "wrapped": keyringEnvelope(), "source": "generated", "expectedRevision": 0}
	if wRec := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", exNoDel.SetupToken, clientBody); wRec.Code != http.StatusForbidden || nativeErrorCode(wRec) != "step_up_required" {
		t.Fatalf("delivered=false client write = %d %s, want 403 step_up_required", wRec.Code, wRec.Body)
	}

	// 2. delivered=true, but binding NOT claimed yet -> 403 step_up_required.
	exUnclaimed, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), pk, "198.51.100.40:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange delivered=true: %d %s", rec.Code, rec.Body)
	}
	if wRec := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", exUnclaimed.SetupToken, clientBody); wRec.Code != http.StatusForbidden || nativeErrorCode(wRec) != "step_up_required" {
		t.Fatalf("unclaimed allowance client write = %d %s, want 403 step_up_required", wRec.Code, wRec.Body)
	}

	// 3. Expired (>60s) binding returns 404 and grants NO allowance.
	_, _ = srv.changeSession(context.Background(), exUnclaimed.SetupToken, func(sess *Session) bool {
		sess.KeyringBindingAt = time.Now().Add(-2 * time.Minute)
		return true
	})
	if bRec := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", exUnclaimed.SetupToken, nil); bRec.Code != http.StatusNotFound {
		t.Fatalf("expired binding claim = %d, want 404", bRec.Code)
	}
	if wRec := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", exUnclaimed.SetupToken, clientBody); wRec.Code != http.StatusForbidden || nativeErrorCode(wRec) != "step_up_required" {
		t.Fatalf("write after expired binding = %d %s, want 403 step_up_required", wRec.Code, wRec.Body)
	}

	// 4. kyp_setup_... rejected on routes outside its 3 allowed endpoints (both Bearer and Cookie).
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/mailboxes"},
		{http.MethodGet, "/api/pgp/bootstrap"},
		{http.MethodPost, "/api/pgp/identity/rewrap"},
		{http.MethodPost, "/api/pgp/identity/export-legacy"},
		{http.MethodDelete, "/api/pgp/identity"},
		{http.MethodGet, "/api/notifications/native/devices"},
	} {
		rBearer := nativeSetupRequest(srv, ep.method, ep.path, exNoDel.SetupToken, nil)
		if rBearer.Code != http.StatusUnauthorized {
			t.Errorf("Bearer kyp_setup_ on %s %s: got %d, want 401", ep.method, ep.path, rBearer.Code)
		}
		reqCookie := httptest.NewRequest(ep.method, ep.path, nil)
		reqCookie.AddCookie(&http.Cookie{Name: "kypost_session", Value: exNoDel.SetupToken})
		recCookie := httptest.NewRecorder()
		srv.routes().ServeHTTP(recCookie, reqCookie)
		if recCookie.Code != http.StatusUnauthorized {
			t.Errorf("Cookie kyp_setup_ on %s %s: got %d, want 401", ep.method, ep.path, recCookie.Code)
		}
	}
	// Even /api/auth/me must treat kyp_setup_ cookie as unauthenticated.
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(&http.Cookie{Name: "kypost_session", Value: exNoDel.SetupToken})
	meRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(meRec, meReq)
	if !strings.Contains(meRec.Body.String(), `"authenticated":false`) {
		t.Fatalf("/api/auth/me accepted kyp_setup_ cookie: %d %s", meRec.Code, meRec.Body)
	}

	// 5. kyp_setup_... 5-minute absolute expiry rejects even on allowed routes.
	_, _ = srv.changeSession(context.Background(), exNoDel.SetupToken, func(sess *Session) bool {
		sess.IssuedAt = time.Now().Add(-6 * time.Minute)
		sess.ExpiresAt = time.Now().Add(-1 * time.Minute)
		return true
	})
	if expRec := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", exNoDel.SetupToken, nil); expRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired setup token = %d, want 401", expRec.Code)
	}

	// 6. export_only and admin/staff claims refused at exchange.
	expClaims := hostedClaims(true)
	expClaims["export_only"] = true
	if _, r := nativeStartAndExchange(t, srv, idp, expClaims, pk, "198.51.100.41:1"); r.Code != http.StatusForbidden || nativeErrorCode(r) != "export_only_refused" {
		t.Fatalf("export_only exchange = %d %s, want 403 export_only_refused", r.Code, r.Body)
	}
	provisionMember(t, srv, db, "boss", staffOrg, "kypost.admin")
	staffClaims := map[string]any{
		"sub": "boss", "preferred_username": "u_boss", "roles": []string{"kypost.admin"}, "org_id": staffOrg,
		"keyring_handoff": map[string]any{"org_id": staffOrg, "keyring_version": "k", "key_version": 1, "delivered": true},
	}
	if _, r := nativeStartAndExchange(t, srv, idp, staffClaims, pk, "198.51.100.41:1"); r.Code != http.StatusForbidden || nativeErrorCode(r) != "admin_refused" {
		t.Fatalf("staff admin exchange = %d %s, want 403 admin_refused", r.Code, r.Body)
	}

	// 7. Back-channel logout fence blocks an in-flight exchange for that sid.
	logoutTok := idp.LogoutToken(t, "alice", "sid-fenced", func(c map[string]any) { c["org_id"] = orgA })
	lReq := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {logoutTok}}.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(lRec, lReq)
	if lRec.Code != http.StatusOK {
		t.Fatalf("backchannel logout: %d %s", lRec.Code, lRec.Body)
	}
	fencedClaims := hostedClaims(true)
	fencedClaims["sid"] = "sid-fenced"
	if _, r := nativeStartAndExchange(t, srv, idp, fencedClaims, pk, "198.51.100.42:1"); r.Code != http.StatusForbidden || nativeErrorCode(r) != "session_revoked" {
		t.Fatalf("logout-fenced exchange = %d %s, want 403 session_revoked", r.Code, r.Body)
	}
	_ = u
}

// TestNativeDeviceLifetimeRenewalAndExpiry verifies spec §10.2 row 13 lifetime behavior:
// 14d idle / 30d hard expiry -> 401 session_expired (on both withMailAuth and withDeviceAuth),
// conditional renewal clamped at hard cap, and legacy hosted devices within the same limits.
func TestNativeDeviceLifetimeRenewalAndExpiry(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), pk, "198.51.100.50:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	userDB := openTestStateDB(t, filepath.Join(srv.userStateDir(u.ID), "state.db"))

	// Idle renewal on authenticated use: wind expires_at back by 1 hour (still live) and
	// confirm a valid request advances it forward without exceeding hard_expires_at.
	dev, ok, err := uStore.GetNativeDevice(ex.DeviceID)
	if err != nil || !ok {
		t.Fatalf("get device: %v %v", ok, err)
	}
	oldExp := dev.ExpiresAt - 3600
	if _, err := userDB.Exec(`UPDATE native_devices SET expires_at = ? WHERE device_id = ?`, oldExp, ex.DeviceID); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(14 * 24 * time.Hour).Unix()
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("active native device bootstrap: %d %s", r.Code, r.Body)
	}
	devAfter, _, _ := uStore.GetNativeDevice(ex.DeviceID)
	after := time.Now().Add(14 * 24 * time.Hour).Unix()
	if devAfter.ExpiresAt < before || devAfter.ExpiresAt > after || devAfter.HardExpiresAt != dev.HardExpiresAt {
		t.Fatalf("renewed expiry = %d/%d, want idle in [%d,%d] and hard %d", devAfter.ExpiresAt, devAfter.HardExpiresAt, before, after, dev.HardExpiresAt)
	}

	// Idle expiry -> 401 session_expired on both withMailAuth and withDeviceAuth, with no lockout burn.
	if _, err := userDB.Exec(`UPDATE native_devices SET expires_at = ? WHERE device_id = ?`, time.Now().Add(-time.Minute).Unix(), ex.DeviceID); err != nil {
		t.Fatal(err)
	}
	for range deviceMaxFailures + 2 {
		r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil)
		if r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "session_expired" {
			t.Fatalf("idle expired mail route = %d %s, want 401 session_expired", r.Code, r.Body)
		}
	}
	rDev := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", ex.DeviceID, ex.DeviceSecret, nil)
	if rDev.Code != http.StatusUnauthorized || nativeErrorCode(rDev) != "session_expired" {
		t.Fatalf("idle expired device route = %d %s, want 401 session_expired", rDev.Code, rDev.Body)
	}

	// Hard expiry (even with fresh idle expires_at) -> 401 session_expired.
	if _, err := userDB.Exec(`UPDATE native_devices SET expires_at = ?, hard_expires_at = ? WHERE device_id = ?`,
		time.Now().Add(10*24*time.Hour).Unix(), time.Now().Add(-time.Minute).Unix(), ex.DeviceID); err != nil {
		t.Fatal(err)
	}
	rHard := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil)
	if rHard.Code != http.StatusUnauthorized || nativeErrorCode(rHard) != "session_expired" {
		t.Fatalf("hard expired = %d %s, want 401 session_expired", rHard.Code, rHard.Body)
	}

	// A newly registered legacy hosted device is within the fallback limits.
	legSecret := "legacy-secret-1234567890"
	legDev := state.NativeDevice{
		DeviceID:   "legacy-dev-1",
		Platform:   "android",
		UserID:     u.ID,
		SecretHash: users.HashDeviceSecret(legSecret),
	}
	if err := uStore.UpsertNativeDeviceByID(legDev); err != nil {
		t.Fatal(err)
	}
	srv.userMu.Lock()
	srv.deviceIndex[legDev.DeviceID] = u.ID
	srv.userMu.Unlock()
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", legDev.DeviceID, legSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("legacy device bootstrap: %d %s", r.Code, r.Body)
	}
}

// TestNativeBackchannelLogoutAndTombstoneTiers verifies spec §10.2 row 13:
// back-channel logout (by sid and by sub) revokes native SSO devices and setup tokens,
// removes them from native_devices (keeping ListNativeDevicesStrict live-only), writes
// 100-day tombstones returning 401 device_revoked ONLY after secret verification (generic
// 401 on wrong secret / unknown ID / day-101 lapsed tombstone), SSO config change revokes
// native devices, deactivation returns device_revoked, and DB faults return 503 (never 401).
func TestNativeBackchannelLogoutAndTombstoneTiers(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	c1 := hostedClaims(true)
	c1["sid"] = "sid-dev-1"
	dev1, r1 := nativeStartAndExchange(t, srv, idp, c1, pk, "198.51.100.60:1")
	if r1.Code != http.StatusOK {
		t.Fatalf("dev1 exchange: %d %s", r1.Code, r1.Body)
	}
	c2 := hostedClaims(true)
	c2["sid"] = "sid-dev-2"
	dev2, r2 := nativeStartAndExchange(t, srv, idp, c2, pk, "198.51.100.60:1")
	if r2.Code != http.StatusOK {
		t.Fatalf("dev2 exchange: %d %s", r2.Code, r2.Body)
	}

	// Back-channel logout for sid-dev-1 revokes dev1 + its kyp_setup_..., leaving dev2 live.
	logoutTok := idp.LogoutToken(t, "alice", "sid-dev-1", func(c map[string]any) { c["org_id"] = orgA })
	lReq := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {logoutTok}}.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(lRec, lReq)
	if lRec.Code != http.StatusOK {
		t.Fatalf("backchannel logout: %d %s", lRec.Code, lRec.Body)
	}

	// native_devices must stay live-only (only dev2 remains).
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	live, err := uStore.ListNativeDevicesStrict()
	if err != nil || len(live) != 1 || live[0].DeviceID != dev2.DeviceID {
		t.Fatalf("ListNativeDevicesStrict must stay live-only: got %+v err=%v", live, err)
	}

	// dev1's kyp_setup_... token is revoked (401).
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", dev1.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("revoked setup token = %d, want 401", r.Code)
	}
	// dev1 with RIGHT secret gets 401 device_revoked on both withMailAuth and withDeviceAuth, cancelling strikes.
	for range deviceMaxFailures + 2 {
		r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, dev1.DeviceSecret, nil)
		if r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
			t.Fatalf("revoked dev1 mail route = %d %s, want 401 device_revoked", r.Code, r.Body)
		}
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", dev1.DeviceID, dev1.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("revoked dev1 device route = %d %s, want 401 device_revoked", r.Code, r.Body)
	}
	// dev1 with WRONG secret gets generic 401 (NO device_revoked oracle).
	wrongRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, "wrong-secret", nil)
	if wrongRec.Code != http.StatusUnauthorized || nativeErrorCode(wrongRec) == "device_revoked" {
		t.Fatalf("wrong secret on revoked device leaked oracle: %d %s", wrongRec.Code, wrongRec.Body)
	}
	// Unknown device ID gets generic 401.
	unkRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", "unknown-id", "any-secret", nil)
	if unkRec.Code != http.StatusUnauthorized || nativeErrorCode(unkRec) == "device_revoked" {
		t.Fatalf("unknown device = %d %s, want generic 401", unkRec.Code, unkRec.Body)
	}

	// 100-day tombstone retention: day 99 -> device_revoked; day 101 -> generic 401.
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	if _, err := globalDB.Exec(`UPDATE revoked_native_devices SET expires_at = ? WHERE device_id = ?`,
		time.Now().Add(24*time.Hour).Unix(), dev1.DeviceID); err != nil {
		t.Fatal(err)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, dev1.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("day 99 tombstone = %d %s, want 401 device_revoked", r.Code, r.Body)
	}
	if _, err := globalDB.Exec(`UPDATE revoked_native_devices SET expires_at = ? WHERE device_id = ?`,
		time.Now().Add(-time.Hour).Unix(), dev1.DeviceID); err != nil {
		t.Fatal(err)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, dev1.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) == "device_revoked" {
		t.Fatalf("day 101 lapsed tombstone = %d %s, want generic 401", r.Code, r.Body)
	}

	// dev2 is still live.
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev2.DeviceID, dev2.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("dev2 should remain live: %d %s", r.Code, r.Body)
	}

	// Subject-wide back-channel logout (no sid) revokes dev2 as well.
	subLogout := idp.LogoutToken(t, "alice", "", func(c map[string]any) {
		c["org_id"] = orgA
		c["iat"] = time.Now().Add(5 * time.Second).Unix()
	})
	slReq := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {subLogout}}.Encode()))
	slReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	slRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(slRec, slReq)
	if slRec.Code != http.StatusOK {
		t.Fatalf("subject logout: %d %s", slRec.Code, slRec.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev2.DeviceID, dev2.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("dev2 after subject logout = %d %s, want 401 device_revoked", r.Code, r.Body)
	}

	// Mint dev3 and verify SSO config change (endSSOSessions) revokes it with 401 device_revoked.
	c3 := hostedClaims(true)
	c3["sid"] = "sid-dev-3"
	c3["iat"] = time.Now().Add(10 * time.Second).Unix()
	dev3, r3 := nativeStartAndExchange(t, srv, idp, c3, pk, "198.51.100.61:1")
	if r3.Code != http.StatusOK {
		t.Fatalf("dev3 exchange: %d %s", r3.Code, r3.Body)
	}
	if err := srv.endSSOSessions(); err != nil {
		t.Fatalf("endSSOSessions: %v", err)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev3.DeviceID, dev3.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("dev3 after endSSOSessions = %d %s, want 401 device_revoked", r.Code, r.Body)
	}

	// Mint dev3b and verify self-deregister removes it and writes a 100-day tombstone.
	c3b := hostedClaims(true)
	c3b["sid"] = "sid-dev-3b"
	c3b["iat"] = time.Now().Add(12 * time.Second).Unix()
	dev3b, r3b := nativeStartAndExchange(t, srv, idp, c3b, pk, "198.51.100.61:1")
	if r3b.Code != http.StatusOK {
		t.Fatalf("dev3b exchange: %d %s", r3b.Code, r3b.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodPost, "/api/notifications/native/deregister", dev3b.DeviceID, dev3b.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("self-deregister = %d %s, want 200", r.Code, r.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev3b.DeviceID, dev3b.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("dev3b after self-deregister = %d %s, want 401 device_revoked", r.Code, r.Body)
	}

	// Mint dev4, deactivate user (without removing device row) -> native SSO device gets 401 device_revoked.
	c4 := hostedClaims(true)
	c4["sid"] = "sid-dev-4"
	c4["iat"] = time.Now().Add(15 * time.Second).Unix()
	dev4, r4 := nativeStartAndExchange(t, srv, idp, c4, pk, "198.51.100.62:1")
	if r4.Code != http.StatusOK {
		t.Fatalf("dev4 exchange: %d %s", r4.Code, r4.Body)
	}
	if _, err := srv.users.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev4.DeviceID, dev4.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("deactivated user native device = %d %s, want 401 device_revoked", r.Code, r.Body)
	}

	// DB fault (closed user state store) MUST return 5xx (503), NEVER 401!
	if err := uStore.Close(); err != nil {
		t.Fatal(err)
	}
	faultRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev4.DeviceID, dev4.DeviceSecret, nil)
	if faultRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DB fault during device auth = %d %s, want 503 (never 401)", faultRec.Code, faultRec.Body)
	}
}

// TestNativeRoutesHostedOnlyAndFallbackPages verifies spec §10.2 row 15:
// single-tenant mode returns 404 on native routes, /auth/android/callback sends strict
// SHA-256 CSP + no-store + no-referrer + fragment clearing even during a DB outage, and
// /.well-known/assetlinks.json returns 404 when unset and 200 JSON (no redirects) when set.
func TestNativeRoutesHostedOnlyAndFallbackPages(t *testing.T) {
	// Single-tenant server: all native routes return 404 whether assetlinks is unset or validly configured.
	singleSrv, _ := setupSSOTestServer(t)
	for _, tcLinks := range []struct {
		name string
		raw  string
	}{
		{"unset", ""},
		{"valid_assetlinks", nativeTestAssetLinks},
	} {
		singleSrv.androidAssetLinks = tcLinks.raw
		for _, tc := range []struct{ method, path string }{
			{http.MethodPost, "/api/auth/native/oidc/start"},
			{http.MethodPost, "/api/auth/native/oidc/exchange"},
			{http.MethodGet, nativeCallbackPath},
			{http.MethodGet, "/.well-known/assetlinks.json"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			singleSrv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("single-tenant (%s) %s %s = %d, want 404", tcLinks.name, tc.method, tc.path, rec.Code)
			}
		}
	}

	// Hosted server without valid KY_ANDROID_ASSETLINKS_JSON: all native OIDC routes
	// and /.well-known/assetlinks.json must stay disabled (404).
	hostedSrv, _, _ := nativeMultiSSOServer(t)
	for name, badLinks := range map[string]string{
		"unset":         "",
		"rogue_package": `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"com.evil.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"short_cert":    `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["AA:BB"]}}]`,
	} {
		hostedSrv.androidAssetLinks = badLinks
		for _, tc := range []struct{ method, path string }{
			{http.MethodPost, "/api/auth/native/oidc/start"},
			{http.MethodPost, "/api/auth/native/oidc/exchange"},
			{http.MethodGet, nativeCallbackPath},
			{http.MethodGet, "/.well-known/assetlinks.json"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			hostedSrv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("hosted (%s assetlinks) %s %s = %d, want 404", name, tc.method, tc.path, rec.Code)
			}
		}
	}

	// Hosted server with valid Asset Links: /auth/android/callback strict CSP, no-store,
	// no-referrer, clears #kh=, never echoes code, never sets cookies, and works even if
	// globalStore is closed.
	hostedSrv.androidAssetLinks = nativeTestAssetLinks
	if err := hostedSrv.globalStore.Close(); err != nil {
		t.Fatal(err)
	}
	cbReq := httptest.NewRequest(http.MethodGet, nativeCallbackPath+"?code=SECRET_OAUTH_CODE&state=abc", nil)
	cbRec := httptest.NewRecorder()
	hostedSrv.routes().ServeHTTP(cbRec, cbReq)
	sum := sha256.Sum256([]byte(nativeCallbackScript))
	wantCSP := "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	body := cbRec.Body.String()
	if cbRec.Code != http.StatusOK ||
		cbRec.Header().Get("Content-Security-Policy") != wantCSP ||
		cbRec.Header().Get("Cache-Control") != "no-store" ||
		cbRec.Header().Get("Referrer-Policy") != "no-referrer" ||
		len(cbRec.Result().Cookies()) != 0 ||
		!strings.Contains(body, "<script>"+nativeCallbackScript+"</script>") ||
		strings.Contains(body, "SECRET_OAUTH_CODE") ||
		strings.Contains(body, "intent://") ||
		strings.Count(body, "<script") != 1 {
		t.Fatalf("unexpected fallback page: code=%d hdr=%v body=%s", cbRec.Code, cbRec.Header(), body)
	}

	// /.well-known/assetlinks.json serves 200 JSON no-redirect when validly configured.
	setRec := httptest.NewRecorder()
	hostedSrv.routes().ServeHTTP(setRec, httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil))
	if setRec.Code != http.StatusOK ||
		setRec.Header().Get("Content-Type") != "application/json" ||
		setRec.Header().Get("Cache-Control") != "public, max-age=3600" ||
		setRec.Header().Get("Location") != "" ||
		setRec.Body.String() != nativeTestAssetLinks {
		t.Fatalf("assetlinks configured: code=%d hdr=%v body=%s", setRec.Code, setRec.Header(), setRec.Body)
	}
}

// TestNativeExchangeRacingSSOConfigChange verifies that an SSO configuration change or
// account credential revocation racing with native OIDC exchange can never leave an
// orphaned device credential behind, and that deviceAuthSnapshot rejects any SSO device
// whose issuer/client ID no longer matches current SSO settings with 401 device_revoked.
func TestNativeExchangeRacingSSOConfigChange(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire func(srv *Server, run func())
	}{
		{
			name: "sso_config_change_before_device_persist",
			wire: func(srv *Server, run func()) {
				srv.nativeExchangeBeforeDevicePersist = run
			},
		},
		{
			name: "sso_config_change_between_device_persist_and_setup_session",
			wire: func(srv *Server, run func()) {
				srv.nativeExchangeBeforeSetupSession = run
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			u := provisionMember(t, srv, db, "raceuser", orgA)
			pk := testKeyringPK(t)

			tc.wire(srv, func() {
				cur := srv.ssoStore.Load()
				cur.ClientID = "kypost-rotated"
				if err := srv.ssoStore.Save(cur); err != nil {
					t.Errorf("save rotated SSO settings: %v", err)
				}
				if err := srv.endSSOSessions(); err != nil {
					t.Errorf("endSSOSessions: %v", err)
				}
			})

			claims := map[string]any{
				"sub":                u.SSOSub,
				"preferred_username": u.Username,
				"email":              u.Username + "@example.com",
				"org_id":             orgA,
				"sid":                "sid-race",
				"keyring_handoff":    map[string]any{"org_id": orgA, "delivered": true},
			}
			_, exRec := nativeStartAndExchange(t, srv, idp, claims, pk, "198.51.100.70:1234")
			if exRec.Code != http.StatusForbidden || nativeErrorCode(exRec) != "session_revoked" {
				t.Fatalf("raced exchange = %d %s, want 403 session_revoked", exRec.Code, exRec.Body.String())
			}

			st, err := srv.userStore(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			devs, err := st.ListNativeDevicesStrict()
			if err != nil {
				t.Fatal(err)
			}
			if len(devs) != 0 {
				t.Fatalf("surviving devices after raced SSO config change = %d, want 0", len(devs))
			}
		})
	}

	// Account credential revocation racing between persist and setup-session mint must also
	// fail closed and remove the device before responding.
	t.Run("account_revocation_races_exchange", func(t *testing.T) {
		srv, idp, db := nativeMultiSSOServer(t)
		u := provisionMember(t, srv, db, "raceacct", orgA)
		pk := testKeyringPK(t)

		srv.nativeExchangeBeforeSetupSession = func() {
			if err := srv.revokeUserCredentials(u, "", true); err != nil {
				t.Errorf("revokeUserCredentials: %v", err)
			}
		}
		claims := map[string]any{
			"sub":                u.SSOSub,
			"preferred_username": u.Username,
			"email":              u.Username + "@example.com",
			"org_id":             orgA,
			"sid":                "sid-race-acct",
			"keyring_handoff":    map[string]any{"org_id": orgA, "delivered": true},
		}
		_, exRec := nativeStartAndExchange(t, srv, idp, claims, pk, "198.51.100.71:1234")
		if exRec.Code != http.StatusForbidden || nativeErrorCode(exRec) != "session_revoked" {
			t.Fatalf("account-revoked raced exchange = %d %s, want 403 session_revoked", exRec.Code, exRec.Body.String())
		}
		st, err := srv.userStore(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		devs, err := st.ListNativeDevicesStrict()
		if err != nil {
			t.Fatal(err)
		}
		if len(devs) != 0 {
			t.Fatalf("surviving devices after account revocation race = %d, want 0", len(devs))
		}
	})

	// Defense in depth: even if an SSO device row remained in native_devices after an SSO
	// client ID change, deviceAuthSnapshot must reject it with 401 device_revoked.
	t.Run("device_auth_rejects_mismatched_sso_client", func(t *testing.T) {
		srv, idp, db := nativeMultiSSOServer(t)
		u := provisionMember(t, srv, db, "mismatchuser", orgA)
		pk := testKeyringPK(t)

		claims := map[string]any{
			"sub":                u.SSOSub,
			"preferred_username": u.Username,
			"email":              u.Username + "@example.com",
			"org_id":             orgA,
			"sid":                "sid-mismatch",
			"keyring_handoff":    map[string]any{"org_id": orgA, "delivered": true},
		}
		ex, exRec := nativeStartAndExchange(t, srv, idp, claims, pk, "198.51.100.72:1234")
		if exRec.Code != http.StatusOK {
			t.Fatalf("exchange = %d %s", exRec.Code, exRec.Body.String())
		}
		cur := srv.ssoStore.Load()
		cur.ClientID = "kypost-other-client"
		if err := srv.ssoStore.Save(cur); err != nil {
			t.Fatal(err)
		}
		rec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil)
		if rec.Code != http.StatusUnauthorized || nativeErrorCode(rec) != "device_revoked" {
			t.Fatalf("stale-client device auth = %d %s, want 401 device_revoked", rec.Code, rec.Body.String())
		}
	})

	// Storage outage while persisting the setup session must return 503 (never 403
	// session_revoked) while still rolling back the persisted device.
	t.Run("setup_session_storage_error_returns_503", func(t *testing.T) {
		srv, idp, db := nativeMultiSSOServer(t)
		u := provisionMember(t, srv, db, "storageerruser", orgA)
		pk := testKeyringPK(t)

		closedStore, err := state.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := closedStore.Close(); err != nil {
			t.Fatal(err)
		}
		srv.nativeExchangeBeforeSetupSession = func() {
			srv.shared = closedStore
		}
		claims := map[string]any{
			"sub":                u.SSOSub,
			"preferred_username": u.Username,
			"email":              u.Username + "@example.com",
			"org_id":             orgA,
			"sid":                "sid-storage-err",
			"keyring_handoff":    map[string]any{"org_id": orgA, "delivered": true},
		}
		_, exRec := nativeStartAndExchange(t, srv, idp, claims, pk, "198.51.100.73:1234")
		if exRec.Code != http.StatusServiceUnavailable || nativeErrorCode(exRec) != "unavailable" {
			t.Fatalf("storage-fault exchange = %d %s, want 503 unavailable", exRec.Code, exRec.Body.String())
		}
		st, err := srv.userStore(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		devs, err := st.ListNativeDevicesStrict()
		if err != nil {
			t.Fatal(err)
		}
		if len(devs) != 0 {
			t.Fatalf("surviving devices after setup-session storage fault = %d, want 0", len(devs))
		}
	})
}

// TestNativeExchangePrunesExpiredSSODevicesAtLimit verifies that expired SSO device rows
// are pruned when the account reaches MaxNativeDevices so re-authentication succeeds,
// while newer expired rows stay intact to answer 401 session_expired and MaxNativeDevices
// live devices still return 409 device_limit_reached.
func TestNativeExchangePrunesExpiredSSODevicesAtLimit(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "pruneuser", orgA)

	makeClaims := func(sid string) map[string]any {
		return map[string]any{
			"sub":                u.SSOSub,
			"preferred_username": u.Username,
			"email":              u.Username + "@example.com",
			"org_id":             orgA,
			"sid":                sid,
			"keyring_handoff":    map[string]any{"org_id": orgA, "delivered": true},
		}
	}

	// Mint one real SSO device via exchange so we have its secret, then expire it (newer).
	newerEx, rec0 := nativeStartAndExchange(t, srv, idp, makeClaims("sid-prune-newer"), testKeyringPK(t), "198.51.100.80:1234")
	if rec0.Code != http.StatusOK {
		t.Fatalf("initial exchange = %d %s", rec0.Code, rec0.Body.String())
	}
	st, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	dev, ok, err := st.GetNativeDevice(newerEx.DeviceID)
	if err != nil || !ok {
		t.Fatalf("get newer device: ok=%v err=%v", ok, err)
	}
	dev.ExpiresAt = now.Add(-1 * time.Hour).Unix()
	if err := st.UpsertNativeDeviceByID(dev); err != nil {
		t.Fatal(err)
	}

	// Fill remaining MaxNativeDevices-1 slots with an older expired SSO device + live SSO devices.
	if err := st.UpsertNativeDeviceByID(state.NativeDevice{
		DeviceID:      "dev-expired-oldest",
		Platform:      "android",
		UserID:        u.ID,
		SecretHash:    users.HashDeviceSecret("secret-oldest"),
		SSOIssuer:     idp.URL(),
		SSOClientID:   srv.ssoStore.Load().ClientID,
		SSOSubject:    u.SSOSub,
		SSOSID:        "sid-oldest",
		SSOIssuedAt:   now.Add(-40 * 24 * time.Hour).Unix(),
		ExpiresAt:     now.Add(-48 * time.Hour).Unix(),
		HardExpiresAt: now.Add(10 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < state.MaxNativeDevices-2; i++ {
		if err := st.UpsertNativeDeviceByID(state.NativeDevice{
			DeviceID:      fmt.Sprintf("dev-live-%d", i),
			Platform:      "android",
			UserID:        u.ID,
			SecretHash:    users.HashDeviceSecret(fmt.Sprintf("secret-live-%d", i)),
			SSOIssuer:     idp.URL(),
			SSOClientID:   srv.ssoStore.Load().ClientID,
			SSOSubject:    u.SSOSub,
			SSOSID:        fmt.Sprintf("sid-live-%d", i),
			SSOIssuedAt:   now.Unix(),
			ExpiresAt:     now.Add(state.HostedNativeDeviceIdleTTL).Unix(),
			HardExpiresAt: now.Add(state.HostedNativeDeviceHardTTL).Unix(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Exchange #1 at cap must prune dev-expired-oldest and succeed (200), keeping newerEx
	// intact so newerEx still answers 401 session_expired.
	_, rec1 := nativeStartAndExchange(t, srv, idp, makeClaims("sid-prune-fresh-1"), testKeyringPK(t), "198.51.100.81:1234")
	if rec1.Code != http.StatusOK {
		t.Fatalf("exchange #1 at cap = %d %s, want 200", rec1.Code, rec1.Body.String())
	}
	if _, ok, err := st.GetNativeDevice("dev-expired-oldest"); err != nil || ok {
		t.Fatalf("dev-expired-oldest should be pruned: ok=%v err=%v", ok, err)
	}
	expRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", newerEx.DeviceID, newerEx.DeviceSecret, nil)
	if expRec.Code != http.StatusUnauthorized || nativeErrorCode(expRec) != "session_expired" {
		t.Fatalf("newer expired device after 1st prune = %d %s, want 401 session_expired", expRec.Code, expRec.Body.String())
	}

	// Exchange #2 at cap prunes newerEx and succeeds (now all MaxNativeDevices are live).
	_, rec2 := nativeStartAndExchange(t, srv, idp, makeClaims("sid-prune-fresh-2"), testKeyringPK(t), "198.51.100.82:1234")
	if rec2.Code != http.StatusOK {
		t.Fatalf("exchange #2 at cap = %d %s, want 200", rec2.Code, rec2.Body.String())
	}
	if _, ok, err := st.GetNativeDevice(newerEx.DeviceID); err != nil || ok {
		t.Fatalf("newerEx should be pruned on 2nd cap insert: ok=%v err=%v", ok, err)
	}

	// Exchange #3 with all MaxNativeDevices slots LIVE must return 409 device_limit_reached.
	_, ovRec := nativeStartAndExchange(t, srv, idp, makeClaims("sid-prune-overflow"), testKeyringPK(t), "198.51.100.83:1234")
	if ovRec.Code != http.StatusConflict || nativeErrorCode(ovRec) != "device_limit_reached" {
		t.Fatalf("all-live overflow exchange = %d %s, want 409 device_limit_reached", ovRec.Code, ovRec.Body.String())
	}
}

// TestNativeDeviceAuthSSOStorageFaultReturns503 verifies that corrupt, unreadable, or
// missing SSO settings storage returns 503 (never 401 device_revoked), while a valid
// configuration that explicitly disables or rotates SSO still emits 401 device_revoked.
func TestNativeDeviceAuthSSOStorageFaultReturns503(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), pk, "198.51.100.90:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("baseline bootstrap: %d %s", r.Code, r.Body)
	}

	ssoPath := filepath.Join(srv.configDir, "sso.json")
	origData, err := os.ReadFile(ssoPath)
	if err != nil {
		t.Fatalf("read original sso.json: %v", err)
	}
	restoreSSO := func() {
		t.Helper()
		_ = os.RemoveAll(ssoPath)
		if err := os.WriteFile(ssoPath, origData, 0o600); err != nil {
			t.Fatalf("restore sso.json: %v", err)
		}
	}

	assert503BothRoutes := func(label string) {
		t.Helper()
		for _, path := range []string{"/api/pgp/bootstrap", "/api/client/version"} {
			r := nativeDeviceRequest(srv, http.MethodGet, path, ex.DeviceID, ex.DeviceSecret, nil)
			if r.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s on %s = %d %s, want 503 (never 401)", label, path, r.Code, r.Body)
			}
		}
	}

	// Corrupt JSON.
	if err := os.WriteFile(ssoPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	assert503BothRoutes("corrupt sso.json")

	// JSON null literal must not decode as disabled defaults.
	if err := os.WriteFile(ssoPath, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	assert503BothRoutes("null sso.json")

	// Missing sso.json.
	if err := os.Remove(ssoPath); err != nil {
		t.Fatal(err)
	}
	assert503BothRoutes("missing sso.json")

	// Unreadable sso.json (directory at path fails Read unconditionally, plus 0000 mode).
	if err := os.Mkdir(ssoPath, 0o700); err != nil {
		t.Fatal(err)
	}
	assert503BothRoutes("unreadable dir sso.json")

	restoreSSO()
	if err := os.Chmod(ssoPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ssoPath, 0o600) })
	if os.Geteuid() != 0 {
		assert503BothRoutes("chmod 0000 sso.json")
	}

	// Restoring valid SSO config resumes 200 OK.
	if err := os.Chmod(ssoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("after restore bootstrap: %d %s", r.Code, r.Body)
	}

	// Nil ssoStore fails closed with 503, never 401 device_revoked.
	savedStore := srv.ssoStore
	srv.ssoStore = nil
	assert503BothRoutes("nil ssoStore")
	srv.ssoStore = savedStore

	// Valid config that explicitly disables SSO still produces 401 device_revoked.
	if err := srv.ssoStore.Save(sso.SSOSettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	rDis := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil)
	if rDis.Code != http.StatusUnauthorized || nativeErrorCode(rDis) != "device_revoked" {
		t.Fatalf("explicitly disabled SSO = %d %s, want 401 device_revoked", rDis.Code, rDis.Body)
	}
}

// TestRevokedNativeDeviceTombstoneQuotaEvictedStaysRefused: a device whose tombstone was
// evicted by the quota has no live row either, so it is refused with a generic 401 and
// never admitted; the retained tombstones still answer device_revoked.
func TestRevokedNativeDeviceTombstoneQuotaEvictedStaysRefused(t *testing.T) {
	state.RevokedNativeDeviceCapsForTest.PerUser.Store(2)
	t.Cleanup(func() { state.RevokedNativeDeviceCapsForTest.PerUser.Store(0) })
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	var devs [3]nativeExchangeResult
	for i := range devs {
		sid := fmt.Sprintf("sid-quota-%d", i)
		c := hostedClaims(true)
		c["sid"] = sid
		dev, r := nativeStartAndExchange(t, srv, idp, c, pk, "198.51.100.70:1")
		if r.Code != http.StatusOK {
			t.Fatalf("dev%d exchange: %d %s", i, r.Code, r.Body)
		}
		devs[i] = dev
	}
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	for i := range devs {
		tok := idp.LogoutToken(t, "alice", fmt.Sprintf("sid-quota-%d", i), func(c map[string]any) { c["org_id"] = orgA })
		req := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("backchannel logout %d: %d %s", i, rec.Code, rec.Body)
		}
		// revoked_at has one-second resolution; space the tombstones so "oldest" is unambiguous.
		if _, err := globalDB.Exec(`UPDATE revoked_native_devices SET revoked_at = ? WHERE device_id = ?`,
			time.Now().Add(-time.Duration(len(devs)-i)*time.Hour).Unix(), devs[i].DeviceID); err != nil {
			t.Fatal(err)
		}
	}

	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range devs {
		if _, live, err := uStore.GetNativeDevice(d.DeviceID); err != nil || live {
			t.Fatalf("dev%d live row after revocation: live=%v err=%v", i, live, err)
		}
	}
	// The oldest tombstone was evicted: generic 401. The two newest still say device_revoked.
	for i, wantRevoked := range []bool{false, true, true} {
		r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", devs[i].DeviceID, devs[i].DeviceSecret, nil)
		if r.Code != http.StatusUnauthorized || (nativeErrorCode(r) == "device_revoked") != wantRevoked {
			t.Fatalf("dev%d = %d %s, want 401 with device_revoked=%v", i, r.Code, r.Body, wantRevoked)
		}
	}
}

// TestNativeDeviceLiveRowPlusTombstoneFaultRecovery verifies that when a revocation
// tombstone exists alongside a surviving live row (crash or delete failure between
// tombstone write and live-row delete), authentication rejects the credential with
// 401 device_revoked while keeping wrong secrets generic 401 and unaffected devices live.
func TestNativeDeviceLiveRowPlusTombstoneFaultRecovery(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	c1 := hostedClaims(true)
	c1["sid"] = "sid-tomb-1"
	dev1, r1 := nativeStartAndExchange(t, srv, idp, c1, pk, "198.51.100.91:1")
	if r1.Code != http.StatusOK {
		t.Fatalf("dev1 exchange: %d %s", r1.Code, r1.Body)
	}
	c2 := hostedClaims(true)
	c2["sid"] = "sid-tomb-2"
	dev2, r2 := nativeStartAndExchange(t, srv, idp, c2, pk, "198.51.100.91:1")
	if r2.Code != http.StatusOK {
		t.Fatalf("dev2 exchange: %d %s", r2.Code, r2.Body)
	}

	// Simulate crash/delete failure: write tombstone for dev1 without deleting its live row.
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	liveDev1, ok, err := uStore.GetNativeDevice(dev1.DeviceID)
	if err != nil || !ok {
		t.Fatalf("GetNativeDevice(dev1): ok=%v err=%v", ok, err)
	}
	if err := srv.recordRevokedNativeDevice(context.Background(), liveDev1); err != nil {
		t.Fatalf("recordRevokedNativeDevice: %v", err)
	}
	if _, stillLive, err := uStore.GetNativeDevice(dev1.DeviceID); err != nil || !stillLive {
		t.Fatalf("expected live row to remain for fault simulation: ok=%v err=%v", stillLive, err)
	}

	// Both withMailAuth and withDeviceAuth must reject dev1 with 401 device_revoked and cancel strikes.
	for range deviceMaxFailures + 2 {
		r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, dev1.DeviceSecret, nil)
		if r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
			t.Fatalf("live-row+tombstone mail route = %d %s, want 401 device_revoked", r.Code, r.Body)
		}
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", dev1.DeviceID, dev1.DeviceSecret, nil); r.Code != http.StatusUnauthorized || nativeErrorCode(r) != "device_revoked" {
		t.Fatalf("live-row+tombstone device route = %d %s, want 401 device_revoked", r.Code, r.Body)
	}

	// Wrong secret on live-row+tombstone stays generic 401 (no device_revoked oracle).
	wrongRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev1.DeviceID, "wrong-secret", nil)
	if wrongRec.Code != http.StatusUnauthorized || nativeErrorCode(wrongRec) == "device_revoked" {
		t.Fatalf("wrong secret leaked oracle: %d %s", wrongRec.Code, wrongRec.Body)
	}

	// Sibling live device without a tombstone remains usable.
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev2.DeviceID, dev2.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("unaffected live dev2 = %d %s, want 200", r.Code, r.Body)
	}

	// Root tombstone-store outage fails closed with 503 (never admits or falsely wipes).
	closedFlowStore, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := closedFlowStore.Close(); err != nil {
		t.Fatal(err)
	}
	origShared, origGlobal := srv.shared, srv.globalStore
	srv.shared = closedFlowStore
	srv.globalStore = closedFlowStore
	faultRec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", dev2.DeviceID, dev2.DeviceSecret, nil)
	srv.shared, srv.globalStore = origShared, origGlobal
	if faultRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("tombstone store outage = %d %s, want 503", faultRec.Code, faultRec.Body)
	}
}

// TestNativeSetupTokenRevokedWithDevice verifies that removing, unpairing, deregistering,
// rotating, or tombstoning a native SSO device immediately revokes its paired kyp_setup_...
// setup token across keyring-binding and first-key PGP write routes, while keeping sibling
// devices' setup tokens usable.
func TestNativeSetupTokenRevokedWithDevice(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	// Mint an ordinary owner web session (works on both SQLite and PostgreSQL).
	epoch, err := srv.currentSSOEpoch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	webTok := "web-owner-tok-revoked-with-device"
	webCSRF := "web-owner-csrf-revoked-with-device"
	webSess := Session{
		UserID:    u.ID,
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
		CSRFToken: webCSRF,
		SSO: sso.SessionIdentity{
			Issuer:   idp.URL(),
			ClientID: idp.ClientID,
			Subject:  "alice",
		},
		SSOEpoch: epoch,
	}
	if srv.shared != nil {
		if err := srv.putSharedSession(context.Background(), webTok, webSess); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := srv.putSession(webTok, webSess); err != nil {
			t.Fatal(err)
		}
	}
	ownerWebReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", webCSRF)
		req.Header.Set("Origin", nativeTestBaseURL)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: webTok})
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: webCSRF})
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec
	}

	v4ID, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	clientKeyBody := map[string]any{
		"publicKey":        v4ID.ArmoredPublicKey,
		"wrapped":          keyringEnvelope(),
		"source":           "generated",
		"expectedRevision": 0,
	}
	pqcBody := map[string]any{
		"expectedRevision":    0,
		"expectedFingerprint": v4ID.Fingerprint,
		"publicKeyV6":         "invalid-not-reached",
		"wrapped":             keyringEnvelope(),
		"recoveryEnvelope":    keyringEnvelope(),
	}

	mintDevice := func(sid, ip string) nativeExchangeResult {
		t.Helper()
		c := hostedClaims(true)
		c["sid"] = sid
		ex, rec := nativeStartAndExchange(t, srv, idp, c, pk, ip)
		if rec.Code != http.StatusOK {
			t.Fatalf("exchange %s: %d %s", sid, rec.Code, rec.Body)
		}
		return ex
	}

	// 1. Owner deletes dev1 via DELETE /api/notifications/native/devices before binding claim:
	//    dev1's setup session must be dropped immediately and rejected on binding + PGP writes,
	//    while sibling dev2's setup token remains usable.
	dev1 := mintDevice("sid-rev-1", "198.51.100.111:1")
	dev2 := mintDevice("sid-rev-2", "198.51.100.112:1")

	delRec := ownerWebReq(http.MethodDelete, "/api/notifications/native/devices", map[string]any{"deviceId": dev1.DeviceID})
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE dev1: %d %s", delRec.Code, delRec.Body)
	}
	if _, stillExists, err := srv.lookupSession(context.Background(), dev1.SetupToken); err != nil || stillExists {
		t.Fatalf("dev1 setup session survived DELETE: ok=%v err=%v", stillExists, err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", dev1.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("deleted dev1 binding = %d %s, want 401", r.Code, r.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", dev1.SetupToken, clientKeyBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("deleted dev1 pgp client write = %d %s, want 401", r.Code, r.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/pqc", dev1.SetupToken, pqcBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("deleted dev1 pgp pqc write = %d %s, want 401", r.Code, r.Body)
	}
	// Sibling dev2 stays valid: claim binding to open its first-key allowance, then delete dev2
	// BEFORE it writes the PGP key — subsequent PGP write must be 401 and leave account keyless.
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", dev2.SetupToken, nil); r.Code != http.StatusOK {
		t.Fatalf("sibling dev2 binding = %d %s, want 200", r.Code, r.Body)
	}
	delRec2 := ownerWebReq(http.MethodDelete, "/api/notifications/native/devices", map[string]any{"deviceId": dev2.DeviceID})
	if delRec2.Code != http.StatusOK {
		t.Fatalf("DELETE dev2: %d %s", delRec2.Code, delRec2.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", dev2.SetupToken, clientKeyBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("deleted dev2 post-binding pgp write = %d %s, want 401", r.Code, r.Body)
	}
	if curU, err := srv.users.Get(u.ID); err != nil || curU.PGPFingerprint != "" {
		t.Fatalf("account must remain keyless after deleted dev2 write: fp=%q err=%v", curU.PGPFingerprint, err)
	}

	// 2. Self-deregistration via POST /api/notifications/native/deregister revokes setup token
	//    both before binding claim and after binding claim (before PGP write).
	devSelf1 := mintDevice("sid-rev-self-1", "198.51.100.113:1")
	if r := nativeDeviceRequest(srv, http.MethodPost, "/api/notifications/native/deregister", devSelf1.DeviceID, devSelf1.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("self-deregister devSelf1: %d %s", r.Code, r.Body)
	}
	if _, stillExists, err := srv.lookupSession(context.Background(), devSelf1.SetupToken); err != nil || stillExists {
		t.Fatalf("devSelf1 setup session survived self-deregister: ok=%v err=%v", stillExists, err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devSelf1.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("self-deregistered devSelf1 binding = %d %s, want 401", r.Code, r.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", devSelf1.SetupToken, clientKeyBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("self-deregistered devSelf1 pgp write = %d %s, want 401", r.Code, r.Body)
	}

	devSelf2 := mintDevice("sid-rev-self-2", "198.51.100.114:1")
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devSelf2.SetupToken, nil); r.Code != http.StatusOK {
		t.Fatalf("devSelf2 binding = %d %s, want 200", r.Code, r.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodPost, "/api/notifications/native/deregister", devSelf2.DeviceID, devSelf2.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatalf("self-deregister devSelf2: %d %s", r.Code, r.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", devSelf2.SetupToken, clientKeyBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("self-deregistered devSelf2 post-binding pgp write = %d %s, want 401", r.Code, r.Body)
	}
	if curU, err := srv.users.Get(u.ID); err != nil || curU.PGPFingerprint != "" {
		t.Fatalf("account must remain keyless after deregistered devSelf2 write: fp=%q err=%v", curU.PGPFingerprint, err)
	}

	// 3. Owner unpair-all via POST /api/notifications/native/unpair invalidates setup token.
	devUnpair := mintDevice("sid-rev-unpair", "198.51.100.115:1")
	if r := ownerWebReq(http.MethodPost, "/api/notifications/native/unpair", nil); r.Code != http.StatusOK {
		t.Fatalf("POST unpair: %d %s", r.Code, r.Body)
	}
	if _, stillExists, err := srv.lookupSession(context.Background(), devUnpair.SetupToken); err != nil || stillExists {
		t.Fatalf("devUnpair setup session survived unpair: ok=%v err=%v", stillExists, err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devUnpair.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unpaired devUnpair binding = %d %s, want 401", r.Code, r.Body)
	}

	// 4. Admission defense-in-depth when session row was not deleted directly:
	//    (a) device removed out-of-band (e.g., daemon push UNREGISTERED),
	//    (b) live row + matching revocation tombstone,
	//    (c) device secret hash rotated/replaced.
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}

	devDirect := mintDevice("sid-rev-direct", "198.51.100.116:1")
	if _, err := uStore.RemoveNativeDevice(devDirect.DeviceID); err != nil {
		t.Fatal(err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devDirect.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("out-of-band removed devDirect binding = %d %s, want 401", r.Code, r.Body)
	}

	devTomb := mintDevice("sid-rev-tomb", "198.51.100.117:1")
	liveTomb, ok, err := uStore.GetNativeDevice(devTomb.DeviceID)
	if err != nil || !ok {
		t.Fatalf("GetNativeDevice(devTomb): ok=%v err=%v", ok, err)
	}
	if err := srv.recordRevokedNativeDevice(context.Background(), liveTomb); err != nil {
		t.Fatal(err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devTomb.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("tombstoned devTomb binding = %d %s, want 401", r.Code, r.Body)
	}

	devRot := mintDevice("sid-rev-rot", "198.51.100.118:1")
	liveRot, ok, err := uStore.GetNativeDevice(devRot.DeviceID)
	if err != nil || !ok {
		t.Fatalf("GetNativeDevice(devRot): ok=%v err=%v", ok, err)
	}
	liveRot.SecretHash = users.HashDeviceSecret("different-secret-value")
	if err := uStore.UpsertNativeDeviceByID(liveRot); err != nil {
		t.Fatal(err)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devRot.SetupToken, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("secret-rotated devRot binding = %d %s, want 401", r.Code, r.Body)
	}

	// 5. Positive control: an unrevoked paired device completes binding + first-key write.
	devGood := mintDevice("sid-rev-good", "198.51.100.119:1")
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", devGood.SetupToken, nil); r.Code != http.StatusOK {
		t.Fatalf("unrevoked devGood binding = %d %s, want 200", r.Code, r.Body)
	}
	if r := nativeSetupRequest(srv, http.MethodPost, "/api/pgp/identity/client", devGood.SetupToken, clientKeyBody); r.Code != http.StatusOK {
		t.Fatalf("unrevoked devGood pgp write = %d %s, want 200", r.Code, r.Body)
	}
}

// TestRevokedNativeDeviceTombstoneQuotaKeepsSurvivingDevice: a tombstone whose device-row
// delete failed is retained through 100+ newer revocations by the same user, and the device is
// still refused.
func TestRevokedNativeDeviceTombstoneQuotaKeepsSurvivingDevice(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	c := hostedClaims(true)
	c["sid"] = "sid-survivor"
	survivor, r := nativeStartAndExchange(t, srv, idp, c, pk, "198.51.100.93:1")
	if r.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", r.Code, r.Body)
	}
	uStore, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok, err := uStore.GetNativeDevice(survivor.DeviceID)
	if err != nil || !ok {
		t.Fatalf("GetNativeDevice: ok=%v err=%v", ok, err)
	}
	// Tombstone written, row delete "failed": the row stays.
	if err := srv.recordRevokedNativeDevice(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	// Make it the oldest tombstone, an hour back.
	globalDB := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	if _, err := globalDB.Exec(`UPDATE revoked_native_devices SET revoked_at = ? WHERE device_id = ?`,
		time.Now().Add(-time.Hour).Unix(), survivor.DeviceID); err != nil {
		t.Fatal(err)
	}

	// 101 newer, fully completed revocations for the same user (the per-user cap is 100).
	secretHash := users.HashDeviceSecret("churn-secret")
	for i := range 101 {
		id := fmt.Sprintf("churn-%03d", i)
		if err := uStore.UpsertNativeDevice(state.NativeDevice{
			DeviceID: id, UserID: u.ID, Platform: "android", SecretHash: secretHash,
			SSOIssuer: dev.SSOIssuer, SSOClientID: dev.SSOClientID, SSOSubject: dev.SSOSubject,
		}); err != nil {
			t.Fatalf("upsert %s: %v", id, err)
		}
		n, err := srv.revokeNativeDevicesForUser(context.Background(), u.ID, func(d state.NativeDevice) bool { return d.DeviceID == id })
		if err != nil || n != 1 {
			t.Fatalf("revoke %s: n=%d err=%v", id, n, err)
		}
	}

	if _, stillLive, err := uStore.GetNativeDevice(survivor.DeviceID); err != nil || !stillLive {
		t.Fatalf("survivor row must still exist for this scenario: live=%v err=%v", stillLive, err)
	}
	rec := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", survivor.DeviceID, survivor.DeviceSecret, nil)
	if rec.Code != http.StatusUnauthorized || nativeErrorCode(rec) != "device_revoked" {
		t.Fatalf("surviving revoked device = %d %s, want 401 device_revoked", rec.Code, rec.Body)
	}
	var n int
	if err := globalDB.QueryRow(`SELECT COUNT(*) FROM revoked_native_devices WHERE user_id = ?`, u.ID).Scan(&n); err != nil || n > 101 {
		t.Fatalf("tombstones for user = %d err=%v, want the cap (100) plus the protected one", n, err)
	}
}
