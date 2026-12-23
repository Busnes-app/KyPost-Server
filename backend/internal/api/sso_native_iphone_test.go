package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const appleTestSite = `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail"]}}`

func nativeStartBody(t *testing.T, platform any) map[string]any {
	t.Helper()
	_, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"keyring_pk": testKeyringPK(t), "code_challenge": challenge, "code_challenge_method": "S256"}
	if platform != nil {
		body["platform"] = platform
	}
	return body
}

// A server that names only the iPhone app signs an iPhone in, and lists it as one.
func TestIPhoneSignsIn(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	srv.androidAssetLinks, srv.appleAppSite = "", appleTestSite
	u := provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	start := nativeStartBody(t, "ios")
	rec := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.60:1", start)
	var started nativeStartResult
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &started) != nil {
		t.Fatal(rec.Code, rec.Body)
	}
	at, err := url.Parse(started.AuthorizeURL)
	if err != nil || at.Query().Get("redirect_uri") != nativeTestBaseURL+"/auth/ios/callback" {
		t.Fatal(started.AuthorizeURL, err)
	}

	ex, rec := nativeSignInOn(t, srv, idp, hostedClaims(true), pk, "198.51.100.60:1", map[string]any{"platform": "ios"})
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	if ex.KeyringDelivered == nil || !*ex.KeyringDelivered {
		t.Fatal("the reply does not say that a key was delivered:", rec.Body)
	}
	d := deviceByID(t, srv, u.ID, ex.DeviceID)
	if d.Platform != "ios" || d.Transport != "apns" || d.NativeSignIn != state.NativeSignInNoKeys {
		t.Fatalf("platform %q, transport %q, native_signin %d", d.Platform, d.Transport, d.NativeSignIn)
	}
	// What follows a sign-in works with only the iPhone switch on.
	bound := nativeSetupRequest(srv, http.MethodPost, "/api/auth/sso/keyring-binding", ex.SetupToken, map[string]any{"keyring_pk": pk})
	if bound.Code != http.StatusOK || !strings.Contains(bound.Body.String(), nativeTestBaseURL+"/auth/ios/callback") {
		t.Fatal("setup token:", bound.Code, bound.Body)
	}
	if r := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", ex.DeviceID, ex.DeviceSecret, nil); r.Code != http.StatusOK {
		t.Fatal("device credential:", r.Code, r.Body)
	}
	book := func() int {
		return nativeDeviceRequest(srv, http.MethodGet, "/api/native/contact-book", ex.DeviceID, ex.DeviceSecret, nil).Code
	}
	if code := book(); code == http.StatusNotFound {
		t.Fatal("the encrypted address book needs Android's switch")
	}
	srv.appleAppSite = ""
	if code := book(); code != http.StatusNotFound {
		t.Fatal("the encrypted address book is on with both switches off:", code)
	}
}

// Each setting switches on its own platform and never the other one.
func TestNativeSignInSwitches(t *testing.T) {
	hosted, _, _ := nativeMultiSSOServer(t)
	single, _ := setupSSOTestServer(t)
	for _, tc := range []struct {
		name           string
		srv            *Server
		links, site    string
		android, apple bool
	}{
		{"none", hosted, "", "", false, false},
		{"Android", hosted, nativeTestAssetLinks, "", true, false},
		{"Apple", hosted, "", appleTestSite, false, true},
		{"both", hosted, nativeTestAssetLinks, appleTestSite, true, true},
		{"single tenant", single, nativeTestAssetLinks, appleTestSite, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.srv.androidAssetLinks, tc.srv.appleAppSite = tc.links, tc.site
			want := func(what string, rec *httptest.ResponseRecorder, on bool, status int) {
				t.Helper()
				if !on {
					status = http.StatusNotFound
				}
				if rec.Code != status || !on && strings.Contains(rec.Body.String(), "flow_not_found") {
					t.Errorf("%s = %d %s, want %d", what, rec.Code, rec.Body, status)
				}
			}
			get := func(path string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				tc.srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+"?code=SECRET", nil))
				return rec
			}
			for platform, on := range map[string]bool{"": tc.android, "android": tc.android, "ios": tc.apple} {
				body := nativeStartBody(t, platform)
				want("start "+platform, nativePostJSON(tc.srv, "/api/auth/native/oidc/start", "198.51.100.61:1", body), on, http.StatusOK)
				// Off is off, whatever else is wrong with the request.
				for _, path := range []string{"start", "exchange"} {
					bad := nativePostJSON(tc.srv, "/api/auth/native/oidc/"+path, "198.51.100.63:1", map[string]any{"platform": platform, "keyring_pk": "x"})
					want("damaged "+path+" "+platform, bad, on, http.StatusBadRequest)
				}
				verifier, _, _ := sso.GeneratePKCE()
				ex := nativePostJSON(tc.srv, "/api/auth/native/oidc/exchange", "", map[string]any{"platform": platform,
					"code": "c", "state": strings.Repeat("A", 100), "code_verifier": verifier, "keyring_pk": body["keyring_pk"]})
				if got := nativeErrorCode(ex); (got == "flow_not_found") != on || ex.Code != http.StatusNotFound {
					t.Errorf("exchange %q = %d %s, on = %v", platform, ex.Code, ex.Body, on)
				}
			}
			want("Android callback", get(nativeCallbackPath), tc.android, http.StatusOK)
			want("iPhone callback", get(appleCallbackPath), tc.apple, http.StatusOK)
			want("asset links", get("/.well-known/assetlinks.json"), tc.android, http.StatusOK)
			want("association file", get("/.well-known/apple-app-site-association"), tc.apple, http.StatusOK)
			if tc.android && tc.apple {
				a, i := get(nativeCallbackPath), get(appleCallbackPath)
				if a.Body.String() != i.Body.String() || strings.Contains(i.Body.String(), "SECRET") ||
					i.Header().Get("Content-Security-Policy") != nativeCallbackCSP || i.Header().Get("Cache-Control") != "no-store" {
					t.Error("the iPhone fallback page differs from Android's", i.Header(), i.Body)
				}
			}
		})
	}
}

// A flow started for one platform never finishes on the other, and only two platforms exist.
func TestNativePlatformsDoNotMix(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	srv.appleAppSite = appleTestSite
	u := provisionMember(t, srv, db, "alice", orgA)
	idp.SetClaims(hostedClaims(true))
	exchange := func(platform any, code, st, verifier, pk string) *httptest.ResponseRecorder {
		body := map[string]any{"code": code, "state": st, "code_verifier": verifier, "keyring_pk": pk}
		if platform != nil {
			body["platform"] = platform
		}
		return nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.62:1", body)
	}
	for _, tc := range []struct{ from, to any }{{"ios", nil}, {"ios", "android"}, {nil, "ios"}, {"android", "ios"}} {
		pk := testKeyringPK(t)
		verifier, challenge, _ := sso.GeneratePKCE()
		body := nativeStartBody(t, tc.from)
		body["keyring_pk"], body["code_challenge"] = pk, challenge
		var started nativeStartResult
		if rec := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.62:1", body); json.Unmarshal(rec.Body.Bytes(), &started) != nil {
			t.Fatal(rec.Code, rec.Body)
		}
		code, st := idp.Authorize(t, started.AuthorizeURL)
		if r := exchange(tc.to, code, st, verifier, pk); r.Code != http.StatusNotFound || nativeErrorCode(r) != "flow_not_found" {
			t.Errorf("%v finished on %v: %d %s", tc.from, tc.to, r.Code, r.Body)
		}
	}
	for _, platform := range []any{"IOS", " ios", "macos", "windows", 1} {
		if r := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.62:1", nativeStartBody(t, platform)); r.Code != http.StatusBadRequest {
			t.Errorf("start with platform %q: %d", platform, r.Code)
		}
		verifier, _, _ := sso.GeneratePKCE()
		if r := exchange(platform, "c", strings.Repeat("A", 100), verifier, testKeyringPK(t)); r.Code != http.StatusBadRequest {
			t.Errorf("exchange with platform %q: %d", platform, r.Code)
		}
	}

	// A flow an older replica stored is Android's. An iPhone request neither uses nor spends it.
	global := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	verifier, challenge, _ := sso.GeneratePKCE()
	pk, legacy := testKeyringPK(t), strings.Repeat("ab", 32)
	if _, err := global.Exec(`INSERT INTO sso_native_flows(state, nonce, code_challenge, keyring_pk_hash, redirect_uri, prefix_leaf, prefix_mid, prefix_agg, created_at, expires_at)
		VALUES(?, 'n', ?, ?, ?, '', '', '', ?, ?)`, legacy, challenge, sha256Hex(pk), srv.nativeRedirectURI("android"), time.Now().Unix(), time.Now().Add(state.NativeFlowTTL).Unix()); err != nil {
		t.Fatal(err)
	}
	if r := exchange("ios", "c", legacy, verifier, pk); r.Code != http.StatusNotFound || nativeErrorCode(r) != "flow_not_found" || countRows(t, global, "sso_native_flows") != 1 {
		t.Errorf("stored Android flow on an iPhone: %d %s", r.Code, r.Body)
	}
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if devices, err := store.ListNativeDevicesStrict(); err != nil || len(devices) != 0 {
		t.Fatal("a refused exchange left a device", len(devices), err)
	}
}
