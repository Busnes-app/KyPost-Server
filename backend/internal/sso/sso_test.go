package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"golang.org/x/oauth2"
)

const testClientID = "kypost-test"

// newIdP starts a TLS test provider and points this package's transport at
// its certificate for the duration of the test.
func newIdP(t *testing.T) *ssotest.IdP {
	t.Helper()
	idp := ssotest.New(t, testClientID)
	previous := SetTransport(idp.Transport())
	t.Cleanup(func() { SetTransport(previous) })
	return idp
}

func testSettings(issuer string) SSOSettings {
	return SSOSettings{
		Enabled:       true,
		IssuerURL:     issuer,
		ClientID:      testClientID,
		ClientSecret:  "test-secret",
		AutoProvision: true,
	}
}

// exchange drives one complete flow against idp and returns what the server
// concluded about the identity.
func exchange(t *testing.T, idp *ssotest.IdP) (*SSOTokenClaims, error) {
	t.Helper()
	p, err := NewProvider(context.Background(), testSettings(idp.URL()), "https://mail.example.com/api/auth/oidc/callback")
	if err != nil {
		return nil, err
	}
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE() error = %v", err)
	}
	nonce, err := RandomToken(16)
	if err != nil {
		t.Fatalf("RandomToken() error = %v", err)
	}
	code, _ := idp.Authorize(t, p.AuthCodeURL("state-abc", nonce, challenge, false))
	return p.Exchange(context.Background(), code, verifier, nonce)
}

func TestSSOSettingsStore(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	def := store.Load()
	if !def.AutoProvision || def.Enabled {
		t.Errorf("unexpected default settings: %+v", def)
	}
	if def.AllowInsecureIssuer {
		t.Errorf("insecure options must default off, got: %+v", def)
	}

	cfg := SSOSettings{
		Enabled:       true,
		IssuerURL:     "https://auth.example.com",
		ClientID:      "kypost",
		ClientSecret:  "secret123",
		AutoProvision: true,
	}
	if err := store.Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// The end-to-end test and hosted builds read an issuer outside their own as unconfigured;
	// one under .test loads in all but the hosted build.
	got := NewStore(tmpDir).Load()
	if taggedBuild && (got.Enabled || got.IssuerURL != "") || !taggedBuild && (!got.Enabled || got.IssuerURL != "https://auth.example.com" || got.ClientID != "kypost") {
		t.Errorf("test build %v: unexpected loaded settings: %+v", taggedBuild, got)
	}
	cfg.IssuerURL = "https://id.e2e.test"
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if got := NewStore(tmpDir).Load(); config.HostedBuild == (got.Enabled && got.IssuerURL == "https://id.e2e.test") {
		t.Errorf("hosted build %v: a .test issuer: %+v", config.HostedBuild, got)
	}
}

func TestSSOSettingsStoreLoadStrict(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)
	ssoPath := filepath.Join(tmpDir, "sso.json")

	if _, err := store.LoadStrict(ctx); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing sso.json: err = %v, want os.ErrNotExist", err)
	}

	for name, raw := range map[string]string{
		"corrupt": "{corrupt",
		"empty":   "",
		"null":    "null",
		"array":   "[]",
	} {
		if err := os.WriteFile(ssoPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadStrict(ctx); err == nil {
			t.Errorf("%s: LoadStrict succeeded, want error", name)
		}
	}

	if err := os.Remove(ssoPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ssoPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadStrict(ctx); err == nil {
		t.Fatal("directory at sso.json: LoadStrict succeeded, want error")
	}
	if err := os.Remove(ssoPath); err != nil {
		t.Fatal(err)
	}

	// Explicitly disabled config loads cleanly across all build tags.
	if err := store.Save(SSOSettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	gotDis, err := store.LoadStrict(ctx)
	if err != nil || gotDis.Enabled {
		t.Fatalf("explicitly disabled LoadStrict = (%+v, %v), want Enabled=false nil err", gotDis, err)
	}

	// Valid enabled config for this build loads cleanly; foreign issuer errors in multi-tenant builds.
	validIssuer := "https://id.e2e.test"
	if config.HostedBuild {
		validIssuer = "https://id.krotri.app"
	}
	want := SSOSettings{Enabled: true, IssuerURL: validIssuer, ClientID: "kypost", AutoProvision: true}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadStrict(ctx)
	if err != nil || !got.Enabled || got.IssuerURL != validIssuer || got.ClientID != "kypost" {
		t.Fatalf("valid enabled LoadStrict = (%+v, %v), want %+v", got, err, want)
	}
	if taggedBuild {
		if err := store.Save(SSOSettings{Enabled: true, IssuerURL: "https://foreign.example.com", ClientID: "kypost"}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadStrict(ctx); err == nil {
			t.Fatal("foreign issuer in multi-tenant build: LoadStrict succeeded, want error")
		}
	}
}

// releaseOnly ends a test whose provider runs on loopback, outside .test, after checking
// that the end-to-end test build refuses such an issuer (ValidateIssuerURL, on every save
// and discovery). The release build runs the whole test.
func releaseOnly(t *testing.T) {
	t.Helper()
	if !taggedBuild {
		return
	}
	for _, issuer := range []string{"https://127.0.0.1:8443", "http://127.0.0.1:9000", "https://auth.example.com"} {
		if err, want := ValidateIssuerURL(issuer, false), config.CheckBuildIssuer(issuer); err == nil || want == nil || err.Error() != want.Error() {
			t.Fatalf("the end-to-end test build accepted %s: %v", issuer, err)
		}
	}
	t.Skip("the end-to-end test build serves only an https issuer under .test")
}

func TestClaimsAppAdmin(t *testing.T) {
	keycloak := func(roles ...string) *SSOTokenClaims {
		c := &SSOTokenClaims{}
		c.RealmAccess.Roles = roles
		return c
	}
	// ceiling is AppAdmin (bounds a session), grant is GrantsAdmin (a new
	// account's role); group is the operator's AdminGroup.
	cases := []struct {
		name           string
		claims         *SSOTokenClaims
		group          string
		ceiling, grant bool
	}{
		{"kysignon app role", &SSOTokenClaims{Roles: json.RawMessage(`["kypost.admin"]`)}, "", true, true},
		{"kysignon object form", &SSOTokenClaims{Roles: json.RawMessage(`[{"value":"kypost.admin"}]`)}, "", true, true},
		{"kysignon without the role", &SSOTokenClaims{Roles: json.RawMessage(`["notes.admin","admin"]`)}, "admin", false, false},
		{"kysignon roles outrank generic groups", &SSOTokenClaims{Roles: json.RawMessage(`[]`), Groups: []string{"admins"}}, "admins", false, false},
		{"kysignon roles null", &SSOTokenClaims{Roles: json.RawMessage(`null`), Groups: []string{"admins"}}, "", false, false},
		// No group configured: legacy names still cap a session, never grant.
		{"authentik group", &SSOTokenClaims{Groups: []string{"authentik default admins"}}, "", true, false},
		{"authentik ak_groups", &SSOTokenClaims{AKGroups: []string{"Admins"}}, "", true, false},
		{"keycloak realm role", keycloak("admin"), "", true, false},
		// A configured group is matched exactly and replaces the legacy names.
		{"configured group", &SSOTokenClaims{Groups: []string{"/kypost-admins"}}, "/kypost-admins", true, true},
		{"configured ak_group", &SSOTokenClaims{AKGroups: []string{"KyPost Admins"}}, "KyPost Admins", true, true},
		{"configured realm role", keycloak("kypost-admin"), "kypost-admin", true, true},
		{"configured group, other case", &SSOTokenClaims{Groups: []string{"/KyPost-Admins"}}, "/kypost-admins", false, false},
		{"shared group once configured", &SSOTokenClaims{Groups: []string{"admins"}}, "/kypost-admins", false, false},
		{"plain user", &SSOTokenClaims{Groups: []string{"users"}}, "", false, false},
		{"nil", nil, "x", false, false},
	}
	for _, tc := range cases {
		if got := tc.claims.AppAdmin(tc.group); got != tc.ceiling {
			t.Errorf("%s: AppAdmin = %v, want %v", tc.name, got, tc.ceiling)
		}
		if got := tc.claims.GrantsAdmin(tc.group); got != tc.grant {
			t.Errorf("%s: GrantsAdmin = %v, want %v", tc.name, got, tc.grant)
		}
	}
}

// KySignOn's legacy `role` claim names the central global admin; it must
// never become a KyPost admin, with or without an app role beside it.
func TestClaimsLegacyRoleIsNotAdmin(t *testing.T) {
	for _, raw := range []string{`{"role":"admin","admin":true}`, `{"role":"admin","roles":[]}`, `{"role":"admin","roles":["notes.admin"]}`} {
		var c SSOTokenClaims
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		if c.AppAdmin("") || c.GrantsAdmin("admin") {
			t.Errorf("%s: legacy global admin mapped to product admin", raw)
		}
	}
}

// A correctly signed token is accepted and its claims survive intact.
func TestExchangeAcceptsSignedToken(t *testing.T) {
	releaseOnly(t)
	idp := newIdP(t)

	claims, err := exchange(t, idp)
	if err != nil {
		t.Fatalf("Exchange() error = %v, want success", err)
	}
	if claims.Sub != "sso-sub-12345" || claims.PreferredUsername != "admin_sso" || claims.Email != "admin_sso@example.com" {
		t.Errorf("unexpected claims: %+v", claims)
	}
	if !claims.AppAdmin("") {
		t.Errorf("expected the kypost.admin role to survive verification")
	}
	if claims.Issuer != idp.URL() {
		t.Errorf("Issuer = %q, want %q", claims.Issuer, idp.URL())
	}
}

// Each of these is a token the removed ParseClaims would have accepted, or
// would have had no opinion about. Every one must now be refused.
func TestExchangeRefusesUnverifiableTokens(t *testing.T) {
	releaseOnly(t)
	for _, tc := range []struct {
		name  string
		spoil func(*ssotest.IdP)
		want  string
	}{
		{
			// The headline bug: base64 JSON with a decorative ".sig".
			name:  "unsigned token",
			spoil: func(i *ssotest.IdP) { i.Unsigned = true },
			want:  "id_token verification failed",
		},
		{
			name:  "signed by a key that is not in the JWKS",
			spoil: func(i *ssotest.IdP) { i.ForeignKey = true },
			want:  "id_token verification failed",
		},
		{
			name:  "alg none",
			spoil: func(i *ssotest.IdP) { i.AlgNone = true },
			want:  "id_token verification failed",
		},
		{
			name:  "expired",
			spoil: func(i *ssotest.IdP) { i.Expired = true },
			want:  "id_token verification failed",
		},
		{
			name:  "audience belongs to another client",
			spoil: func(i *ssotest.IdP) { i.WrongAudience = "some-other-app" },
			want:  "id_token verification failed",
		},
		{
			name:  "issuer is not the configured one",
			spoil: func(i *ssotest.IdP) { i.WrongIssuer = "https://evil.example.com" },
			want:  "id_token verification failed",
		},
		{
			// A token minted for a different login of this same client.
			name:  "nonce absent",
			spoil: func(i *ssotest.IdP) { i.DropNonce = true },
			want:  "nonce does not match",
		},
		{
			name:  "no sub claim",
			spoil: func(i *ssotest.IdP) { i.SetClaims(map[string]any{"preferred_username": "admin"}) },
			want:  "no sub claim",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp := newIdP(t)
			tc.spoil(idp)

			claims, err := exchange(t, idp)
			if err == nil {
				t.Fatalf("Exchange() accepted a %s and returned %+v", tc.name, claims)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Exchange() error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// A provider whose discovery document disagrees about its own identity is the
// signal that the URL an operator typed is not the issuer it claims to be.
func TestNewProviderRefusesIssuerMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"https://evil.example.com",
			"authorization_endpoint":"https://evil.example.com/a",
			"token_endpoint":"https://evil.example.com/t",
			"jwks_uri":"https://evil.example.com/j"}`))
	}))
	defer srv.Close()

	if _, err := NewProvider(context.Background(), testSettings(srv.URL), "https://mail.example.com/cb"); err == nil {
		t.Fatal("NewProvider() accepted a discovery document claiming a different issuer")
	}
}

// Discovery must not be able to move the client secret onto a cleartext or
// unrelated-scheme endpoint.
func TestNewProviderRefusesUnsafeDiscoveredEndpoints(t *testing.T) {
	releaseOnly(t)
	for _, tc := range []struct{ name, tokenEndpoint string }{
		{"cleartext token endpoint on a public host", "http://tokens.example.com/t"},
		{"non-http scheme", "ftp://tokens.example.com/t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/openid-configuration" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = writeJSONDoc(w, map[string]any{
					"issuer":                 srv.URL,
					"authorization_endpoint": srv.URL + "/a",
					"token_endpoint":         tc.tokenEndpoint,
					"jwks_uri":               srv.URL + "/j",
				})
			}))
			defer srv.Close()

			_, err := NewProvider(context.Background(), testSettings(srv.URL), "https://mail.example.com/cb")
			if err == nil {
				t.Fatal("NewProvider() accepted an unsafe token endpoint")
			}
			if !strings.Contains(err.Error(), "token endpoint") {
				t.Errorf("error = %q, want it to name the token endpoint", err)
			}
		})
	}
}

// The provider must not be led somewhere the scheme policy never inspected.
func TestNewProviderRefusesRedirects(t *testing.T) {
	releaseOnly(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	_, err := NewProvider(context.Background(), testSettings(srv.URL), "https://mail.example.com/cb")
	if err == nil {
		t.Fatal("NewProvider() followed a redirect away from the issuer")
	}
	if !strings.Contains(err.Error(), "refusing redirect") {
		t.Errorf("error = %q, want it to name the refused redirect", err)
	}
}

// An endpoint that streams forever must not be able to exhaust this process.
func TestNewProviderBoundsResponseBodies(t *testing.T) {
	idp := newIdP(t)
	idp.PadDiscovery = maxOIDCResponseBytes + 4096

	if _, err := NewProvider(context.Background(), testSettings(idp.URL()), "https://mail.example.com/cb"); err == nil {
		t.Fatal("NewProvider() accepted a discovery document larger than the ceiling")
	}
}

func TestValidateIssuerURL(t *testing.T) {
	for _, tc := range []struct {
		name          string
		raw           string
		allowInsecure bool
		wantErr       bool
	}{
		{"trailing slash is refused", "https://auth.example.com/", false, true},
		{"whitespace is refused", " https://auth.example.com", false, true},
		{"https is always fine", "https://auth.example.com", false, false},
		{"loopback http is fine for development", "http://127.0.0.1:9000", false, false},
		{"localhost http is fine for development", "http://localhost:9000", false, false},
		{"ipv6 loopback http is fine", "http://[::1]:9000", false, false},

		// The client secret and authorization code travel this link.
		{"cleartext http on a LAN host is refused", "http://192.168.1.50:9000", false, true},
		{"cleartext http on a public host is refused", "http://auth.example.com", false, true},

		// ...unless an operator turned the knob deliberately.
		{"LAN http is allowed once opted in", "http://192.168.1.50:9000", true, false},

		{"other schemes are refused", "ftp://auth.example.com", false, true},
		{"embedded credentials are refused", "https://user:pass@auth.example.com", false, true},
		{"a bare host is refused", "auth.example.com", false, true},
		{"empty is refused", "", false, true},
		{"a query string is refused", "https://auth.example.com?x=1", false, true},
		{"an https issuer under .test is fine", "https://id.e2e.test", false, false},
		{"a hosted issuer is fine", "https://id.krotri.app", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateIssuerURL(tc.raw, tc.allowInsecure)
			// The end-to-end test and hosted builds also refuse every issuer outside their own.
			wantErr := tc.wantErr || taggedBuild && config.CheckBuildIssuer(tc.raw) != nil
			if (err != nil) != wantErr {
				t.Errorf("ValidateIssuerURL(%q, %v) error = %v, wantErr = %v", tc.raw, tc.allowInsecure, err, wantErr)
			}
		})
	}
}

func TestPKCE(t *testing.T) {
	v, c, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE() error = %v", err)
	}
	if len(v) != 64 || len(c) == 0 {
		t.Errorf("unexpected verifier/challenge: %s / %s", v, c)
	}
	v2, _, _ := GeneratePKCE()
	if v == v2 {
		t.Error("GeneratePKCE() returned the same verifier twice")
	}
}

// writeJSONDoc keeps the discovery stubs above readable.
func writeJSONDoc(w http.ResponseWriter, doc map[string]any) error {
	return json.NewEncoder(w).Encode(doc)
}

// A thin ID token is topped up from userinfo, without losing what the signed
// token did say and without accepting a profile for a different subject.
func TestExchangeMergesUserInfo(t *testing.T) {
	releaseOnly(t)
	t.Run("fills only the blanks", func(t *testing.T) {
		idp := newIdP(t)
		// Signed token carries sub and email but no username.
		idp.SetClaims(map[string]any{"sub": "sub-thin", "email": "signed@example.com"})
		// Userinfo supplies the username and disagrees about the email.
		idp.UserInfo = map[string]any{"preferred_username": "yoshi", "email": "userinfo@example.com"}

		claims, err := exchange(t, idp)
		if err != nil {
			t.Fatalf("Exchange() error = %v", err)
		}
		if claims.PreferredUsername != "yoshi" {
			t.Errorf("PreferredUsername = %q, want the userinfo value to fill the blank", claims.PreferredUsername)
		}
		if claims.Email != "signed@example.com" {
			t.Errorf("Email = %q, want the signed token's value to survive", claims.Email)
		}
		if claims.Sub != "sub-thin" {
			t.Errorf("Sub = %q, want the verified subject", claims.Sub)
		}
	})

	t.Run("ignores a profile for a different subject", func(t *testing.T) {
		idp := newIdP(t)
		idp.SetClaims(map[string]any{"sub": "sub-thin"})
		idp.UserInfo = map[string]any{"preferred_username": "somebody_else", "email": "other@example.com"}
		idp.UserInfoSub = "a-different-subject"

		claims, err := exchange(t, idp)
		if err != nil {
			t.Fatalf("Exchange() error = %v", err)
		}
		if claims.PreferredUsername != "" || claims.Email != "" {
			t.Errorf("userinfo for a different sub was merged in: %+v", claims)
		}
	})
}

func TestVerifyIDTokenRunsTheExchangeChecks(t *testing.T) {
	releaseOnly(t)
	provider := func(idp *ssotest.IdP) *Provider {
		t.Helper()
		p, err := NewProvider(context.Background(), testSettings(idp.URL()), "https://mail.example.com/cb")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	idp := newIdP(t)
	idp.SetClaims(map[string]any{"sub": "sso-sub-12345", "preferred_username": "alice", "signon_method": "device", "jti": "j1"})
	claims, err := provider(idp).VerifyIDToken(context.Background(), idp.IDToken())
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != "sso-sub-12345" || claims.Issuer != idp.URL() || claims.PreferredUsername != "alice" ||
		claims.SignOnMethod != "device" || claims.JTI != "j1" {
		t.Fatalf("claims %+v", claims)
	}

	for name, spoil := range map[string]func(*ssotest.IdP){
		"unsigned":       func(i *ssotest.IdP) { i.Unsigned = true },
		"foreign key":    func(i *ssotest.IdP) { i.ForeignKey = true },
		"alg none":       func(i *ssotest.IdP) { i.AlgNone = true },
		"expired":        func(i *ssotest.IdP) { i.Expired = true },
		"wrong audience": func(i *ssotest.IdP) { i.WrongAudience = "someone-else" },
		"wrong issuer":   func(i *ssotest.IdP) { i.WrongIssuer = "https://evil.example" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := newIdP(t)
			spoil(bad)
			if _, err := provider(bad).VerifyIDToken(context.Background(), bad.IDToken()); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestIDTokenIssuedAtBoundsBothVerificationPaths(t *testing.T) {
	releaseOnly(t)
	for _, method := range []string{"exchange", "verify"} {
		for _, tc := range []struct {
			name   string
			iat    any
			accept bool
		}{
			{"missing", nil, false},
			{"zero", int64(0), false},
			{"null", nil, false},
			{"negative", int64(-1), false},
			{"extreme", int64(1<<63 - 1), false},
			{"future", time.Now().Add(time.Minute).Unix(), false},
			{"recent", time.Now().Unix(), true},
			{"small clock skew", time.Now().Add(10 * time.Second).Unix(), true},
			{"old but unexpired", time.Now().Add(-time.Hour).Unix(), true},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				idp := newIdP(t)
				idp.SetClaims(map[string]any{"sub": "timing-subject", "iat": tc.iat})
				idp.DropIssuedAt = tc.name == "missing"
				var claims *SSOTokenClaims
				var err error
				if method == "exchange" {
					claims, err = exchange(t, idp)
				} else {
					p, setupErr := NewProvider(context.Background(), testSettings(idp.URL()), "https://mail.example.com/api/auth/oidc/callback")
					if setupErr != nil {
						t.Fatal(setupErr)
					}
					claims, err = p.VerifyIDToken(context.Background(), idp.IDToken())
				}
				if tc.accept {
					if err != nil || claims == nil || claims.Sub != "timing-subject" {
						t.Fatal("valid timestamp refused", err)
					}
				} else if err == nil || claims != nil {
					t.Fatal("invalid issuance time accepted or wrong refusal", claims, err)
				}
			})
		}
	}
}

func TestClaimsFactorProof(t *testing.T) {
	start := time.Unix(1000, 0)
	now := time.Unix(1100, 0)
	base := func() SSOTokenClaims {
		return SSOTokenClaims{AuthTime: 1050, IssuedAt: 1060, ACR: KySignOnMFAACR, AMR: []string{"pwd", "otp", "mfa"}}
	}
	cases := []struct {
		name   string
		mutate func(c *SSOTokenClaims)
		want   bool
	}{
		{"password then totp", func(c *SSOTokenClaims) {}, true},
		{"auth_time at the challenge second", func(c *SSOTokenClaims) { c.AuthTime = 1000 }, true},
		{"password then push", func(c *SSOTokenClaims) { c.AMR = []string{"pwd", "urn:kysignon:amr:push", "mfa"} }, true},
		{"password then passkey", func(c *SSOTokenClaims) { c.AMR = []string{"pwd", "urn:kysignon:amr:webauthn", "mfa"} }, true},
		{"passkey only", func(c *SSOTokenClaims) { c.AMR = []string{"urn:kysignon:amr:webauthn", "mfa"} }, true},
		{"password only", func(c *SSOTokenClaims) { c.ACR, c.AMR = "urn:kysignon:acr:password", []string{"pwd"} }, false},
		{"password acr with factor methods", func(c *SSOTokenClaims) { c.ACR = "urn:kysignon:acr:password" }, false},
		{"mfa without a factor", func(c *SSOTokenClaims) { c.AMR = []string{"pwd", "mfa"} }, false},
		{"factor without mfa", func(c *SSOTokenClaims) { c.AMR = []string{"pwd", "otp"} }, false},
		{"recovery", func(c *SSOTokenClaims) {
			c.ACR, c.AMR = "urn:kysignon:acr:recovery", []string{"pwd", "urn:kysignon:amr:recovery"}
		}, false},
		{"recovery among factors", func(c *SSOTokenClaims) { c.AMR = append(c.AMR, "urn:kysignon:amr:recovery") }, false},
		{"device acr", func(c *SSOTokenClaims) { c.ACR = "urn:kysignon:acr:device" }, false},
		{"before the challenge", func(c *SSOTokenClaims) { c.AuthTime = 999 }, false},
		{"in the future", func(c *SSOTokenClaims) { c.AuthTime, c.IssuedAt = 1101, 1101 }, false},
		{"after issuance", func(c *SSOTokenClaims) { c.AuthTime = 1070 }, false},
		{"missing auth_time", func(c *SSOTokenClaims) { c.AuthTime = 0 }, false},
	}
	for _, tc := range cases {
		c := base()
		tc.mutate(&c)
		if got := c.FactorProof(start, now); got != tc.want {
			t.Errorf("%s: FactorProof = %v, want %v", tc.name, got, tc.want)
		}
	}
	var nilClaims *SSOTokenClaims
	if nilClaims.FactorProof(start, now) {
		t.Error("nil claims proved something")
	}
}

func TestAuthCodeURLFreshLoginRequestsMFA(t *testing.T) {
	p := &Provider{oauth: &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example/authorize"}}}
	q, err := url.Parse(p.AuthCodeURL("s", "n", "ch", true))
	if err != nil {
		t.Fatal(err)
	}
	v := q.Query()
	if v.Get("acr_values") != KySignOnMFAACR || v.Get("prompt") != "login" || v.Get("max_age") != "0" {
		t.Fatalf("fresh login authorize URL = %s", q)
	}
	if plain, _ := url.Parse(p.AuthCodeURL("s", "n", "ch", false)); plain.Query().Has("acr_values") {
		t.Fatalf("ordinary sign-in asked for an assurance: %s", plain)
	}
}
