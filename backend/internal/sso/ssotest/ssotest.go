// Package ssotest runs a real OpenID Connect provider for tests: it publishes
// a JWKS and signs its ID tokens with the matching private key.
//
// It exists because the fake provider it replaces returned
// "header." + base64(claims) + ".sig" and the server accepted it. A test
// double that cannot produce a valid signature cannot tell a passing test from
// a total authentication bypass, so every tamper case below — unsigned, wrong
// key, alg none, expired, wrong audience, wrong nonce — is something a test
// can now actually ask for and watch get refused.
package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// IdP is a signing OIDC provider bound to one client ID.
type IdP struct {
	Server   *httptest.Server
	ClientID string

	// Tamper knobs. All default to off, so the zero value is a provider that
	// behaves correctly.
	Unsigned      bool   // emit the legacy "header.<payload>.sig" shape
	ForeignKey    bool   // sign with a key absent from the published JWKS
	AlgNone       bool   // emit an alg:none token
	Expired       bool   // emit a token whose exp is in the past
	DropIssuedAt  bool   // omit the ID token issuance timestamp
	DropNonce     bool   // omit the nonce the authorization request asked for
	WrongAudience string // put this in aud instead of ClientID
	WrongIssuer   string // put this in iss instead of the real issuer
	TokenError    string // if set, /oauth/token returns 400 {"error": TokenError}
	PadDiscovery  int    // pad the discovery document with this many bytes

	// KySignOn makes discovery advertise what KySignOn's does: the password
	// and MFA ACRs and the roles claim (sso.Provider.KySignOn).
	KySignOn bool

	// UserInfo, when set, is served from the userinfo endpoint. UserInfoSub
	// overrides the `sub` it reports, so a test can check that a mismatched
	// subject is ignored rather than merged in.
	UserInfo    map[string]any
	UserInfoSub string

	mu     sync.Mutex
	claims map[string]any
	nonce  string
	codes  map[string]authCode

	signKey    *rsa.PrivateKey
	foreignKey *rsa.PrivateKey

	// Suite, when set, answers /api/suite/ paths (KyIdentity's app feeds).
	Suite http.Handler
}

type authCode struct {
	claims map[string]any
	nonce  string
}

// New starts a provider issuing tokens for clientID.
func New(t *testing.T, clientID string) *IdP {
	t.Helper()

	signKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	foreignKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate foreign key: %v", err)
	}

	idp := &IdP{
		ClientID:   clientID,
		signKey:    signKey,
		foreignKey: foreignKey,
		claims: map[string]any{
			"sub":                "sso-sub-12345",
			"email":              "admin_sso@example.com",
			"preferred_username": "admin_sso",
			"roles":              []string{"kypost.admin"},
		},
	}
	// TLS, because the logout verifier refuses cleartext key discovery. The
	// certificate is httptest's own, so Transport must be installed with
	// sso.SetTransport for the server under test to trust it.
	idp.Server = httptest.NewTLSServer(http.HandlerFunc(idp.route))
	t.Cleanup(idp.Server.Close)
	return idp
}

// UseSigningKey replaces the published and signing key before first use, so a
// test can serve an undersized RSA key.
func (i *IdP) UseSigningKey(key *rsa.PrivateKey) { i.signKey = key }

// URL is the issuer URL, an https loopback address.
func (i *IdP) URL() string { return i.Server.URL }

// Transport trusts this provider's certificate and nothing else.
func (i *IdP) Transport() http.RoundTripper { return i.Server.Client().Transport }

// LogoutToken mints a back-channel logout token for one login, as KySignOn
// does: RS256, typ logout+jwt, a fresh jti, the backchannel-logout event and
// no nonce. mutate, when set, edits the claims before signing so a test can
// ask for exactly one thing to be wrong.
func (i *IdP) LogoutToken(t *testing.T, sub, sid string, mutate func(claims map[string]any)) string {
	t.Helper()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		t.Fatalf("generate jti: %v", err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss":    i.Server.URL,
		"aud":    i.ClientID,
		"iat":    now.Unix(),
		"exp":    now.Add(2 * time.Minute).Unix(),
		"jti":    hex.EncodeToString(jti),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	if sub != "" {
		claims["sub"] = sub
	}
	if sid != "" {
		claims["sid"] = sid
	}
	if mutate != nil {
		mutate(claims)
	}
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal logout claims: %v", err)
	}
	return i.sign(body, "logout+jwt")
}

// SetClaims replaces the claim set the next ID token carries.
func (i *IdP) SetClaims(c map[string]any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.claims = c
}

// Authorize plays the part of the browser following the redirect to the
// provider: it records the nonce so the ID token can echo it, and returns the
// code and state the provider would send back.
func (i *IdP) Authorize(t *testing.T, rawAuthURL string) (code, state string) {
	t.Helper()
	u, err := url.Parse(rawAuthURL)
	if err != nil {
		t.Fatalf("authorization URL is not parseable: %v", err)
	}
	q := u.Query()
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization request is missing PKCE: %s", u.RawQuery)
	}
	if q.Get("nonce") == "" {
		t.Fatalf("authorization request is missing a nonce: %s", u.RawQuery)
	}
	i.mu.Lock()
	i.nonce = q.Get("nonce")
	i.mu.Unlock()
	return "mock_code", q.Get("state")
}

// AuthorizeFor is Authorize for concurrent flows: it issues a unique code bound
// to claims and this authorization request's nonce.
func (i *IdP) AuthorizeFor(t *testing.T, rawAuthURL string, claims map[string]any) (code, state string) {
	t.Helper()
	u, err := url.Parse(rawAuthURL)
	if err != nil {
		t.Fatalf("authorization URL is not parseable: %v", err)
	}
	q := u.Query()
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization request is missing PKCE: %s", u.RawQuery)
	}
	nonce := q.Get("nonce")
	if nonce == "" {
		t.Fatalf("authorization request is missing a nonce: %s", u.RawQuery)
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate code: %v", err)
	}
	code = "code_" + hex.EncodeToString(raw)
	i.mu.Lock()
	if i.codes == nil {
		i.codes = map[string]authCode{}
	}
	i.codes[code] = authCode{claims: claims, nonce: nonce}
	i.mu.Unlock()
	return code, q.Get("state")
}

func (i *IdP) route(w http.ResponseWriter, r *http.Request) {
	if i.Suite != nil && strings.HasPrefix(r.URL.Path, "/api/suite/") {
		i.Suite.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		doc := map[string]any{
			"issuer":                                i.Server.URL,
			"authorization_endpoint":                i.Server.URL + "/oauth/authorize",
			"token_endpoint":                        i.Server.URL + "/oauth/token",
			"userinfo_endpoint":                     i.Server.URL + "/oauth/userinfo",
			"jwks_uri":                              i.Server.URL + "/.well-known/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		if i.KySignOn {
			doc["acr_values_supported"] = []string{"urn:kysignon:acr:password", "urn:kysignon:acr:mfa"}
			doc["claims_supported"] = []string{"sub", "roles", "acr", "amr"}
		}
		if i.PadDiscovery > 0 {
			doc["padding"] = string(make([]byte, i.PadDiscovery))
		}
		_ = json.NewEncoder(w).Encode(doc)
	case "/.well-known/jwks.json":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key:       i.signKey.Public(),
			KeyID:     "test-key",
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}}})
	case "/oauth/userinfo":
		if i.UserInfo == nil {
			http.NotFound(w, r)
			return
		}
		i.mu.Lock()
		sub, _ := i.claims["sub"].(string)
		i.mu.Unlock()
		if i.UserInfoSub != "" {
			sub = i.UserInfoSub
		}
		doc := map[string]any{"sub": sub}
		for k, v := range i.UserInfo {
			doc[k] = v
		}
		_ = json.NewEncoder(w).Encode(doc)
	case "/oauth/token":
		if i.TokenError != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": i.TokenError})
			return
		}
		_ = r.ParseForm()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"id_token":     i.idTokenForCode(r.FormValue("code")),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	default:
		http.NotFound(w, r)
	}
}

// payloadForCode assembles the claim set, applying whichever tamper knobs are set.
func (i *IdP) payloadForCode(code string) map[string]any {
	i.mu.Lock()
	defer i.mu.Unlock()

	now := time.Now()
	exp := now.Add(time.Hour)
	if i.Expired {
		exp = now.Add(-time.Hour)
	}

	claims := i.claims
	nonce := i.nonce
	if entry, ok := i.codes[code]; ok {
		claims, nonce = entry.claims, entry.nonce
	}

	p := map[string]any{
		"iss": i.Server.URL,
		"aud": i.ClientID,
		"iat": now.Unix(),
		"exp": exp.Unix(),
	}
	if i.WrongIssuer != "" {
		p["iss"] = i.WrongIssuer
	}
	if i.WrongAudience != "" {
		p["aud"] = i.WrongAudience
	}
	if !i.DropNonce && nonce != "" {
		p["nonce"] = nonce
	}
	for k, v := range claims {
		p[k] = v
	}
	if i.DropIssuedAt {
		delete(p, "iat")
	}
	return p
}

// IDToken mints a token straight from the IdP, for endpoints that accept one
// outside the browser code flow (native sign-on). Honours every tamper knob.
func (i *IdP) IDToken() string { return i.idTokenForCode("") }

// idTokenForCode serialises the payload the way this IdP has been told to.
func (i *IdP) idTokenForCode(code string) string {
	body, err := json.Marshal(i.payloadForCode(code))
	if err != nil {
		return ""
	}
	b64 := base64.RawURLEncoding.EncodeToString(body)

	switch {
	case i.Unsigned:
		// Exactly what the removed ParseClaims accepted as proof of identity.
		return "header." + b64 + ".sig"
	case i.AlgNone:
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		return header + "." + b64 + "."
	}

	return i.sign(body, "JWT")
}

// sign produces a compact RS256 JWS over body with the given typ header,
// under the foreign key when that knob is set.
func (i *IdP) sign(body []byte, typ string) string {
	key := i.signKey
	if i.ForeignKey {
		key = i.foreignKey
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "test-key"),
	)
	if err != nil {
		return ""
	}
	sig, err := signer.Sign(body)
	if err != nil {
		return ""
	}
	out, err := sig.CompactSerialize()
	if err != nil {
		return ""
	}
	return out
}
