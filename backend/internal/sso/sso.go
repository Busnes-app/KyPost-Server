// Package sso implements OpenID Connect single sign-on against an
// administrator-configured identity provider.
//
// Verification is delegated to github.com/coreos/go-oidc, not hand-rolled.
// The predecessor of this file base64-decoded the ID token payload and trusted
// it: no signature, issuer, audience, expiry or nonce check. Anything that
// could answer the token endpoint could mint `{"role":"admin"}` and get an
// administrator session. Authentication protocols are the wrong place to save
// a dependency.
package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
)

// SSOSettings holds the OpenID Connect SSO configuration.
type SSOSettings struct {
	Enabled       bool   `json:"enabled"`
	IssuerURL     string `json:"issuerUrl"`
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret,omitempty"`
	AutoProvision bool   `json:"autoProvision"`

	// AllowInsecureIssuer permits a cleartext http:// issuer on a
	// non-loopback host. The client secret and the authorization code both
	// travel over that link, so this is off unless an operator turns it on
	// deliberately for a LAN identity provider that has no TLS.
	AllowInsecureIssuer bool `json:"allowInsecureIssuer"`

	// AdminGroup is the exact group or realm role that makes a generic
	// provider's new account an administrator. Empty: none does.
	AdminGroup string `json:"adminGroup,omitempty"`

	// KySignOn records that discovery of this issuer showed KySignOn
	// (Provider.KySignOn). Written only by the server after discovery, never
	// from an admin request; false means generic or not yet confirmed.
	KySignOn bool `json:"kySignOn,omitempty"`

	// EndSessionsPending records, in the same write as the settings, that the SSO sessions
	// of a change have not been ended yet; the next save ends them even if nothing else
	// changed. Written only by the server.
	EndSessionsPending bool `json:"endSessionsPending,omitempty"`
}

// SuiteDirectory is KyPost's own OAuth client at the issuer, which KyIdentity's
// suite directory authenticates; ok is false unless SSO is on and complete.
func (s SSOSettings) SuiteDirectory() (dir suitedir.Client, ok bool) {
	if !s.Enabled || s.IssuerURL == "" || s.ClientID == "" || s.ClientSecret == "" {
		return suitedir.Client{}, false
	}
	return suitedir.Client{Issuer: s.IssuerURL, ClientID: s.ClientID, ClientSecret: s.ClientSecret}, true
}

// NameCheckDirectory uses the issuer's provider transport for name admission.
func (s SSOSettings) NameCheckDirectory() suitedir.Client {
	dir, ok := s.SuiteDirectory()
	if ok {
		dir.HTTP = httpClient()
	}
	return dir
}

// Store handles persisting SSOSettings to disk.
type Store struct {
	path     string
	stateDir string
	loads    atomic.Int64
}

// Loads counts calls to Load, each of which reads the file. It exists so a
// test can prove a public route authenticates before it reads settings.
func (s *Store) Loads() int64 { return s.loads.Load() }

// NewStore constructs an SSO settings store.
func NewStore(configDir string) *Store {
	return NewStoreWithState(configDir, config.StateDir())
}

// NewStoreWithState binds table-mode settings to the instance's logical fence
// namespace. Explicit-root API servers use their supplied state root.
func NewStoreWithState(configDir, stateDir string) *Store {
	return &Store{path: filepath.Join(configDir, "sso.json"), stateDir: stateDir}
}

// Load reads SSO settings from disk, returning default values if not configured.
func (s *Store) Load() SSOSettings {
	s.loads.Add(1)
	return s.loadUnlocked()
}

// LoadStrict reads and parses SSO settings without falling back to defaults.
// Read, missing-document, malformed JSON, non-object JSON, and disallowed-issuer
// errors are returned so callers that emit revocation signals fail closed (503)
// rather than treating a storage fault as disabled SSO.
func (s *Store) LoadStrict(ctx context.Context) (SSOSettings, error) {
	s.loads.Add(1)
	data, err := vol.OpenDocument(s.path).ReadContext(ctx)
	if err != nil {
		return SSOSettings{}, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return SSOSettings{}, errors.New("sso settings: expected JSON object")
	}
	var cfg SSOSettings
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return SSOSettings{}, err
	}
	if cfg.Enabled && config.MultiTenantBuild {
		if err := config.CheckBuildIssuer(cfg.IssuerURL); err != nil {
			return SSOSettings{}, err
		}
	}
	return cfg, nil
}

func (s *Store) loadUnlocked() SSOSettings {
	data, err := vol.OpenDocument(s.path).Read()
	if err != nil {
		return SSOSettings{
			AutoProvision: true,
		}
	}

	var cfg SSOSettings
	// A build that opens multi mode loads no issuer outside its own (CheckBuildIssuer): it reads as unconfigured.
	if err := json.Unmarshal(data, &cfg); err != nil || config.MultiTenantBuild && config.CheckBuildIssuer(cfg.IssuerURL) != nil {
		return SSOSettings{
			AutoProvision: true,
		}
	}
	return cfg
}

// Save persists SSO settings atomically to disk.
func (s *Store) Save(cfg SSOSettings) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	doc := vol.OpenDocument(s.path)
	if doc.IsTable() {
		return s.withSettingsFence(context.Background(), false, func(context.Context) error { return doc.Replace(data) })
	}
	release, err := doc.Lock()
	if err != nil {
		return err
	}
	defer release()
	return doc.Replace(data)
}

// maxOIDCResponseBytes bounds every body read from the identity provider.
// A discovery document is a few kilobytes and a JWKS rarely more; without a
// ceiling a hostile or broken endpoint streams until the process dies.
const maxOIDCResponseBytes = 1 << 20

// allowedSigningAlgs is the exact set of ID token signature algorithms this
// server will verify. All are asymmetric: the provider signs with a private
// key we never hold, and we check it against the published JWKS.
//
// The HMAC family (HS256 and friends) is deliberately absent. It signs with
// the client secret, which turns "which algorithm is this token?" into a
// question the token itself answers — the classic confusion attack. `none` is
// refused by go-oidc unconditionally.
var allowedSigningAlgs = []string{
	"ML-DSA-65",
	oidc.RS256, oidc.RS384, oidc.RS512,
	oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512,
}

// baseTransport is what every provider request rides on. Tests replace it so
// a TLS test provider with httptest's private certificate is trusted; nothing
// in production calls SetTransport.
var (
	transportMu   sync.RWMutex
	baseTransport http.RoundTripper = http.DefaultTransport
)

// SetTransport replaces the transport used for every provider request and
// returns the previous one. It exists because oidcverify refuses a cleartext
// issuer, so the test provider must serve TLS; outside a test binary it
// panics, so nothing shipped can install a transport that skips verification.
//
// It also empties the provider cache. A cached Provider keeps the client it was
// built with, and the cache key does not cover the transport: each test provider
// is an httptest server on a random loopback port with its own certificate, so
// a later test whose provider reuses a port would otherwise get the earlier
// test's Provider, which trusts only the old certificate and fails every JWKS
// fetch.
func SetTransport(rt http.RoundTripper) (previous http.RoundTripper) {
	if !testing.Testing() {
		panic("sso.SetTransport is test-only")
	}
	transportMu.Lock()
	previous, baseTransport = baseTransport, rt
	transportMu.Unlock()
	providerCacheMu.Lock()
	clear(providerCache)
	providerCacheMu.Unlock()
	return previous
}

// httpClient builds the only client this package talks to a provider with:
// bounded bodies, a hard timeout, and no redirects at all.
//
// Redirects are refused rather than followed-and-checked. Every endpoint here
// is one the discovery document named explicitly; a 302 away from it is either
// a misconfiguration or an attempt to move the client secret somewhere the
// scheme policy below never got to inspect.
func httpClient() *http.Client {
	transportMu.RLock()
	base := baseTransport
	transportMu.RUnlock()
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &netguard.BoundedTransport{Base: base, Limit: maxOIDCResponseBytes},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("refusing redirect to %s: OIDC endpoints must answer directly", req.URL.Redacted())
		},
	}
}

// isLoopbackHost reports whether host names this machine. Loopback http is the
// one cleartext case that is genuinely safe: nothing leaves the box.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// requireSafeURL applies this package's transport policy to one URL.
//
// Note what it does NOT do: it does not refuse private or reserved
// destinations the way internal/netguard does for CardDAV and UnifiedPush.
// Those are URLs an ordinary user supplies, so reaching the operator's LAN is
// the whole attack. This one is typed by an administrator into the admin
// panel, and the overwhelmingly common answer for a self-hosted mail server is
// an identity provider on that same LAN or tailnet. Refusing it would break
// the intended deployment while protecting nobody from anybody.
func requireSafeURL(what, raw string, allowInsecure bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%s is not a valid URL: %w", what, err)
	}
	if u.Host == "" {
		return fmt.Errorf("%s must be an absolute URL including a host", what)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not embed credentials", what)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		if allowInsecure {
			return nil
		}
		return fmt.Errorf(
			"%s uses cleartext http on %s, which would send the OAuth client secret and authorization code unencrypted; "+
				"use https, or set allowInsecureIssuer if this provider is on a trusted network and has no TLS",
			what, u.Hostname())
	default:
		return fmt.Errorf("%s must use https (got scheme %q)", what, u.Scheme)
	}
}

// ValidateIssuerURL checks an issuer before it is saved and again before it is
// used, so a bad value is refused at the admin panel rather than at 3am.
func ValidateIssuerURL(raw string, allowInsecure bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed != raw || strings.HasSuffix(trimmed, "/") {
		return errors.New("issuer URL must use its canonical form without whitespace or a trailing slash")
	}
	if trimmed == "" {
		return errors.New("issuer URL is required")
	}
	u, err := url.Parse(trimmed)
	if err == nil && (u.RawQuery != "" || u.Fragment != "") {
		return errors.New("issuer URL must not carry a query string or fragment")
	}
	if config.MultiTenantBuild {
		if err := config.CheckBuildIssuer(trimmed); err != nil {
			return err
		}
	}
	return requireSafeURL("issuer URL", trimmed, allowInsecure)
}

// SSOTokenClaims captures identity claims across OIDC providers (KySignOn, Authentik, Keycloak).
//
// Every field is populated only from an ID token whose signature, issuer,
// audience, expiry and nonce have already been checked.
type SSOTokenClaims struct {
	Issuer            string `json:"iss"`
	Sub               string `json:"sub"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
	Username          string `json:"username"`
	Name              string `json:"name"`
	// Roles is KySignOn's app-role claim: always present for a KySignOn
	// token, scoped to this client, and the only thing that makes the
	// subject an administrator here. See AppAdmin.
	Roles       json.RawMessage `json:"roles"`
	Groups      []string        `json:"groups"`
	AKGroups    []string        `json:"ak_groups"`
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`

	// Session identity, as KySignOn issues it. SessionID is the provider's
	// `sid`: a back-channel logout token names the login it ends by it, so the
	// session minted from this token must remember it. IssuedAt lets a logout
	// token issued after this login end it without touching a later one.
	SessionID string `json:"sid"`
	IssuedAt  int64  `json:"iat"`
	// Authentication evidence. AuthTime is when the primary credential was
	// verified, never when the token was issued; ACR and AMR say how.
	AuthTime int64    `json:"auth_time"`
	ACR      string   `json:"acr"`
	AMR      []string `json:"amr"`

	// SignOnMethod is "device" on tokens KyIdentity minted from a paired phone's
	// assertion; absent on browser logins. JTI is the token id those carry.
	SignOnMethod string `json:"signon_method"`
	JTI          string `json:"jti"`
	// Origin is the relay origin the phone user typed, which KyIdentity checked
	// against the client's registered redirect-URI origins.
	Origin string `json:"origin"`
	// Cnf (RFC 7800) names the key the consuming app must prove it holds:
	// base64url SHA-256 of its SPKI DER, copied by KyIdentity from KyAuth.
	Cnf struct {
		SPKIS256 string `json:"spki#S256"`
	} `json:"cnf"`

	// OrgID and ExportOnly are KyIdentity's multi-tenant claims (tenancy design,
	// "Identity binding"), kept raw so single mode never parses them: see TenantClaims.
	OrgID      json.RawMessage `json:"org_id"`
	ExportOnly json.RawMessage `json:"export_only"`

	// KeyringHandoff is KyIdentity's keyring_handoff claim, present only on a token for an
	// authorization that carried keyring_pk. Kept raw: see KeyringDelivery.
	KeyringHandoff json.RawMessage `json:"keyring_handoff"`
}

// KeyringDelivery reads the keyring_handoff claim. present is false when it is absent; delivered
// is KyIdentity's own verdict that it handed the browser a key, never a browser assertion. ok is
// false for a claim that is malformed or names another org: the sign-in must be refused.
func (c *SSOTokenClaims) KeyringDelivery(org string) (present, delivered, ok bool) {
	if len(c.KeyringHandoff) == 0 || string(c.KeyringHandoff) == "null" {
		return false, false, true
	}
	var k struct {
		OrgID     string `json:"org_id"`
		Delivered bool   `json:"delivered"`
	}
	if json.Unmarshal(c.KeyringHandoff, &k) != nil || k.OrgID == "" || k.OrgID != org {
		return false, false, false
	}
	return true, k.Delivered, true
}

// TenantClaims returns the token's org_id and whether it is an export-only token. Only
// multi-tenant code calls it. A null export_only is absent; any other claim of the wrong
// type reads as absent (org "") or as export-only, so it is refused.
func (c *SSOTokenClaims) TenantClaims() (org string, exportOnly bool) {
	if json.Unmarshal(c.OrgID, &org) != nil {
		org = ""
	}
	switch string(c.ExportOnly) {
	case "", "null", "false":
		return org, false
	}
	return org, true
}

// KySignOn reports whether the token speaks the KySignOn contract: it
// carries the app-role claim, which KySignOn always sends and generic
// providers never do. Only such a token's session can prove an action to
// KySignOn again later; FactorProof's assurance vocabulary is KySignOn's.
func (c *SSOTokenClaims) KySignOn() bool { return c != nil && c.Roles != nil }

// GrantsAdmin reports whether a NEW account for this token is an administrator.
//
// A token carrying `roles` is the KySignOn contract: admin iff the array
// names AdminAppRole, and nothing else in the token counts. KySignOn's
// legacy `role` claim is the central global admin, which is deliberately
// never a product admin, so it has no field here at all. A generic provider
// grants admin only through the operator's AdminGroup: a shared "admins"
// group belongs to every other app on that provider.
func (c *SSOTokenClaims) GrantsAdmin(adminGroup string) bool {
	return c.AppAdmin(adminGroup) && (c.Roles != nil || adminGroup != "")
}

// AppAdmin is an SSO session's role ceiling: false caps a local admin to user.
// It never raises a role. With no AdminGroup a generic provider keeps the
// legacy admin names here, so existing admins are not demoted; they no longer
// provision anyone (GrantsAdmin).
func (c *SSOTokenClaims) AppAdmin(adminGroup string) bool {
	if c == nil {
		return false
	}
	if c.Roles != nil {
		return HasAdminRole(c.Roles)
	}
	match := func(name string) bool { return name == adminGroup }
	if adminGroup == "" {
		match = func(name string) bool { return legacyAdminNames[strings.ToLower(strings.TrimSpace(name))] }
	}
	return slices.ContainsFunc(c.Groups, match) || slices.ContainsFunc(c.AKGroups, match) || slices.ContainsFunc(c.RealmAccess.Roles, match)
}

var legacyAdminNames = map[string]bool{
	"admin":                    true,
	"admins":                   true,
	"administrator":            true,
	"administrators":           true,
	"kypost_admin":             true,
	"kypost-admin":             true,
	"authentik default admins": true,
}

// GeneratePKCE creates an ephemeral code_verifier and SHA-256 code_challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = hex.EncodeToString(b)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return verifier, challenge, nil
}

// RandomToken returns n bytes of hex-encoded cryptographic randomness, used
// for the `state` and `nonce` values that bind a login to one browser.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Provider is a discovered, policy-checked OIDC provider bound to one client.
type Provider struct {
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	provider *oidc.Provider
	client   *http.Client
	issuer   string
	// logout verifies back-channel logout tokens. It is a separate verifier
	// because go-oidc has no notion of token purpose: it would accept an ID
	// token as a logout and, worse, a logout token as an ID token.
	// oidcverify.VerifyLogout refuses anything but a `logout+jwt`.
	logout        *oidcverify.Verifier
	orgBlocksKeys *remoteJWKSKeySet
	// kySignOn: see KySignOn.
	kySignOn bool
}

// KySignOnMFAACR is the assurance a step-up requests and FactorProof accepts.
const KySignOnMFAACR = "urn:kysignon:acr:mfa"

// KySignOn reports whether the issuer's discovery document advertises what
// KyPost relies on KySignOn for: the MFA ACR every step-up requests and
// the `roles` claim that marks a session as KySignOn's. A generic provider
// advertises neither, so its SSO-only users could never confirm a key write.
func (p *Provider) KySignOn() bool { return p.kySignOn }

// VerifyLogout verifies a back-channel logout token against the provider's
// JWKS and returns the session it names. It proves the token, nothing more:
// replay admission and session revocation are the caller's.
func (p *Provider) VerifyLogout(ctx context.Context, token string) (oidcverify.LogoutClaims, error) {
	if p.logout == nil {
		return oidcverify.LogoutClaims{}, errors.New("back-channel logout needs an https issuer and JWKS")
	}
	return p.logout.VerifyLogout(ctx, token)
}

// LogoutOrg reads org_id from a logout token VerifyLogout has already accepted: the
// claim is signed with the rest, and oidcverify does not return it. "" when absent.
func LogoutOrg(token string) string { return logoutClaims(token).OrgID }

// Why KyIdentity sent a logout when nobody signed out and nobody lost their account. Any
// other value, or none, is an ordinary logout.
const (
	// The organisation is no longer active: suspended, deletion scheduled, or the app turned
	// off for all of it.
	LogoutOrgNotActive = "org_not_active"
	// Only the sign-in ended: KyIdentity was restored from a backup, or the person's two-step
	// sign-in was reset.
	LogoutSignInAgain = "sign_in_again"
)

// LogoutReason reads that reason from a logout token VerifyLogout has already accepted.
func LogoutReason(token string) string { return logoutClaims(token).Reason }

type logoutExtraClaims struct {
	OrgID  string `json:"org_id"`
	Reason string `json:"ky_reason"`
}

func logoutClaims(token string) (c logoutExtraClaims) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payload, &c) != nil {
		return logoutExtraClaims{}
	}
	return c
}

// Discovery is cached, keyed on the settings that produced it.
//
// oidc.NewProvider issues a network GET to the issuer's
// .well-known/openid-configuration every time it is called, and it was called
// once per request by four PUBLIC routes — so any unauthenticated GET to
// /api/auth/oidc/login cost the operator's identity provider one request and
// this process one socket held for up to the client timeout, with nothing in
// front of it. The cached Provider also carries go-oidc's remote key set, so a
// callback no longer re-fetches the JWKS either.
//
// A settings change IS the invalidation: the key covers every field
// NewProvider reads, so different settings are a different entry and the old
// one is never consulted again. The TTL covers the other direction — a
// provider that rotates its own endpoints while nothing here changed.
const (
	providerCacheTTL     = 5 * time.Minute
	providerCacheEntries = 8
)

type cachedProvider struct {
	provider *Provider
	expires  time.Time
}

var (
	providerCacheMu sync.Mutex
	providerCache   = map[string]cachedProvider{}
)

// providerCacheKey fingerprints everything NewProvider reads. Hashed rather
// than concatenated because the client secret is one of those things, and a map
// key is exactly the sort of value that turns up in a heap dump. Each part is
// length-prefixed so no two settings can join into the same string.
func providerCacheKey(cfg SSOSettings, redirectURI string) string {
	h := sha256.New()
	for _, part := range []string{
		cfg.IssuerURL,
		cfg.ClientID,
		cfg.ClientSecret,
		redirectURI,
		strconv.FormatBool(cfg.AllowInsecureIssuer),
	} {
		fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func cachedProviderFor(key string) *Provider {
	providerCacheMu.Lock()
	defer providerCacheMu.Unlock()
	entry, ok := providerCache[key]
	if !ok || time.Now().After(entry.expires) {
		return nil
	}
	return entry.provider
}

func cacheProvider(key string, p *Provider) {
	providerCacheMu.Lock()
	defer providerCacheMu.Unlock()
	now := time.Now()
	for k, entry := range providerCache {
		if now.After(entry.expires) {
			delete(providerCache, k)
		}
	}
	// The keys are admin-configured, so this is tidiness rather than a bound on
	// an attacker. Past the ceiling, start over: an install has one issuer, and
	// a handful of stale entries are not worth an eviction policy.
	if len(providerCache) >= providerCacheEntries {
		clear(providerCache)
	}
	providerCache[key] = cachedProvider{provider: p, expires: now.Add(providerCacheTTL)}
}

// NewProvider returns the discovered, policy-checked provider for these
// settings, performing discovery only when the cache above cannot answer.
//
// Failures are deliberately not cached: a provider that was down a second ago
// may be up now, and pinning an outage for the TTL would make a restarted IdP
// look broken for minutes. What bounds the cost of a failing issuer is the
// per-IP rate limit on the public routes, not this.
func NewProvider(ctx context.Context, cfg SSOSettings, redirectURI string) (*Provider, error) {
	key := providerCacheKey(cfg, redirectURI)
	if p := cachedProviderFor(key); p != nil {
		return p, nil
	}
	p, err := discoverProvider(ctx, cfg, redirectURI)
	if err != nil {
		return nil, err
	}
	cacheProvider(key, p)
	return p, nil
}

// discoverProvider performs OIDC discovery and builds a verifier for it.
//
// oidc.NewProvider refuses a discovery document whose own `issuer` is not the
// URL we asked, which is the check that makes trusting the endpoints it names
// meaningful. Every endpoint is then held to the same transport policy as the
// issuer, so a discovery document cannot downgrade the token endpoint to
// cleartext and collect the client secret.
func discoverProvider(ctx context.Context, cfg SSOSettings, redirectURI string) (*Provider, error) {
	if err := ValidateIssuerURL(cfg.IssuerURL, cfg.AllowInsecureIssuer); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("client ID is required")
	}

	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	client := httpClient()
	ctx = oidc.ClientContext(ctx, client)

	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery failed for %s: %w", issuer, err)
	}

	var extra struct {
		JWKSURI          string   `json:"jwks_uri"`
		UserinfoEndpoint string   `json:"userinfo_endpoint"`
		ACRValues        []string `json:"acr_values_supported"`
		Claims           []string `json:"claims_supported"`
	}
	if err := provider.Claims(&extra); err != nil {
		return nil, fmt.Errorf("unreadable OIDC discovery document: %w", err)
	}
	for _, ep := range []struct{ what, raw string }{
		{"authorization endpoint", provider.Endpoint().AuthURL},
		{"token endpoint", provider.Endpoint().TokenURL},
		{"JWKS URI", extra.JWKSURI},
		{"userinfo endpoint", extra.UserinfoEndpoint},
	} {
		if strings.TrimSpace(ep.raw) == "" {
			continue
		}
		if err := requireSafeURL(ep.what, ep.raw, cfg.AllowInsecureIssuer); err != nil {
			return nil, fmt.Errorf("provider advertised an unusable %s: %w", ep.what, err)
		}
	}

	// Only an https issuer gets a logout verifier: oidcverify refuses
	// cleartext key discovery, and a LAN issuer allowed via AllowInsecureIssuer
	// simply has no back-channel logout. VerifyLogout says so when asked.
	var logout *oidcverify.Verifier
	if strings.HasPrefix(issuer, "https://") && strings.HasPrefix(extra.JWKSURI, "https://") {
		logout = &oidcverify.Verifier{
			Issuer:     issuer,
			Audience:   cfg.ClientID,
			JWKSURL:    extra.JWKSURI,
			HTTPClient: client,
		}
	}

	jwksClient := *client
	baseTransport := client.Transport
	if baseTransport == nil {
		baseTransport = http.DefaultTransport
	}
	jwksClient.Transport = strongJWKSTransport{base: baseTransport}
	keySet := newRemoteJWKSKeySet(extra.JWKSURI, &jwksClient, allowedSigningAlgs)

	kySignOn := slices.Contains(extra.ACRValues, KySignOnMFAACR) && slices.Contains(extra.Claims, "roles")
	var orgBlocksKeys *remoteJWKSKeySet
	if kySignOn && strings.HasPrefix(issuer, "https://") && extra.JWKSURI == issuer+"/.well-known/jwks.json" {
		orgBlocksKeys = newRemoteJWKSKeySet(extra.JWKSURI, &jwksClient, []string{oidc.RS256})
		orgBlocksKeys.uniqueKeyIDs = true
	}
	return &Provider{
		kySignOn:      kySignOn,
		logout:        logout,
		orgBlocksKeys: orgBlocksKeys,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  redirectURI,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: oidc.NewVerifier(issuer, keySet, &oidc.Config{
			ClientID:             cfg.ClientID,
			SupportedSigningAlgs: allowedSigningAlgs,
		}),
		provider: provider,
		client:   client,
		issuer:   issuer,
	}, nil
}

// AuthCodeURL builds the authorization request, binding it to this browser
// with state, to this token with nonce, and to this exchange with PKCE.
// freshLogin asks the provider to authenticate again right now rather than
// reuse its session and to prove a second factor, which is what an
// action-bound step-up needs; FactorProof checks it was honoured.
func (p *Provider) AuthCodeURL(state, nonce, challenge string, freshLogin bool) string {
	opts := []oauth2.AuthCodeOption{
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	}
	if freshLogin {
		opts = append(opts,
			oauth2.SetAuthURLParam("prompt", "login"),
			oauth2.SetAuthURLParam("max_age", "0"),
			oauth2.SetAuthURLParam("acr_values", KySignOnMFAACR),
		)
	}
	return p.oauth.AuthCodeURL(state, opts...)
}

// FactorProof reports whether the token proves an authentication performed
// between start and now that included a second factor: auth_time inside that
// window and no later than issuance, MFA assurance, and a TOTP, push or
// WebAuthn method among the methods. A password alone never counts, nor does
// a recovery-code sign-in. A passkey-only sign-in ([webauthn, mfa]) counts.
func (c *SSOTokenClaims) FactorProof(start, now time.Time) bool {
	if !c.freshAuthTime(start, now) || c.ACR != KySignOnMFAACR {
		return false
	}
	mfa, factor := false, false
	for _, m := range c.AMR {
		switch m {
		case "mfa":
			mfa = true
		case "otp", "urn:kysignon:amr:push", "urn:kysignon:amr:webauthn":
			factor = true
		case "urn:kysignon:amr:recovery":
			return false
		}
	}
	return mfa && factor
}

func (c *SSOTokenClaims) freshAuthTime(start, now time.Time) bool {
	if c == nil || c.AuthTime == 0 {
		return false
	}
	at := time.Unix(c.AuthTime, 0)
	return !at.Before(start.Truncate(time.Second)) && !at.After(now) && !at.After(time.Unix(c.IssuedAt, 0))
}

// ErrCodeExpired indicates the provider rejected the authorization code with
// OAuth2 error "invalid_grant" (e.g. expired or already redeemed).
var ErrCodeExpired = errors.New("authorization code expired")

// Exchange redeems the authorization code and returns claims only from an ID
// token that verified against the provider's JWKS.
func (p *Provider) Exchange(ctx context.Context, code, codeVerifier, nonce string) (*SSOTokenClaims, error) {
	ctx = oidc.ClientContext(ctx, p.client)

	tok, err := p.oauth.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	if err != nil {
		var ret *oauth2.RetrieveError
		if errors.As(err, &ret) && ret.ErrorCode == "invalid_grant" {
			return nil, fmt.Errorf("token exchange failed: %w: %w", ErrCodeExpired, err)
		}
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}

	rawIDToken, _ := tok.Extra("id_token").(string)
	if rawIDToken == "" {
		return nil, errors.New("token response contained no id_token")
	}

	idToken, claims, err := p.verifyRawIDToken(ctx, rawIDToken)
	if err != nil {
		return nil, err
	}

	// Bind the token to the login that started in this browser. Without it a
	// valid token captured from any other session of the same client replays.
	if idToken.Nonce != nonce {
		return nil, errors.New("id_token nonce does not match this login")
	}

	// When the provider published at_hash, hold the access token to it, so a
	// verified ID token cannot be paired with somebody else's access token.
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(tok.AccessToken); err != nil {
			return nil, fmt.Errorf("access token does not match id_token at_hash: %w", err)
		}
	}

	p.fillFromUserInfo(ctx, tok, claims)
	normalizeUsername(claims)
	return claims, nil
}

// VerifyIDToken checks a raw ID token the way Exchange does, for the one caller
// that receives a token without a browser round trip: native sign-on, where
// KyAuth obtained the token from KyIdentity's device grant. There is no nonce
// to hold it to (nothing in this server started the flow), no access token for
// at_hash and no userinfo call; the handler binds the token with signon_method,
// iat age and a single-use jti instead.
func (p *Provider) VerifyIDToken(ctx context.Context, raw string) (*SSOTokenClaims, error) {
	_, claims, err := p.verifyRawIDToken(ctx, raw)
	if err != nil {
		return nil, err
	}
	normalizeUsername(claims)
	return claims, nil
}

// verifyRawIDToken is the signature, nbf, sub and claims steps Exchange and
// VerifyIDToken share.
func (p *Provider) verifyRawIDToken(ctx context.Context, raw string) (*oidc.IDToken, *SSOTokenClaims, error) {
	ctx = oidc.ClientContext(ctx, p.client)

	// Signature against the provider's JWKS, `iss` equal to the discovered
	// issuer, `aud` containing our client ID, and an unexpired `exp` (go-oidc
	// v3 also checks `nbf` but never `iat`; bound iat below).
	idToken, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, nil, fmt.Errorf("id_token verification failed: %w", err)
	}

	// go-oidc v3.21 checks exp and nbf, not iat. This local nbf check is
	// redundant with it but harmless, and keeps the rule independent of the
	// library version.
	var timing struct {
		NotBefore int64 `json:"nbf"`
	}
	if err := idToken.Claims(&timing); err == nil && timing.NotBefore > 0 {
		if time.Now().Add(30 * time.Second).Before(time.Unix(timing.NotBefore, 0)) {
			return nil, nil, errors.New("id_token is not valid yet (nbf is in the future)")
		}
	}

	if strings.TrimSpace(idToken.Subject) == "" {
		return nil, nil, errors.New("id_token carries no sub claim")
	}

	claims := &SSOTokenClaims{}
	if err := idToken.Claims(claims); err != nil {
		return nil, nil, fmt.Errorf("unreadable id_token claims: %w", err)
	}
	// Directory revocation compares issuance timestamps; bound them in both
	// verified-token paths, with the existing native clock-skew allowance.
	if claims.IssuedAt <= 0 || claims.IssuedAt > time.Now().Unix()+30 {
		return nil, nil, errors.New("id_token iat must be positive and no more than 30 seconds in the future; check the issuer clock")
	}
	// Take identity from the verified token object, never from the decoded
	// JSON, so a duplicate key in the payload cannot disagree with it.
	claims.Sub = idToken.Subject
	claims.Issuer = idToken.Issuer
	return idToken, claims, nil
}

// fillFromUserInfo tops up a thin ID token from the userinfo endpoint.
//
// Best effort: a provider that does not offer userinfo, or refuses it, still
// produces a usable login from the ID token alone. What is not optional is
// that userinfo's `sub` equals the ID token's — OIDC Core 5.3.2 — otherwise a
// second identity's profile gets stapled onto the first one's subject.
func (p *Provider) fillFromUserInfo(ctx context.Context, tok *oauth2.Token, claims *SSOTokenClaims) {
	if claims.PreferredUsername != "" && claims.Email != "" {
		return
	}
	if tok.AccessToken == "" {
		return
	}
	info, err := p.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil || info.Subject != claims.Sub {
		return
	}
	var extra SSOTokenClaims
	if err := info.Claims(&extra); err != nil {
		return
	}
	fillEmptyClaims(claims, &extra)
}

// fillEmptyClaims copies only the fields the ID token left blank.
//
// Filling rather than replacing: the reason to call userinfo is a thin ID
// token, and overwriting the whole struct with the response would discard
// whatever the signed token did say — an ID token carrying an email but no
// preferred_username would come back with neither if userinfo omits the email.
// Sub and Issuer are never touched; they come from the verified token.
func fillEmptyClaims(dst, src *SSOTokenClaims) {
	if dst.Email == "" {
		dst.Email, dst.EmailVerified = src.Email, src.EmailVerified
	}
	if dst.PreferredUsername == "" {
		dst.PreferredUsername = src.PreferredUsername
	}
	if dst.Username == "" {
		dst.Username = src.Username
	}
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if len(dst.Groups) == 0 {
		dst.Groups = src.Groups
	}
	if len(dst.AKGroups) == 0 {
		dst.AKGroups = src.AKGroups
	}
	if len(dst.RealmAccess.Roles) == 0 {
		dst.RealmAccess.Roles = src.RealmAccess.Roles
	}
}

// normalizeUsername picks the best display name the provider gave us.
func normalizeUsername(claims *SSOTokenClaims) {
	if claims.PreferredUsername == "" && claims.Username != "" {
		claims.PreferredUsername = claims.Username
	}
	if claims.PreferredUsername == "" && claims.Name != "" {
		claims.PreferredUsername = claims.Name
	}
	if claims.PreferredUsername == "" && claims.Email != "" {
		claims.PreferredUsername = strings.Split(claims.Email, "@")[0]
	}
}
