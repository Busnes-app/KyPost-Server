package api

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Native keyring sign-in on Android (Wave 3, spec §2.3 & §5) and on iPhone and iPad (KyIdentity
// ios-keyring-signin-design, section 5); hosted multi-tenant only.
//
// Flow:
//  1. POST /api/auth/native/oidc/start validates keyring_pk + S256 code_challenge, stores
//     NOTHING, and returns {authorize_url, state}, where state is the flow sealed under a
//     replica-shared key (nativeFlowToken: nonce, challenge, SHA-256(keyring_pk), issued-at,
//     expiry <= 18 min; bound to the callback URI, issuer and client).
//  2. The app signs in at KyIdentity in a browser sheet. The system hands the https:// callback
//     (/auth/android/callback, /auth/ios/callback) only to an app this host names; this
//     server's own GET is the fail-closed fallback.
//  3. POST /api/auth/native/oidc/exchange opens the sealed state, verifies PKCE S256 and
//     SHA-256(keyring_pk), exchanges the code at KyIdentity (which checks the nonce), records
//     the state as spent (single use, only after that redemption), enforces directory/org/logout
//     fences, refuses export_only and admin/staff accounts, and mints:
//       - a durable paired NativeDevice (X-Kypost-Device-Id / X-Kypost-Device-Secret, 14 d
//         idle renewed on use / 30 d hard cap, linked to sso_issuer/client_id/sub/sid/iat), AND
//       - a narrow 5-minute setup token (Authorization: Bearer kyp_setup_..., NativeSetupOnly)
//         accepted ONLY on POST /api/auth/sso/keyring-binding, POST /api/pgp/identity/client,
//         and POST /api/pgp/identity/pqc (under the insert-only two-stage allowance).

const (
	nativeCallbackPath     = "/auth/android/callback"
	appleCallbackPath      = "/auth/ios/callback"
	nativeSetupTokenPrefix = "kyp_setup_"
	nativeSetupTokenTTL    = 5 * time.Minute

	// Per-address limits, keyed by the iphash bucket (limiterAddr: IPv4, or IPv6 /64), in memory:
	// the start allows 300/min so an office behind one NAT address signs in (it stores nothing,
	// so this only bounds CPU); the exchange, which registers a device, stays at 20/min;
	// keyring binding at 10/min per credential.
	nativeStartRateBurst       = 300
	nativeStartRefillPerSec    = 300.0 / 60.0
	nativeOIDCRateBurst        = 20
	nativeOIDCRateRefillPerSec = 20.0 / 60.0
	keyringBindingRateBurst    = 10
	keyringBindingRefillPerSec = 10.0 / 60.0

	maxNativeStateLen      = 1024
	maxNativeStartBytes    = 8 << 10
	maxNativeExchangeBytes = 24 << 10
)

const nativeCallbackScript = `history.replaceState(null,'',location.pathname);`

var nativeCallbackCSP = func() string {
	sum := sha256.Sum256([]byte(nativeCallbackScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

type nativeSetupTokenKey struct{}

// nativeSetupDeviceKey names the phone whose setup token this request carries.
type nativeSetupDeviceKey struct{}

func nativeSetupTokenFromContext(r *http.Request) (string, bool) {
	tok, ok := r.Context().Value(nativeSetupTokenKey{}).(string)
	return tok, ok && tok != ""
}

func isNativeSetupRequest(r *http.Request) bool {
	_, ok := nativeSetupTokenFromContext(r)
	return ok
}

// nativeFlowAAD binds a sealed flow to this server's callback and SSO client, so a token minted
// for another redirect URI, issuer or client does not open.
const nativeFlowAAD = "kypost-native-flow/1\n"

// nativeFlowToken is what the sealed OAuth state carries between start and exchange. The server
// stores nothing at start: the app holds this token (as the state) and presents it at exchange.
type nativeFlowToken struct {
	Nonce         string `json:"n"` // OIDC nonce, matched against the ID token by provider.Exchange
	CodeChallenge string `json:"c"` // PKCE S256 challenge of the app's verifier
	KeyringPKHash string `json:"k"` // SHA-256(keyring_pk), hex
	IssuedAt      int64  `json:"i"`
	ExpiresAt     int64  `json:"e"` // IssuedAt + state.NativeFlowTTL
	// Revocations and Since are proofFence at the start, before the person signed in at the
	// provider. A flow without Since, as an older version started it, doesn't open.
	Revocations uint64 `json:"r,omitempty"`
	Since       int64  `json:"s,omitempty"`
}

// nativeFlowAEAD is AES-256-GCM (random 96-bit nonce) under a key derived by HKDF from the
// pairing secret, which every replica shares (a fingerprinted replica setting), so any replica
// opens a token another sealed. nil when no pairing secret is configured: starts then refuse.
func (s *Server) nativeFlowAEAD() cipher.AEAD { return s.sealingAEAD("kypost native sign-in flow/1") }

// sealingAEAD is nativeFlowAEAD's cipher under a key of its own for each purpose.
func (s *Server) sealingAEAD(purpose string) cipher.AEAD {
	if s.pairingSecret == "" {
		return nil
	}
	key, err := hkdf.Key(sha256.New, []byte(s.pairingSecret), nil, purpose, 32)
	if err != nil {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil
	}
	return aead
}

func nativeFlowAD(redirectURI string, settings sso.SSOSettings) []byte {
	return []byte(nativeFlowAAD + redirectURI + "\n" + strings.TrimRight(settings.IssuerURL, "/") + "\n" + settings.ClientID)
}

// sealNativeFlow returns the opaque state for a new flow: base64url(GCM nonce || ciphertext || tag).
func sealNativeFlow(aead cipher.AEAD, tok nativeFlowToken, ad []byte) (string, error) {
	plain, err := json.Marshal(tok)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plain, ad)), nil
}

// openNativeFlow authenticates and decodes a sealed state, refusing a tampered, foreign or
// expired one, one whose lifetime exceeds the flow TTL, or one that doesn't say when it began.
func openNativeFlow(aead cipher.AEAD, sealed string, ad []byte, now time.Time) (nativeFlowToken, bool) {
	var tok nativeFlowToken
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return tok, false
	}
	plain, err := aead.Open(nil, nil, raw, ad)
	if err != nil || json.Unmarshal(plain, &tok) != nil {
		return nativeFlowToken{}, false
	}
	n := now.Unix()
	if tok.Nonce == "" || tok.CodeChallenge == "" || tok.KeyringPKHash == "" || tok.Since == 0 ||
		n >= tok.ExpiresAt || tok.ExpiresAt-tok.IssuedAt > int64(state.NativeFlowTTL/time.Second) ||
		tok.IssuedAt > n+60 {
		return nativeFlowToken{}, false
	}
	return tok, true
}

func (s *Server) nativeFlowStore() *state.Store {
	if s.shared != nil {
		return s.shared
	}
	return s.globalStore
}

// nativePlatform reads the platform a sign-in request names; the first Android releases name none.
func nativePlatform(v string) (string, bool) {
	switch v {
	case "", "android":
		return "android", true
	case "ios":
		return "ios", true
	}
	return "", false
}

// nativeRedirectURI is the callback of a platform from nativePlatform. It never comes from the app.
func (s *Server) nativeRedirectURI(platform string) string {
	base := strings.TrimRight(strings.TrimSpace(s.serverBaseURL), "/")
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return ""
	}
	if platform == "ios" {
		return base + appleCallbackPath
	}
	return base + nativeCallbackPath
}

func isJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func validPKCEChallenge(chal string) bool {
	if len(chal) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(chal)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == chal
}

func validPKCEVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := range len(v) {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func writeNativeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code, "code": code})
}

func writeRetryAfterRateLimit(w http.ResponseWriter, wait time.Duration) {
	sec := max(int(wait.Seconds())+1, 1)
	w.Header().Set("Retry-After", strconv.Itoa(sec))
	writeNativeError(w, http.StatusTooManyRequests, "too_many_requests")
}

// nativeAppLinksReady reports whether hosted multi-tenant mode has a structurally
// valid KY_ANDROID_ASSETLINKS_JSON configured. Android sign-in stays disabled (404)
// until verified App Links are published so an unapproved Android app cannot claim
// the callback redirect.
func (s *Server) nativeAppLinksReady() bool {
	return s.multiTenant() && config.IsValidAndroidAssetLinks(s.androidAssetLinks)
}

// appleAppReady reports the same for iPhones: KY_APPLE_APP_ID names the app that may receive
// this host's callback.
func (s *Server) appleAppReady() bool {
	return s.multiTenant() && s.appleAppSite != ""
}

// nativeSignInReady is for what both platforms use after sign-in. Neither setting switches the
// other platform's sign-in on: see nativePlatformReady.
func (s *Server) nativeSignInReady() bool {
	return s.nativeAppLinksReady() || s.appleAppReady()
}

func (s *Server) nativePlatformReady(platform string) bool {
	if platform == "ios" {
		return s.appleAppReady()
	}
	return s.nativeAppLinksReady()
}

func (s *Server) handleAssetLinks(w http.ResponseWriter, r *http.Request) {
	if !s.nativeAppLinksReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.androidAssetLinks))
}

// handleAppleAppSiteAssociation tells iOS which app may receive this host's sign-in
// callback.
func (s *Server) handleAppleAppSiteAssociation(w http.ResponseWriter, r *http.Request) {
	if !s.appleAppReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.appleAppSite))
}

// handleNativeCallback is the fail-closed fallback when the phone did not hand the platform's
// callback to the app. Only while that platform's sign-in is on; runs purely in memory so it
// still clears #kh= during a DB outage.
func (s *Server) handleNativeCallback(platform string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.nativePlatformReady(platform) {
			http.NotFound(w, r)
			return
		}
		serveNativeCallback(w)
	}
}

func serveNativeCallback(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", nativeCallbackCSP)
	appName := html.EscapeString(brand.Name())
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>%s</title></head><body><p>Return to %s and try signing in again.</p><script>%s</script></body></html>`,
		appName, appName, nativeCallbackScript)
}

func (s *Server) handleNativeOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.nativeSignInReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !isJSONContentType(r) {
		writeNativeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if s.nativeStartLimiter != nil {
		if ok, wait := s.nativeStartLimiter.allow(s.limiterAddr(r)); !ok {
			writeRetryAfterRateLimit(w, wait)
			return
		}
	}
	var req struct {
		Platform            string `json:"platform,omitempty"`
		KeyringPK           string `json:"keyring_pk"`
		CodeChallenge       string `json:"code_challenge"`
		CodeChallengeMethod string `json:"code_challenge_method"`
	}
	if err := decodeStrictJSON(w, r, maxNativeStartBytes, &req); err != nil {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	platform, ok := nativePlatform(req.Platform)
	if ok && !s.nativePlatformReady(platform) {
		http.NotFound(w, r)
		return
	}
	if !ok || keyringhandoff.ValidatePublicKey(req.KeyringPK) != nil ||
		req.CodeChallengeMethod != "S256" ||
		!validPKCEChallenge(req.CodeChallenge) {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	redirectURI := s.nativeRedirectURI(platform)
	if redirectURI == "" {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	aead := s.nativeFlowAEAD()
	if aead == nil {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	provider, err := sso.NewProvider(r.Context(), settings, redirectURI)
	if err != nil {
		s.logger.Error("native SSO discovery failed", "error", err.Error())
		writeNativeError(w, http.StatusBadGateway, "discovery_failed")
		return
	}
	nonce, err := sso.RandomToken(32)
	if err != nil {
		writeUnavailable(w)
		return
	}
	fence, err := s.proofFence(r.Context())
	if err != nil {
		writeUnavailable(w)
		return
	}
	// Nothing is stored: the flow is sealed into the state the app carries to the exchange.
	now := time.Now().UTC()
	stateTok, err := sealNativeFlow(aead, nativeFlowToken{
		Nonce:         nonce,
		CodeChallenge: req.CodeChallenge,
		KeyringPKHash: sha256Hex(req.KeyringPK),
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(state.NativeFlowTTL).Unix(),
		Revocations:   fence.Revocations,
		Since:         fence.Since,
	}, nativeFlowAD(redirectURI, settings))
	if err != nil {
		writeUnavailable(w)
		return
	}
	u, err := url.Parse(provider.AuthCodeURL(stateTok, nonce, req.CodeChallenge, false))
	if err != nil {
		writeUnavailable(w)
		return
	}
	q := u.Query()
	q.Set(keyringhandoff.Param, req.KeyringPK)
	u.RawQuery = q.Encode()
	writeJSON(w, http.StatusOK, map[string]any{
		"authorize_url": u.String(),
		"state":         stateTok,
	})
}

func (s *Server) handleNativeOIDCExchange(w http.ResponseWriter, r *http.Request) {
	if !s.nativeSignInReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !isJSONContentType(r) {
		writeNativeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if s.nativeExchangeLimiter != nil {
		if ok, wait := s.nativeExchangeLimiter.allow(s.limiterAddr(r)); !ok {
			writeRetryAfterRateLimit(w, wait)
			return
		}
	}
	var req struct {
		Platform     string `json:"platform,omitempty"`
		Code         string `json:"code"`
		State        string `json:"state"`
		CodeVerifier string `json:"code_verifier"`
		KeyringPK    string `json:"keyring_pk"`
		DeviceName   string `json:"device_name,omitempty"`
		AppVersion   string `json:"app_version,omitempty"`
	}
	if err := decodeStrictJSON(w, r, maxNativeExchangeBytes, &req); err != nil {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	platform, ok := nativePlatform(req.Platform)
	if ok && !s.nativePlatformReady(platform) {
		http.NotFound(w, r)
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	req.State = strings.TrimSpace(req.State)
	req.DeviceName = strings.TrimSpace(req.DeviceName)
	req.AppVersion = strings.TrimSpace(req.AppVersion)
	if !ok || req.Code == "" || len(req.Code) > 2048 ||
		len(req.State) < 64 || len(req.State) > maxNativeStateLen ||
		!validPKCEVerifier(req.CodeVerifier) ||
		keyringhandoff.ValidatePublicKey(req.KeyringPK) != nil ||
		len(req.DeviceName) > maxDeviceTextLen ||
		len(req.AppVersion) > maxDeviceTextLen {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	epoch, err := s.currentSSOEpoch(r.Context())
	if err != nil {
		writeUnavailable(w)
		return
	}
	fence, err := s.proofFence(r.Context())
	if err != nil {
		writeUnavailable(w)
		return
	}
	redirectURI := s.nativeRedirectURI(platform)
	aead := s.nativeFlowAEAD()
	if redirectURI == "" || aead == nil {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	flow, ok := openNativeFlow(aead, req.State, nativeFlowAD(redirectURI, settings), time.Now().UTC())
	if !ok {
		writeNativeError(w, http.StatusNotFound, "flow_not_found") // the app starts again
		return
	}
	// The lower mark: without a shared store it starts again with the process.
	fence.Revocations = min(fence.Revocations, flow.Revocations)
	fence.Since = min(fence.Since, flow.Since)
	// Verify PKCE S256 and keyring_pk_hash in constant time. The flow may be
	// retried until it expires, which gains nothing against a 256-bit verifier at 20 exchanges
	// a minute.
	gotChal := pkceS256(req.CodeVerifier)
	gotPKHash := sha256Hex(req.KeyringPK)
	if subtle.ConstantTimeCompare([]byte(gotChal), []byte(flow.CodeChallenge)) != 1 ||
		subtle.ConstantTimeCompare([]byte(gotPKHash), []byte(flow.KeyringPKHash)) != 1 {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	provider, err := sso.NewProvider(r.Context(), settings, redirectURI)
	if err != nil {
		s.logger.Error("native SSO discovery failed on exchange", "error", err.Error())
		writeNativeError(w, http.StatusBadGateway, "discovery_failed")
		return
	}
	claims, err := provider.Exchange(r.Context(), req.Code, req.CodeVerifier, flow.Nonce)
	if err != nil {
		if errors.Is(err, sso.ErrCodeExpired) {
			writeNativeError(w, http.StatusBadRequest, "code_expired")
			return
		}
		s.logger.Error("native SSO exchange failed", "error", err.Error())
		writeNativeError(w, http.StatusBadGateway, "invalid_claims")
		return
	}
	// Single use: the replay record is written only after KyIdentity redeemed a code for this
	// flow, so only a completed IdP sign-in can create one, and it lapses with the flow.
	fresh, err := s.singleUse.spend("native-flow:"+req.State, state.NativeFlowTTL)
	if err != nil {
		s.logger.Error("native SSO replay record failed", "error", err.Error())
		writeUnavailable(w)
		return
	}
	if !fresh {
		writeNativeError(w, http.StatusNotFound, "flow_not_found")
		return
	}
	org, exportOnly, err := tokenOrg(claims)
	if err != nil {
		writeNativeError(w, http.StatusBadGateway, "invalid_claims")
		return
	}
	if exportOnly {
		writeNativeError(w, http.StatusForbidden, "export_only_refused")
		return
	}
	present, delivered, ok := claims.KeyringDelivery(org)
	if !ok {
		writeNativeError(w, http.StatusBadGateway, "invalid_claims")
		return
	}

	signedIn := ""
	defer func() { // after the directory is released: the later defer runs first
		if signedIn != "" {
			s.rememberIdentityName(signedIn, claims.Name, claims.IssuedAt)
		}
	}()
	// Hold the directory lock across directory fence, user resolution, logout fence, and
	// credential minting so offboarding or logout lands wholly before or wholly after. Shared, as
	// in the browser callback: hosted servers alone come here, where resolveSSOUser creates no
	// account, and the phone and its session are neither authority nor users.
	held, releaseDir, err := s.ssoLifecycle.LockDirectorySharedContext(r.Context())
	if err != nil {
		s.logger.Error("native SSO lifecycle lock failed", "error", err.Error())
		writeUnavailable(w)
		return
	}
	defer releaseDir()

	directory, known, err := s.ssoLifecycle.Directory(settings.IssuerURL, claims.Sub)
	if err != nil {
		s.logger.Error("native SSO directory read failed", "error", err.Error())
		writeUnavailable(w)
		return
	}
	if known && !directory.Active {
		writeNativeError(w, http.StatusForbidden, "account_disabled")
		return
	}
	if known && claims.IssuedAt < directory.RevokedBefore {
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}

	user, err := s.resolveSSOUser(w, settings, claims, false)
	if err != nil && !errors.Is(err, errAccountInactive) {
		return // resolveSSOUser wrote the response
	}
	if err != nil {
		writeNativeError(w, http.StatusForbidden, "account_disabled")
		return
	}
	appAdmin := s.ssoAppAdmin(claims, settings, org)
	if appAdmin || user.Role == users.RoleAdmin || (s.staffOrg != "" && org == s.staffOrg) {
		writeNativeError(w, http.StatusForbidden, "admin_refused")
		return
	}

	identity := sso.SessionIdentity{
		Issuer:    claims.Issuer,
		ClientID:  settings.ClientID,
		Subject:   claims.Sub,
		SessionID: claims.SessionID,
		IssuedAt:  time.Unix(claims.IssuedAt, 0),
	}
	loggedOut, err := s.ssoLifecycle.LoggedOut(identity)
	if err != nil {
		s.logger.Error("native SSO logout fence read failed", "error", err.Error())
		writeUnavailable(w)
		return
	}
	if loggedOut {
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}
	curEpoch, err := s.currentSSOEpoch(r.Context())
	if err != nil {
		writeUnavailable(w)
		return
	}
	if curEpoch != epoch {
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}
	revoked, err := s.revokedSince(r.Context(), user.ID, fence.Revocations)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if revoked {
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}

	proof, err := s.stampSince(fence, user)
	if err != nil {
		writeUnavailable(w)
		return
	}
	_, subscriberID, subscriberOK := s.pairingSubscriber(w, user.ID)
	if !subscriberOK {
		return
	}

	deviceID, err := fsutil.NewUUIDv4()
	if err != nil {
		writeUnavailable(w)
		return
	}
	deviceSecret, err := randomToken(24)
	if err != nil {
		writeUnavailable(w)
		return
	}
	secretHash := users.HashDeviceSecret(deviceSecret)
	setupRand, err := sso.RandomToken(24)
	if err != nil {
		writeUnavailable(w)
		return
	}
	setupToken := nativeSetupTokenPrefix + setupRand

	mintNow := time.Now().UTC()
	setupExpiresAt := mintNow.Add(nativeSetupTokenTTL)

	// Persist the paired device FIRST, then mint the epoch- and revocation-fenced setup
	// session SECOND (respecting pairingMu < sessMu < userMu because the two locks are
	// never nested). If an SSO config change or account revocation completes before or
	// between the two writes, mintNativeSetupSession fails its atomic SSOEpoch/revocation
	// fence check and we remove the device before returning 403 session_revoked; if one
	// lands after mintNativeSetupSession, the device is already visible to its sweep.
	transport, _ := normalizeNativeTransport("", platform) // only a named transport can fail
	dev := state.NativeDevice{
		DeviceID:      deviceID,
		Platform:      platform,
		DeviceName:    req.DeviceName,
		AppVersion:    req.AppVersion,
		UserID:        user.ID,
		Transport:     transport,
		SecretHash:    secretHash,
		SSOIssuer:     claims.Issuer,
		SSOClientID:   settings.ClientID,
		SSOSubject:    claims.Sub,
		SSOSID:        claims.SessionID,
		SSOIssuedAt:   claims.IssuedAt,
		ExpiresAt:     mintNow.Add(state.HostedNativeDeviceIdleTTL).Unix(),
		HardExpiresAt: mintNow.Add(state.HostedNativeDeviceHardTTL).Unix(),
	}
	dev.ExpiresAt, dev.HardExpiresAt, _ = state.HostedNativeDeviceBounds(dev)
	if s.nativeExchangeBeforeDevicePersist != nil {
		s.nativeExchangeBeforeDevicePersist()
	}
	if present && delivered {
		dev.BookOrg = org
	}
	lockLost := func() bool {
		if held.Err() == nil {
			return false
		}
		s.logger.Error("native SSO lifecycle lock lost", "error", context.Cause(held).Error())
		writeUnavailable(w)
		return true
	}
	if lockLost() {
		return
	}
	if err := s.persistNativeSSODevice(held, user.ID, dev, mintNow); err != nil {
		if errors.Is(err, state.ErrRegistrationLimit) {
			writeNativeError(w, http.StatusConflict, "device_limit_reached")
			return
		}
		if errors.Is(err, errAccountErased) {
			writeNativeError(w, http.StatusForbidden, "session_revoked")
			return
		}
		s.logger.Error("failed to persist native SSO device", "user_id", user.ID, "error", err.Error())
		writeUnavailable(w)
		return
	}
	if s.nativeExchangeBeforeSetupSession != nil {
		s.nativeExchangeBeforeSetupSession()
	}

	binding := &keyringhandoff.Binding{
		HandoffExpected: present,
		Issuer:          claims.Issuer,
		OrgID:           org,
		UserID:          claims.Sub,
		ClientID:        settings.ClientID,
		RedirectURI:     redirectURI,
		Code:            req.Code,
		Nonce:           flow.Nonce,
		KeyringPK:       req.KeyringPK,
	}
	setupSess := Session{
		UserID:                user.ID,
		IssuedAt:              mintNow,
		ExpiresAt:             setupExpiresAt,
		SSO:                   identity,
		SSOAppAdmin:           false,
		SSOKySignOn:           claims.KySignOn(),
		SSOEpoch:              epoch,
		proof:                 proof,
		NativeSetupOnly:       true,
		NativeSetupDeviceID:   deviceID,
		NativeSetupSecretHash: secretHash,
		KeyringBinding:        binding,
		KeyringBindingAt:      mintNow,
		KeyringDelivered:      present && delivered,
	}
	if lockLost() {
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		return
	}
	if err := s.mintNativeSetupSession(held, setupToken, setupSess); err != nil {
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		if errors.Is(err, state.ErrSessionFenced) {
			writeNativeError(w, http.StatusForbidden, "session_revoked")
			return
		}
		s.logger.Error("failed to persist native setup session", "user_id", user.ID, "error", err.Error())
		writeUnavailable(w)
		return
	}
	// The same for a revocation that could not write its fence: it rotated the pairing ID or
	// changed the account before it listed the devices.
	stands, err := s.proofStands(r.Context(), user.ID, proof)
	if err != nil || !stands {
		_ = s.dropSession(r.Context(), setupToken)
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}
	// Post-persist logout check: closes the race where a concurrent back-channel logout
	// recorded its logout event after our initial check and finished both sweeps before
	// persistNativeSSODevice inserted the row.
	if loggedOutAfter, lerr := s.ssoLifecycle.LoggedOut(identity); lerr != nil {
		_ = s.dropSession(r.Context(), setupToken)
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		s.logger.Error("native SSO post-persist logout fence read failed", "error", lerr.Error())
		writeUnavailable(w)
		return
	} else if loggedOutAfter {
		_ = s.dropSession(r.Context(), setupToken)
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		writeNativeError(w, http.StatusForbidden, "session_revoked")
		return
	}

	signedIn = user.ID
	writeJSON(w, http.StatusOK, map[string]any{
		"deviceId":            deviceID,
		"subscriberId":        subscriberID,
		"deviceSecret":        deviceSecret,
		"setupToken":          setupToken,
		"setupTokenExpiresAt": setupExpiresAt.Format(time.RFC3339),
		"userId":              user.ID,
		"orgId":               org,
		"handoffExpected":     present,
		// KyIdentity's own verdict, so an app whose callback lost the key can tell.
		"keyringDelivered": present && delivered,
		"expiresAt":        time.Unix(dev.ExpiresAt, 0).UTC().Format(time.RFC3339),
		"hardExpiresAt":    time.Unix(dev.HardExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

func (s *Server) mintNativeSetupSession(ctx context.Context, token string, sess Session) error {
	if s.shared != nil {
		return s.putSharedSession(ctx, token, sess)
	}
	return s.putSession(token, sess)
}

// errAccountErased refuses a phone whose account's erasure has begun.
var errAccountErased = errors.New("the account is being erased")

func (s *Server) persistNativeSSODevice(ctx context.Context, userID string, dev state.NativeDevice, now time.Time) error {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	release, err := s.holdUserPairing(ctx, userID)
	if err != nil {
		return err
	}
	defer release()
	if begun, err := s.erasureBegun(ctx, userID); err != nil {
		return err
	} else if begun {
		return errAccountErased
	}
	store, err := s.userStore(userID)
	if err != nil {
		return err
	}
	if err := s.freeNativeDeviceSlot(ctx, store, userID, dev.DeviceID, now); err != nil {
		return err
	}
	if err := store.AddNativeSignInDevice(dev); err != nil {
		return err
	}
	s.userMu.Lock()
	if !dbbackend.Postgres() {
		s.deviceIndex[dev.DeviceID] = userID
	}
	s.userMu.Unlock()
	return nil
}

// freeNativeDeviceSlot makes room for the device newID on an account at its limit: the sign-ins
// that expired longest ago go. Each is recorded first, so that its phone still hears that it has
// to sign in again and a later logout of its sign-in still finds it. If that fails, none goes.
func (s *Server) freeNativeDeviceSlot(ctx context.Context, store *state.Store, userID, newID string, now time.Time) error {
	devices, err := store.ListNativeDevicesStrict()
	if err != nil || slices.ContainsFunc(devices, func(dev state.NativeDevice) bool { return dev.DeviceID == newID }) {
		return err
	}
	expired := state.ExpiredNativeSignInsForSlot(devices, now)
	for i := range expired {
		expired[i].UserID = cmp.Or(expired[i].UserID, userID)
	}
	if err := s.recordEndedNativeDevice(ctx, true, expired...); err != nil {
		return err
	}
	for _, dev := range expired {
		if _, err := s.removeRevokedNativeDevice(ctx, store, dev); err != nil {
			return err
		}
		s.userMu.Lock()
		delete(s.deviceIndex, dev.DeviceID)
		s.userMu.Unlock()
	}
	return nil
}

// removeNativeSSODevice rolls back an unreturned native SSO device when a concurrent
// revocation, SSO configuration change, or storage fault fails setup-session creation.
func (s *Server) removeNativeSSODevice(ctx context.Context, userID, deviceID string) {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	if release, err := s.holdUserPairing(ctx, userID); err != nil {
		s.logger.Warn("failed to acquire pairing lock for native device rollback", "user_id", userID, "error", err.Error())
	} else {
		defer release()
	}
	if store, err := s.userStore(userID); err == nil {
		if _, err := store.RemoveNativeDevice(deviceID); err != nil {
			s.logger.Warn("failed to roll back native SSO device", "user_id", userID, "device_id", deviceID, "error", err.Error())
		}
	}
	s.userMu.Lock()
	delete(s.deviceIndex, deviceID)
	s.userMu.Unlock()
}

// withNativeSetupAuth admits a narrow Authorization: Bearer kyp_setup_... token on its
// three allowed routes (POST /api/auth/sso/keyring-binding, POST /api/pgp/identity/client,
// POST /api/pgp/identity/pqc) and delegates every other request unchanged to cookieHandler.
func (s *Server) withNativeSetupAuth(nativeHandler, cookieHandler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authHeader) < 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
			cookieHandler(w, r)
			return
		}
		tok := strings.TrimSpace(authHeader[7:])
		if !s.nativeSignInReady() || !strings.HasPrefix(tok, nativeSetupTokenPrefix) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		sess, ok, err := s.lookupSession(r.Context(), tok)
		if err != nil {
			writeUnavailable(w)
			return
		}
		if !ok || !sess.NativeSetupOnly {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		now := time.Now()
		if now.After(sess.ExpiresAt) || now.Sub(sess.IssuedAt) >= nativeSetupTokenTTL {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		epoch, err := s.currentSSOEpoch(r.Context())
		if err != nil {
			writeUnavailable(w)
			return
		}
		u, uerr := s.users.Get(sess.UserID)
		if uerr != nil && !errors.Is(uerr, users.ErrNotFound) {
			writeUnavailable(w)
			return
		}
		// As currentUser: only a definite refusal ends the setup session; a
		// temporary one is 503 with it kept.
		temporary, standing := false, uerr
		if uerr == nil {
			temporary, standing = s.accountStanding(u, true, s.orgServe(r.Context(), u.OrgID), s.requireAccountRestoreReleased(u))
		}
		if uerr == nil && errors.Is(standing, errPaused) {
			writePaused(w)
			return
		}
		ssoStale := sess.SSO.Subject == "" || u.SSOSub != sess.SSO.Subject || sess.SSOEpoch != epoch
		if uerr != nil || ssoStale || standing != nil && !temporary || u.OrgID == "" ||
			sess.NativeSetupDeviceID == "" || sess.NativeSetupSecretHash == "" {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if standing != nil {
			writeUnavailable(w)
			return
		}
		store, serr := s.userStore(u.ID)
		if serr != nil {
			if errors.Is(serr, sso.ErrNativeRestoreHold) || errors.Is(serr, users.ErrNotFound) {
				_ = s.dropSession(r.Context(), tok)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
				return
			}
			writeUnavailable(w)
			return
		}
		dev, okDev, derr := store.GetNativeDevice(sess.NativeSetupDeviceID)
		if derr != nil {
			writeUnavailable(w)
			return
		}
		if !okDev ||
			dev.SSOIssuer == "" ||
			(dev.UserID != "" && dev.UserID != u.ID) ||
			subtle.ConstantTimeCompare([]byte(dev.SecretHash), []byte(sess.NativeSetupSecretHash)) != 1 {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		nowUnix := now.UTC().Unix()
		if (dev.ExpiresAt > 0 && nowUnix >= dev.ExpiresAt) || (dev.HardExpiresAt > 0 && nowUnix >= dev.HardExpiresAt) {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if s.ssoStore == nil {
			writeUnavailable(w)
			return
		}
		settings, ssoErr := s.ssoStore.LoadStrict(r.Context())
		if ssoErr != nil {
			writeUnavailable(w)
			return
		}
		if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" ||
			dev.SSOIssuer != settings.IssuerURL || dev.SSOClientID != settings.ClientID ||
			(dev.SSOSubject != "" && u.SSOSub != dev.SSOSubject) {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		flowStore := s.nativeFlowStore()
		if flowStore == nil {
			writeUnavailable(w)
			return
		}
		tomb, hasTomb, terr := flowStore.GetRevokedNativeDevice(r.Context(), sess.NativeSetupDeviceID, now.UTC())
		if terr != nil {
			writeUnavailable(w)
			return
		}
		if hasTomb && subtle.ConstantTimeCompare([]byte(tomb.SecretHash), []byte(sess.NativeSetupSecretHash)) == 1 {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if !s.meterAccountWrite(w, r, u.ID) {
			return
		}
		ac := AuthContext{
			NativeSendEpoch: u.NativeSendEpoch,
			UserID:          u.ID,
			OrgID:           u.OrgID,
			Username:        u.Username,
			Role:            users.RoleUser,
			SSOSession:      sess.SSOKySignOn,
		}
		ctx := context.WithValue(withAuthContext(r.Context(), ac), nativeSetupTokenKey{}, tok)
		ctx = context.WithValue(ctx, nativeSetupDeviceKey{}, dev.DeviceID)
		nativeHandler(w, r.WithContext(ctx))
	}
}

// recordRevokedNativeDevice persists a 100-day tombstone in root state.db for each revoked
// device, all or none, so that it can still be told why it is refused.
func (s *Server) recordRevokedNativeDevice(ctx context.Context, devs ...state.NativeDevice) error {
	return s.recordEndedNativeDevice(ctx, false, devs...)
}

// recordEndedNativeDevice is recordRevokedNativeDevice, naming whether only the sign-in
// ended (state.RevokedNativeDevice.SignInAgain).
//
// On an error no device row may be deleted: the phone would get a plain 401 for good and
// keep its mail. The row stays until a later removal can store why.
func (s *Server) recordEndedNativeDevice(ctx context.Context, signInAgain bool, devs ...state.NativeDevice) error {
	var recs []state.RevokedNativeDevice
	for _, dev := range devs {
		if dev.DeviceID == "" || dev.SecretHash == "" {
			continue
		}
		// The tombstone (root state.db) and the device row (user state.db) are different
		// databases, so no transaction spans both: the tombstone goes first, flagged live so
		// the quota keeps it, and removeRevokedNativeDevice releases it once the row delete
		// succeeds. It also refuses a row whose delete fails.
		recs = append(recs, state.RevokedNativeDevice{
			DeviceID:    dev.DeviceID,
			UserID:      dev.UserID,
			SecretHash:  dev.SecretHash,
			RowLive:     true,
			SignInAgain: signInAgain,
			SSOSID:      dev.SSOSID,
			SSOIssuedAt: dev.SSOIssuedAt,
		})
	}
	if len(recs) == 0 {
		return nil
	}
	flowStore := s.nativeFlowStore()
	if flowStore == nil {
		return errors.New("global state store unavailable")
	}
	return flowStore.RecordRevokedNativeDevices(ctx, recs, time.Now().UTC())
}

// restartEndedNativeDevices keeps what phones whose sign-in had only ended are told for another
// 100 days, because their person lost their access now (state.RestartEndedNativeDevices).
func (s *Server) restartEndedNativeDevices(ctx context.Context, userID string) error {
	store := s.nativeFlowStore()
	if store == nil {
		return errors.New("keep the record of ended native devices: global state store unavailable")
	}
	if err := store.RestartEndedNativeDevices(ctx, userID, time.Now()); err != nil {
		return fmt.Errorf("keep the record of ended native devices: %w", err)
	}
	return nil
}

// writeRemovalNotRecorded answers a removal whose reason could not be stored: nothing was
// removed.
func (s *Server) writeRemovalNotRecorded(w http.ResponseWriter, err error) {
	s.logger.Error("phone not removed: why could not be stored", "error", err.Error())
	writeTryLater(w)
}

// removeRevokedNativeDevice deletes dev's row after recordRevokedNativeDevice and releases the
// tombstone to the quota. A failed delete returns its error and leaves the tombstone protected.
func (s *Server) removeRevokedNativeDevice(ctx context.Context, store *state.Store, dev state.NativeDevice) (bool, error) {
	removed, err := store.RemoveNativeDevice(dev.DeviceID)
	if err != nil {
		return false, err
	}
	if dev.DeviceID != "" && dev.SecretHash != "" {
		if flowStore := s.nativeFlowStore(); flowStore != nil {
			// Best effort: a failed release only leaves the tombstone protected.
			if rerr := flowStore.ReleaseRevokedNativeDevice(ctx, dev.DeviceID, dev.SecretHash); rerr != nil {
				s.logger.Error("release revoked native device failed", "error", rerr.Error())
			}
		}
	}
	return removed, nil
}

// revokeNativeSetupSessions deletes matching NativeSetupOnly sessions of userID.
// Must never be called while holding userMu (lock order: pairingMu < sessMu < userMu).
func (s *Server) revokeNativeSetupSessions(ctx context.Context, userID string, match func(Session) bool) error {
	if userID == "" {
		return nil
	}
	if s.shared != nil {
		sctx, cancel := context.WithTimeout(ctx, sharedTimeout)
		defer cancel()
		_, err := s.shared.DeleteUserSessionsWhere(sctx, userID, func(data string) bool {
			var sess Session
			if json.Unmarshal([]byte(data), &sess) != nil {
				return false
			}
			return sess.NativeSetupOnly && sess.UserID == userID && match(sess)
		})
		return err
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	for tok, sess := range s.sessions {
		if sess.NativeSetupOnly && sess.UserID == userID && match(sess) {
			delete(s.sessions, tok)
		}
	}
	return nil
}

// revokeNativeSetupSessionsForDevices invalidates setup sessions bound to any device in deviceIDs.
// Must never be called while holding userMu.
func (s *Server) revokeNativeSetupSessionsForDevices(ctx context.Context, userID string, deviceIDs ...string) error {
	if userID == "" || len(deviceIDs) == 0 {
		return nil
	}
	doomed := make(map[string]struct{}, len(deviceIDs))
	for _, id := range deviceIDs {
		if id = strings.TrimSpace(id); id != "" {
			doomed[id] = struct{}{}
		}
	}
	if len(doomed) == 0 {
		return nil
	}
	return s.revokeNativeSetupSessions(ctx, userID, func(sess Session) bool {
		_, hit := doomed[sess.NativeSetupDeviceID]
		return hit
	})
}

// revokeAllNativeSetupSessionsForUser invalidates every setup session belonging to userID.
// Must never be called while holding userMu.
func (s *Server) revokeAllNativeSetupSessionsForUser(ctx context.Context, userID string) error {
	return s.revokeNativeSetupSessions(ctx, userID, func(Session) bool { return true })
}

// revokeNativeDevicesForUser removes every native SSO device of userID satisfying match,
// recording a 100-day tombstone for each before removing it from native_devices, and
// invalidates any paired setup sessions after releasing pairingMu.
func (s *Server) revokeNativeDevicesForUser(ctx context.Context, userID string, signInAgain bool, match func(state.NativeDevice) bool) (int, error) {
	if !s.userHasState(userID) {
		return 0, nil
	}
	removedIDs, err := s.revokeNativeDevicesLocked(ctx, userID, signInAgain, match)
	if len(removedIDs) > 0 {
		if serr := s.revokeNativeSetupSessionsForDevices(ctx, userID, removedIDs...); serr != nil && err == nil {
			err = serr
		}
	}
	return len(removedIDs), err
}

func (s *Server) revokeNativeDevicesLocked(ctx context.Context, userID string, signInAgain bool, match func(state.NativeDevice) bool) ([]string, error) {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	release, err := s.holdUserPairing(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer release()
	var removedIDs []string
	err = s.withUserStoreForRevocation(userID, func(store *state.Store) error {
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			return err
		}
		for _, dev := range devices {
			if dev.SSOIssuer == "" || !match(dev) {
				continue
			}
			if dev.UserID == "" {
				dev.UserID = userID
			}
			if err := s.recordEndedNativeDevice(ctx, signInAgain, dev); err != nil {
				return err
			}
			if _, err := s.removeRevokedNativeDevice(ctx, store, dev); err != nil {
				return err
			}
			s.userMu.Lock()
			delete(s.deviceIndex, dev.DeviceID)
			s.userMu.Unlock()
			removedIDs = append(removedIDs, dev.DeviceID)
		}
		return nil
	})
	return removedIDs, err
}

// userHasState reports whether userID may have any state stored: false only when there is
// provably none. On PostgreSQL the catalog says so for every replica: an account's store is in it
// from its creation until its erasure. A pending one counts as none: nothing opened it yet, so
// no phone was ever paired. dbbackend.Held does not say: on a live install it is true for every
// account, and a purge that starts again would open a store it had already erased. Serving
// shared_v2 an account has rows only once it is bound to its organization, and none after its
// purge's tombstone, or already before it once the signed purge has erased its scope.
func (s *Server) userHasState(userID string) bool {
	path := filepath.Join(s.userStateDir(userID), "state.db")
	if dbbackend.Postgres() {
		if org, id, shared, err := dbbackend.Tenant(context.Background(), path); shared {
			if err != nil {
				return !errors.Is(err, dbbackend.ErrNotFound) && !errors.Is(err, dbbackend.ErrPurged)
			}
			exists, err := state.SharedScopeExists(context.Background(), org, id)
			return err != nil || exists
		} else if err != nil {
			return true
		}
		if held, err := dbbackend.Settled(path); err != nil || held {
			return true
		}
	}
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist) || s.userHasOldState(userID)
}

// userHasOldState reports whether userID has state from before SQLite that was not imported
// yet, or that this cannot be told.
func (s *Server) userHasOldState(userID string) bool {
	_, err := os.Lstat(filepath.Join(s.userStateDir(userID), "state.json"))
	return !errors.Is(err, os.ErrNotExist)
}

// revokeAllNativeSSODevices revokes every native SSO device across all accounts when SSO
// settings change or SSO is disabled, and the browser push subscriptions of those sign-ins. Nobody lost their access: the apps ask for a sign-in.
func (s *Server) revokeAllNativeSSODevices(ctx context.Context) error {
	if s.users == nil {
		return nil
	}
	all, err := s.users.List()
	if err != nil {
		return err
	}
	// One account's failure is reported at the end and never keeps the next one signed in.
	var errs []error
	for _, u := range all {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if _, err := s.revokeNativeDevicesForUser(ctx, u.ID, true, func(dev state.NativeDevice) bool {
			return dev.SSOIssuer != ""
		}); err != nil {
			errs = append(errs, fmt.Errorf("end the devices of %s: %w", u.ID, err))
		}
		if !s.userHasState(u.ID) {
			continue
		}
		if err := s.withUserStoreForRevocation(u.ID, func(store *state.Store) error {
			return store.EndNotificationSubscriptions(func(sub state.NotificationSubscription) bool { return sub.SSOIssuer != "" })
		}); err != nil {
			errs = append(errs, fmt.Errorf("end the push subscriptions of %s: %w", u.ID, err))
		}
	}
	return errors.Join(errs...)
}
