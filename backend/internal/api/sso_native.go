package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Native Android keyring sign-in (Wave 3, spec §2.3 & §5; hosted multi-tenant only).
//
// Flow:
//  1. POST /api/auth/native/oidc/start validates keyring_pk + S256 code_challenge, stores
//     only SHA-256(keyring_pk) (18 min TTL; nothing about the address, whose in-flight
//     flows are counted per address and per /24 or /48 in memory by nativeFlowLedger),
//     and returns {authorize_url, state}.
//  2. Android signs in at KyIdentity via Custom Tabs and receives the verified https://
//     App Link at /auth/android/callback (this server's own GET is the fail-closed fallback).
//  3. POST /api/auth/native/oidc/exchange atomically consumes the flow, verifies PKCE S256
//     and SHA-256(keyring_pk), exchanges the code at KyIdentity, enforces directory/org/logout
//     fences, refuses export_only and admin/staff accounts, and mints:
//       - a durable paired NativeDevice (X-Kypost-Device-Id / X-Kypost-Device-Secret, 14 d
//         idle renewed on use / 30 d hard cap, linked to sso_issuer/client_id/sub/sid/iat), AND
//       - a narrow 5-minute setup token (Authorization: Bearer kyp_setup_..., NativeSetupOnly)
//         accepted ONLY on POST /api/auth/sso/keyring-binding, POST /api/pgp/identity/client,
//         and POST /api/pgp/identity/pqc (under the insert-only two-stage allowance).

const (
	nativeCallbackPath     = "/auth/android/callback"
	nativeSetupTokenPrefix = "kyp_setup_"
	nativeSetupTokenTTL    = 5 * time.Minute

	// Per-address limits, keyed by the iphash bucket (IPv4, or IPv6 /64), in memory: the pure
	// start allows 300/min so an office behind one NAT address signs in (what a start can
	// allocate is bounded by nativeFlowLedger); the exchange, which registers a device, stays
	// at 20/min; keyring binding at 10/min per credential.
	nativeStartRateBurst       = 300
	nativeStartRefillPerSec    = 300.0 / 60.0
	nativeOIDCRateBurst        = 20
	nativeOIDCRateRefillPerSec = 20.0 / 60.0
	// nativeFlowsPerClient bounds one address's in-flight flows on a replica (twice the start
	// rate); nativeFlowLedgerCap bounds them all. The aggregate quotas (state.NativeFlowQuotas)
	// bind across replicas.
	nativeFlowsPerClient       = 2 * nativeStartRateBurst
	nativeFlowLedgerCap        = 2 * state.DefaultMaxNativeFlows
	keyringBindingRateBurst    = 10
	keyringBindingRefillPerSec = 10.0 / 60.0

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

func nativeSetupTokenFromContext(r *http.Request) (string, bool) {
	tok, ok := r.Context().Value(nativeSetupTokenKey{}).(string)
	return tok, ok && tok != ""
}

func isNativeSetupRequest(r *http.Request) bool {
	_, ok := nativeSetupTokenFromContext(r)
	return ok
}

// nativeClient is the caller's address bucket (IPv4, or IPv6 /64) as an ephemeral keyed hash
// (iphash, rotating every 24 h, memory only), for the native sign-in limits and ledger.
func (s *Server) nativeClient(r *http.Request) string {
	if s.ipHasher == nil {
		return ""
	}
	return s.ipHasher.HashBucket(clientIP(r))
}

// nativeAggregate is the caller's IPv4 /24 or IPv6 /48 as an ephemeral keyed hash (memory
// only), for the aggregate quotas. An unparsable address shares the "" aggregate. ponytail:
// one level only; a holder of many /48s still spreads across them, which the reserve's light
// threshold and the table cap bound.
func (s *Server) nativeAggregate(r *http.Request) string {
	ip, err := netip.ParseAddr(clientIP(r))
	if err != nil || s.ipHasher == nil {
		return ""
	}
	bits := 48
	if ip = ip.Unmap(); ip.Is4() {
		bits = 24
	}
	return s.ipHasher.HashBucket(netip.PrefixFrom(ip, bits).Masked().Addr().String())
}

// nativeShare is this replica's part of a fleet-wide quota: quota divided by the live api
// replicas (at least one), rounded up, so the parts held on every replica sum to about quota.
func (s *Server) nativeShare(quota int) int {
	n := max(int(s.nativeReplicas.Load()), 1)
	return (quota + n - 1) / n
}

var (
	errNativeAddressBusy   = errors.New("too many native sign-ins in flight from this address")
	errNativeAggregateBusy = errors.New("too many native sign-ins in flight from this network")
	errNativePendingFull   = errors.New("too many native sign-ins in flight")
)

// nativeFlowLedger counts in-flight native flows per address and per aggregate (IPv4 /24,
// IPv6 /48), in memory, so sso_native_flows stores no address. It refuses a new flow when the
// address holds nativeFlowsPerClient, the aggregate this replica's share of its quota, or the
// ledger nativeFlowLedgerCap; it never evicts one.
//
// Each replica holds at most its share of the aggregate quota, so the quota binds across
// replicas. ponytail: the per-address cap is per replica (N replicas give an address N x
// nativeFlowsPerClient), and a flow exchanged on another replica stays counted here until its
// TTL. Upgrade path: a replica-shared ephemeral key.
type nativeFlowLedger struct {
	mu     sync.Mutex
	at     map[string]nativeFlowEntry
	counts map[string]int // per address
	aggs   map[string]int // per aggregate
	swept  time.Time
}

type nativeFlowEntry struct {
	client, agg string
	expires     time.Time
}

// reserve records flowState for client in agg, or refuses it. aggCap and lightCap are this
// replica's shares of the aggregate quota and the light threshold; light reports whether the
// aggregate held fewer than lightCap flows, which lets the start into the table's reserve.
func (l *nativeFlowLedger) reserve(flowState, client, agg string, now time.Time, aggCap, lightCap int) (light bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at == nil {
		l.at, l.counts, l.aggs = map[string]nativeFlowEntry{}, map[string]int{}, map[string]int{}
	}
	full := l.counts[client] >= nativeFlowsPerClient || l.aggs[agg] >= aggCap || len(l.at) >= nativeFlowLedgerCap
	// Expired entries go at most once a second, or every 100ms while a cap binds; the
	// sweeper takes them every minute regardless.
	if gap := now.Sub(l.swept); gap >= time.Second || (full && gap >= 100*time.Millisecond) {
		l.sweepLocked(now)
	}
	switch {
	case l.counts[client] >= nativeFlowsPerClient:
		return false, errNativeAddressBusy
	case l.aggs[agg] >= aggCap:
		return false, errNativeAggregateBusy
	case len(l.at) >= nativeFlowLedgerCap:
		return false, errNativePendingFull
	}
	light = l.aggs[agg] < lightCap
	l.at[flowState] = nativeFlowEntry{client: client, agg: agg, expires: now.Add(state.NativeFlowTTL)}
	l.counts[client]++
	l.aggs[agg]++
	return light, nil
}

// sweep drops expired entries.
func (l *nativeFlowLedger) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
}

func (l *nativeFlowLedger) sweepLocked(now time.Time) {
	l.swept = now
	for k, e := range l.at {
		if !now.Before(e.expires) {
			l.dropLocked(k, e)
		}
	}
}

// release frees flowState's slot, if this replica holds it.
func (l *nativeFlowLedger) release(flowState string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.at[flowState]; ok {
		l.dropLocked(flowState, e)
	}
}

func (l *nativeFlowLedger) dropLocked(flowState string, e nativeFlowEntry) {
	delete(l.at, flowState)
	if l.counts[e.client]--; l.counts[e.client] <= 0 {
		delete(l.counts, e.client)
	}
	if l.aggs[e.agg]--; l.aggs[e.agg] <= 0 {
		delete(l.aggs, e.agg)
	}
}

func writeNativePendingFull(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	writeNativeError(w, http.StatusServiceUnavailable, "too_many_pending")
}

func (s *Server) nativeFlowStore() *state.Store {
	if s.shared != nil {
		return s.shared
	}
	return s.globalStore
}

func (s *Server) nativeRedirectURI() string {
	base := strings.TrimRight(strings.TrimSpace(s.serverBaseURL), "/")
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return ""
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
// valid KY_ANDROID_ASSETLINKS_JSON configured. Native OIDC routes stay disabled (404)
// until verified App Links are published so an unapproved Android app cannot claim
// the callback redirect.
func (s *Server) nativeAppLinksReady() bool {
	return s.multiTenant() && config.IsValidAndroidAssetLinks(s.androidAssetLinks)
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

// handleNativeAndroidCallback is the fail-closed fallback when Android App Link
// verification did not intercept https://<host>/auth/android/callback. Hosted only
// with valid Asset Links; runs purely in memory so it still clears #kh= during a DB outage.
func (s *Server) handleNativeAndroidCallback(w http.ResponseWriter, r *http.Request) {
	if !s.nativeAppLinksReady() {
		http.NotFound(w, r)
		return
	}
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
	if !s.nativeAppLinksReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !isJSONContentType(r) {
		writeNativeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	client := s.nativeClient(r)
	if s.nativeStartLimiter != nil {
		if ok, wait := s.nativeStartLimiter.allow(client); !ok {
			writeRetryAfterRateLimit(w, wait)
			return
		}
	}
	var req struct {
		KeyringPK           string `json:"keyring_pk"`
		CodeChallenge       string `json:"code_challenge"`
		CodeChallengeMethod string `json:"code_challenge_method"`
	}
	if err := decodeStrictJSON(w, r, maxNativeStartBytes, &req); err != nil {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if keyringhandoff.ValidatePublicKey(req.KeyringPK) != nil ||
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
	redirectURI := s.nativeRedirectURI()
	if redirectURI == "" {
		writeNativeError(w, http.StatusServiceUnavailable, "sso_unavailable")
		return
	}
	flowStore := s.nativeFlowStore()
	if flowStore == nil {
		writeUnavailable(w)
		return
	}
	provider, err := sso.NewProvider(r.Context(), settings, redirectURI)
	if err != nil {
		s.logger.Error("native SSO discovery failed", "error", err.Error())
		writeNativeError(w, http.StatusBadGateway, "discovery_failed")
		return
	}
	stateTok, err := sso.RandomToken(32)
	if err != nil {
		writeUnavailable(w)
		return
	}
	nonce, err := sso.RandomToken(32)
	if err != nil {
		writeUnavailable(w)
		return
	}
	// The answer is built before anything is reserved or stored, so nothing can fail between
	// storing the flow and answering with it.
	u, err := url.Parse(provider.AuthCodeURL(stateTok, nonce, req.CodeChallenge, false))
	if err != nil {
		writeUnavailable(w)
		return
	}
	q := u.Query()
	q.Set(keyringhandoff.Param, req.KeyringPK)
	u.RawQuery = q.Encode()
	now := time.Now().UTC()
	flow := state.NativeFlow{
		State:         stateTok,
		Nonce:         nonce,
		CodeChallenge: req.CodeChallenge,
		KeyringPKHash: sha256Hex(req.KeyringPK),
		RedirectURI:   redirectURI,
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Add(state.NativeFlowTTL).Unix(),
	}
	aggQuota, lightQuota := state.NativeFlowQuotas()
	light, err := s.nativeFlows.reserve(stateTok, client, s.nativeAggregate(r), now, s.nativeShare(aggQuota), s.nativeShare(lightQuota))
	if err != nil {
		if errors.Is(err, errNativePendingFull) {
			writeNativePendingFull(w)
		} else {
			writeRetryAfterRateLimit(w, 60*time.Second)
		}
		return
	}
	if err := flowStore.CreateNativeFlow(r.Context(), flow, now, light); err != nil {
		s.nativeFlows.release(stateTok)
		if errors.Is(err, state.ErrNativeFlowsFull) {
			writeNativePendingFull(w)
			return
		}
		s.logger.Error("failed to store native SSO flow", "error", err.Error())
		writeUnavailable(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authorize_url": u.String(),
		"state":         stateTok,
	})
}

func (s *Server) handleNativeOIDCExchange(w http.ResponseWriter, r *http.Request) {
	if !s.nativeAppLinksReady() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !isJSONContentType(r) {
		writeNativeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if s.nativeExchangeLimiter != nil {
		if ok, wait := s.nativeExchangeLimiter.allow(s.nativeClient(r)); !ok {
			writeRetryAfterRateLimit(w, wait)
			return
		}
	}
	var req struct {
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
	req.Code = strings.TrimSpace(req.Code)
	req.State = strings.TrimSpace(req.State)
	req.DeviceName = strings.TrimSpace(req.DeviceName)
	req.AppVersion = strings.TrimSpace(req.AppVersion)
	if req.Code == "" || len(req.Code) > 2048 ||
		len(req.State) != 64 ||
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
	revMark, err := s.revocationMark(r.Context())
	if err != nil {
		writeUnavailable(w)
		return
	}
	flowStore := s.nativeFlowStore()
	if flowStore == nil {
		writeUnavailable(w)
		return
	}
	now := time.Now().UTC()
	flow, err := flowStore.ConsumeNativeFlow(r.Context(), req.State, now)
	s.nativeFlows.release(req.State)
	if errors.Is(err, sql.ErrNoRows) {
		writeNativeError(w, http.StatusNotFound, "flow_not_found")
		return
	}
	if err != nil {
		s.logger.Error("failed to consume native SSO flow", "error", err.Error())
		writeUnavailable(w)
		return
	}
	// Verify PKCE S256 and keyring_pk_hash in constant time after atomic consume so a
	// failed attempt burns the flow and cannot be retried or probed.
	gotChal := pkceS256(req.CodeVerifier)
	gotPKHash := sha256Hex(req.KeyringPK)
	if subtle.ConstantTimeCompare([]byte(gotChal), []byte(flow.CodeChallenge)) != 1 ||
		subtle.ConstantTimeCompare([]byte(gotPKHash), []byte(flow.KeyringPKHash)) != 1 {
		writeNativeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	provider, err := sso.NewProvider(r.Context(), settings, flow.RedirectURI)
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

	// Hold the directory lock across directory fence, user resolution, logout fence, and
	// credential minting so offboarding or logout lands wholly before or wholly after.
	releaseDir, err := s.ssoLifecycle.LockDirectory()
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
	if err != nil {
		return // resolveSSOUser wrote the response
	}
	if !user.Active {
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
	revoked, err := s.revokedSince(r.Context(), user.ID, revMark)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if revoked {
		writeNativeError(w, http.StatusForbidden, "session_revoked")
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
	expiresAt := mintNow.Add(state.HostedNativeDeviceIdleTTL)
	hardExpiresAt := mintNow.Add(state.HostedNativeDeviceHardTTL)
	setupExpiresAt := mintNow.Add(nativeSetupTokenTTL)

	// Persist the paired device FIRST, then mint the epoch- and revocation-fenced setup
	// session SECOND (respecting sessMu < pairingMu < userMu because the two locks are
	// never nested). If an SSO config change or account revocation completes before or
	// between the two writes, mintNativeSetupSession fails its atomic SSOEpoch/revocation
	// fence check and we remove the device before returning 403 session_revoked; if one
	// lands after mintNativeSetupSession, the device is already visible to its sweep.
	dev := state.NativeDevice{
		DeviceID:      deviceID,
		Platform:      "android",
		DeviceName:    req.DeviceName,
		AppVersion:    req.AppVersion,
		UserAgent:     r.UserAgent(),
		UserID:        user.ID,
		Transport:     "fcm",
		SecretHash:    secretHash,
		SSOIssuer:     claims.Issuer,
		SSOClientID:   settings.ClientID,
		SSOSubject:    claims.Sub,
		SSOSID:        claims.SessionID,
		SSOIssuedAt:   claims.IssuedAt,
		ExpiresAt:     expiresAt.Unix(),
		HardExpiresAt: hardExpiresAt.Unix(),
	}
	if s.nativeExchangeBeforeDevicePersist != nil {
		s.nativeExchangeBeforeDevicePersist()
	}
	if present && delivered {
		dev.BookOrg = org
	}
	if err := s.persistNativeSSODevice(r.Context(), user.ID, dev, mintNow); err != nil {
		if errors.Is(err, state.ErrRegistrationLimit) {
			writeNativeError(w, http.StatusConflict, "device_limit_reached")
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
		RedirectURI:     flow.RedirectURI,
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
		revocations:           revMark + 1,
		NativeSetupOnly:       true,
		NativeSetupDeviceID:   deviceID,
		NativeSetupSecretHash: secretHash,
		KeyringBinding:        binding,
		KeyringBindingAt:      mintNow,
		KeyringDelivered:      present && delivered,
	}
	if err := s.mintNativeSetupSession(r.Context(), setupToken, setupSess); err != nil {
		s.removeNativeSSODevice(r.Context(), user.ID, deviceID)
		if errors.Is(err, state.ErrSessionFenced) {
			writeNativeError(w, http.StatusForbidden, "session_revoked")
			return
		}
		s.logger.Error("failed to persist native setup session", "user_id", user.ID, "error", err.Error())
		writeUnavailable(w)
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

	writeJSON(w, http.StatusOK, map[string]any{
		"deviceId":            deviceID,
		"subscriberId":        subscriberID,
		"deviceSecret":        deviceSecret,
		"setupToken":          setupToken,
		"setupTokenExpiresAt": setupExpiresAt.Format(time.RFC3339),
		"userId":              user.ID,
		"orgId":               org,
		"handoffExpected":     present,
		"expiresAt":           expiresAt.Format(time.RFC3339),
		"hardExpiresAt":       hardExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) mintNativeSetupSession(ctx context.Context, token string, sess Session) error {
	if s.shared != nil {
		return s.putSharedSession(ctx, token, sess)
	}
	return s.putSession(token, sess)
}

func (s *Server) persistNativeSSODevice(ctx context.Context, userID string, dev state.NativeDevice, now time.Time) error {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	release, err := s.holdUserPairing(ctx, userID)
	if err != nil {
		return err
	}
	defer release()
	store, err := s.userStore(userID)
	if err != nil {
		return err
	}
	pruned, err := store.PruneExpiredNativeSSODevicesForSlot(now)
	if err != nil {
		return err
	}
	if err := store.UpsertNativeDeviceByID(dev); err != nil {
		return err
	}
	s.userMu.Lock()
	for _, id := range pruned {
		delete(s.deviceIndex, id)
	}
	s.deviceIndex[dev.DeviceID] = userID
	s.userMu.Unlock()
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
		if !s.nativeAppLinksReady() || !strings.HasPrefix(tok, nativeSetupTokenPrefix) {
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
		orgErr := error(nil)
		if uerr == nil {
			orgErr = s.orgServe(r.Context(), u.OrgID)
			if orgErr != nil && !errors.Is(orgErr, tenancy.ErrNotServed) {
				writeUnavailable(w)
				return
			}
		}
		ssoStale := sess.SSO.Subject == "" || u.SSOLinkRevoked() || u.SSOSub != sess.SSO.Subject || sess.SSOEpoch != epoch
		if uerr != nil || !u.Active || ssoStale || s.requireAccountRestoreReleased(u) != nil || u.OrgID == "" || orgErr != nil ||
			sess.NativeSetupDeviceID == "" || sess.NativeSetupSecretHash == "" {
			_ = s.dropSession(r.Context(), tok)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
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
		nativeHandler(w, r.WithContext(ctx))
	}
}

// recordRevokedNativeDevice persists a 100-day tombstone in root state.db for a revoked
// native SSO device (dev.SSOIssuer != ""). Legacy paired devices need no tombstone.
func (s *Server) recordRevokedNativeDevice(ctx context.Context, dev state.NativeDevice) error {
	if dev.SSOIssuer == "" || dev.DeviceID == "" || dev.SecretHash == "" {
		return nil
	}
	flowStore := s.nativeFlowStore()
	if flowStore == nil {
		return errors.New("global state store unavailable")
	}
	// The tombstone (root state.db) and the device row (user state.db) are different
	// databases, so no transaction spans both: the tombstone goes first, flagged live so the
	// quota keeps it, and removeRevokedNativeDevice releases it once the row delete succeeds.
	return flowStore.RecordRevokedNativeDevice(ctx, state.RevokedNativeDevice{
		DeviceID:   dev.DeviceID,
		UserID:     dev.UserID,
		SecretHash: dev.SecretHash,
		RowLive:    true,
	}, time.Now().UTC())
}

// removeRevokedNativeDevice deletes dev's row after recordRevokedNativeDevice and releases the
// tombstone to the quota. A failed delete returns its error and leaves the tombstone protected.
func (s *Server) removeRevokedNativeDevice(ctx context.Context, store *state.Store, dev state.NativeDevice) (bool, error) {
	removed, err := store.RemoveNativeDevice(dev.DeviceID)
	if err != nil {
		return false, err
	}
	if dev.SSOIssuer != "" && dev.DeviceID != "" && dev.SecretHash != "" {
		if flowStore := s.nativeFlowStore(); flowStore != nil {
			// Best effort: a failed release only leaves the tombstone protected.
			if rerr := flowStore.ReleaseRevokedNativeDevice(ctx, dev.DeviceID); rerr != nil {
				s.logger.Error("release revoked native device failed", "error", rerr.Error())
			}
		}
	}
	return removed, nil
}

// revokeNativeSetupSessions deletes matching NativeSetupOnly sessions of userID.
// Must never be called while holding pairingMu or userMu (lock order: sessMu < pairingMu < userMu).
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
// Must never be called while holding pairingMu or userMu.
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
// Must never be called while holding pairingMu or userMu.
func (s *Server) revokeAllNativeSetupSessionsForUser(ctx context.Context, userID string) error {
	return s.revokeNativeSetupSessions(ctx, userID, func(Session) bool { return true })
}

// revokeNativeDevicesForUser removes every native SSO device of userID satisfying match,
// recording a 100-day tombstone for each before removing it from native_devices, and
// invalidates any paired setup sessions after releasing pairingMu.
func (s *Server) revokeNativeDevicesForUser(ctx context.Context, userID string, match func(state.NativeDevice) bool) (int, error) {
	if !s.userHasStateDB(userID) {
		return 0, nil
	}
	removedIDs, err := s.revokeNativeDevicesLocked(ctx, userID, match)
	if len(removedIDs) > 0 {
		if serr := s.revokeNativeSetupSessionsForDevices(ctx, userID, removedIDs...); serr != nil && err == nil {
			err = serr
		}
	}
	return len(removedIDs), err
}

func (s *Server) revokeNativeDevicesLocked(ctx context.Context, userID string, match func(state.NativeDevice) bool) ([]string, error) {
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
			if err := s.recordRevokedNativeDevice(ctx, dev); err != nil {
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

func (s *Server) userHasStateDB(userID string) bool {
	path := filepath.Join(s.userStateDir(userID), "state.db")
	if dbbackend.Postgres() {
		held, err := dbbackend.Held(path)
		return err != nil || held
	}
	_, err := os.Stat(path)
	return err == nil
}

// revokeAllNativeSSODevices revokes every native SSO device across all accounts when SSO
// settings change or SSO is disabled.
func (s *Server) revokeAllNativeSSODevices(ctx context.Context) error {
	if s.users == nil {
		return nil
	}
	all, err := s.users.List()
	if err != nil {
		return err
	}
	for _, u := range all {
		if _, err := s.revokeNativeDevicesForUser(ctx, u.ID, func(dev state.NativeDevice) bool {
			return dev.SSOIssuer != ""
		}); err != nil {
			return err
		}
	}
	return nil
}
