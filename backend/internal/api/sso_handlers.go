package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const ssoCookieName = "kypost_sso_state"

// ssoModeLink marks a flow started from "link my account", as opposed to a
// plain login. It is only a mode marker: the account that gets linked is
// resolved from the caller's authenticated session at callback time, never
// from the cookie. See handleSSOCallback.
const ssoModeLink = "link"

// ssoLinkGrantTTL bounds how long a step-up authorizes one link. It matches the
// state cookie's own five-minute life: the round trip to the provider has to fit
// inside both, and a grant outliving the flow it was minted for would be a
// re-authentication that quietly keeps authorizing.
const ssoLinkGrantTTL = 5 * time.Minute

// ssoSessionTag fingerprints the caller's session token.
//
// It is stored in the state cookie for a link flow and re-derived at callback,
// so a link started in one session cannot be completed in another. The cookie
// is browser-supplied and this server does not sign it; without the tag, an
// attacker who can plant a cookie (a related-domain position, or an XSS) could
// drop their own in-flight link state into a victim's browser and have the
// victim's next navigation bind the attacker's identity to the victim's
// account. The tag makes that cookie useless anywhere but the session that
// minted it.
func ssoSessionTag(r *http.Request) string {
	c, err := r.Cookie("kypost_session")
	if err != nil || c.Value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(c.Value))
	return hex.EncodeToString(sum[:8])
}

// handleSSOConfig is shared by the browser and native clients.
func (s *Server) handleSSOConfig(w http.ResponseWriter, r *http.Request) {
	settings := s.ssoStore.Load()
	if settings.Enabled || s.multiTenant() {
		w.Header().Set("Cache-Control", "no-store")
	}
	view := map[string]any{
		"enabled":   settings.Enabled,
		"issuerUrl": settings.IssuerURL,
		"clientId":  settings.ClientID,
	}
	if s.multiTenant() {
		view["hosted"] = true
	} else if settings.Enabled && r.URL.Query().Get("browser") == "1" {
		if s.ssoStartLimited(w, r, "sso-config") {
			return
		}
		view["domainRouting"] = len(s.ssoLoginDomains(r.Context(), settings)) > 0
	}
	writeJSON(w, http.StatusOK, view)
}

// adminSSOView is the settings an administrator reads: the client secret is
// write-only, reported only as set or not.
func adminSSOView(settings sso.SSOSettings) any {
	set := settings.ClientSecret != ""
	settings.ClientSecret, settings.EndSessionsPending = "", false
	return struct {
		sso.SSOSettings
		ClientSecretSet bool `json:"clientSecretSet"`
	}{settings, set}
}

// handleAdminSSOGet returns SSO settings, without the client secret, for administrators.
func (s *Server) handleAdminSSOGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, adminSSOView(s.ssoStore.Load()))
}

// handleAdminSSOPut updates SSO settings for administrators.
//
// Configuration is validated before it is stored, so an unusable issuer is
// refused in the admin panel with an explanation rather than at the next login
// attempt with a redirect into nowhere.
func (s *Server) handleAdminSSOPut(w http.ResponseWriter, r *http.Request) {
	var req sso.SSOSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// K6: multi mode has no AutoProvision; accounts come only from signed directory events.
	if s.multiTenant() && req.AutoProvision {
		http.NotFound(w, r)
		return
	}

	if req.Enabled {
		if err := sso.ValidateIssuerURL(req.IssuerURL, req.AllowInsecureIssuer); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.ClientID) == "" {
			http.Error(w, "client ID is required when SSO is enabled", http.StatusBadRequest)
			return
		}
	}
	// Matched exactly, so stray whitespace would silently match nothing.
	if strings.TrimSpace(req.AdminGroup) != req.AdminGroup || len(req.AdminGroup) > 256 {
		http.Error(w, "admin group must be at most 256 characters without leading or trailing spaces", http.StatusBadRequest)
		return
	}

	// A blank secret keeps the stored one, but only for the issuer and client it
	// was issued for: a changed destination never receives the old secret.
	s.encPolicyMu.Lock()
	defer s.encPolicyMu.Unlock()
	stored := s.ssoStore.Load()
	if req.ClientSecret == "" && req.IssuerURL == stored.IssuerURL && req.ClientID == stored.ClientID {
		req.ClientSecret = stored.ClientSecret
	}

	// KySignOn is the server's finding, never the request's, and it is made on
	// every save of an enabled provider: a per-user requirement or a later
	// Required policy relies on it. While the encryption policy is Required,
	// only a provider discovery shows to be KySignOn may be enabled: anyone
	// else's SSO-only users could not create the key the policy demands.
	// Refused, never quietly lowered.
	req.KySignOn = false
	if req.Enabled {
		ok, err := s.detectKySignOn(r.Context(), req)
		if p := s.encryptionPolicy(); !ok && p.anyRequired() {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "Lower " + p.requiredNames() + " from Required first (Server → Security). " + needsKySignOn(req, err),
				"code":  "encryption_policy_required",
			})
			return
		}
		req.KySignOn = ok
	}

	// Sessions carry the issuer, client and admin ceiling they were minted
	// under; a change to any of them, or disabling SSO, ends them all. They end
	// before the save, so a failure leaves the old settings and the next save
	// sees the same change and tries again; and once more after it, for a
	// sign-in that minted one under the old settings in between. The save
	// records that second end as pending until it succeeds, so a later save of
	// the same settings still makes it.
	ends := req.Enabled != stored.Enabled || req.IssuerURL != stored.IssuerURL || req.ClientID != stored.ClientID || req.AdminGroup != stored.AdminGroup || stored.EndSessionsPending
	if ends {
		if err := s.endSSOSessions(); err != nil {
			s.logger.Error("sso: settings not saved: ending the existing SSO sessions failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "unavailable", "error": "nothing was saved: the existing SSO sessions could not be ended first; try again"})
			return
		}
	}
	if s.ssoSaveBeforeWrite != nil {
		s.ssoSaveBeforeWrite()
	}
	req.EndSessionsPending = ends
	if err := s.ssoStore.Save(req); err != nil {
		http.Error(w, "failed to save SSO settings: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if ends {
		if err := s.endSSOSessions(); err != nil {
			http.Error(w, "settings saved, but ending the existing SSO sessions failed; save again", http.StatusInternalServerError)
			return
		}
		req.EndSessionsPending = false
		if err := s.ssoStore.Save(req); err != nil { // still pending: the next save ends them again
			s.logger.Error("sso: sessions ended, but clearing the pending mark failed", "error", err.Error())
		}
	}
	// Links made at another provider name other people here. Idempotent, so a
	// failed revocation is finished by saving again.
	if req.IssuerURL != "" {
		if _, err := s.users.RevokeSSOLinksNotFrom(req.IssuerURL); err != nil {
			s.logger.Error("sso: revoking links from a previous issuer failed", "error", err.Error())
			http.Error(w, "settings saved, but revoking SSO links from the previous provider failed; save again", http.StatusInternalServerError)
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": adminSSOView(req)})
}

// bindUnboundSSOLinks adopts links stored before issuers were (see
// users.BindUnboundSSOLinks). Runs at startup; a failure leaves them unable to
// sign in, never able to sign in elsewhere.
func (s *Server) bindUnboundSSOLinks() {
	if n, err := s.users.BindUnboundSSOLinks(s.ssoStore.Load().IssuerURL); err != nil {
		s.logger.Error("sso: binding legacy links to the configured issuer failed", "error", err.Error())
	} else if n > 0 {
		s.logger.Info("sso: bound legacy links to the configured issuer", "count", strconv.Itoa(n))
	}
}

// ssoRedirectURI builds the callback URL the provider must be told to return to.
//
// SERVER_BASE_URL only, never the request. Two reasons, and the first is plain
// correctness: behind a reverse proxy r.Host is the internal name, so a
// Host-derived redirect_uri does not match the one registered at the provider
// and every login is rejected anyway. The second is that OAuth pins
// redirect_uri across the authorize and token calls, so letting a request
// header choose it hands the caller influence over where an authorization code
// is sent — the provider's own allowlist is the only thing that would catch it.
func (s *Server) ssoRedirectURI() string {
	if s.serverBaseURL == "" {
		return ""
	}
	return strings.TrimRight(s.serverBaseURL, "/") + "/api/auth/oidc/callback"
}

// ssoProvider returns the discovered, policy-checked provider for these
// settings. sso.NewProvider caches the discovery behind the settings that
// produced it, so this is a network call only on a cold or expired entry.
func (s *Server) ssoProvider(r *http.Request, settings sso.SSOSettings) (*sso.Provider, string, error) {
	redirectURI := s.ssoRedirectURI()
	if redirectURI == "" {
		return nil, "", errors.New("cannot determine this server's external URL; set SERVER_BASE_URL")
	}
	p, err := sso.NewProvider(r.Context(), settings, redirectURI)
	return p, redirectURI, err
}

// ssoRateLimited meters a public SSO route per IP, on the same bucket the
// pre-login handshake uses, and answers 429 when the caller is over it.
//
// Both routes it guards are public, unauthenticated and reach an OUTBOUND
// request to the operator's identity provider — discovery at the login route,
// the token exchange at the callback — and there is no global rate-limiting
// middleware in front of either. sso.NewProvider caches discovery, so a flood
// no longer reflects one request per request received, but a cold cache, a
// settings change or an IdP that is down all put the fetch back on the request
// path. A sign-in started at the login route spends one token there; its
// callback redeems the issued state (ssoStates) instead of a second token, so
// a contended start cannot drain the budget its own callback needs.
//
// An allowlisted office network skips it while the office budget it shares
// with login-params lasts (officeDraw); ssoMetered does not.
func (s *Server) ssoRateLimited(w http.ResponseWriter, r *http.Request) bool {
	return !s.officeDraw(r, s.officeLoginParams) && s.ssoMetered(w, r)
}

// ssoStartLimited meters a pure SSO sign-in start — the login route, the browser's
// domain-routing probe and the email-first route, each its own bucket so one sign-in
// spends one token from each — at KYPOST_SSO_START_PER_MINUTE per address (IPv4, or
// IPv6 /64), and answers 429 when the caller is over it. Generous because a whole
// office signs in from one NAT address; what a start can allocate is bounded by
// ssoStates.reserve instead. Steps that register or bind something (native sign-on, the
// native exchange, keyring binding) and an unissued callback keep ssoRateLimited.
//
// An allowlisted office network skips it while the shared office budget lasts.
func (s *Server) ssoStartLimited(w http.ResponseWriter, r *http.Request, route string) bool {
	if s.officeDraw(r, s.officeLoginParams) {
		return false
	}
	ok, wait := s.ssoStartLimiter.allow(route + ":" + s.limiterAddr(r))
	if ok {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	http.Error(w, "too many sign-in attempts right now, try again shortly", http.StatusTooManyRequests)
	return true
}

// ssoMetered is ssoRateLimited without the office-network exemption, for the
// SSO requests that are not a sign-in: spending another session's link grant,
// and the identity provider's back-channel logout.
func (s *Server) ssoMetered(w http.ResponseWriter, r *http.Request) bool {
	limited, _ := s.ssoMeter(w, r)
	return limited
}

// ssoMeter is ssoMetered returning the hit's shared window generation (0 in memory), so an
// accepted delivery can be refunded (keyedLimiter.refund).
func (s *Server) ssoMeter(w http.ResponseWriter, r *http.Request) (bool, int64) {
	if s.loginParamsLimiter == nil {
		return false, 0
	}
	ok, wait, gen := s.loginParamsLimiter.allowGen(s.limiterAddr(r))
	if ok {
		return false, gen
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	http.Error(w, "too many sign-in attempts right now, try again shortly", http.StatusTooManyRequests)
	return true, 0
}

// handleSSOLogin initiates an OpenID Connect authorization code flow with PKCE.
func (s *Server) handleSSOLogin(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	returnTo, loginHint, mode := query.Get("returnTo"), "", ""
	post := r.Method == http.MethodPost
	// keyring_pk travels in a POST body only, so it never reaches an access log.
	if query.Has(keyringhandoff.Param) {
		http.Error(w, "keyring_pk must be sent in a POST body", http.StatusBadRequest)
		return
	}
	keyringPK := ""
	if post {
		w.Header().Set("Cache-Control", "no-store")
		var req struct {
			ReturnTo  string `json:"returnTo"`
			LoginHint string `json:"loginHint"`
			KeyringPK string `json:"keyring_pk"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			http.Error(w, "invalid sign-in request", http.StatusBadRequest)
			return
		}
		returnTo, loginHint = req.ReturnTo, req.LoginHint
		if req.KeyringPK != "" && s.multiTenant() {
			if keyringhandoff.ValidatePublicKey(req.KeyringPK) != nil || !keyringReturnOK(returnTo) {
				http.Error(w, "invalid keyring sign-in request", http.StatusBadRequest)
				return
			}
			keyringPK = req.KeyringPK
		}
	}
	hosted := s.multiTenant()
	var loopMarker string
	if post || query.Has("returnTo") {
		if !validSSOReturn(returnTo) {
			if !post {
				w = ssoBrowserWriter(w, r, "/read")
			}
			http.Error(w, "invalid return path", http.StatusBadRequest)
			return
		}
		if !post {
			w = ssoBrowserWriter(w, r, returnTo)
		}
		if hosted {
			if loginHint != "" {
				http.Error(w, "invalid login hint", http.StatusBadRequest)
				return
			}
			key, now := s.ssoLoopKey(), time.Now()
			var marker string
			if cookie, err := r.Cookie(ssoRecentCookie); err == nil {
				marker = cookie.Value
				if marker == "" {
					marker = "invalid"
				}
			}
			if !post && !ssoroute.ShouldAutoRedirect(key, marker, now, false) {
				http.Error(w, "automatic sign-in stopped", http.StatusConflict)
				return
			}
			loopMarker, _ = ssoroute.NewLoopMarker(key, now)
		}
		mode = ssoBrowserMode + base64.RawURLEncoding.EncodeToString([]byte(returnTo))
	}

	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		http.Error(w, "Single Sign-On is not configured or disabled", http.StatusServiceUnavailable)
		return
	}

	if s.ssoStartLimited(w, r, "sso-login") {
		return
	}

	// No link mode here. Starting a link requires a step-up this public GET
	// cannot perform, so it is minted by handleSSOLinkStart instead. A client
	// still asking for the retired parameter is told, rather than quietly given
	// a sign-in: with AutoProvision on, an unlinked subject falling through to
	// this path is provisioned a NEW account and handed a session for it, so
	// the user meaning to link ends up signed in as somebody else entirely.
	if query.Has("link") {
		http.Error(w, "linking moved to POST /api/settings/sso/link, which requires the account credential",
			http.StatusBadRequest)
		return
	}

	fence, err := s.proofFence(r.Context()) // before the person signs in at the provider
	if err != nil {
		writeUnavailable(w)
		return
	}
	slot, err := s.ssoStates.reserve(s.limiterAddr(r), time.Now())
	if err != nil {
		code, retry := http.StatusTooManyRequests, "60"
		if errors.Is(err, errSSOPendingFull) {
			code, retry = http.StatusServiceUnavailable, "30"
		}
		w.Header().Set("Retry-After", retry)
		http.Error(w, "too many sign-ins in progress right now, try again shortly", code)
		return
	}
	authorizeURL, state, ok := s.startSSOFlow(w, r, settings, mode, false, loginHint, keyringPK)
	if !ok {
		s.ssoStates.release(slot) // no state issued: the slot goes back
		return                    // startSSOFlow wrote the response
	}
	ttl := issuedSSOStateTTL
	if keyringPK != "" {
		ttl = keyringFlowTTL // as the cookie
	}
	if err := s.ssoStates.commit(slot, state, issuedStateOf(fence), time.Now(), ttl); err != nil {
		s.logger.Error("a sign-in could not be started: its state was not recorded", "error", err.Error())
		http.SetCookie(w, &http.Cookie{Name: ssoCookieName, Path: "/", HttpOnly: true, Secure: isRequestSecure(r), MaxAge: -1})
		writeTryLater(w)
		return
	}
	if loopMarker != "" {
		writeSSOLoopCookie(w, loopMarker, int(ssoroute.LoopWindow/time.Second))
	}
	if post {
		writeJSON(w, http.StatusOK, map[string]string{"authorizeUrl": authorizeURL})
		return
	}
	http.Redirect(w, r, authorizeURL, http.StatusFound)
}

// handleSSOLinkStart begins a link flow, and is the only thing that can.
//
// Linking creates a credential: handleSSOCallback signs a caller in from the
// stored sub and an Active check, nothing more. A session cookie is a bearer
// token, so gating the write on the session alone meant a hijacked session
// bound the attacker's directory identity to the victim's account with no
// password and no second factor — the durable-mutation standard every other
// self-service write is held to (see pgp_stepup.go and handleAuthStepUp).
//
// The redirect flow has no request body to carry a credential in, which is why
// the gate lives here: this POST proves the credential and the second factor,
// then records the grant on the session itself (Session.SSOLinkGrantedAt) for
// the callback to spend. Nothing about the authorization travels in the state
// cookie, deliberately — an attacker holding the session controls their own
// cookie jar and could write any self-consistent value into it, so a fact the
// caller cannot write at all is the only thing worth checking.
func (s *Server) handleSSOLinkStart(w http.ResponseWriter, r *http.Request) {
	// K6 turns SSO link and unlink off in multi mode; refused here because an org-bound
	// account's subject is write-once (tenancy design "PR 2 as built").
	if s.multiTenant() {
		http.NotFound(w, r)
		return
	}
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		http.Error(w, "Single Sign-On is not configured or disabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		AuthSecret string `json:"authSecret,omitempty"`
		Code       string `json:"code,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		http.Error(w, "user unavailable", http.StatusInternalServerError)
		return
	}
	// An auto-provisioned account stores no password and no derived secret, so
	// there is no credential for the step-up below to check and it could only
	// ever answer "invalid credentials" — an account cannot re-link its way out
	// of a problem it never had a second credential to prove itself with. Say so
	// plainly. That such an account can never pass this gate is also why nothing
	// revokes its link: see users.User.HasLocalCredential.
	if !u.HasLocalCredential() {
		http.Error(w, "set an account password before linking or re-linking an SSO identity",
			http.StatusConflict)
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	// Credential first, then the second factor, each on its own counter and the
	// success recorded only once both hold — handleAuthStepUp explains why
	// clearing between the two would leave the second factor unthrottled.
	if !s.confirmAccountCredentialNoRecord(w, r, ac.UserID, req.AuthSecret) {
		return
	}
	if u.TOTPEnabled && !s.confirmSecondFactor(w, r, u, strings.TrimSpace(req.Code)) {
		return
	}
	s.passwordChangeLockout.recordSuccess(s.stepUpLockoutKey(ac.UserID, r))
	s.mfaLockout.recordSuccess(ac.UserID)

	// The flow is built BEFORE the grant, so a failure here — discovery, PKCE,
	// the token generator — leaves no live grant behind for the next link-mode
	// callback to spend.
	authorizeURL, state, ok := s.startSSOFlow(w, r, settings, ssoModeLink+":"+ssoSessionTag(r), false, "", "")
	if !ok {
		return // startSSOFlow wrote the response
	}
	if !s.grantSSOLink(r, state, proof) {
		http.Error(w, "failed to authorize the link", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorizeUrl": authorizeURL})
}

// startSSOFlow generates the PKCE/state/nonce triple and stores it in the state
// cookie under mode, reporting the provider URL to send the caller to and the
// state that identifies this flow. It writes only the cookie, and on failure the
// error response; the caller decides between a redirect and a JSON body, and
// handleSSOLinkStart needs the state to bind its grant to this flow and nothing
// else.
func (s *Server) startSSOFlow(w http.ResponseWriter, r *http.Request, settings sso.SSOSettings, mode string, freshLogin bool, loginHint, keyringPK string) (authorizeURL, flowState string, ok bool) {
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		http.Error(w, "failed to generate PKCE challenge", http.StatusInternalServerError)
		return "", "", false
	}
	state, err := sso.RandomToken(16)
	if err != nil {
		http.Error(w, "failed to generate SSO state", http.StatusInternalServerError)
		return "", "", false
	}
	// The nonce is echoed into the ID token and checked at callback, which is
	// what stops a token minted for some other session of this same client
	// from being replayed into this one.
	nonce, err := sso.RandomToken(16)
	if err != nil {
		http.Error(w, "failed to generate SSO nonce", http.StatusInternalServerError)
		return "", "", false
	}

	provider, _, err := s.ssoProvider(r, settings)
	if err != nil {
		s.ssoFailure(w, "start", err)
		return "", "", false
	}

	// Cookie value: state|verifier|nonce|mode.
	//
	// Deliberately no user id. The predecessor stored the target account here
	// and linked whatever it named, so anyone who knew a victim's user id
	// could set the cookie themselves, run the flow with their own IdP
	// account, and bind their identity to that victim's account.
	cookieParts, maxAge := []string{state, verifier, nonce, mode}, 300 // 5 minutes
	authorizeURL = provider.AuthCodeURL(state, nonce, challenge, freshLogin)
	if keyringPK != "" {
		// The same TTL as KyIdentity's handoff interaction, so the cookie outlives its unlock screen.
		withPK, err := keyringhandoff.WithKeyringPK(authorizeURL, keyringPK)
		if err != nil {
			http.Error(w, "invalid keyring sign-in request", http.StatusBadRequest)
			return "", "", false
		}
		authorizeURL, cookieParts, maxAge = withPK, append(cookieParts, keyringPK), int(keyringFlowTTL/time.Second)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    strings.Join(cookieParts, "|"),
		Path:     "/",
		HttpOnly: true,
		Secure:   isRequestSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
	if loginHint != "" {
		// Omit an invalid hint or one the shared policy won't send to this provider.
		if withHint, err := ssoroute.WithLoginHint(authorizeURL, loginHint); err == nil {
			authorizeURL = withHint
		}
	}
	return authorizeURL, state, true
}

// handleSSOCallback processes the authorization code callback from the OIDC IdP.
func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	cookie, cookieErr := r.Cookie(ssoCookieName)
	var parts []string
	if cookieErr == nil {
		parts = strings.Split(cookie.Value, "|")
	}
	returnTo, browser := "/read", false
	if len(parts) >= 4 {
		if target, ok := browserSSOReturn(parts[3]); ok {
			returnTo, browser = target, true
		}
	} else if strings.Contains(r.Header.Get("Accept"), "text/html") {
		// A browser with expired state still needs a way back to sign-in.
		browser = true
	}
	if browser {
		w = ssoBrowserWriter(w, r, returnTo)
	}

	epoch, err := s.currentSSOEpoch(r.Context()) // before the settings it vouches for
	if err != nil {
		writeUnavailable(w)
		return
	}
	fence, err := s.proofFence(r.Context()) // lowered below to the one from the start
	if err != nil {
		writeUnavailable(w)
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" {
		http.Error(w, "Single Sign-On is not configured or disabled", http.StatusServiceUnavailable)
		return
	}

	if cookieErr != nil || cookie.Value == "" {
		http.Error(w, "missing or expired SSO session state cookie", http.StatusBadRequest)
		return
	}

	// Clear cookie
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isRequestSecure(r),
		MaxAge:   -1,
	})

	if len(parts) < 4 {
		http.Error(w, "corrupted SSO state cookie", http.StatusBadRequest)
		return
	}
	expectedState, codeVerifier, nonce, mode := parts[0], parts[1], parts[2], parts[3]

	flowState := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if flowState == "" || code == "" {
		http.Error(w, "missing state or authorization code", http.StatusBadRequest)
		return
	}
	if !hmac.Equal([]byte(flowState), []byte(expectedState)) {
		http.Error(w, "invalid or mismatched SSO state parameter", http.StatusBadRequest)
		return
	}

	// Link mode targets the session making this request, and nothing else.
	linkUserID := ""
	var linkProof proofStamp
	if rest, isLink := strings.CutPrefix(mode, ssoModeLink+":"); isLink {
		auth, ok, err := s.currentUser(r)
		if err != nil {
			writeSessionError(w, err)
			return
		}
		if !ok {
			http.Error(w, "sign in before linking an SSO identity", http.StatusUnauthorized)
			return
		}
		if !hmac.Equal([]byte(rest), []byte(ssoSessionTag(r))) {
			http.Error(w, "this SSO link was started by a different session", http.StatusBadRequest)
			return
		}
		// The tag proves only that SOME request in this session wrote the
		// cookie, and an attacker holding the session can write it themselves —
		// so it is not the authorization. The grant is: handleSSOLinkStart
		// records it on the session only after the credential and the second
		// factor, the caller cannot write it, and consuming it here means one
		// step-up authorizes exactly one link.
		if linkProof, ok = s.consumeSSOLinkGrant(r, expectedState); !ok {
			// Metered, unlike the checks above it. Those refuse a malformed
			// request; this one refuses a well-formed attempt to spend somebody
			// else's step-up, and answering it for free is an oracle for when
			// one is live.
			if s.ssoMetered(w, r) {
				return
			}
			http.Error(w, "this SSO link was not authorized; start it from the Security page", http.StatusForbidden)
			return
		}
		linkUserID = auth.UserID
	}

	// Spent here only once the request is well-formed enough to be worth an
	// outbound call: the checks above cost nothing, and charging junk for them
	// would be a way to deny a NAT its own sign-ins. A state the login route
	// issued was paid for there.
	issued, paid := s.ssoStates.take(flowState, time.Now())
	if !paid && s.ssoRateLimited(w, r) {
		return
	}
	// A link and a step-up have their own record of how they began; a sign-in has this one, and
	// without it nobody can say whether a revocation came in between.
	if linkUserID == "" && !strings.HasPrefix(mode, ssoModeStepUp+":") {
		started, ok := issued.proofFence()
		if !paid || !ok {
			http.Error(w, "this sign-in has expired; sign in again", http.StatusForbidden)
			return
		}
		// The lower mark: without a shared store it starts again with the process.
		fence.Revocations, fence.Since = min(fence.Revocations, started.Revocations), min(fence.Since, started.Since)
	}

	provider, _, err := s.ssoProvider(r, settings)
	if err != nil {
		s.ssoFailure(w, "discovery", err)
		return
	}

	claims, err := provider.Exchange(r.Context(), code, codeVerifier, nonce)
	if err != nil {
		s.ssoFailure(w, "exchange", err)
		return
	}
	org, exportOnly := "", false
	if s.multiTenant() {
		if org, exportOnly, err = tokenOrg(claims); err != nil {
			s.ssoFailure(w, "exchange", err)
			return
		}
		// A keyring_handoff for another org is a confused or forged token: no session, no binding.
		if _, _, ok := claims.KeyringDelivery(org); !ok {
			s.ssoFailure(w, "keyring", errKeyringOrg)
			return
		}
		// An export-only token signs in to an export-only session, or re-proves an action
		// for one; it never links (K "Export").
		if exportOnly && (linkUserID != "" || strings.HasPrefix(mode, ssoModeStepUp+":") && !s.exportOnlySession(r)) {
			s.ssoFailure(w, "exchange", errTokenOrg)
			return
		}
	}

	// The directory's last word on this subject outranks the token: a
	// subject it disabled cannot sign in, be linked, nor be provisioned
	// again until it says otherwise, and a token issued before its access
	// changed is stale. Held under the lock ApplyDirectory applies under, so
	// an offboarding lands wholly before (refused, nothing provisioned or
	// linked) or after (it finds the account and revokes the session).
	//
	// Read-only paths (existing-user sign-in and step-up) take the directory
	// fence shared so concurrent logins never serialize behind one another,
	// while still excluding every writer (ApplyDirectory, RecordLogout).
	// Account-mutating paths (linking and first-time auto-provisioning) take
	// the exclusive fence and re-verify the directory state under it.
	if linkUserID != "" {
		held, release, err := s.ssoLifecycle.LockDirectoryContext(r.Context())
		if err != nil {
			s.ssoFailure(w, "lifecycle", err)
			return
		}
		defer release()
		if !s.checkDirectorySignIn(w, settings.IssuerURL, claims.Sub, claims.IssuedAt) {
			return
		}
		s.linkSSOIdentity(w, r.WithContext(held), linkUserID, linkProof, claims)
		return
	}

	signedIn := "" // whose name is recorded once the directory is released (the later defer runs first)
	defer func() {
		if signedIn != "" {
			s.rememberIdentityName(signedIn, claims.Name, claims.IssuedAt)
		}
	}()
	held, release, err := s.ssoLifecycle.LockDirectorySharedContext(r.Context())
	if err != nil {
		s.ssoFailure(w, "lifecycle", err)
		return
	}
	releaseCurrent := release
	defer func() { releaseCurrent() }()
	if !s.checkDirectorySignIn(w, settings.IssuerURL, claims.Sub, claims.IssuedAt) {
		return
	}

	// A step-up round trip proves one action for the session that started
	// it, and signs nobody in.
	if id, isStepUp := strings.CutPrefix(mode, ssoModeStepUp+":"); isStepUp {
		s.completeSSOStepUp(w, r.WithContext(held), id, claims)
		return
	}

	user, err := s.resolveSSOUserMode(w, settings, claims, true, false)
	if errors.Is(err, errSSONeedsProvision) {
		releaseCurrent()
		releaseCurrent = func() {}
		if s.ssoCallbackBeforeProvisionUpgrade != nil {
			s.ssoCallbackBeforeProvisionUpgrade()
		}
		held, release, err = s.ssoLifecycle.LockDirectoryContext(r.Context())
		if err != nil {
			s.ssoFailure(w, "lifecycle", err)
			return
		}
		releaseCurrent = release
		if !s.checkDirectorySignIn(w, settings.IssuerURL, claims.Sub, claims.IssuedAt) {
			return
		}
		user, err = s.resolveSSOUser(w, settings, claims, true)
	}
	if err != nil && !errors.Is(err, errAccountInactive) {
		return // resolveSSOUser wrote the response
	}
	if s.ssoCallbackAfterResolve != nil {
		s.ssoCallbackAfterResolve()
	}

	if err != nil {
		http.Error(w, "Access denied: your "+brand.Name()+" account is deactivated.", http.StatusForbidden)
		return
	}
	proof, err := s.stampSince(fence, user)
	if err != nil {
		writeTryLater(w)
		return
	}

	// The provider may have ended this login while the browser was on its way
	// back; a logout token that already arrived fences the session it names.
	identity := sso.SessionIdentity{
		Issuer:    claims.Issuer,
		ClientID:  settings.ClientID,
		Subject:   claims.Sub,
		SessionID: claims.SessionID,
		IssuedAt:  time.Unix(claims.IssuedAt, 0),

		ExportOnly: exportOnly,
	}
	loggedOut, err := s.ssoLifecycle.LoggedOut(identity)
	if err != nil {
		s.ssoFailure(w, "lifecycle", err)
		return
	}
	if loggedOut {
		http.Error(w, "Access denied: this sign-in was ended by the identity provider. Sign in again.", http.StatusForbidden)
		return
	}
	if err := held.Err(); err != nil {
		s.ssoFailure(w, "lifecycle", err)
		return
	}

	appAdmin := !exportOnly && s.ssoAppAdmin(claims, settings, org)
	sess := Session{UserID: user.ID, SSO: identity, SSOAppAdmin: appAdmin, SSOKySignOn: claims.KySignOn(), SSOEpoch: epoch, proof: proof, ExportOnly: exportOnly}
	if len(parts) >= 5 && browser && s.multiTenant() && keyringhandoff.ValidatePublicKey(parts[4]) == nil && keyringReturnOK(returnTo) {
		// handoff_expected and delivered come from the verified token, never the browser.
		// Admin and staff sessions hold no suite key: never expected, never allowed. An export-only
		// session opens what is there with it and never writes a first key.
		present, delivered, _ := claims.KeyringDelivery(org)
		present = present && !appAdmin && user.Role != users.RoleAdmin && org != s.staffOrg
		sess.KeyringBinding = &keyringhandoff.Binding{HandoffExpected: present, Issuer: claims.Issuer, OrgID: org,
			UserID: claims.Sub, ClientID: settings.ClientID, RedirectURI: s.ssoRedirectURI(), Code: code, Nonce: nonce, KeyringPK: parts[4]}
		sess.KeyringBindingAt, sess.KeyringDelivered = time.Now(), present && delivered && !exportOnly
	}
	if err := s.mintSession(w, r.WithContext(held), sess); errors.Is(err, state.ErrSessionFenced) {
		writeSignInChanged(w)
		return
	} else if err != nil {
		http.Error(w, "failed to initialize session", http.StatusInternalServerError)
		return
	}
	signedIn = user.ID

	if browser && s.multiTenant() {
		writeSSOLoopCookie(w, "", -1)
	}
	if exportOnly {
		http.Redirect(w, r, exportOnlyLanding, http.StatusFound)
		return
	}
	if browser {
		w.Header().Set("Location", returnTo)
		w.WriteHeader(http.StatusFound)
		return
	}
	http.Redirect(w, r, "/read", http.StatusFound)
}

// linkSSOIdentity binds a verified identity to the caller's own account.
//
// Reaching here means the callback has already spent the single-use grant
// handleSSOLinkStart recorded on the session, so the caller proved the account
// credential and the second factor — a session alone does not authorize this
// write. revokeAllUserCredentials revokes the link too, so a victim's password
// change ends a link that should never have been made; LinkSSO clears that
// revocation, because this step-up is exactly the proof it was waiting for. So the link is
// written under the user's pairing lock, and only while proof, read before that step-up, stands.
func (s *Server) linkSSOIdentity(w http.ResponseWriter, r *http.Request, userID string, proof proofStamp, claims *sso.SSOTokenClaims) {
	// K6 turns SSO link and unlink off in multi mode; refused here because an org-bound
	// account's subject is write-once (tenancy design "PR 2 as built").
	if s.multiTenant() {
		http.NotFound(w, r)
		return
	}
	if s.refuseWhileHeld(w, true) {
		return
	}
	// One subject, one account. Without this an identity already linked
	// elsewhere could be attached a second time, and GetBySSOSub would then
	// resolve a login to whichever of the two happened to be indexed.
	if existing, err := s.users.GetBySSOSub(claims.Sub); err == nil && existing.ID != userID {
		http.Error(w, "that SSO identity is already linked to another "+brand.Name()+" account", http.StatusConflict)
		return
	} else if err != nil && !errors.Is(err, users.ErrNotFound) {
		http.Error(w, "failed to check existing SSO links", http.StatusInternalServerError)
		return
	}

	release, err := s.holdUserPairing(r.Context(), userID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	defer release()
	stands, err := s.proofStands(r.Context(), userID, proof)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if !stands {
		http.Error(w, "Confirm it's you again: your account's sign-in changed. Start the link from the Security page.", http.StatusForbidden)
		return
	}
	if err := s.users.LinkSSOIssuer(claims.Issuer, userID, claims.Sub, claims.PreferredUsername, claims.Email); err != nil {
		http.Error(w, "failed to link account: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings?sso=linked", http.StatusFound)
}

// restoringText answers people while a restore hold stands: it ends without their doing.
const restoringText = "This server is being restored. Please try again later."

// errSSONeedsProvision signals that resolveSSOUser found no existing account
// and needs the exclusive directory fence before auto-provisioning one.
var errSSONeedsProvision = errors.New("sso user requires auto-provisioning")

// checkDirectorySignIn enforces the directory active and RevokedBefore fences
// under a held directory lock (shared or exclusive). Returns false after
// writing the HTTP error response.
func (s *Server) checkDirectorySignIn(w http.ResponseWriter, issuer, sub string, issuedAt int64) bool {
	directory, known, err := s.ssoLifecycle.Directory(issuer, sub)
	if err != nil {
		s.ssoFailure(w, "lifecycle", err)
		return false
	}
	if known && !directory.Active {
		http.Error(w, "Access denied: your account was disabled by the directory.", http.StatusForbidden)
		return false
	}
	if known && issuedAt < directory.RevokedBefore {
		http.Error(w, "Access denied: your directory access changed. Sign in again.", http.StatusForbidden)
		return false
	}
	return true
}

// resolveSSOUser maps a verified identity to a local account.
//
// The only accepted proof of ownership is a stored subject. The predecessor
// also matched on preferred_username, which treats a name collision as
// authentication: any directory user who could set preferred_username=admin
// got silently linked to the local administrator and signed in with its role.
// A correctly signed token does not make that safe, because the IdP really did
// sign the name the attacker chose. Linking an existing account now requires
// an authenticated session on that account — see linkSSOIdentity.
//
// admitExport admits an export_only token (the browser sign-in); device sign-on refuses it
// like a token without an org. Such a token needs orgExportable.
// When allowProvision is false, a subject that would be auto-provisioned returns
// errSSONeedsProvision without writing a response so the caller can upgrade to
// the exclusive directory fence first. A deactivated account returns the user
// with errAccountInactive, also unwritten: each caller answers it in its own form.
// Every other error has been answered.
func (s *Server) resolveSSOUser(w http.ResponseWriter, settings sso.SSOSettings, claims *sso.SSOTokenClaims, admitExport bool) (users.User, error) {
	return s.resolveSSOUserMode(w, settings, claims, admitExport, true)
}

func (s *Server) resolveSSOUserMode(w http.ResponseWriter, settings sso.SSOSettings, claims *sso.SSOTokenClaims, admitExport, allowProvision bool) (users.User, error) {
	// K "Identity binding": the token's org must be the account's, as a wrong issuer
	// must be its issuer, and the answer is the same.
	org, exportOnly, orgErr := "", false, error(nil)
	if s.multiTenant() {
		if org, exportOnly, orgErr = tokenOrg(claims); orgErr == nil && exportOnly && !admitExport {
			orgErr = errTokenOrg
		}
	}
	user, err := s.users.GetBySSOSubIssuer(claims.Issuer, claims.Sub)
	if orgErr == nil && err == nil && s.multiTenant() {
		orgErr = s.checkAccountOrg(context.Background(), user, org)
		switch {
		case orgErr != nil:
		case exportOnly:
			orgErr = s.orgExportable(context.Background(), org)
		default:
			orgErr = s.orgServe(context.Background(), org)
		}
	}
	if errors.Is(orgErr, tenancy.ErrOrgMismatch) || errors.Is(orgErr, errTokenOrg) {
		s.orgRefused("sign_in", user.ID)
		err = users.ErrNativeAccountConflict
	}
	if err == nil {
		// Everything known against the account is answered before anything
		// temporary (accountStanding), so a stale cache never hides it.
		temporary, standing := s.accountStanding(user, true, orgErr, s.requireAccountRestoreReleased(user))
		switch {
		case temporary:
			writeTryLater(w)
			return users.User{}, standing
		case errors.Is(standing, errAccountInactive):
			return user, standing
		case errors.Is(standing, sso.ErrNativeRestoreHold):
			http.Error(w, restoringText, http.StatusForbidden)
			return users.User{}, standing
		case errors.Is(standing, errLinkRevoked):
			// The account still knows this subject — that is how directory sync
			// addresses it — but a revocation said it is no longer a credential.
			// Refuse here rather than falling through to auto-provision, which
			// would hand the same subject a second, empty account.
			remediation := "Sign in locally and link it again from Settings."
			if user.NativeMailboxIssuer != "" || user.NativeMailboxSource != "" {
				remediation = "Contact your administrator; native account reauthorization is not available yet."
			}
			http.Error(w, "Access denied: this SSO link was revoked. "+remediation, http.StatusForbidden)
			return users.User{}, standing
		case errors.Is(standing, errPaused):
			if orgErr != nil {
				s.orgRefused("sign_in_org_status", user.ID)
			}
			writePaused(w)
			return users.User{}, standing
		case standing != nil:
			s.orgRefused("sign_in_org_status", user.ID)
			http.Error(w, "Access denied: this account is not available right now. Contact support.", http.StatusForbidden)
			return users.User{}, standing
		}
		return user, nil
	}
	if errors.Is(err, users.ErrNativeAccountConflict) {
		http.Error(w, "Access denied: this SSO subject belongs to an account linked at a different identity provider. Contact your administrator.", http.StatusForbidden)
		return users.User{}, err
	}
	if !errors.Is(err, users.ErrNotFound) {
		http.Error(w, "failed to look up SSO identity", http.StatusInternalServerError)
		return users.User{}, err
	}

	// Until a restored server is released only the recovery decides who has an account (refuseWhileHeld).
	// Somebody added after the backup isn't known here yet, so this comes before every other answer.
	if err := sso.RequireNativeRestoreReleased(s.stateDir); errors.Is(err, sso.ErrNativeRestoreHold) {
		http.Error(w, restoringText, http.StatusForbidden)
		return users.User{}, err
	} else if err != nil {
		s.logger.Error("the restore hold can't be read; no account created", "error", logging.WithoutAddresses(err.Error()))
		writeTryLater(w)
		return users.User{}, err
	}
	if s.nativeMail {
		if s.multiTenant() && !exportOnly {
			pending, err := s.mailboxOnItsWay(context.Background(), claims.Issuer, claims.Sub, org)
			if err != nil {
				s.logger.Error("a sign-in without an account could not be checked", "error", "organisation or directory state unreadable or too old")
				writeTryLater(w)
				return users.User{}, err
			}
			if pending {
				s.logger.Info("sign-in refused", "reason", "mailbox_pending", "kyidentity_id", claims.Sub)
				s.writeMailboxPending(w, settings, claims.Sub, org)
				return users.User{}, sso.ErrNativeProvisioning
			}
		}
		s.logger.Info("sign-in refused", "reason", "no_mailbox", "kyidentity_id", claims.Sub)
		writeNoMailbox(w)
		return users.User{}, sso.ErrNativeProvisioning
	}
	// Multi mode writes an account only from a signed directory event, never from a token.
	if !settings.AutoProvision || s.multiTenant() {
		http.Error(w, "Access denied: your SSO identity is not linked to an existing "+brand.Name()+" account. "+
			"Sign in locally and link it from Settings.", http.StatusForbidden)
		return users.User{}, errors.New("not provisioned")
	}
	if !allowProvision {
		return users.User{}, errSSONeedsProvision
	}

	role := users.RoleUser
	if claims.GrantsAdmin(settings.AdminGroup) {
		role = users.RoleAdmin
	}

	username := ssoUsername(claims.PreferredUsername, claims.Sub)
	created, errCreate := s.users.CreateSSOUserIssuer(claims.Issuer, username, role, claims.Sub, claims.PreferredUsername, claims.Email, "")
	if errors.Is(errCreate, users.ErrUsernameTaken) {
		// A local account already owns that name and this identity is not it.
		// Provision under a distinct name rather than touching theirs.
		created, errCreate = s.users.CreateSSOUserIssuer(claims.Issuer,
			ssoUsernameWithSuffix(username, claims.Sub), role, claims.Sub, claims.PreferredUsername, claims.Email, "")
	}
	if errCreate != nil {
		http.Error(w, "failed to auto-provision user: "+errCreate.Error(), http.StatusInternalServerError)
		return users.User{}, errCreate
	}
	return created, nil
}

// subDigest derives a stable, bounded hex tag from an OIDC subject.
//
// The subject is whatever the provider chose — `42` is a legal one. The
// predecessor sliced it with claims.Sub[:8], so any provider issuing a short
// subject panicked the callback instead of logging the user in.
func subDigest(sub string, n int) string {
	h := sha256.Sum256([]byte(sub))
	return hex.EncodeToString(h[:n])
}

// ssoUsername returns the provider's preferred_username when this server can
// represent it, and a subject-derived name when it cannot.
func ssoUsername(preferred, sub string) string {
	if users.ValidateUsername(preferred) == nil {
		return strings.TrimSpace(preferred)
	}
	return "user_" + subDigest(sub, 4)
}

// ssoUsernameWithSuffix disambiguates a taken username, staying inside the
// 64-character limit users.ValidateUsername enforces.
func ssoUsernameWithSuffix(username, sub string) string {
	suffix := "_" + subDigest(sub, 3)
	if len(username)+len(suffix) > 64 {
		username = username[:64-len(suffix)]
	}
	return username + suffix
}

// ssoFailure logs why SSO failed and tells the caller only that it did.
//
// These handlers are unauthenticated, and the underlying error can carry the
// identity provider's own response body and dial-level detail. An operator
// needs that to debug a broken provider; an anonymous caller poking the
// callback does not, and `GET /api/logs` is already admin-only.
func (s *Server) ssoFailure(w http.ResponseWriter, stage string, err error) {
	s.logger.Error("SSO sign-in failed", "stage", stage, "error", err.Error())
	if isSyncLockWait(err) { // nothing is broken, somebody else is just slow
		writeTryLater(w)
		return
	}
	http.Error(w, "Single Sign-On is unavailable right now. Ask an administrator to check the server logs.",
		http.StatusBadGateway)
}

// handleSSOUnlink removes the linked SSO identity from the current user's profile.
func (s *Server) handleSSOUnlink(w http.ResponseWriter, r *http.Request) {
	// K6 turns SSO link and unlink off in multi mode; refused here because an org-bound
	// account's subject is write-once (tenancy design "PR 2 as built").
	if s.multiTenant() {
		http.NotFound(w, r)
		return
	}
	auth, ok, err := s.currentUser(r)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Same rule as revocation, at the one path a user can reach by clicking:
	// an auto-provisioned account's link is not a fourth credential, it is the
	// only one. Unlinking it locks the account out, and with AutoProvision on
	// the next SSO sign-in provisions a SECOND, empty account under a suffixed
	// username and orphans the mailbox. ErrLastActiveAdmin does not cover it —
	// that guards deactivation, not unlink — so a sole SSO admin could take
	// admin access off the instance with no way back.
	u, err := s.users.Get(auth.UserID)
	if err != nil {
		http.Error(w, "user unavailable", http.StatusInternalServerError)
		return
	}
	if s.refuseWhileHeld(w, u.SSOSub != "") {
		return
	}
	if u.SSOSub != "" && !u.HasLocalCredential() {
		http.Error(w, "set an account password before unlinking your SSO identity; it is currently the only way you can sign in",
			http.StatusConflict)
		return
	}

	if err := s.users.UnlinkSSO(auth.UserID); err != nil {
		http.Error(w, "failed to unlink SSO identity: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// grantSSOLink records on the caller's own session that they have just proved
// their credential and second factor, authorizing one link — the one started by
// the flow that minted state. proof was read before they did. See Session.SSOLinkState.
func (s *Server) grantSSOLink(r *http.Request, state string, proof proofStamp) bool {
	c, err := r.Cookie("kypost_session")
	if err != nil || c.Value == "" {
		return false
	}
	ok, err := s.changeSession(r.Context(), c.Value, func(sess *Session) bool {
		sess.SSOLinkGrantedAt = time.Now()
		sess.SSOLinkState, sess.SSOLinkProof = state, proof
		return true
	})
	return ok && err == nil
}

// consumeSSOLinkGrant reports whether this session may write a link for the
// flow identified by state, clearing the grant either way so neither a second
// callback nor a wrong guess can reuse it. Whether the grant's proof still stands is asked
// when the link is written (linkSSOIdentity).
func (s *Server) consumeSSOLinkGrant(r *http.Request, state string) (proofStamp, bool) {
	c, err := r.Cookie("kypost_session")
	if err != nil || c.Value == "" {
		return proofStamp{}, false
	}
	// Cleared before the verdict, not after it: a grant that a wrong state just
	// failed against is a grant someone else is trying to spend, and leaving it
	// live for the rest of the TTL is the whole hole. The user re-runs the
	// step-up, which costs them one form and costs the attacker the password.
	// The clear is a compare-and-swap on PostgreSQL, so two replicas never both spend it.
	var granted time.Time
	var want string
	var proof proofStamp
	cleared, err := s.changeSession(r.Context(), c.Value, func(sess *Session) bool {
		if sess.SSOLinkGrantedAt.IsZero() {
			return false
		}
		granted, want, proof = sess.SSOLinkGrantedAt, sess.SSOLinkState, sess.SSOLinkProof
		sess.SSOLinkGrantedAt = time.Time{}
		sess.SSOLinkState, sess.SSOLinkProof = "", proofStamp{}
		return true
	})
	if err != nil || !cleared {
		return proofStamp{}, false
	}

	if want == "" || !hmac.Equal([]byte(want), []byte(state)) {
		return proofStamp{}, false
	}
	return proof, time.Since(granted) < ssoLinkGrantTTL
}
