package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// Action-bound re-authentication for SSO sessions.
//
// An SSO session has no account password to re-enter, so the step-ups that
// ask for one (the Security page gate, the backup routes) send it to KySignOn
// instead: the server mints a challenge bound to the exact request that was
// attempted, the browser proves a fresh login with a second factor in a
// popup (a password alone never counts), and the
// request is replayed carrying the challenge. The grant is spent once, only
// by the session that minted it, and only for that same action.

const (
	// ssoStepUpTTL bounds a challenge. The popup round trip to the provider
	// has to fit inside it; it matches the state cookie's own life.
	ssoStepUpTTL = 5 * time.Minute
	// ssoStepUpGrantTTL is how long a verified challenge waits to be spent.
	ssoStepUpGrantTTL = time.Minute
	// stepUpHeader carries a verified challenge back on the replayed request.
	stepUpHeader = "X-Kypost-Step-Up"
	// maxActionBytes bounds a bound request body; the gated routes read no more.
	maxActionBytes = 64 << 10
	// ssoModeStepUp marks a provider round trip that proves one action
	// rather than signing anyone in.
	ssoModeStepUp = "stepup"
)

type ssoStepUp struct {
	Session string    `json:"session"` // sessionHash of the session it belongs to
	Action  string    `json:"action"`
	Org     string    `json:"org,omitempty"` // staff org selected when minted (multi mode)
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Started bool      `json:"started"`
	// Verified has a JSON name of its own since Proof exists: a replica of an older version,
	// which does not check Proof, sees no verified challenge, and one it verifies counts for
	// nothing here.
	Verified bool `json:"proven"`
	// Proof is the account's sign-in when the challenge was minted; see proofStands.
	Proof proofStamp `json:"proof,omitzero"`
}

type actionDigestKey struct{}

// withActionDigest binds the request to itself: a digest of method, URI,
// content type and body that a step-up grant is later checked against, so a
// confirmation earned for one action can never be spent on another. The
// body is read once here and handed back for the handler to decode.
func withActionDigest(next http.HandlerFunc) http.HandlerFunc {
	return withActionDigestLimit(maxActionBytes, next)
}

// Larger signed evidence uploads retain exact-action binding with their own cap.
func withActionDigestLimit(limit int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h := sha256.New()
		h.Write([]byte(r.Method + "\x00" + r.URL.RequestURI() + "\x00" + r.Header.Get("Content-Type") + "\x00"))
		h.Write(body)
		next(w, r.WithContext(context.WithValue(r.Context(), actionDigestKey{}, hex.EncodeToString(h.Sum(nil)))))
	}
}

// sessionOf returns the live session behind the request's cookie and its token.
// Narrow native setup tokens (kyp_setup_ / NativeSetupOnly) are never admitted as cookies.
func (s *Server) sessionOf(r *http.Request) (Session, string, bool) {
	sess, token, ok, _ := s.readSession(r)
	return sess, token, ok
}

// readSession is sessionOf for a caller that tells "signed out" from "could not be read".
func (s *Server) readSession(r *http.Request) (sess Session, token string, ok bool, err error) {
	c, err := r.Cookie("kypost_session")
	if err != nil || c.Value == "" || strings.HasPrefix(c.Value, nativeSetupTokenPrefix) {
		return Session{}, "", false, nil
	}
	sess, ok, err = s.lookupSession(r.Context(), c.Value)
	return sess, c.Value, ok && err == nil && !sess.NativeSetupOnly && !s.sessionExpired(sess, time.Now()), err
}

// confirmActor is the step-up a sensitive action takes: a fresh action-bound
// KySignOn authorization for a session KySignOn signed in, the account
// credential for every other session. A session from a generic provider is
// deliberately on the credential side: FactorProof speaks KySignOn's
// assurance vocabulary and nothing else, so sending such a session to its
// provider would refuse it forever, while the credential check fails closed
// on its own for an account that has none. It writes the response and
// returns false when the caller may not proceed.
func (s *Server) confirmActor(w http.ResponseWriter, r *http.Request, userID, authSecret string) bool {
	sess, token, ok, err := s.readSession(r)
	if err != nil {
		writeUnavailable(w)
		return false
	}
	if !ok || !sess.SSOKySignOn {
		return s.confirmAccountCredential(w, r, userID, authSecret)
	}
	return s.confirmSSOStepUp(w, r, userID, token)
}

// confirmSSOStepUp spends the verified grant the request names, or mints a
// challenge and answers 403 so the client can go and earn one. A grant earned before the
// account's sign-in changed is dropped and asked for again.
func (s *Server) confirmSSOStepUp(w http.ResponseWriter, r *http.Request, userID, sessionToken string) bool {
	action, _ := r.Context().Value(actionDigestKey{}).(string)
	if action == "" {
		// The route forgot withActionDigest; refusing is the safe answer.
		http.Error(w, "this action cannot be confirmed", http.StatusInternalServerError)
		return false
	}
	// A staff step-up holds for the org it was made for only; elsewhere org is "".
	org, _ := r.Context().Value(staffOrgKey{}).(string)
	now := time.Now()
	if id := r.Header.Get(stepUpHeader); id != "" {
		otherOrg := false
		var proof proofStamp
		ok := s.editStepUp(id, func(c *ssoStepUp, found bool) (rowEdit, bool) {
			if found && c.Session == sessionHash(sessionToken) && c.Action == action && c.Verified && now.Before(c.Expires) {
				if c.Org != org {
					otherOrg = true
					return rowKeep, false
				}
				proof = c.Proof
				return rowDrop, true
			}
			return rowKeep, false
		})
		if otherOrg {
			// The org switched since the step-up: ask for a new one, for this org.
			return s.mintSSOStepUp(w, r, userID, sessionToken, action, org, now)
		}
		if !ok {
			http.Error(w, "the KySignOn confirmation is expired, spent or for a different action; try again", http.StatusForbidden)
			return false
		}
		stands, err := s.proofStands(r.Context(), userID, proof)
		if err != nil {
			writeUnavailable(w)
			return false
		}
		if !stands {
			return s.mintSSOStepUp(w, r, userID, sessionToken, action, org, now)
		}
		s.logger.Info("SSO step-up consumed", "challenge_id", id)
		return true
	}
	return s.mintSSOStepUp(w, r, userID, sessionToken, action, org, now)
}

// mintSSOStepUp records a challenge for action and org and answers 403 sso_step_up_required.
func (s *Server) mintSSOStepUp(w http.ResponseWriter, r *http.Request, userID, sessionToken, action, org string, now time.Time) bool {
	proof, err := s.stampProof(r.Context(), userID)
	if err != nil {
		writeUnavailable(w)
		return false
	}
	id, err := sso.RandomToken(16)
	if err != nil {
		http.Error(w, "reauthentication unavailable", http.StatusInternalServerError)
		return false
	}
	id = "rea_" + id
	if err := s.putStepUp(id, ssoStepUp{Session: sessionHash(sessionToken), Action: action, Org: org, Created: now, Expires: now.Add(ssoStepUpTTL), Proof: proof}); err != nil {
		writeUnavailable(w)
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error":     "sso_step_up_required",
		"message":   "Confirm this action with KySignOn",
		"challenge": id,
	})
	return false
}

// handleSSOStepUpStart claims a challenge once and sends the caller to the
// provider for a fresh login bound to it. A cancelled or already started
// challenge cannot be started again; the action must be retried from the top.
func (s *Server) handleSSOStepUpStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sess, token, ok := s.sessionOf(r)
	if !ok || !sess.SSOKySignOn {
		http.Error(w, "only a session signed in through KySignOn can confirm with it", http.StatusBadRequest)
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		http.Error(w, "Single Sign-On is not configured or disabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil || req.Challenge == "" || len(req.Challenge) > 128 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	now := time.Now()
	ok = s.editStepUp(req.Challenge, func(c *ssoStepUp, found bool) (rowEdit, bool) {
		if found && c.Session == sessionHash(token) && !c.Started && now.Before(c.Expires) {
			c.Started = true
			return rowWrite, true
		}
		return rowKeep, false
	})
	if !ok {
		http.Error(w, "unknown or already started confirmation; restart the action", http.StatusForbidden)
		return
	}
	authorizeURL, _, ok := s.startSSOFlow(w, r, settings, ssoModeStepUp+":"+req.Challenge, true, "", "")
	if !ok {
		return // startSSOFlow wrote the response
	}
	s.logger.Info("SSO step-up started", "challenge_id", req.Challenge)
	writeJSON(w, http.StatusOK, map[string]any{"authorizeUrl": authorizeURL})
}

// handleSSOStepUpStatus tells the waiting page whether its challenge is
// verified yet. A challenge another session minted does not exist here.
func (s *Server) handleSSOStepUpStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, token, _ := s.sessionOf(r)
	id := r.PathValue("id")
	var verified bool
	ok := s.editStepUp(id, func(c *ssoStepUp, found bool) (rowEdit, bool) {
		verified = c.Verified
		return rowKeep, found && c.Session == sessionHash(token) && time.Now().Before(c.Expires)
	})
	if !ok {
		http.Error(w, "unknown or expired confirmation", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verified": verified})
}

// handleSSOStepUpCancel drops a challenge the user gave up on. Only an
// actual cancellation is logged; a stale id is not an event.
func (s *Server) handleSSOStepUpCancel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, token, _ := s.sessionOf(r)
	id := r.PathValue("id")
	ok := s.editStepUp(id, func(c *ssoStepUp, found bool) (rowEdit, bool) {
		if found && c.Session == sessionHash(token) {
			return rowDrop, true
		}
		return rowKeep, false
	})
	if ok {
		s.logger.Info("SSO step-up cancelled", "challenge_id", id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// completeSSOStepUp is the callback's answer to a step-up round trip: it
// verifies the token as the same identity the session was minted for, with
// authentication by a second factor since the challenge was minted, and marks the
// challenge verified. It signs nobody in. A failed proof discards the
// challenge, so the action has to be restarted rather than retried.
func (s *Server) completeSSOStepUp(w http.ResponseWriter, r *http.Request, id string, claims *sso.SSOTokenClaims) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok, err := s.currentUser(r); err != nil {
		writeSessionError(w, err)
		return
	} else if !ok {
		http.Error(w, "sign in before confirming an action", http.StatusUnauthorized)
		return
	}
	sess, token, ok := s.sessionOf(r)
	if !ok {
		http.Error(w, "sign in before confirming an action", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	proven := s.editStepUp(id, func(c *ssoStepUp, found bool) (rowEdit, bool) {
		mine := found && c.Session == sessionHash(token)
		switch {
		case mine && c.Started && !c.Verified && now.Before(c.Expires) &&
			claims.Issuer == sess.SSO.Issuer && claims.Sub == sess.SSO.Subject &&
			claims.FactorProof(c.Created, now):
			c.Verified = true
			if grant := now.Add(ssoStepUpGrantTTL); grant.Before(c.Expires) {
				c.Expires = grant
			}
			return rowWrite, true
		case mine:
			return rowDrop, false
		}
		return rowKeep, false
	})
	if !proven {
		http.Error(w, "a fresh KySignOn sign-in with a second factor (passkey, authenticator code or push) was not proven for this session; restart the action", http.StatusForbidden)
		return
	}
	s.logger.Info("SSO step-up verified", "challenge_id", id)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	integrity, notice, err := pinnedPageScript(w, "stepup-done.js")
	if err != nil {
		s.logger.Error("failed to read stepup-done.js", "error", err.Error())
		http.Error(w, "identity confirmed; close this window", http.StatusInternalServerError)
		return
	}
	_, _ = io.WriteString(w, stepUpDonePage(html.EscapeString(brand.Name()), integrity, html.EscapeString(notice)))
}

// Ky-ui token values, as tokens.css defines them, for the two flavours.
const (
	stepUpTokensKy     = ":root{--bg:#f8f6f0;--panel:#fff;--ink:#566461;--strong:#182326;--accent:#bf3f18;--line:rgba(24,35,38,.22)}@media(prefers-color-scheme:dark){:root{--bg:#182326;--panel:#1f2b2e;--ink:#b3bcb8;--strong:#f2efe8;--accent:#f5865f;--line:rgba(242,239,232,.24)}}"
	stepUpTokensHosted = ":root{--bg:#f3f4f7;--panel:#fff;--ink:#4c5061;--strong:#1b1e2b;--accent:#5b4482;--line:#c8cbd6}@media(prefers-color-scheme:dark){:root{--bg:#1e212b;--panel:#282c38;--ink:#bcc1d4;--strong:#eff1f7;--accent:#baa6e3;--line:#43485c}}"
	stepUpPageStyle    = "body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font-family:\"Space Grotesk\",system-ui,sans-serif}main{max-width:26rem;margin:1rem;padding:1.5rem 2rem;background:var(--panel);border:1px solid var(--line);border-radius:10px;border-top:4px solid var(--accent)}h1{margin:0 0 .5rem;font-size:1.25rem;color:var(--strong)}p{margin:0}"
)

// stepUpDonePage is the success page. The script is a same-origin file, never
// inline (script-src 'self'). It carries no code, state or challenge id. In the
// hosted build integrity pins that file and notice says whose code it is.
func stepUpDonePage(name, integrity, notice string) string {
	tokens := stepUpTokensKy
	if config.HostedBuild {
		tokens = stepUpTokensHosted
	}
	return "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><meta name=referrer content=no-referrer><title>" + name + " confirmation</title><style>" + tokens + stepUpPageStyle +
		"</style><main><h1>Identity confirmed</h1><p>You can close this window. " + name + " continues on its own.</p>" + noticeHTML(notice) + "</main><script src=\"/stepup-done.js\"" + integrityAttrs(integrity) + "></script></html>"
}

func noticeHTML(notice string) string {
	if notice == "" {
		return ""
	}
	return "<p role=note>" + notice + "</p>"
}

func integrityAttrs(integrity string) string {
	if integrity == "" {
		return ""
	}
	return " integrity=\"" + integrity + "\" crossorigin=anonymous"
}
