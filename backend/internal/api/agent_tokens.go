package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// AI agent tokens authenticate /mcp and nothing else. They are a credential of
// their own, apart from the CardDAV password and device secrets: each is refused
// on the other's channel, and revokeUserCredentials removes them with the rest.
const (
	agentTokenPrefix      = "kp_"
	agentTokenIDBytes     = 8
	agentTokenSecretBytes = 32
	maxAgentTokensPerUser = 20
	// agentTokenIdleLimit is how long a token may go unused before it is revoked.
	agentTokenIdleLimit = 90 * 24 * time.Hour
	// agentTokenMaxLifetime is the absolute hosted multi-tenant ceiling for kp_ tokens.
	agentTokenMaxLifetime = 90 * 24 * time.Hour
)

// newAgentToken mints kp_<id>_<secret>. The secret is 32 random bytes, so a
// plain SHA-256 (users.HashDeviceSecret) is the right hash, not a password KDF.
func newAgentToken() (id, token, hash string, err error) {
	if id, err = randomToken(agentTokenIDBytes); err != nil {
		return "", "", "", err
	}
	secret, err := randomToken(agentTokenSecretBytes)
	if err != nil {
		return "", "", "", err
	}
	return id, agentTokenPrefix + id + "_" + secret, users.HashDeviceSecret(secret), nil
}

// parseAgentToken splits kp_<id>_<secret>; anything else is not an agent token.
func parseAgentToken(raw string) (id, secret string, ok bool) {
	rest, ok := strings.CutPrefix(raw, agentTokenPrefix)
	if !ok {
		return "", "", false
	}
	id, secret, ok = strings.Cut(rest, "_")
	return id, secret, ok && isLowerHex(id, 2*agentTokenIDBytes) && isLowerHex(secret, 2*agentTokenSecretBytes)
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type agentTokenView struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	// RevokeAfter is when the token is revoked unless it is used before then
	// (bounded by ExpiresAt when an absolute ceiling applies).
	RevokeAfter time.Time `json:"revokeAfter"`
	// ExpiresAt is the hosted multi-tenant absolute expiry; omitted in single-tenant mode.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Expired   bool       `json:"expired,omitempty"`
}

func viewOfAgentToken(t state.AgentToken, now time.Time) agentTokenView {
	revokeAfter := time.Unix(t.LastActive(), 0).Add(agentTokenIdleLimit).UTC()
	v := agentTokenView{ID: t.ID, Label: t.Label, Scope: t.Scope, CreatedAt: time.Unix(t.CreatedAt, 0).UTC(),
		RevokeAfter: revokeAfter}
	if t.LastUsedAt > 0 {
		at := time.Unix(t.LastUsedAt, 0).UTC()
		v.LastUsedAt = &at
	}
	if t.ExpiresAt > 0 {
		exp := time.Unix(t.ExpiresAt, 0).UTC()
		v.ExpiresAt = &exp
		if exp.Before(v.RevokeAfter) {
			v.RevokeAfter = exp
		}
		v.Expired = !now.Before(v.RevokeAfter)
	}
	return v
}

// agentTokenOwner is the signed-in everyday user managing their own tokens.
// Administrator identities have no mail, so they get no agent either.
func (s *Server) agentTokenOwner(w http.ResponseWriter, r *http.Request) (AuthContext, bool) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return AuthContext{}, false
	}
	if ac.Role == users.RoleAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator accounts cannot use AI agents; use your everyday identity"})
		return AuthContext{}, false
	}
	if s.globalStore == nil {
		http.Error(w, "agent tokens are unavailable: the server state database did not open", http.StatusServiceUnavailable)
		return AuthContext{}, false
	}
	return ac, true
}

func (s *Server) handleListAgentTokens(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.agentTokenOwner(w, r)
	if !ok {
		return
	}
	now := time.Now()
	if s.multiTenant() {
		if err := s.globalStore.BackfillAgentTokenExpiry(r.Context(), now.Unix(), int64(agentTokenMaxLifetime/time.Second), ac.UserID, ""); err != nil {
			http.Error(w, "could not list AI agent tokens", http.StatusInternalServerError)
			return
		}
	}
	list, err := s.globalStore.AgentTokens(r.Context(), ac.UserID)
	if err != nil {
		http.Error(w, "could not list AI agent tokens", http.StatusInternalServerError)
		return
	}
	out := make([]agentTokenView, 0, len(list))
	for _, t := range list {
		out = append(out, viewOfAgentToken(t, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

// withSameOrigin refuses a browser request another site sent, on top of
// withAuth's session and CSRF checks: an Origin other than this server's own
// (an opaque "null" included), or Sec-Fetch-Site cross-site. A token minted for
// a page that is not KyPost is the whole attack (Joplin GHSA-9728-v7ww-mxjv).
func (s *Server) withSameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if (origin != "" && canonicalOrigin(origin) != s.ownOrigin(r)) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-site request refused"})
			return
		}
		next(w, r)
	}
}

// ownOrigin is SERVER_BASE_URL's origin, or the one the request arrived on.
func (s *Server) ownOrigin(r *http.Request) string {
	if s.serverBaseURL != "" {
		return canonicalOrigin(s.serverBaseURL)
	}
	scheme := "http"
	if isRequestSecure(r) {
		scheme = "https"
	}
	return canonicalOrigin(scheme + "://" + r.Host)
}

const agentScopeError = "scope must be mcp:read or mcp:organize"

// handleCreateAgentToken mints a token behind step-up: it outlives the session,
// so a stolen session must not be able to mint one.
func (s *Server) handleCreateAgentToken(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.agentTokenOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		Label      string `json:"label"`
		Scope      string `json:"scope"`
		AuthSecret string `json:"authSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(req.Label)
	if n := len([]rune(label)); n == 0 || n > 64 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		http.Error(w, "label must be 1 to 64 characters", http.StatusBadRequest)
		return
	}
	// Required: no client gets an access level by default.
	if !state.IsAgentScope(req.Scope) {
		http.Error(w, agentScopeError, http.StatusBadRequest)
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if !s.confirmActor(w, r, ac.UserID, req.AuthSecret) {
		return
	}
	_, pairingID, ok := s.pairingSubscriber(w, ac.UserID)
	if !ok {
		return
	}
	id, token, hash, err := newAgentToken()
	if err != nil {
		http.Error(w, "could not create AI agent token", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	expiresAt := int64(0)
	if s.multiTenant() {
		expiresAt = now.Add(agentTokenMaxLifetime).Unix()
	}
	t := state.AgentToken{ID: id, UserID: ac.UserID, Label: label, Hash: hash, Scope: req.Scope, CreatedAt: now.Unix(), ExpiresAt: expiresAt, CredentialGeneration: ac.CredentialGeneration, PairingID: pairingID}
	if s.agentTokenHook != nil {
		s.agentTokenHook("write")
	}
	switch err := s.globalStore.CreateAgentToken(r.Context(), t, maxAgentTokensPerUser); {
	case errors.Is(err, state.ErrAgentTokenLimit):
		http.Error(w, "revoke an AI agent token before creating another", http.StatusConflict)
		return
	case err != nil:
		http.Error(w, "could not create AI agent token", http.StatusInternalServerError)
		return
	}
	if !s.keepAgentToken(w, r, ac.UserID, id, now.Unix(), proof) {
		return
	}
	s.logAgentToken(ac.UserID, "agent_token.create", id, req.Scope)
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "agentToken": viewOfAgentToken(t, now)})
}

// keepAgentToken is asked after a token is written and before its secret is returned: a
// sign-out everywhere that was applied meanwhile deleted what it found, so the token is
// withdrawn here (applyAgentTokensLogout). So is one whose proof no longer stands: a
// revocation that spared this session deletes tokens too. Not knowing withdraws it as well. On
// false the response has been written.
func (s *Server) keepAgentToken(w http.ResponseWriter, r *http.Request, userID, id string, createdAt int64, proof proofStamp) bool {
	// revokeUserCredentials ends sessions before it deletes tokens: one that ran since withAuth
	// admitted this request ended this session.
	_, _, live, err := s.readSession(r)
	signedOut, stands := false, false
	if err == nil && live {
		signedOut, err = s.agentTokenSignedOut(userID, createdAt)
	}
	if err == nil && live && !signedOut {
		stands, err = s.proofStands(r.Context(), userID, proof)
	}
	if stands && err == nil {
		return true
	}
	// Failing leaves a token whose secret nobody was given.
	if derr := s.globalStore.DeleteAgentToken(r.Context(), userID, id); derr != nil && !errors.Is(derr, state.ErrAgentTokenNotFound) {
		s.logger.Error("agent token not withdrawn", "user_id", userID, "error", derr.Error())
	}
	if err != nil {
		writeUnavailable(w)
		return false
	}
	if !live {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return false
	}
	if !signedOut {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Confirm it's you again: your account's sign-in changed, so this token was not kept"})
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": "you signed out everywhere at the same time, so this token was not kept; create a new one"})
	return false
}

// handleSetAgentTokenScope changes a token's access level. Widening an agent's
// access is as sensitive as minting a token, so it takes step-up too.
func (s *Server) handleSetAgentTokenScope(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.agentTokenOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		Scope      string `json:"scope"`
		AuthSecret string `json:"authSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !state.IsAgentScope(req.Scope) {
		http.Error(w, agentScopeError, http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	t, err := s.globalStore.AgentToken(r.Context(), id)
	if errors.Is(err, state.ErrAgentTokenNotFound) || (err == nil && t.UserID != ac.UserID) {
		http.Error(w, "AI agent token not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "could not change AI agent token", http.StatusInternalServerError)
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if !s.confirmActor(w, r, ac.UserID, req.AuthSecret) {
		return
	}
	if s.agentTokenHook != nil {
		s.agentTokenHook("write")
	}
	release, err := s.holdUserPairing(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	defer release()
	if stands, err := s.proofStands(r.Context(), ac.UserID, proof); err != nil {
		writeUnavailable(w)
		return
	} else if !stands {
		s.refuseLapsedProof(w, r)
		return
	}
	switch err := s.globalStore.SetAgentTokenScope(r.Context(), ac.UserID, id, req.Scope); {
	case errors.Is(err, state.ErrAgentTokenNotFound): // revoked since the read
		http.Error(w, "AI agent token not found", http.StatusNotFound)
		return
	case err != nil:
		http.Error(w, "could not change AI agent token", http.StatusInternalServerError)
		return
	}
	if t.Scope != req.Scope {
		s.logAgentToken(ac.UserID, "agent_token.scope_change", id, t.Scope+" to "+req.Scope)
	}
	t.Scope = req.Scope
	writeJSON(w, http.StatusOK, viewOfAgentToken(t, time.Now()))
}

// handleRenewAgentToken rotates a token's secret and resets its expiry behind
// step-up, immediately invalidating the previous secret and returning the new
// one exactly once.
func (s *Server) handleRenewAgentToken(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.agentTokenOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		AuthSecret string `json:"authSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	t, err := s.globalStore.AgentToken(r.Context(), id)
	if errors.Is(err, state.ErrAgentTokenNotFound) || (err == nil && t.UserID != ac.UserID) {
		http.Error(w, "AI agent token not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "could not renew AI agent token", http.StatusInternalServerError)
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if !s.confirmActor(w, r, ac.UserID, req.AuthSecret) {
		return
	}
	secret, err := randomToken(agentTokenSecretBytes)
	if err != nil {
		http.Error(w, "could not renew AI agent token", http.StatusInternalServerError)
		return
	}
	_, pairingID, ok := s.pairingSubscriber(w, ac.UserID)
	if !ok {
		return
	}
	token := agentTokenPrefix + t.ID + "_" + secret
	hash := users.HashDeviceSecret(secret)
	now := time.Now()
	expiresAt := int64(0)
	if s.multiTenant() {
		expiresAt = now.Add(agentTokenMaxLifetime).Unix()
	}
	if s.agentTokenHook != nil {
		s.agentTokenHook("write")
	}
	switch err := s.globalStore.RenewAgentToken(r.Context(), ac.UserID, t.ID, hash, now.Unix(), expiresAt, ac.CredentialGeneration, pairingID); {
	case errors.Is(err, state.ErrAgentTokenNotFound):
		http.Error(w, "AI agent token not found", http.StatusNotFound)
		return
	case err != nil:
		http.Error(w, "could not renew AI agent token", http.StatusInternalServerError)
		return
	}
	if !s.keepAgentToken(w, r, ac.UserID, t.ID, now.Unix(), proof) {
		return
	}
	s.logAgentToken(ac.UserID, "agent_token.renew", t.ID, t.Scope)
	t.Hash, t.CreatedAt, t.LastUsedAt, t.ExpiresAt = hash, now.Unix(), 0, expiresAt
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "agentToken": viewOfAgentToken(t, now)})
}

func (s *Server) handleDeleteAgentToken(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.agentTokenOwner(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	switch err := s.globalStore.DeleteAgentToken(r.Context(), ac.UserID, id); {
	case errors.Is(err, state.ErrAgentTokenNotFound):
		http.Error(w, "AI agent token not found", http.StatusNotFound)
		return
	case err != nil:
		http.Error(w, "could not revoke AI agent token", http.StatusInternalServerError)
		return
	}
	s.logAgentToken(ac.UserID, "agent_token.revoke", id, "")
	w.WriteHeader(http.StatusNoContent)
}

// agentTokenEnded reports whether t is from before its account's agent tokens were last ended,
// so that one the revocation could not delete is refused all the same. The pairing ID is
// rotated by exactly those revocations. A token from before the ID was stored with it has only
// its age: it works only when it is clearly younger than the last rotation.
func (s *Server) agentTokenEnded(t state.AgentToken) (bool, error) {
	pairingID, rotatedAt, err := s.subscriberOf(t.UserID)
	if t.PairingID == "" {
		return rotatedAt != 0 && rotatedAt > (t.CreatedAt-agentTokenClockSkew)*1000, err
	}
	return pairingID != t.PairingID, err
}

// agentTokenClockSkew is how far, in seconds, the clock that gave CreatedAt may be ahead of
// the database's.
const agentTokenClockSkew = 30

// logAgentToken records a token lifecycle event: the owner and the token ID,
// never the token.
func (s *Server) logAgentToken(userID, action, id, detail string) {
	s.logger.Info("agent token change", "actor", userID, "action", action, "target", "agent_token:"+id, "detail", detail, "result", "ok")
}

// StartAgentTokenSweeper revokes agent tokens unused for 90 days, daily.
// withMCPAuth refuses an idle token on its own; this clears the ones nobody
// presents, so they leave the token list.
func (s *Server) StartAgentTokenSweeper(ctx context.Context) {
	if s.multiTenant() && s.globalStore != nil {
		_ = s.globalStore.BackfillAgentTokenExpiry(ctx, time.Now().Unix(), int64(agentTokenMaxLifetime/time.Second), "", "")
	}
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.expireIdleAgentTokens(ctx, time.Now())
		}
	}
}

func (s *Server) expireIdleAgentTokens(ctx context.Context, now time.Time) {
	if s.globalStore == nil {
		return
	}
	gone, err := s.globalStore.ExpireIdleAgentTokens(ctx, now.Add(-agentTokenIdleLimit).Unix(), "")
	if err != nil {
		s.logger.Error("agent token expiry failed", "error", err.Error())
	}
	for _, t := range gone {
		s.logAgentToken(t.UserID, "agent_token.expired", t.ID, "")
	}
}
