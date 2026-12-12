package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// ssoLoginLifetime is the longest a login can take between leaving for the
// provider and minting a session or native device here: the 18-minute native
// flow window (which also covers the 5-minute browser and 10-minute keyring
// flows). A logout record is retained at least this long past its own token
// expiry so an in-flight callback or exchange still hits the fence.
const ssoLoginLifetime = state.NativeFlowTTL

// maxLogoutTokenBytes bounds the form body. A logout token is a few hundred
// bytes of RS256 JWT.
const maxLogoutTokenBytes = 64 << 10

// handleSSOBackchannelLogout receives an OpenID Connect back-channel logout
// token from the provider and ends the sessions it names.
//
// The token is the credential: the route is public, and the only thing that
// makes a request worth acting on is a signature from the issuer's JWKS on a
// `logout+jwt` addressed to this client. A verified token is then admitted
// exactly once, durably, before any session is touched, so a replay after
// restart revokes nothing and a crash between the two leaves nothing live —
// sessions are in memory and die with the process.
//
// An acknowledgement means the token was accepted, not that a session
// existed: a logout for a session this server never saw is a success.
//
// The per-IP limiter is charged before discovery, which is an outbound fetch
// to the operator's provider, and refunded once the delivery is accepted: a
// burst of real logouts is never throttled, junk pays for itself.
func (s *Server) handleSSOBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" {
		http.Error(w, "Single Sign-On is not configured or disabled", http.StatusServiceUnavailable)
		return
	}
	limited, gen := s.ssoMeter(w, r) // the identity provider calling, not an office sign-in
	if limited {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLogoutTokenBytes)
	if err := r.ParseForm(); err != nil || len(r.PostForm["logout_token"]) != 1 {
		http.Error(w, "expected exactly one logout_token form field", http.StatusBadRequest)
		return
	}
	token := r.PostForm["logout_token"][0]

	provider, _, err := s.ssoProvider(r, settings)
	if err != nil {
		s.ssoFailure(w, "discovery", err)
		return
	}

	claims, err := provider.VerifyLogout(r.Context(), token)
	if err != nil {
		http.Error(w, "invalid logout token", http.StatusBadRequest)
		return
	}
	logoutOrg := ""
	if s.multiTenant() {
		switch s.logoutOrgStatus(r.Context(), token, settings.IssuerURL, claims.Subject) {
		case http.StatusBadRequest:
			http.Error(w, "invalid logout token", http.StatusBadRequest)
			return
		case http.StatusServiceUnavailable:
			writeUnavailable(w)
			return
		}
		logoutOrg = sso.LogoutOrg(token)
	}

	retain := time.Now().Add(ssoLoginLifetime)
	if claims.ReplayUntil.After(retain) {
		retain = claims.ReplayUntil
	}
	// End the covered sessions before the token is spent: a failure leaves it unrecorded, so
	// the provider's retry is not refused as a replay. A replayed token ends them again,
	// which only repeats a logout.
	event := sso.NewLogoutEvent(settings.ClientID, claims, retain)
	revoked, err := s.revokeSessionsCoveredBy(r.Context(), event, logoutOrg)
	if err != nil {
		s.logger.Error("SSO logout not applied: its sessions could not be ended", "error", err.Error())
		writeUnavailable(w)
		return
	}
	_, fresh, err := s.ssoLifecycle.RecordLogout(settings.ClientID, claims, retain)
	if err != nil {
		s.logger.Error("SSO logout was not recorded", "error", err.Error())
		http.Error(w, "logout was not committed", http.StatusInternalServerError)
		return
	}
	if !fresh {
		http.Error(w, "logout token was already used", http.StatusBadRequest)
		return
	}
	// Once more after recording, for a sign-in that minted a covered session in between
	// (recorded logouts fence later sign-ins). A failure here is finished by the retry,
	// whose first pass above ends it.
	again, err := s.revokeSessionsCoveredBy(r.Context(), event, logoutOrg)
	if err != nil {
		s.logger.Error("SSO logout recorded but a racing session could not be ended", "error", err.Error())
		writeUnavailable(w)
		return
	}
	revoked += again
	if s.loginParamsLimiter != nil {
		s.loginParamsLimiter.refund(lockoutKeyForIP(clientIP(r)), gen)
	}
	s.logger.Info("SSO back-channel logout applied", "jti", claims.JWTID, "sessions", strconv.Itoa(revoked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// endSSOSessions deletes every SSO session (including narrow native setup tokens),
// bumps ssoEpoch under the session lock, and revokes every native SSO paired device.
func (s *Server) endSSOSessions() error {
	if s.ssoSessionsEndFault != nil {
		if err := s.ssoSessionsEndFault(); err != nil {
			return err
		}
	}
	if s.shared != nil {
		ctx, cancel := sharedContext()
		defer cancel()
		if err := s.shared.EndSSOSessions(ctx); err != nil {
			return err
		}
		return s.revokeAllNativeSSODevices(ctx)
	}
	s.sessMu.Lock()
	s.ssoEpoch.Add(1)
	for token, sess := range s.sessions {
		if sess.SSO.Subject != "" {
			delete(s.sessions, token)
		}
	}
	s.sessMu.Unlock()
	return s.revokeAllNativeSSODevices(context.Background())
}

// revokeSessionsCoveredBy deletes every session (and, in hosted multi-tenant
// mode, every native device) the logout addresses and returns how many. Scope is
// sso.LogoutEvent.Covers: a session by its sid, or a subject's sessions issued
// no later than the token.
func (s *Server) revokeSessionsCoveredBy(ctx context.Context, event sso.LogoutEvent, logoutOrg string) (int, error) {
	if s.ssoSessionsEndFault != nil {
		if err := s.ssoSessionsEndFault(); err != nil {
			return 0, err
		}
	}
	var n int
	var err error
	if s.shared != nil {
		sctx, cancel := sharedContext()
		defer cancel()
		n, err = s.shared.DeleteSSOSessionsWhere(sctx, func(data string) bool {
			var sess Session
			return json.Unmarshal([]byte(data), &sess) != nil || event.Covers(sess.SSO)
		})
	} else {
		s.sessMu.Lock()
		for token, sess := range s.sessions {
			if sess.SSO.Subject != "" && event.Covers(sess.SSO) {
				delete(s.sessions, token)
				n++
			}
		}
		s.sessMu.Unlock()
	}
	if err != nil {
		return n, err
	}
	if s.multiTenant() && event.Subject != "" {
		devRevoked, derr := s.revokeNativeDevicesCoveredBy(ctx, event, logoutOrg)
		if derr != nil {
			return n, derr
		}
		n += devRevoked
	}
	return n, nil
}

// revokeNativeDevicesCoveredBy removes hosted native devices (and pending
// approvals) of the user bound to event.Issuer/event.Subject that event covers,
// gated by checkAccountOrg against the logout token's verified org_id.
func (s *Server) revokeNativeDevicesCoveredBy(ctx context.Context, event sso.LogoutEvent, logoutOrg string) (int, error) {
	if s.users == nil || !config.ValidOrgID(logoutOrg) {
		return 0, nil
	}
	u, err := s.users.GetBySSOSubIssuer(event.Issuer, event.Subject)
	if errors.Is(err, users.ErrNotFound) || errors.Is(err, users.ErrNativeAccountConflict) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := s.checkAccountOrg(ctx, u, logoutOrg); err != nil {
		if errors.Is(err, tenancy.ErrOrgMismatch) {
			s.orgRefused("backchannel_logout", u.ID)
			return 0, nil
		}
		return 0, err
	}
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	release, err := s.holdUserPairing(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := s.dropPendingDevicesCoveredByLocked(u.ID, event); err != nil {
		return 0, err
	}

	// If this user has never created a per-user state database, they hold no devices.
	statePath := filepath.Join(s.userStateDir(u.ID), "state.db")
	if !dbbackend.Postgres() {
		if _, stErr := os.Stat(statePath); errors.Is(stErr, os.ErrNotExist) {
			return 0, nil
		}
	}
	removed := 0
	err = s.withUserStoreForRevocation(u.ID, func(store *state.Store) error {
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			return err
		}
		for _, dev := range devices {
			if !nativeDeviceCoveredByLogout(dev, event) {
				continue
			}
			if dev.UserID == "" {
				dev.UserID = u.ID
			}
			if err := s.recordRevokedNativeDevice(ctx, dev); err != nil {
				return err
			}
			ok, err := s.removeRevokedNativeDevice(ctx, store, dev)
			if err != nil {
				return fmt.Errorf("remove native device %q: %w", dev.DeviceID, err)
			}
			if ok {
				removed++
			}
			s.userMu.Lock()
			delete(s.deviceIndex, dev.DeviceID)
			s.userMu.Unlock()
		}
		return nil
	})
	if errors.Is(err, dbbackend.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	return removed, err
}

func nativeDeviceCoveredByLogout(dev state.NativeDevice, event sso.LogoutEvent) bool {
	if dev.SSOSubject != "" {
		return event.Covers(deviceSSOIdentity(dev))
	}
	// Pre-existing hosted devices paired before SSO metadata was stored are
	// still revoked on a subject-wide logout issued at or after their pairing.
	if event.SessionID != "" {
		return false
	}
	reg, err := time.Parse(time.RFC3339, strings.TrimSpace(dev.RegisteredAt))
	return err != nil || !reg.After(time.Unix(event.IssuedAt, 0))
}

// logoutOrgStatus is the multi-mode org check on a verified logout token, before any
// session is touched: it needs a valid org_id and a sub, so a sid alone never reaches
// another org's session, and the sub's account must be bound to that org. 0 admits.
func (s *Server) logoutOrgStatus(ctx context.Context, token, issuer, subject string) int {
	org := sso.LogoutOrg(token)
	if !config.ValidOrgID(org) || subject == "" {
		return http.StatusBadRequest
	}
	u, err := s.users.GetBySSOSubIssuer(issuer, subject)
	if errors.Is(err, users.ErrNotFound) || errors.Is(err, users.ErrNativeAccountConflict) {
		return 0 // no account under this issuer: no session to end, as today
	}
	if err == nil {
		err = s.checkAccountOrg(ctx, u, org)
	}
	switch {
	case errors.Is(err, tenancy.ErrOrgMismatch):
		s.orgRefused("backchannel_logout", u.ID)
		return http.StatusBadRequest
	case err != nil:
		return http.StatusServiceUnavailable
	}
	return 0
}
