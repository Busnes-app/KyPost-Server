package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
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

// orgsReadTimeout bounds one shared read of the organisation list.
const orgsReadTimeout = 30 * time.Second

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
	logoutOrg, signInAgain := "", false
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
	if strings.HasPrefix(claims.SessionID, agentTokensLogoutPrefix) {
		s.applyAgentTokensLogout(w, r, settings.ClientID, claims, gen)
		return
	}
	retain := time.Now().Add(ssoLoginLifetime)
	if claims.ReplayUntil.After(retain) {
		retain = claims.ReplayUntil
	}
	event := sso.NewLogoutEvent(settings.ClientID, claims, retain)
	switch reason := sso.LogoutReason(token); {
	case reason == sso.LogoutOrgNotActive:
		exports := event
		exports.ExportOnly, exports.SignInAgain = true, true
		if s.multiTenant() {
			// The export-only sign-ins it names end whatever the organisation's status says here.
			// Its own record, so that it can still be applied in full.
			if _, _, err := s.applyLogout(r.Context(), exports, claims.JWTID+" export-only", logoutOrg); err != nil {
				s.logger.Error("SSO logout for a stopped organisation: its export-only sign-ins could not be ended; KyIdentity sends it again", "error", err.Error())
				writeUnavailable(w)
				return
			}
		}
		keep, err := s.orgStoppedOrPaused(r.Context(), claims, logoutOrg)
		// Once answered with "kept", the same token ends nothing later either, when the
		// organisation is active again. One that got no such answer still can.
		kept := claims.JWTID + " kept"
		if err == nil && keep {
			_, err = s.ssoLifecycle.RecordLogoutEvent(exports, kept)
		} else if err == nil {
			keep, err = s.ssoLifecycle.LogoutRecorded(event.Issuer, event.ClientID, kept)
		}
		if err != nil {
			// The error can quote an org ID; the line names none.
			s.logger.Error("SSO logout for a stopped organisation or app not applied; KyIdentity sends it again", "error", "the organisation's or the person's status could not be read, or the answer not be recorded")
			writeUnavailable(w)
			return
		}
		if keep {
			if s.loginParamsLimiter != nil {
				s.loginParamsLimiter.refund(s.limiterAddr(r), gen)
			}
			s.logger.Info("SSO back-channel logout: already refused by status, sign-in kept")
			writeJSON(w, http.StatusOK, map[string]any{"status": "org_status_read"})
			return
		}
		signInAgain = true
	case reason == sso.LogoutSignInAgain && s.multiTenant():
		signInAgain = true // ended like any other, but the phone keeps its data
	}

	event.SignInAgain = signInAgain
	revoked, fresh, err := s.applyLogout(r.Context(), event, claims.JWTID, logoutOrg)
	if err != nil {
		s.logger.Error("SSO logout not applied", "error", err.Error())
		writeUnavailable(w)
		return
	}
	if !fresh {
		http.Error(w, "logout token was already used", http.StatusBadRequest)
		return
	}
	if s.loginParamsLimiter != nil {
		s.loginParamsLimiter.refund(s.limiterAddr(r), gen)
	}
	s.logger.Info("SSO back-channel logout applied", "jti", claims.JWTID, "sessions", strconv.Itoa(revoked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// applyLogout ends what event covers and records it, so that it fences a sign-in still under
// way. fresh is false for a token that was recorded before.
//
// The covered sessions end before the token is spent: a failure leaves it unrecorded, so the
// provider's retry is not refused as a replay. A replayed token ends them again, which only
// repeats a logout.
func (s *Server) applyLogout(ctx context.Context, event sso.LogoutEvent, jti, logoutOrg string) (revoked int, fresh bool, err error) {
	if revoked, err = s.revokeSessionsCoveredBy(ctx, event, logoutOrg); err != nil {
		return revoked, false, fmt.Errorf("its sessions could not be ended: %w", err)
	}
	if fresh, err = s.ssoLifecycle.RecordLogoutEvent(event, jti); err != nil || !fresh {
		return revoked, fresh, err
	}
	// Once more after recording, for a sign-in that minted a covered session in between
	// (recorded logouts fence later sign-ins). A failure here is finished by the retry,
	// whose first pass above ends it.
	again, err := s.revokeSessionsCoveredBy(ctx, event, logoutOrg)
	if err != nil {
		return revoked + again, true, fmt.Errorf("recorded, but a racing session could not be ended: %w", err)
	}
	return revoked + again, true, nil
}

// orgStoppedOrPaused decides a logout that came only because the organisation stopped or this
// app was turned off (sso.LogoutOrgNotActive). A phone erases its data when it is told it was
// revoked, and this person has lost nothing of their own, so their sign-ins are kept (true)
// where something else refuses them until it is over: the organisation's status, read now
// rather than at the next poll, or a pause (pauseEvent). Nothing is recorded then. If one of
// them is disabled or signs out later, KyIdentity sends the logout again without the reason.
//
// Otherwise nothing here would refuse them: the app is off for everyone or for the staff
// organisation, which no organisation's status says, and the update that pauses them is
// late or lost; or all of it is over already. The two look the same, so the sign-in ends as
// expired, which erases nothing.
//
// An error is 503, and KyIdentity delivers again.
func (s *Server) orgStoppedOrPaused(ctx context.Context, claims oidcverify.LogoutClaims, org string) (bool, error) {
	if s.multiTenant() {
		if _, held := s.heldEpoch(); held { // the restore reads the list itself, in full
			return false, sso.ErrNativeRestoreHold
		}
	}
	u, err := s.users.GetBySSOSubIssuer(claims.Issuer, claims.Subject)
	switch {
	case errors.Is(err, users.ErrNotFound), errors.Is(err, users.ErrNativeAccountConflict): // as for any logout
	case err != nil:
		return false, err
	case u.Active && u.Paused:
		return true, nil
	}
	if !s.multiTenant() || org == s.staffOrg { // orgServe never refuses the staff organisation
		return false, nil
	}
	// One per member's sign-in arrives, so an organisation already known as stopped is not
	// read again.
	if served, err := s.orgServed(ctx, users.User{OrgID: org}); err == nil && !served {
		return true, nil
	}
	// KyIdentity commits the status, its revision and the logouts in one transaction, and this
	// read begins after the logout arrived, so it can't miss a stop.
	if err := s.pollOrgsShared(ctx); err != nil {
		return false, err
	}
	served, err := s.orgServed(ctx, users.User{OrgID: org})
	return !served, err
}

// agentTokensLogoutPrefix starts the sid of a logout that names no session: KyIdentity
// sends it to KyPost when a person signs out everywhere, "agents.<unix seconds>.<64 hex>".
// A real sid has no dot.
const agentTokensLogoutPrefix = "agents."

// agentTokensCutoff reads such a logout: every token created or renewed at or before until
// ends. The smaller of the sid's time and the token's own decides, never the arrival, so a
// late or repeated delivery ends nothing newer.
func agentTokensCutoff(ev sso.LogoutEvent) (until int64, ok bool) {
	marker, ok := strings.CutPrefix(ev.SessionID, agentTokensLogoutPrefix)
	if !ok {
		return 0, false
	}
	seconds, random, _ := strings.Cut(marker, ".")
	at, err := strconv.ParseUint(seconds, 10, 63)
	if err != nil || at == 0 || !isLowerHex(random, 64) || ev.Subject == "" {
		return 0, false
	}
	return min(int64(at), ev.IssuedAt), true
}

// applyAgentTokensLogout ends the person's AI agent tokens and nothing else: no session,
// phone or pairing.
//
// A token can be written while this runs. Here the logout is recorded and the tokens are
// deleted again; a create or renew writes its token and then looks for the record
// (agentTokenSignedOut). Whichever commits second sees the other.
func (s *Server) applyAgentTokensLogout(w http.ResponseWriter, r *http.Request, clientID string, claims oidcverify.LogoutClaims, gen int64) {
	retain := time.Now().Add(ssoLoginLifetime)
	if claims.ReplayUntil.After(retain) {
		retain = claims.ReplayUntil
	}
	event := sso.NewLogoutEvent(clientID, claims, retain)
	until, ok := agentTokensCutoff(event)
	if !ok {
		http.Error(w, "invalid logout token", http.StatusBadRequest)
		return
	}
	u, err := s.users.GetBySSOSubIssuer(claims.Issuer, claims.Subject)
	known := !errors.Is(err, users.ErrNotFound)
	// A conflict is an account whose ownership is unclear: its tokens may be this person's,
	// so KyIdentity must not hear that they ended.
	if known && (err != nil || s.globalStore == nil) {
		writeUnavailable(w)
		return
	}
	var ended int64
	end := func() bool {
		if !known {
			return true
		}
		n, err := s.globalStore.DeleteAgentTokensCreatedBy(r.Context(), u.ID, until)
		ended += n
		if err != nil {
			s.logger.Error("agent tokens not ended by a sign-out; KyIdentity sends it again", "user_id", u.ID, "error", err.Error())
			writeUnavailable(w)
		}
		return err == nil
	}
	// Before the token is recorded, so a failure can be delivered again.
	if !end() {
		return
	}
	if s.agentTokenHook != nil {
		s.agentTokenHook("record")
	}
	fresh, err := s.ssoLifecycle.RecordLogoutEvent(event, claims.JWTID)
	if err != nil {
		s.logger.Error("SSO logout was not recorded", "error", err.Error())
		http.Error(w, "logout was not committed", http.StatusInternalServerError)
		return
	}
	if !fresh {
		http.Error(w, "logout token was already used", http.StatusBadRequest)
		return
	}
	if !end() { // the next delivery has a new jti and ends them
		return
	}
	if s.loginParamsLimiter != nil {
		s.loginParamsLimiter.refund(s.limiterAddr(r), gen)
	}
	if known {
		s.logger.Info("agent token change", "actor", u.ID, "action", "agent_token.signed_out_everywhere", "target", "agent_token:all", "count", strconv.FormatInt(ended, 10), "result", "ok")
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// agentTokenSignedOut reports whether userID signed out everywhere at or after createdAt.
func (s *Server) agentTokenSignedOut(userID string, createdAt int64) (bool, error) {
	u, err := s.users.Get(userID)
	if err != nil || u.SSOSub == "" {
		return false, err
	}
	return s.ssoLifecycle.AnyLogout(func(ev sso.LogoutEvent) bool {
		until, ok := agentTokensCutoff(ev)
		return ok && ev.Issuer == u.SSOIssuer && ev.Subject == u.SSOSub && createdAt <= until
	})
}

// orgsRead is one pollOrgs that callers wait for together.
type orgsRead struct {
	done chan struct{}
	err  error
}

// pollOrgsShared runs pollOrgs once for every caller waiting for it. Nobody joins a read
// that already began, since it can be older than what the caller was told: they share the
// one after it, so there is never more than one running and one waiting.
func (s *Server) pollOrgsShared(ctx context.Context) error {
	s.orgsReadMu.Lock()
	read := s.orgsReadNext
	first := read == nil
	if first {
		read = &orgsRead{done: make(chan struct{})}
		s.orgsReadNext = read
	}
	s.orgsReadMu.Unlock()
	if first {
		// Not the first caller's context: the others wait for it too.
		go s.runOrgsRead(context.WithoutCancel(ctx), read)
	}
	select {
	case <-read.done:
		return read.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) runOrgsRead(ctx context.Context, read *orgsRead) {
	defer close(read.done)
	s.orgsReadRun.Lock()
	defer s.orgsReadRun.Unlock()
	s.orgsReadMu.Lock()
	s.orgsReadNext = nil // from here on a caller waits for the next one
	s.orgsReadMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, orgsReadTimeout)
	defer cancel()
	read.err = s.pollOrgs(ctx, time.Now())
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
			return json.Unmarshal([]byte(data), &sess) != nil || coversSession(event, sess)
		})
	} else {
		s.sessMu.Lock()
		for token, sess := range s.sessions {
			if sess.SSO.Subject != "" && coversSession(event, sess) {
				delete(s.sessions, token)
				n++
			}
		}
		s.sessMu.Unlock()
	}
	if err != nil {
		return n, err
	}
	if s.multiTenant() && event.Subject != "" && !event.ExportOnly {
		devRevoked, derr := s.revokeNativeDevicesCoveredBy(ctx, event, logoutOrg)
		if derr != nil {
			return n, derr
		}
		n += devRevoked
	}
	return n, nil
}

func coversSession(event sso.LogoutEvent, sess Session) bool {
	sess.SSO.ExportOnly = sess.ExportOnly
	return event.Covers(sess.SSO)
}

// revokeNativeDevicesCoveredBy removes hosted native devices (and pending
// approvals, and browser push subscriptions) of the user bound to event.Issuer/event.Subject that event covers,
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

	removed := 0
	// A user who has never created a per-user state database holds no devices.
	if s.userHasState(u.ID) {
		removed, err = s.revokeLiveDevicesCoveredBy(ctx, u.ID, event)
	}
	if s.betweenLogoutSteps != nil {
		s.betweenLogoutSteps()
	}
	// A phone that was only asked to sign in again has no row any more, and hears now that it
	// was revoked. After the rows, so that one which ends meanwhile isn't missed.
	if !event.SignInAgain {
		if ended := s.nativeFlowStore(); ended == nil {
			err = errors.Join(err, errors.New("global state store unavailable"))
		} else if endedErr := ended.RevokeEndedNativeDevices(ctx, u.ID, event.SessionID, event.IssuedAt, time.Now()); endedErr != nil {
			err = errors.Join(err, fmt.Errorf("revoke ended native devices: %w", endedErr))
		}
	}
	return removed, err
}

// revokeLiveDevicesCoveredBy is the part of revokeNativeDevicesCoveredBy that concerns the
// devices still paired and the browsers' push subscriptions. Caller holds the pairing locks.
func (s *Server) revokeLiveDevicesCoveredBy(ctx context.Context, userID string, event sso.LogoutEvent) (int, error) {
	removed := 0
	var pushErr error // reported, so the logout is delivered again, but the devices end first
	err := s.withUserStoreForRevocation(userID, func(store *state.Store) error {
		pushErr = store.EndNotificationSubscriptions(func(sub state.NotificationSubscription) bool {
			return event.Covers(subscriptionSSOIdentity(sub))
		})
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			return err
		}
		for _, dev := range devices {
			if !nativeDeviceCoveredByLogout(dev, event) {
				continue
			}
			if dev.UserID == "" {
				dev.UserID = userID
			}
			if err := s.recordEndedNativeDevice(ctx, event.SignInAgain, dev); err != nil {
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
		err = nil
	}
	return removed, errors.Join(err, pushErr)
}

func subscriptionSSOIdentity(sub state.NotificationSubscription) sso.SessionIdentity {
	return sso.SessionIdentity{
		Issuer:    sub.SSOIssuer,
		ClientID:  sub.SSOClientID,
		Subject:   sub.SSOSubject,
		SessionID: sub.SSOSID,
		IssuedAt:  time.Unix(sub.SSOIssuedAt, 0),
	}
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
