package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Device approval (#516). A device that redeems a web-minted pairing token is
// held here, PENDING, instead of being written to the account: it has no row in
// native_devices, so deviceAuthFromRequest cannot find it, and it gets no mail,
// contacts, push or App Pull until the signed-in user approves it. The token is
// a bearer credential that can leak to another app (implicit VIEW intent,
// screenshots), so redeeming it proves nothing about WHO redeemed it.
//
// Memory only, on purpose: a restart drops every pending device, which is the
// safe direction, and expiry needs no sweeper — an entry past its deadline is
// ignored and deleted the next time the map is touched. Guarded by pairingMu,
// which already serializes registration with credential revocation.
//
// There is no switch, env var or setting that skips this. Only a token minted
// with the signed `direct` claim registers immediately, and only native sign-on
// and review pairing mint one: both return the token in the HTTP response to
// the client that just proved the account credential, so it never travels as
// a link. See docs/device-approval.md.

const (
	// pendingDeviceTTL bounds how long a pending device waits for approval and
	// how long an approved outcome stays readable at the status endpoint.
	pendingDeviceTTL = 5 * time.Minute
	// pendingApproveClaimTTL bounds how long an in-flight approval claims a
	// pending entry before another replica may reclaim or deny it.
	pendingApproveClaimTTL = 30 * time.Second
	// maxPendingDevicesPerUser caps entries one account can hold. Each needs a
	// fresh step-up-minted token, so this only bounds memory.
	maxPendingDevicesPerUser = 5
	// pendingPollSeconds is the poll interval the status endpoint advertises.
	pendingPollSeconds = 3
)

type pendingDevice struct {
	OwnerID      string             `json:"ownerId"`
	SubscriberID string             `json:"subscriberId"`
	Device       state.NativeDevice `json:"device"` // carries only the secret's hash
	// EncryptionEnrolled is the register request's value, applied on approval.
	EncryptionEnrolled *bool     `json:"encryptionEnrolled,omitempty"`
	OSVersion          string    `json:"osVersion"`
	RequestIP          string    `json:"requestIp"`
	ApprovalCode       string    `json:"approvalCode"`
	RequestedAt        time.Time `json:"requestedAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	// ApprovingUntil claims the entry for one approval across replicas while it
	// is persisted; once past this time the claim is stale and reclaimable.
	ApprovingUntil time.Time `json:"approvingUntil,omitempty"`
	// ApprovedID is set once approved: the id the device was persisted under,
	// which differs from the pending id when the upsert merged it into an
	// existing row. The entry stays until ExpiresAt so the device can read it.
	ApprovedID string `json:"approvedId,omitempty"`
	// SSO carries the hosted SSO session identity across JSON/Postgres storage
	// (state.NativeDevice's SSO fields are json:"-").
	SSO *sso.SessionIdentity `json:"sso,omitempty"`
}

func (p pendingDevice) approving(now time.Time) bool {
	return !p.ApprovingUntil.IsZero() && now.Before(p.ApprovingUntil)
}

// Pending devices live in memory (callers hold pairingMu), or on PostgreSQL as
// auth_challenges rows, so a device registering through one replica is approved from a
// browser on another. Every change is an atomic edit (pendingEdit).

// pendingGet returns the live entry for id. Caller holds pairingMu.
func (s *Server) pendingGet(id string, now time.Time) (pendingDevice, bool) {
	var out pendingDevice
	ok := s.pendingEdit(id, now, func(p *pendingDevice, found bool) (rowEdit, bool) {
		out = *p
		return rowKeep, found
	})
	return out, ok
}

// pendingEdit applies edit to the live entry for id atomically, deleting an expired one on
// the way. Caller holds pairingMu.
func (s *Server) pendingEdit(id string, now time.Time, edit func(p *pendingDevice, found bool) (rowEdit, bool)) bool {
	live := func(p *pendingDevice, found bool) (rowEdit, bool) {
		if found && !now.Before(p.ExpiresAt) {
			_, _ = edit(&pendingDevice{}, false)
			return rowDrop, false
		}
		return edit(p, found)
	}
	if s.shared != nil {
		return editRow(s.shared, "pending", id, live)
	}
	p, found := s.pendingDevices[id]
	var v pendingDevice
	if found {
		v = *p
	}
	action, verdict := live(&v, found)
	switch action {
	case rowWrite:
		s.pendingDevices[id] = &v
	case rowDrop:
		delete(s.pendingDevices, id)
	}
	return verdict
}

// pendingPut records a new entry. Caller holds pairingMu.
func (s *Server) pendingPut(p pendingDevice) error {
	if s.shared != nil {
		return putRow(s.shared, "pending", p.Device.DeviceID, p.OwnerID, p, p.ExpiresAt, false)
	}
	if s.pendingDevices == nil {
		s.pendingDevices = map[string]*pendingDevice{}
	}
	s.pendingDevices[p.Device.DeviceID] = &p
	return nil
}

// pendingForUser returns userID's live entries still awaiting approval, purging expired
// ones on the way. Caller holds pairingMu.
func (s *Server) pendingForUser(userID string, now time.Time) ([]pendingDevice, error) {
	var out []pendingDevice
	if s.shared != nil {
		ctx, cancel := sharedContext()
		defer cancel()
		rows, err := s.shared.UserChallenges(ctx, "pending:", userID)
		if err != nil {
			return nil, err
		}
		for _, data := range rows {
			var p pendingDevice
			if json.Unmarshal(data, &p) == nil && now.Before(p.ExpiresAt) && p.ApprovedID == "" {
				out = append(out, p)
			}
		}
		return out, nil
	}
	for id := range s.pendingDevices {
		if p, ok := s.pendingGet(id, now); ok && p.OwnerID == userID && p.ApprovedID == "" {
			out = append(out, p)
		}
	}
	return out, nil
}

// dropPendingDevicesLocked forgets every pending device of userID, for
// credential revocation. Caller holds pairingMu.
func (s *Server) dropPendingDevicesLocked(userID string) {
	if s.shared != nil {
		ctx, cancel := sharedContext()
		defer cancel()
		_ = s.shared.DropUserChallenges(ctx, "pending:", userID)
		return
	}
	for id, p := range s.pendingDevices {
		if p.OwnerID == userID {
			delete(s.pendingDevices, id)
		}
	}
}

// newApprovalCode is a 6-digit code shown on the device and in the web prompt,
// so the user can tell their own device's request from one made by whoever
// else redeemed the link.
func newApprovalCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// dropPendingDevicesCoveredByLocked drops pending devices of userID covered by event.
// Caller holds pairingMu.
func (s *Server) dropPendingDevicesCoveredByLocked(userID string, event sso.LogoutEvent) error {
	now := time.Now().UTC()
	entries, err := s.pendingForUser(userID, now)
	if err != nil {
		return err
	}
	for _, p := range entries {
		covered := false
		if p.SSO != nil && p.SSO.Subject != "" {
			covered = event.Covers(*p.SSO)
		} else if event.SessionID == "" && !p.RequestedAt.After(time.Unix(event.IssuedAt, 0)) {
			covered = true
		}
		if covered {
			s.pendingEdit(p.Device.DeviceID, now, func(*pendingDevice, bool) (rowEdit, bool) { return rowDrop, true })
		}
	}
	return nil
}

// holdPendingDevice records device as pending and answers 202. Caller holds
// pairingMu and has consumed the pairing token's nonce.
func (s *Server) holdPendingDevice(w http.ResponseWriter, r *http.Request, ownerID, subscriberID string, device state.NativeDevice, rawSecret string, req nativeRegisterRequest, ssoID *sso.SessionIdentity) {
	now := time.Now().UTC()
	if p, ok := s.pendingGet(device.DeviceID, now); ok && (p.OwnerID != ownerID || p.ApprovedID == "") {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "a pairing request for this device is already waiting for approval"})
		return
	}
	waiting, err := s.pendingForUser(ownerID, now)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if len(waiting) >= maxPendingDevicesPerUser {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "too many devices are waiting for approval; approve or deny them first"})
		return
	}
	code, err := newApprovalCode()
	if err != nil {
		http.Error(w, "failed to mint approval code", http.StatusInternalServerError)
		return
	}
	p := pendingDevice{
		OwnerID:            ownerID,
		SubscriberID:       subscriberID,
		Device:             device,
		EncryptionEnrolled: req.EncryptionEnrolled,
		OSVersion:          clampField(req.OSVersion, maxDeviceTextLen),
		RequestIP:          "",
		ApprovalCode:       code,
		RequestedAt:        now,
		ExpiresAt:          now.Add(pendingDeviceTTL),
		SSO:                ssoID,
	}
	// The same device ID re-registering after its approval replaces the old entry.
	s.pendingEdit(device.DeviceID, now, func(*pendingDevice, bool) (rowEdit, bool) { return rowDrop, true })
	if err := s.pendingPut(p); err != nil {
		writeUnavailable(w)
		return
	}
	s.logger.Info("native device pairing awaiting approval", "user_id", ownerID, "device_id", device.DeviceID)
	writeJSON(w, http.StatusAccepted, map[string]any{
		// ok/synced false: a client that predates approval reads this as a
		// failed registration instead of a paired device.
		"ok":                  false,
		"synced":              false,
		"status":              "pending",
		"error":               "approve this device on the web page that showed the pairing code",
		"deviceId":            device.DeviceID,
		"deviceSecret":        rawSecret,
		"approvalCode":        code,
		"expiresAt":           p.ExpiresAt.Format(time.RFC3339),
		"statusEndpoint":      s.nativeEndpoint("/api/notifications/native/pairing-status"),
		"pollIntervalSeconds": pendingPollSeconds,
	})
}

func (s *Server) nativeEndpoint(path string) string {
	base := s.pairingBaseURL()
	if base == "" {
		return ""
	}
	return strings.TrimRight(base, "/") + path
}

// handleNativePairingStatus tells a device whether it was approved. It
// authenticates with the device's own id and secret: a pending entry is
// checked first, then the paired-device list (deviceAuthFromRequest), so a
// device that polls after its pending entry expired still learns it was
// approved. Denied, expired and unknown are deliberately one answer, 410.
func (s *Server) handleNativePairingStatus(w http.ResponseWriter, r *http.Request) {
	deviceID, deviceSecret := deviceCredentialsFromRequest(r)
	if deviceID != "" && deviceSecret != "" {
		s.pairingMu.Lock()
		entry, found := s.pendingGet(deviceID, time.Now().UTC())
		s.pairingMu.Unlock()
		if found {
			okSecret, err := users.VerifyDeviceSecret(r.Context(), entry.Device.SecretHash, deviceSecret)
			if err != nil {
				writeKDFBusy(w)
				return
			}
			if okSecret && entry.ApprovedID == "" {
				writeJSON(w, http.StatusAccepted, map[string]any{
					"status":              "pending",
					"approvalCode":        entry.ApprovalCode,
					"expiresAt":           entry.ExpiresAt.Format(time.RFC3339),
					"pollIntervalSeconds": pendingPollSeconds,
				})
				return
			}
			if okSecret {
				s.writeApprovedStatus(w, entry.OwnerID, entry.ApprovedID, entry.Device.Transport)
				return
			}
		}
	}
	userID, device, ok, retryAfter := s.deviceAuthFromRequest(r)
	if !ok {
		if retryAfter != 0 {
			writeDeviceAuthFailure(w, retryAfter)
			return
		}
		writeJSON(w, http.StatusGone, map[string]any{
			"status": "rejected",
			"error":  "this pairing was denied or has expired; scan a new pairing code",
		})
		return
	}
	s.writeApprovedStatus(w, userID, device.DeviceID, device.Transport)
}

func (s *Server) writeApprovedStatus(w http.ResponseWriter, userID, deviceID, transport string) {
	store, err := s.userStore(userID)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, s.withRelayIdentity(map[string]any{
		"ok":           true,
		"synced":       true,
		"status":       "approved",
		"deviceId":     deviceID,
		"deliveryMode": store.NativeDeliveryMode(),
		"pullEndpoint": s.nativeEndpoint("/api/notifications/native/pull"),
		"transport":    transport,
	}))
}

// handleNativePendingDevices lists the signed-in user's devices awaiting
// approval, with what a user needs to recognise their own: model, OS, the
// request IP and the approval code the device shows.
func (s *Server) handleNativePendingDevices(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	s.pairingMu.Lock()
	entries, err := s.pendingForUser(ac.UserID, time.Now().UTC())
	if err != nil {
		s.pairingMu.Unlock()
		writeUnavailable(w)
		return
	}
	out := make([]map[string]any, 0, len(entries))
	for _, p := range entries {
		out = append(out, map[string]any{
			"deviceId":     p.Device.DeviceID,
			"deviceName":   p.Device.DeviceName,
			"platform":     p.Device.Platform,
			"osVersion":    p.OSVersion,
			"appVersion":   p.Device.AppVersion,
			"userAgent":    p.Device.UserAgent,
			"requestIp":    p.RequestIP,
			"approvalCode": p.ApprovalCode,
			"requestedAt":  p.RequestedAt.Format(time.RFC3339),
			"expiresAt":    p.ExpiresAt.Format(time.RFC3339),
		})
	}
	s.pairingMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"pending": out})
}

// handleNativePendingApprove writes the signed-in user's pending device to the
// account. Another user's id answers exactly like an unknown one.
func (s *Server) handleNativePendingApprove(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	// Approving persists a device credential that outlives the session, so a
	// plain or stale session may not approve one. Empty body, {} and
	// {"pageStepUp":true} check the Security page's own step-up; explicit
	// {"pageStepUp":false}, authSecret or X-Kypost-Step-Up falls through to
	// confirmActor so a user whose page step-up lapsed while scanning can
	// re-confirm without losing the pending entry.
	var cred struct {
		AuthSecret string `json:"authSecret"`
		PageStepUp *bool  `json:"pageStepUp"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&cred); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	usePageStepUp := cred.PageStepUp != nil && *cred.PageStepUp ||
		(cred.PageStepUp == nil && cred.AuthSecret == "" && r.Header.Get(stepUpHeader) == "")
	if usePageStepUp {
		fresh, err := s.stepUpFresh(r, securityPageStepUpWindow)
		if err != nil {
			writeUnavailable(w)
			return
		}
		if !fresh {
			writeStepUpRequired(w)
			return
		}
	} else if !s.confirmActor(w, r, ac.UserID, cred.AuthSecret) {
		return
	}
	id := strings.TrimSpace(r.PathValue("deviceId"))
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	// Through the device write: a revocation on another replica waits for it, or runs first.
	release, err := s.holdUserPairing(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	defer release()
	stands, err := s.proofStands(r.Context(), ac.UserID, proof)
	if err == nil && stands {
		stands, err = s.sessionStands(r, ac.UserID, usePageStepUp)
	}
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if !stands {
		s.refuseLapsedProof(w, r) // a device still waiting goes on waiting
		return
	}
	// Claim the entry first: of two approvals racing on two replicas, one persists the device.
	claimAt := time.Now().UTC()
	var p pendingDevice
	if !s.pendingEdit(id, claimAt, func(v *pendingDevice, found bool) (rowEdit, bool) {
		if !found || v.OwnerID != ac.UserID || v.ApprovedID != "" || v.approving(claimAt) {
			return rowKeep, false
		}
		v.ApprovingUntil = claimAt.Add(pendingApproveClaimTTL)
		p = *v
		return rowWrite, true
	}) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no device with that id is waiting for approval; it may have expired"})
		return
	}
	drop := func() {
		s.pendingEdit(id, time.Now().UTC(), func(*pendingDevice, bool) (rowEdit, bool) { return rowDrop, true })
	}
	// waitOn gives the claim back: after a fault the phone goes on waiting for its approval.
	waitOn := func() {
		s.pendingEdit(id, time.Now().UTC(), func(v *pendingDevice, found bool) (rowEdit, bool) {
			if !found {
				return rowKeep, false
			}
			v.ApprovingUntil = time.Time{}
			return rowWrite, true
		})
	}
	// Revocation rotates the subscriber id and drops pending entries under this
	// lock; recheck anyway, as register does, so nothing minted before a
	// revocation is written after it.
	u, err := s.users.Get(ac.UserID)
	gone := errors.Is(err, users.ErrNotFound)
	var store *state.Store
	if err == nil {
		store, err = s.userStore(ac.UserID)
	}
	if err != nil && !gone {
		waitOn()
		writeUnavailable(w)
		return
	}
	if gone || !u.Active || store.SubscriberID() != p.SubscriberID {
		drop()
		writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing request is no longer valid; pair the device again"})
		return
	}
	if s.multiTenant() {
		if !s.hostedSSOIdentityValidForUser(p.SSO, u) {
			drop()
			writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing request is no longer valid; pair the device again"})
			return
		}
		applyDeviceSSOIdentity(&p.Device, p.SSO)
		loggedOut, lerr := s.ssoLifecycle.LoggedOut(deviceSSOIdentity(p.Device))
		if lerr != nil {
			waitOn()
			writeUnavailable(w)
			return
		}
		if loggedOut {
			drop()
			writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing request is no longer valid; pair the device again"})
			return
		}
	}
	if s.nativeApproveBeforePersist != nil {
		s.nativeApproveBeforePersist()
	}
	answer := &codeWriter{ResponseWriter: w}
	registeredID, devices, ok := s.persistNativeDevice(answer, r, store, ac.UserID, p.SubscriberID, p.Device, p.EncryptionEnrolled)
	switch {
	case ok:
	case answer.code >= 500:
		waitOn() // approving again writes the same device; a denial removes one that was written
		return
	default:
		drop()
		return
	}
	// The outcome stays readable for a full window after approval. A merge
	// into an existing row (same push token) gives the device another id, and
	// this entry is the only place the device can learn it.
	approvedAt := time.Now().UTC()
	if !s.pendingEdit(id, approvedAt, func(v *pendingDevice, found bool) (rowEdit, bool) {
		if !found {
			return rowKeep, false
		}
		v.ApprovedID, v.ApprovingUntil, v.ExpiresAt = registeredID, time.Time{}, approvedAt.Add(pendingDeviceTTL)
		return rowWrite, true
	}) {
		s.logger.Error("native device approved but pending record update failed", "user_id", ac.UserID, "device_id", registeredID)
		writeUnavailable(w)
		return
	}
	s.logger.Info("native device pairing approved", "user_id", ac.UserID, "device_id", registeredID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deviceId": registeredID, "devices": devices})
}

// codeWriter remembers which answer was written.
type codeWriter struct {
	http.ResponseWriter
	code int
}

func (a *codeWriter) WriteHeader(code int) {
	a.code = code
	a.ResponseWriter.WriteHeader(code)
}

// handleNativePendingDeny deletes the signed-in user's pending device at once,
// revoking any persisted credential left behind by an interrupted approval.
func (s *Server) handleNativePendingDeny(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	id := strings.TrimSpace(r.PathValue("deviceId"))
	removedIDs, done := s.denyPendingDeviceLocked(w, r, ac.UserID, id)
	if !done {
		return
	}
	if len(removedIDs) > 0 {
		if err := s.revokeNativeSetupSessionsForDevices(r.Context(), ac.UserID, removedIDs...); err != nil {
			s.logger.Error("native device denial failed to revoke setup session", "user_id", ac.UserID, "device_id", id, "error", err.Error())
			http.Error(w, "failed to revoke pending device", http.StatusInternalServerError)
			return
		}
	}
	s.logger.Info("native device pairing denied", "user_id", ac.UserID, "device_id", id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) denyPendingDeviceLocked(w http.ResponseWriter, r *http.Request, userID, id string) ([]string, bool) {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	// Serialize denial against in-flight approval and revocation across replicas.
	release, err := s.holdUserPairing(r.Context(), userID)
	if err != nil {
		writeUnavailable(w)
		return nil, false
	}
	defer release()
	denyAt := time.Now().UTC()
	p, found := s.pendingGet(id, denyAt)
	if !found || p.OwnerID != userID || p.ApprovedID != "" || p.approving(denyAt) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no device with that id is waiting for approval; it may have expired"})
		return nil, false
	}
	removedIDs, err := s.revokePendingDevice(userID, p.Device.SecretHash)
	if err != nil {
		s.logger.Error("native device denial failed to revoke persisted credential", "user_id", userID, "device_id", id, "error", err.Error())
		http.Error(w, "failed to revoke pending device", http.StatusInternalServerError)
		return nil, false
	}
	if !s.pendingEdit(id, denyAt, func(v *pendingDevice, found bool) (rowEdit, bool) {
		if !found || v.OwnerID != userID || v.ApprovedID != "" || v.approving(denyAt) {
			return rowKeep, false
		}
		return rowDrop, true
	}) {
		writeUnavailable(w)
		return nil, false
	}
	return removedIDs, true
}

// revokePendingDevice removes any persisted native device carrying secretHash
// for userID, handling an approval that persisted the device before failing to
// update its pending record. Matching on SecretHash avoids disturbing any
// already-paired device with a different credential. Caller holds pairingMu.
func (s *Server) revokePendingDevice(userID, secretHash string) ([]string, error) {
	if secretHash == "" {
		return nil, nil
	}
	store, err := s.userStore(userID)
	if err != nil {
		return nil, err
	}
	devices, err := store.ListNativeDevicesStrict()
	if err != nil {
		return nil, err
	}
	var removedIDs []string
	for _, d := range devices {
		if subtle.ConstantTimeCompare([]byte(d.SecretHash), []byte(secretHash)) != 1 {
			continue
		}
		if d.SSOIssuer != "" { // a denied QR pairing never held anything to erase: 410 (handleNativePairingStatus)
			if d.UserID == "" {
				d.UserID = userID
			}
			if err := s.recordRevokedNativeDevice(context.Background(), d); err != nil {
				return removedIDs, err
			}
		}
		removed, err := s.removeRevokedNativeDevice(context.Background(), store, d)
		if err != nil {
			return removedIDs, err
		}
		if removed {
			s.userMu.Lock()
			delete(s.deviceIndex, d.DeviceID)
			s.userMu.Unlock()
			removedIDs = append(removedIDs, d.DeviceID)
		}
	}
	return removedIDs, nil
}
