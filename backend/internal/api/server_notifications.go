// Web push, native device pairing, the App Pull queue, and the HMAC pairing
// tokens that gate them (also used by pickup links and PGP QR key exchange —
// see pickup_handlers.go and pgp_qr_handlers.go).
//
// handleNotificationPreferences leads the file rather than sitting with the
// other per-user preference handlers in server.go, because it is read and
// written by the same subscription flow as everything below it.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type notificationSubscriptionPayload struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		Auth   string `json:"auth"`
		P256DH string `json:"p256dh"`
	} `json:"keys"`
}

type notificationTestPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// Field bounds for anything a registration persists and the poller later
// carries into a delivery attempt.
//
// The body limit on these handlers is 1 MiB, which is the bound on ONE request.
// It is not a bound on what gets stored: every one of these fields was written
// verbatim at whatever length the caller chose, up to that limit, and then read
// back on every poll tick — a push endpoint URL is dialled, a device name and
// user agent are returned by the devices listing. Generous against real values
// (a push endpoint URL is a few hundred bytes; the RFC 8291 keys are fixed-size
// base64), tight against a caller filling the store with the largest values the
// body limit allows.
const (
	maxPushEndpointLen = 2048
	maxPushKeyLen      = 256
	maxDeviceTokenLen  = 4096
	maxDeviceTextLen   = 256
)

// Every character an FCM or APNs device token can contain, and nothing that is
// URL syntax. A superset of the relays' per-provider formats (apnsToken,
// fcmToken in push-relay-shared/push-relay-common.ts), which are stricter: no
// `.`, and hex only for APNs;
// UnifiedPush endpoints are URLs and are validated by their own check instead.
var nativePushTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)

// clampField trims s and cuts it to max bytes. Used on stored metadata (user
// agent, device name, app version) where over-length is not worth refusing the
// registration over — unlike the credential fields, which are rejected outright
// because a truncated one would be silently wrong.
func clampField(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

func (s *Server) handleNotificationVAPIDPublicKey(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	publicKey := strings.TrimSpace(s.cfg.Notifications.PublicKey)
	s.cfgMu.RUnlock()
	if publicKey == "" {
		http.Error(w, "notification public key not configured", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": publicKey})
}

func (s *Server) handleNotificationSubscriptions(w http.ResponseWriter, r *http.Request) {
	store, err := s.storeFor(r)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodPost:
		var payload notificationSubscriptionPayload
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
			http.Error(w, "invalid subscription payload", http.StatusBadRequest)
			return
		}
		payload.Endpoint = strings.TrimSpace(payload.Endpoint)
		payload.Keys.Auth = strings.TrimSpace(payload.Keys.Auth)
		payload.Keys.P256DH = strings.TrimSpace(payload.Keys.P256DH)
		if payload.Endpoint == "" || payload.Keys.Auth == "" || payload.Keys.P256DH == "" {
			http.Error(w, "endpoint and keys are required", http.StatusBadRequest)
			return
		}
		if len(payload.Endpoint) > maxPushEndpointLen || len(payload.Keys.Auth) > maxPushKeyLen || len(payload.Keys.P256DH) > maxPushKeyLen {
			http.Error(w, "endpoint or keys are too long", http.StatusBadRequest)
			return
		}
		// Screened exactly like the UnifiedPush endpoint already is. This is a
		// user-supplied URL the poller later POSTs to, and it had only a
		// non-empty check — so it was an authenticated SSRF into the
		// deployment's private network, with POST /api/notifications/test
		// returning sent/failed/removedStale as a three-state oracle. The
		// netguard predicate lives in its own package precisely because a
		// security check with two homes gets fixed in one of them; this was the
		// third home.
		if err := processor.ValidateUnifiedPushEndpointURL(payload.Endpoint); err != nil {
			// Constant, for the reason the native-register path already gives:
			// the detail distinguished a nonexistent host from one that resolved
			// into RFC1918, named that address, and (via net.DNSError) named the
			// resolver too. The full error goes to the log.
			s.logger.Info("push endpoint refused", "error", err.Error())
			http.Error(w, "invalid push endpoint", http.StatusBadRequest)
			return
		}
		if err := processor.ValidateWebPushKeys(payload.Keys.P256DH, payload.Keys.Auth); err != nil {
			s.logger.Info("push keys refused", "error", err.Error())
			http.Error(w, "invalid push keys", http.StatusBadRequest)
			return
		}

		sub := state.NotificationSubscription{
			Endpoint:  payload.Endpoint,
			Auth:      payload.Keys.Auth,
			P256DH:    payload.Keys.P256DH,
			UserAgent: "",
			// To the nanosecond: it also tells this write from the next one (EndNotificationSubscription).
			UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}
		// Also makes room: ended ones no longer count against the cap.
		if _, err := store.LiveNotificationSubscriptions(s.multiTenant(), time.Now()); err != nil {
			http.Error(w, "failed to read notification subscriptions", http.StatusServiceUnavailable)
			return
		}
		live, err := s.storeSessionSubscription(r, store, &sub)
		if err != nil {
			// 409, not 500: the request is well-formed and the server is fine
			// — this account is simply at its cap and has to unsubscribe
			// something before adding another. Refreshing a subscription that
			// already exists never hits this.
			if errors.Is(err, state.ErrRegistrationLimit) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error": fmt.Sprintf("this account already has the maximum of %d push subscriptions; remove one first", state.MaxNotificationSubscriptions),
				})
				return
			}
			http.Error(w, "failed to persist notification subscription", http.StatusServiceUnavailable)
			return
		}
		if s.pushStoredHook != nil {
			s.pushStoredHook()
		}
		// Not every end of a session takes the lock a sign-out takes: look once more.
		if live {
			if _, _, live = s.sessionOf(r); !live {
				_, _ = store.EndNotificationSubscription(sub) // a newer sign-in may have stored it since
			}
		}
		if !live {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		subs, err := store.ListNotificationSubscriptionsStrict()
		if err != nil {
			http.Error(w, "failed to read notification subscriptions", http.StatusServiceUnavailable)
			return
		}
		count := len(subs)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscriptions": count})
	case http.MethodDelete:
		var payload struct {
			Endpoint string `json:"endpoint"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
			http.Error(w, "invalid unsubscribe payload", http.StatusBadRequest)
			return
		}
		endpoint := strings.TrimSpace(payload.Endpoint)
		if endpoint == "" {
			http.Error(w, "endpoint is required", http.StatusBadRequest)
			return
		}
		removed, err := store.RemoveNotificationSubscription(endpoint)
		if err != nil {
			http.Error(w, "failed to remove notification subscription", http.StatusInternalServerError)
			return
		}
		subs, err := store.ListNotificationSubscriptionsStrict()
		if err != nil {
			http.Error(w, "failed to read notification subscriptions", http.StatusServiceUnavailable)
			return
		}
		count := len(subs)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed, "subscriptions": count})
	}
}

// storeSessionSubscription stores sub under r's session, if that is still live, and reports
// whether it was. A sign-out takes the same lock (signOutSession).
func (s *Server) storeSessionSubscription(r *http.Request, store *state.Store, sub *state.NotificationSubscription) (live bool, err error) {
	ac, ok := authFromContext(r)
	if !ok {
		return false, nil
	}
	release, err := s.holdUserPairing(r.Context(), ac.UserID)
	if err != nil {
		return false, err
	}
	defer release()
	sess, token, live := s.sessionOf(r)
	if !live {
		return false, nil
	}
	sub.SessionMark = sessionMark(token)
	// A hosted one ends 30 days after its sign-in, so it always has one. KyIdentity's token has a
	// positive time (sso.Provider); a session without one began when it was minted.
	sub.SSOIssuedAt = sess.IssuedAt.Unix()
	if sess.SSO.Subject != "" {
		sub.SSOIssuer, sub.SSOClientID, sub.SSOSubject = sess.SSO.Issuer, sess.SSO.ClientID, sess.SSO.Subject
		sub.SSOSID = sess.SSO.SessionID
		if at := sess.SSO.IssuedAt.Unix(); at > 0 {
			sub.SSOIssuedAt = at
		}
	}
	return true, store.UpsertNotificationSubscription(*sub)
}

func (s *Server) handleNotificationTest(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	// Parse before metering. The cooldown used to be consumed here, above a
	// decode whose error was discarded — so a truncated or malformed body fell
	// through to the zero value, sent the default notification, and left the
	// caller unable to retry the request they actually meant until the cooldown
	// expired. A request the server refuses must not cost the caller their turn.
	//
	// An empty body stays valid (io.EOF): both fields have defaults below.
	var payload notificationTestPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid test notification payload", http.StatusBadRequest)
		return
	}

	// Metered before any work. This handler dispatches to every registration the
	// account has, serially, each with its own network timeout — so without a
	// meter it is an authenticated user's switch for making the server spend
	// unbounded time on outbound requests to destinations they chose.
	if allowed, retryAfter := s.notificationTestCooldown.allow(ac.UserID); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":             "a test notification was just sent; try again shortly",
			"retryAfterSeconds": int(retryAfter.Seconds()) + 1,
		})
		return
	}
	store, err := s.storeFor(r)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	title := strings.TrimSpace(payload.Title)
	body := strings.TrimSpace(payload.Body)
	if title == "" {
		title = brand.Name() + " Test Notification"
	}
	if body == "" {
		body = "Push delivery is working across all subscribed devices."
	}

	// A test notification's only job is to prove delivery, so it lands the user
	// back on the settings that configure it — a tab on Configuration.
	message := map[string]any{
		"title": title,
		"body":  body,
		"url":   "/config?tab=notifications",
		"tag":   "kypost-test",
	}
	payloadBytes, err := json.Marshal(message)
	if err != nil {
		http.Error(w, "failed to serialize notification payload", http.StatusInternalServerError)
		return
	}

	subs, err := store.LiveNotificationSubscriptions(s.multiTenant(), time.Now())
	if err != nil {
		http.Error(w, "failed to read notification subscriptions", http.StatusServiceUnavailable)
		return
	}
	sent := 0
	failed := 0
	removed := 0
	if len(subs) > 0 {
		// Read under cfgMu like every other s.cfg access. These two were bare
		// field reads racing PUT /api/config's write — benign-looking because
		// they are strings, but a torn read of a key path is a push that fails
		// for no discoverable reason.
		s.cfgMu.RLock()
		vapidPublic := s.cfg.Notifications.PublicKey
		vapidKeyPath := s.cfg.Notifications.PrivateKeyPath
		s.cfgMu.RUnlock()
		outcome, err := processor.SendWebPushTo(r.Context(), store, subs, vapidPublic, vapidKeyPath, 3600, payloadBytes, nil)
		if err != nil {
			http.Error(w, "failed to load notification private key", http.StatusInternalServerError)
			return
		}
		sent = outcome.Sent
		failed = outcome.Failed
		removed = outcome.Removed
	}

	nativeDevices, err := store.ListNativeDevicesStrict()
	if err != nil {
		http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
		return
	}
	nativeSent := 0
	nativeFailed := 0
	nativeRemoved := 0
	nativeError := ""
	if len(nativeDevices) > 0 {
		nativeMessage := processor.NativePushMessage{
			Title: title,
			Body:  body,
			Data:  map[string]string{"url": "/config?tab=notifications"},
			Org:   ac.OrgID,
		}
		outcome, err := processor.SendNativePush(r.Context(), s.nativePushDispatcher, s.health, store, nativeMessage, func(device state.NativeDevice, platform string, sendErr error) {
			// "sent_via", not "sender" — this names the delivery path, not an
			// email's From address. See the matching note in processor/poller.go.
			s.logger.Error("test native notification failed", "device_id", strings.TrimSpace(device.DeviceID), "platform", platform, "sent_via", "relay", "error", sendErr.Error())
		})
		if outcome.Queued {
			// App Pull mode: queue the test for the device to fetch over HTTP
			// instead of dispatching through the relay/Firebase.
			if err != nil {
				nativeError = "failed to queue pull notification: " + err.Error()
				s.logger.Error("test native pull notification failed", "error", err.Error())
			} else {
				nativeSent = outcome.Sent
			}
		} else {
			nativeSent = outcome.Sent
			nativeFailed = outcome.Failed
			nativeRemoved = outcome.Removed
		}
	}

	resp := map[string]any{
		"ok":                  failed == 0 && nativeFailed == 0 && nativeError == "",
		"subscriptions":       len(subs),
		"sent":                sent,
		"failed":              failed,
		"removedStale":        removed,
		"activeSubscriptions": len(subs),
		"nativeDevices":       len(nativeDevices),
		"nativeSent":          nativeSent,
		"nativeFailed":        nativeFailed,
		"nativeRemovedStale":  nativeRemoved,
	}
	if nativeError != "" {
		resp["nativeError"] = nativeError
	}
	writeJSON(w, http.StatusOK, resp)
}

// nativePairingTokenTTL is the validity window for a native-device pairing
// token, shared by the token-minting call site (handleNotificationPairing)
// and the nonce-consumption TTL in handleNotificationNativeRegister — a
// single constant so the two can't drift out of sync.
const nativePairingTokenTTL = 90 * time.Second

func (s *Server) handleNotificationPairing(w http.ResponseWriter, r *http.Request) {
	ac, okAuth := authFromContext(r)
	if !okAuth {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	proof, err := s.stampProof(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	// The token mints a device credential that outlives the session, so a
	// session alone may not ask for one. PageStepUp leans on the Security
	// page's own step-up (credential and second factor) instead; a stale one
	// is refused before confirmActor, so it costs no throttle strike and
	// mints no KySignOn challenge.
	var cred struct {
		AuthSecret string `json:"authSecret"`
		PageStepUp bool   `json:"pageStepUp"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&cred); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if cred.PageStepUp {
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
	var ssoID *sso.SessionIdentity
	if s.multiTenant() {
		sess, _, ok := s.sessionOf(r)
		if !ok || !completeSSOIdentity(&sess.SSO) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		id := sess.SSO
		ssoID = &id
	}
	store, subscriberID, ok := s.provenPairingSubscriber(r.Context(), w, ac.UserID, proof,
		func() (bool, error) { return s.sessionStands(r, ac.UserID, cred.PageStepUp) },
		func() { s.refuseLapsedProof(w, r) })
	if ok {
		s.writePairingResponseWithSSO(w, store, ac.UserID, subscriberID, proof, false, ssoID)
	}
}

// provenPairingSubscriber is pairingSubscriber for a caller whose proof was checked after
// proof (stampProof) was read. It holds the user's pairing lock, as a revocation does on every
// replica, and calls refuse once the proof no longer stands or still, when set, says that what
// the caller checked beside it is over. The ID handed out is the one proof was read with.
func (s *Server) provenPairingSubscriber(ctx context.Context, w http.ResponseWriter, userID string, proof proofStamp, still func() (bool, error), refuse func()) (*state.Store, string, bool) {
	if s.pairingBeforeIssue != nil {
		s.pairingBeforeIssue()
	}
	release, err := s.holdUserPairing(ctx, userID)
	if err != nil {
		writeUnavailable(w)
		return nil, "", false
	}
	defer release()
	// Before the check, which refuses an ID that a revocation rotated; the account's first one is
	// created here, by somebody who has proven who they are.
	store, subscriberID, ok := s.pairingSubscriber(w, userID)
	if !ok {
		return nil, "", false
	}
	stands, err := s.proofStands(ctx, userID, proof)
	if err == nil && stands && still != nil {
		stands, err = still()
	}
	if err != nil {
		writeSessionError(w, err)
		return nil, "", false
	}
	if !stands {
		refuse()
		return nil, "", false
	}
	return store, subscriberID, true
}

// pairingSubscriber returns the subscriber id a pairing token is minted for.
// A token is only as live as this id: revocation rotates it under the user's pairing lock.
// To give out a token, call provenPairingSubscriber.
func (s *Server) pairingSubscriber(w http.ResponseWriter, userID string) (*state.Store, string, bool) {
	store, err := s.userStore(userID)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return nil, "", false
	}
	subscriberID, err := store.GetOrCreateSubscriberID()
	if err != nil {
		http.Error(w, "failed to load subscriber id", http.StatusInternalServerError)
		return nil, "", false
	}
	// Keep the unauthenticated register endpoint's subscriber -> user index
	// warm so a device pairing right after this call resolves immediately.
	s.userMu.Lock()
	s.subIndex[subscriberID] = userID
	s.userMu.Unlock()
	return store, subscriberID, true
}

func completeSSOIdentity(id *sso.SessionIdentity) bool {
	return id != nil && id.Subject != "" && id.Issuer != "" && id.ClientID != ""
}

func (s *Server) hostedSSOIdentityValidForUser(id *sso.SessionIdentity, u users.User) bool {
	if !completeSSOIdentity(id) || u.SSOLinkRevoked() || u.SSOSub != id.Subject || u.SSOIssuer != id.Issuer {
		return false
	}
	if settings := s.ssoStore.Load(); settings.IssuerURL != "" && (id.Issuer != settings.IssuerURL || (settings.ClientID != "" && id.ClientID != settings.ClientID)) {
		return false
	}
	return true
}

func (s *Server) writePairingResponseWithSSO(w http.ResponseWriter, store *state.Store, account, subscriberID string, proof proofStamp, direct bool, ssoID *sso.SessionIdentity) {
	if s.multiTenant() && !completeSSOIdentity(ssoID) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	// Both halves are required, and an unconfigured server mints no token:
	// PAIRING_SECRET is what signs it, SERVER_BASE_URL is where the device
	// sends it. See pairingBaseURL for why the request cannot supply the
	// second one.
	serverBaseURL := s.pairingBaseURL()
	configured := s.pairingSecret != "" && serverBaseURL != ""
	configurationError := ""
	switch {
	case s.pairingSecret == "":
		configurationError = "pairing is not configured on the server; set PAIRING_SECRET"
	case serverBaseURL == "":
		configurationError = "pairing is not configured on the server; set SERVER_BASE_URL"
	}
	registerEndpoint := ""
	pullEndpoint := ""
	if serverBaseURL != "" {
		registerEndpoint = strings.TrimRight(serverBaseURL, "/") + "/api/notifications/native/register"
		pullEndpoint = strings.TrimRight(serverBaseURL, "/") + "/api/notifications/native/pull"
	}
	pairingTTLSeconds := int64(nativePairingTokenTTL.Seconds())
	// Leaf SPKI pin for the pairing link, so the app can pin the registration
	// call — the one that carries the pairing token and the push credentials —
	// instead of disclosing them inside a trust-on-first-use window. Empty
	// unless the serving certificate can be established; see pairing_pin.go.
	tlsPin := ""
	if strings.HasPrefix(strings.ToLower(registerEndpoint), "https://") {
		tlsPin = s.pairingSPKIPin()
	}
	resp := map[string]any{
		"subscriberId":      subscriberID,
		"serverBaseUrl":     serverBaseURL,
		"registerEndpoint":  registerEndpoint,
		"pullEndpoint":      pullEndpoint,
		"deliveryMode":      store.NativeDeliveryMode(),
		"pairingTtlSeconds": pairingTTLSeconds,
		"configured":        configured,
	}
	if tlsPin != "" {
		resp["tlsPin"] = tlsPin
	}
	if configurationError != "" {
		resp["configurationError"] = configurationError
	}
	if configured {
		token, expiresAt, err := s.mintToken(pairingTokenClaims{Account: account, Sub: subscriberID, Purpose: pairingPurposeNativeDevice, Direct: direct, SSO: ssoID, Revocations: proof.Revocations + 1}, nativePairingTokenTTL)
		if err != nil {
			s.logger.Error("failed to create pairing token", "subscriber_id", subscriberID, "error", err.Error())
			http.Error(w, "failed to prepare mobile pairing", http.StatusInternalServerError)
			return
		}
		resp["pairingToken"] = token
		resp["pairingExpiresAt"] = expiresAt.UTC().Format(time.RFC3339)
		query := url.Values{"sub": {subscriberID}, "srv": {serverBaseURL}, "reg": {registerEndpoint}, "pt": {token}}
		if tlsPin != "" {
			query.Set("pin", tlsPin)
		}
		resp["deepLink"] = "kypost://native-pair?" + query.Encode()
	}
	writeJSON(w, http.StatusOK, resp)
}

type nativeRegisterRequest struct {
	SubscriberID string `json:"subscriberId"`
	PairingToken string `json:"pairingToken"`
	DeviceToken  string `json:"deviceToken"`
	DeviceID     string `json:"deviceId,omitempty"`
	Platform     string `json:"platform,omitempty"`
	Transport    string `json:"transport,omitempty"`
	// P256DH and Auth are the WebPush (RFC 8291) subscription keys the client's
	// UnifiedPush connector generated for its endpoint. Sent only when
	// Transport is "unifiedpush"; without them the payload has to cross the
	// distributor's broker in the clear.
	P256DH     string `json:"p256dh,omitempty"`
	Auth       string `json:"auth,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
	AppVersion string `json:"appVersion,omitempty"`
	// EncryptionEnrolled is the device's own answer to "can I still open my
	// enrollment envelope". A POINTER because absent and false mean different
	// things: an older client that does not send it has no opinion and must not
	// have the marker cleared out from under it, while a client that sends false
	// is reporting that its keystore key is gone.
	EncryptionEnrolled *bool `json:"encryptionEnrolled,omitempty"`
	// OSVersion is shown in the approval prompt, e.g. "Android 16". Display only.
	OSVersion string `json:"osVersion,omitempty"`
}

func (s *Server) handleNotificationNativeRegister(w http.ResponseWriter, r *http.Request) {
	if s.pairingSecret == "" {
		http.Error(w, "pairing is not configured", http.StatusServiceUnavailable)
		return
	}

	var req nativeRegisterRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	subscriberID := strings.TrimSpace(req.SubscriberID)
	pairingToken := strings.TrimSpace(req.PairingToken)
	deviceToken := strings.TrimSpace(req.DeviceToken)
	if subscriberID == "" || pairingToken == "" || deviceToken == "" {
		http.Error(w, "subscriberId, pairingToken, and deviceToken are required", http.StatusBadRequest)
		return
	}
	// Bounded before anything persists it. deviceToken is an FCM/APNs token or
	// a UnifiedPush endpoint URL, and deviceId is client-chosen — all three are
	// stored and read back on every delivery.
	if len(deviceToken) > maxDeviceTokenLen || len(strings.TrimSpace(req.DeviceID)) > maxDeviceTextLen {
		http.Error(w, "deviceToken or deviceId is too long", http.StatusBadRequest)
		return
	}

	platform := normalizeNativePlatform(req.Platform)
	transport, err := normalizeNativeTransport(req.Transport, req.Platform)
	if err != nil {
		http.Error(w, "invalid transport: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Authorize FIRST. Validating the endpoint URL ends in a DNS lookup, so
	// doing it before this check let an anonymous caller aim the server's
	// resolver at any nameserver they chose, and read back — from the error
	// text — whether an internal name existed and what private address it
	// resolved to, out of the handler whose job is to prevent SSRF.
	claims, err := s.decodeAndVerifyPairingToken(pairingToken, pairingPurposeNativeDevice, time.Now().UTC())
	if err != nil {
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}

	// For UnifiedPush, the deviceToken is an HTTPS endpoint URL the client
	// fully controls, not an opaque token — reject anything that could be used
	// for SSRF against internal services (private/loopback/link-local hosts).
	// The sender re-checks at send time too, against DNS rebinding.
	//
	// The reason is deliberately not echoed: it distinguished a nonexistent
	// host from one that resolved into RFC1918, and named the address.
	// webPushP256DH/webPushAuth stay empty for every other transport, so an FCM
	// device that sends key material anyway never carries a stray auth secret —
	// which is a notification-forgery capability, not inert metadata.
	webPushP256DH, webPushAuth := "", ""
	if transport == "unifiedpush" {
		if err := processor.ValidateUnifiedPushEndpointURL(deviceToken); err != nil {
			http.Error(w, "invalid unifiedpush deviceToken", http.StatusBadRequest)
			return
		}
		// Refused here rather than tolerated, because key material that cannot
		// encrypt fails at send time instead — one dispatch at a time, far from
		// the request that introduced it.
		if err := processor.ValidateWebPushKeys(req.P256DH, req.Auth); err != nil {
			s.logger.Info("unifiedpush webpush keys refused", "error", err.Error())
			http.Error(w, "invalid unifiedpush webpush keys", http.StatusBadRequest)
			return
		}
		webPushP256DH = strings.TrimSpace(req.P256DH)
		webPushAuth = strings.TrimSpace(req.Auth)
	} else if !nativePushTokenPattern.MatchString(deviceToken) {
		// FCM and APNs tokens are opaque identifiers, and the APNs relay puts
		// one in a URL path (/3/device/<token>), where `../../3/device/<victim>`
		// would address someone else's device. The relay refuses that itself;
		// this keeps a token that can only be a forgery attempt out of the store
		// in the first place, including from a relay deployment that is behind.
		http.Error(w, "invalid deviceToken", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(claims.Sub)), []byte(subscriberID)) != 1 {
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}
	// The pairing token proved this device was handed a QR minted by a
	// signed-in user; resolve which user's device list to write into.
	//
	// Resolved BEFORE the nonce is consumed so that the re-pair check below can
	// refuse without burning the token: a legitimate device that omits its
	// secret would otherwise have to send the user back to the QR screen.
	// The token names the account; one from before it did is found by this server's index.
	ownerID, okOwner := claims.Account, claims.Account != ""
	if !okOwner {
		if ownerID, okOwner, err = s.lookupUserBySubscriber(r.Context(), subscriberID); err != nil {
			s.logger.Error("subscriber lookup failed", "error", err.Error())
			writeUnavailable(w)
			return
		}
	}
	if !okOwner {
		http.Error(w, "unknown subscriber", http.StatusUnauthorized)
		return
	}
	// The subscriber lookup above is only a hint: revocation can rotate it after
	// lookup. Hold the same lock as credential purge through the generation check
	// and device commit so an old token cannot recreate access after the purge.
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	release, err := s.holdUserPairing(r.Context(), ownerID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	defer release()
	u, err := s.users.Get(ownerID)
	if err != nil && !errors.Is(err, users.ErrNotFound) {
		writeUnavailable(w)
		return
	}
	if err != nil || !u.Active { // removed or ended since the token was made
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}
	store, err := s.userStore(ownerID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if store.SubscriberID() != subscriberID {
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}
	revoked, err := s.revokedSince(r.Context(), ownerID, claims.Revocations-1)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if claims.Revocations == 0 || revoked { // 0: from an older version, at most nativePairingTokenTTL ago
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}
	if s.multiTenant() {
		if !s.hostedSSOIdentityValidForUser(claims.SSO, u) {
			http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
			return
		}
		loggedOut, lerr := s.ssoLifecycle.LoggedOut(*claims.SSO)
		if lerr != nil {
			writeUnavailable(w)
			return
		}
		if loggedOut {
			http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
			return
		}
	}

	// Before the token is used up: it pairs once the app is on, or the organisation active, again.
	switch temporary, standing := s.accountStanding(u, false, s.orgServe(r.Context(), u.OrgID), nil); {
	case errors.Is(standing, errPaused):
		writeNativeError(w, http.StatusForbidden, "org_not_active")
		return
	case temporary:
		writeUnavailable(w)
		return
	case standing != nil:
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return
	}

	// Multi mode retains a supplied ID only for a device in this owner's
	// store whose current secret was proved. All other registrations get a
	// server ID, independent of another replica's discovery hints.
	deviceID := strings.TrimSpace(req.DeviceID)
	keepID := false
	if deviceID != "" {
		existing, found, err := store.GetNativeDevice(deviceID)
		if err != nil {
			if s.logger != nil {
				s.logger.Error("failed to read native device", "user_id", ownerID, "device_id", deviceID, "error", err.Error())
			}
			http.Error(w, "failed to read device state", http.StatusInternalServerError)
			return
		}
		if found {
			okSecret, secretErr := users.VerifyDeviceSecret(r.Context(), existing.SecretHash, r.Header.Get(headerDeviceSecret))
			if secretErr != nil && s.multiTenant() {
				writeKDFBusy(w)
				return
			}
			keepID = okSecret
			if !okSecret && !s.multiTenant() {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error": "device id already registered; present its current secret to re-pair, or unpair it first",
				})
				return
			}
		} else if !s.multiTenant() && !validDeviceID(deviceID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "deviceId must be 1-128 characters of A-Z a-z 0-9 . _ : or -",
			})
			return
		}
	}
	if s.multiTenant() && !keepID {
		deviceID, err = fsutil.NewUUIDv4()
		if err != nil {
			http.Error(w, "failed to mint device id", http.StatusInternalServerError)
			return
		}
	}

	// Native pairing tokens are meant to be redeemed exactly once — the
	// QR/deep-link a user scans to pair a new device. Without this, the same
	// captured token stays valid for its full TTL and could register an
	// unlimited number of devices.
	if !s.consumeNativePairingNonce(claims.Nonce, nativePairingTokenTTL) {
		http.Error(w, "pairing token already used", http.StatusConflict)
		return
	}

	// Mint this device's own pairing secret. Only its hash is ever persisted
	// (see state.NativeDevice.SecretHash); the raw value is returned once
	// below and never retrievable again.
	rawSecret, err := randomToken(24)
	if err != nil {
		http.Error(w, "failed to mint device secret", http.StatusInternalServerError)
		return
	}
	secretHash := users.HashDeviceSecret(rawSecret)

	device := state.NativeDevice{
		DeviceID:   deviceID,
		Platform:   platform,
		Transport:  transport,
		P256DH:     webPushP256DH,
		Auth:       webPushAuth,
		PushToken:  deviceToken,
		DeviceName: clampField(req.DeviceName, maxDeviceTextLen),
		AppVersion: clampField(req.AppVersion, maxDeviceTextLen),
		UserAgent:  "",
		UserID:     ownerID,
		SecretHash: secretHash, // not an approver until the owner opts in with step-up
	}
	if s.multiTenant() {
		applyDeviceSSOIdentity(&device, claims.SSO)
	}

	// A web-minted token is a bearer link that may have reached another app, so
	// the device waits for the signed-in user's approval (native_pending.go).
	// Only the signed `direct` claim, minted by sign-on and review pairing,
	// registers at once; there is no other way past this.
	if !claims.Direct {
		if device.DeviceID == "" {
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				http.Error(w, "failed to mint device id", http.StatusInternalServerError)
				return
			}
			device.DeviceID = id
		}
		if !s.multiTenant() {
			owner, found, err := s.lookupUserByDevice(r.Context(), device.DeviceID)
			if err != nil {
				writeUnavailable(w)
				return
			}
			if found && owner != ownerID {
				http.Error(w, "device id already registered", http.StatusConflict)
				return
			}
		}
		var pendingSSO *sso.SessionIdentity
		if s.multiTenant() {
			pendingSSO = claims.SSO
		}
		s.holdPendingDevice(w, r, ownerID, subscriberID, device, rawSecret, req, pendingSSO)
		return
	}

	registeredDeviceID, devices, ok := s.persistNativeDevice(w, r, store, ownerID, subscriberID, device, req.EncryptionEnrolled)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.withRelayIdentity(map[string]any{
		"ok":           true,
		"synced":       true,
		"status":       "approved",
		"deviceId":     registeredDeviceID,
		"deviceSecret": rawSecret,
		"devices":      devices,
		"deliveryMode": store.NativeDeliveryMode(),
		"pullEndpoint": s.nativeEndpoint("/api/notifications/native/pull"),
		"transport":    transport,
	}))
}

// persistNativeDevice writes device to ownerID's account and returns the id it
// was stored under and the account's device count. Used by direct registration
// and by approval of a pending device. subscriberID is the pairing ID the caller checked:
// a device written after it rotated is taken back. On ok=false it has written the response.
// Caller holds pairingMu.
func (s *Server) persistNativeDevice(w http.ResponseWriter, r *http.Request, store *state.Store, ownerID, subscriberID string, device state.NativeDevice, encryptionEnrolled *bool) (string, int, bool) {
	switch begun, err := s.erasureBegun(r.Context(), ownerID); {
	case err != nil:
		writeUnavailable(w)
		return "", 0, false
	case begun:
		http.Error(w, "invalid or expired pairing token", http.StatusUnauthorized)
		return "", 0, false
	}
	// Reserve the ID in this process until persistence commits. Multi mode's
	// server IDs do not depend on this hint for cross-replica uniqueness.
	refused := func(err error) (string, int, bool) {
		if s.multiTenant() || !errors.Is(err, errDeviceTaken) && !errors.Is(err, state.ErrDeviceElsewhere) {
			writeUnavailable(w)
			return "", 0, false
		}
		// Single mode keeps client-chosen IDs for existing clients.
		http.Error(w, "device id already registered", http.StatusConflict)
		return "", 0, false
	}
	reservation, err := s.reserveDeviceID(r.Context(), ownerID, device.DeviceID)
	if err != nil {
		return refused(err)
	}
	defer reservation.Release()

	upsert := store.UpsertNativeDevice
	if s.multiTenant() {
		upsert = store.UpsertNativeDeviceByID
		nowUnix := time.Now().UTC().Unix()
		device.ExpiresAt = nowUnix + int64(state.HostedNativeDeviceIdleTTL/time.Second)
		device.HardExpiresAt = nowUnix + int64(state.HostedNativeDeviceHardTTL/time.Second)
		device.ExpiresAt, device.HardExpiresAt, _ = state.HostedNativeDeviceBounds(device)
	}
	if err := s.freeNativeDeviceSlot(r.Context(), store, ownerID, device.DeviceID, time.Now()); err != nil {
		s.logger.Error("no room made for a new phone", "user_id", ownerID, "error", err.Error())
		writeUnavailable(w)
		return "", 0, false
	}
	if err := upsert(device); err != nil {
		// See the same branch on the web-push subscription handler: at the cap
		// the request is refused, not failed. Re-pairing a device that is
		// already registered updates its row and never reaches this.
		if errors.Is(err, state.ErrRegistrationLimit) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": fmt.Sprintf("this account already has the maximum of %d paired devices; unpair one first", state.MaxNativeDevices),
			})
			return "", 0, false
		}
		if errors.Is(err, state.ErrDeviceElsewhere) {
			return refused(err)
		}
		http.Error(w, "failed to persist native device", http.StatusInternalServerError)
		return "", 0, false
	}

	// In single mode resolve the canonical ID by token: the upsert may have merged
	// this registration into an existing row (same token + platform), whose
	// ID wins over whatever the request carried.
	devices, err := store.ListNativeDevicesStrict()
	if err != nil {
		http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
		return "", 0, false
	}
	registeredDeviceID := device.DeviceID
	if !s.multiTenant() {
		for i := len(devices) - 1; i >= 0; i-- {
			if strings.TrimSpace(devices[i].PushToken) == device.PushToken && devices[i].Platform == device.Platform {
				registeredDeviceID = devices[i].DeviceID
				break
			}
		}
	}

	// Point the index at the ID the device was actually persisted under. When
	// UpsertNativeDevice merged this registration into an existing row the
	// requested ID never got a record, so Commit settles that one too. The
	// deferred Release above becomes a no-op.
	reservation.Commit(registeredDeviceID)

	// A revocation that could not wait for the pairing lock rotates the ID before it lists the
	// devices: it saw this one, or this sees the new ID.
	if store.SubscriberID() != subscriberID {
		if _, err := store.RemoveNativeDevice(registeredDeviceID); err != nil {
			s.logger.Error("device of a revoked pairing not removed", "user_id", ownerID, "device_id", registeredDeviceID, "error", err.Error())
		}
		s.userMu.Lock()
		delete(s.deviceIndex, registeredDeviceID)
		s.userMu.Unlock()
		writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing request is no longer valid; pair the device again"})
		return "", 0, false
	}

	// Written against registeredDeviceID rather than the requested id, because
	// the upsert may have merged this registration into an existing row.
	if encryptionEnrolled != nil {
		if err := store.SetNativeDeviceEncryptionEnrolled(registeredDeviceID, *encryptionEnrolled); err != nil {
			// Not fatal to registration: push must keep working even if the
			// enrollment marker cannot be written.
			s.logger.Error("could not record device encryption state",
				"device_id", registeredDeviceID, "error", err.Error())
		}
	}
	return registeredDeviceID, len(devices), true
}

func (s *Server) handleNotificationNativeDevices(w http.ResponseWriter, r *http.Request) {
	store, err := s.storeFor(r)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
			return
		}
		redacted := make([]state.NativeDevice, len(devices))
		paired := make(map[string]bool, len(devices))
		for i, d := range devices {
			redacted[i] = d.Redacted()
			paired[d.DeviceID] = true
		}
		// Phones that only have to sign in again are no longer in the list, but "unpair" still
		// reaches them. One that was paired again is counted there.
		ended := 0
		if ac, ok := authFromContext(r); ok && s.nativeFlowStore() != nil {
			ids, err := s.nativeFlowStore().EndedNativeDeviceIDs(r.Context(), ac.UserID, time.Now())
			if err != nil {
				http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
				return
			}
			for _, id := range ids {
				if !paired[id] {
					ended++
				}
			}
		}
		// deliveryMode rides along so the UI can render the Relay Push / App
		// Pull toggle without calling POST /api/notifications/pairing, which
		// mints a live 90-second pairing token as a side effect. Reading a
		// setting should not hand out a credential.
		writeJSON(w, http.StatusOK, map[string]any{
			"devices":      redacted,
			"endedDevices": ended,
			"deliveryMode": store.NativeDeliveryMode(),
		})
	case http.MethodDelete:
		var payload struct {
			DeviceID string `json:"deviceId"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		deviceID := strings.TrimSpace(payload.DeviceID)
		if deviceID == "" {
			http.Error(w, "deviceId is required", http.StatusBadRequest)
			return
		}
		ownerID := ""
		if ac, ok := authFromContext(r); ok {
			ownerID = ac.UserID
		}
		existingDev, foundDev, derr := store.GetNativeDevice(deviceID)
		if derr != nil {
			http.Error(w, "failed to remove native device", http.StatusInternalServerError)
			return
		}
		if foundDev && ownerID == "" && existingDev.UserID != "" {
			ownerID = existingDev.UserID
		}
		if foundDev {
			if existingDev.UserID == "" {
				existingDev.UserID = ownerID
			}
			if err := s.recordRevokedNativeDevice(r.Context(), existingDev); err != nil {
				s.writeRemovalNotRecorded(w, err)
				return
			}
		}
		existingDev.DeviceID = deviceID
		removed, err := s.removeRevokedNativeDevice(r.Context(), store, existingDev)
		if err != nil {
			http.Error(w, "failed to remove native device", http.StatusInternalServerError)
			return
		}
		// Only when this user actually owned it. The eviction used to be
		// unconditional, so a DELETE naming someone else's deviceId reported
		// removed=false and still dropped their index entry — briefly breaking
		// their device auth until the next rescan repaired it.
		if removed {
			s.userMu.Lock()
			delete(s.deviceIndex, deviceID)
			s.userMu.Unlock()
		}
		if ownerID != "" {
			if err := s.revokeNativeSetupSessionsForDevices(r.Context(), ownerID, deviceID); err != nil {
				http.Error(w, "failed to remove native device", http.StatusInternalServerError)
				return
			}
		}
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed, "devices": len(devices)})
	}
}

func normalizeNativePlatform(platform string) string {
	clean := strings.ToLower(strings.TrimSpace(platform))
	if clean == "" {
		// Legacy clients that omit platform entirely default to android.
		return "android"
	}
	// Pass any other platform name through unchanged so a new client isn't
	// silently mislabeled as android — it just shows up under its own name.
	return clean
}

func normalizeNativeTransport(transport, platform string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(transport))
	switch clean {
	case "fcm", "apns", "unifiedpush":
		return clean, nil
	case "":
		// Derive from platform if transport not specified (legacy behavior).
		switch strings.ToLower(strings.TrimSpace(platform)) {
		case "ios", "macos":
			return "apns", nil
		case "linux":
			return "unifiedpush", nil
		default:
			return "fcm", nil
		}
	default:
		return "", fmt.Errorf("unrecognized transport %q", clean)
	}
}

func (s *Server) handleNotificationNativeUnpair(w http.ResponseWriter, r *http.Request) {
	store, err := s.storeFor(r)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	devices, err := store.ListNativeDevicesStrict()
	if err != nil {
		http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
		return
	}
	ownerID := ""
	if ac, ok := authFromContext(r); ok {
		ownerID = ac.UserID
	}
	for i := range devices {
		if ownerID == "" && devices[i].UserID != "" {
			ownerID = devices[i].UserID
		}
		if devices[i].UserID == "" {
			devices[i].UserID = ownerID
		}
	}
	if err := s.recordRevokedNativeDevice(r.Context(), devices...); err != nil {
		s.writeRemovalNotRecorded(w, err)
		return
	}
	removed := 0
	for _, device := range devices {
		if strings.TrimSpace(device.DeviceID) == "" {
			continue
		}
		ok, err := s.removeRevokedNativeDevice(r.Context(), store, device)
		if err != nil {
			http.Error(w, "failed to revoke paired devices", http.StatusInternalServerError)
			return
		}
		if ok {
			removed++
			s.userMu.Lock()
			delete(s.deviceIndex, device.DeviceID)
			s.userMu.Unlock()
		}
	}
	if ownerID != "" {
		// Then those that had only been asked to sign in again, as after a password change: one
		// of them may be the phone that was lost. Whenever they signed in, by whichever clock.
		if ended := s.nativeFlowStore(); ended != nil {
			if err := ended.RevokeEndedNativeDevices(r.Context(), ownerID, "", math.MaxInt64, time.Now()); err != nil {
				s.writeRemovalNotRecorded(w, err)
				return
			}
		}
		if err := s.revokeAllNativeSetupSessionsForUser(r.Context(), ownerID); err != nil {
			http.Error(w, "failed to revoke paired devices", http.StatusInternalServerError)
			return
		}
	}
	devices, err = store.ListNativeDevicesStrict()
	if err != nil {
		http.Error(w, "failed to read paired devices", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed, "devices": len(devices)})
}

// handleNotificationNativeDeregister lets a paired device remove itself —
// e.g. on app logout/uninstall — without going through a web session. It
// authenticates with the device's own X-Kypost-Device-Id/
// X-Kypost-Device-Secret credentials (deviceAuthFromRequest), so a device can
// only ever remove itself, never another device on the account.
func (s *Server) handleNotificationNativeDeregister(w http.ResponseWriter, r *http.Request) {
	userID, device, ok, retryAfter := s.deviceAuthFromRequest(r)
	if !ok {
		writeDeviceAuthFailure(w, retryAfter)
		return
	}
	// This route MUTATES on a device credential, which no shared middleware
	// meters. See meterDeviceWrite.
	if !s.meterDeviceWrite(w, r, userID) {
		return
	}
	store, err := s.userStore(userID)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	if device.UserID == "" {
		device.UserID = userID
	}
	if err := s.recordRevokedNativeDevice(r.Context(), device); err != nil {
		s.writeRemovalNotRecorded(w, err)
		return
	}
	if _, err := s.removeRevokedNativeDevice(r.Context(), store, device); err != nil {
		http.Error(w, "failed to remove device", http.StatusInternalServerError)
		return
	}
	s.userMu.Lock()
	delete(s.deviceIndex, device.DeviceID)
	s.userMu.Unlock()
	if err := s.revokeNativeSetupSessionsForDevices(r.Context(), userID, device.DeviceID); err != nil {
		http.Error(w, "failed to remove device", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleNotificationNativeRefresh lets a paired device replace its push token
// (and transport and WebPush keys) with its own credential, no pairing token.
// Only that device's row changes; nothing is granted, and an unknown or
// revoked device gets 401.
func (s *Server) handleNotificationNativeRefresh(w http.ResponseWriter, r *http.Request) {
	userID, device, ok, retryAfter := s.deviceAuthFromRequest(r)
	if !ok {
		writeDeviceAuthFailure(w, retryAfter)
		return
	}
	if !s.meterDeviceWrite(w, r, userID) {
		return
	}
	var req nativeRegisterRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	deviceToken := strings.TrimSpace(req.DeviceToken)
	if deviceToken == "" || len(deviceToken) > maxDeviceTokenLen {
		http.Error(w, "deviceToken is required and at most 4096 characters", http.StatusBadRequest)
		return
	}
	transport, err := normalizeNativeTransport(req.Transport, device.Platform)
	if err != nil {
		http.Error(w, "invalid transport: "+err.Error(), http.StatusBadRequest)
		return
	}
	// The same checks as register: an endpoint URL that could reach internal
	// services is refused, and an opaque token must look like one.
	p256dh, auth := "", ""
	if transport == "unifiedpush" {
		if processor.ValidateUnifiedPushEndpointURL(deviceToken) != nil {
			http.Error(w, "invalid unifiedpush deviceToken", http.StatusBadRequest)
			return
		}
		if processor.ValidateWebPushKeys(req.P256DH, req.Auth) != nil {
			http.Error(w, "invalid unifiedpush webpush keys", http.StatusBadRequest)
			return
		}
		p256dh, auth = strings.TrimSpace(req.P256DH), strings.TrimSpace(req.Auth)
	} else if !nativePushTokenPattern.MatchString(deviceToken) {
		http.Error(w, "invalid deviceToken", http.StatusBadRequest)
		return
	}
	store, err := s.userStore(userID)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	// Under the lock revocation holds while it removes devices, so a refresh
	// cannot land on a row a concurrent revocation is deleting; the secret
	// hash keeps it off a row a re-pair gave a new secret after we checked ours.
	s.pairingMu.Lock()
	updated, err := store.SetNativeDevicePush(device.DeviceID, device.SecretHash, transport, deviceToken, p256dh, auth)
	s.pairingMu.Unlock()
	if err != nil {
		http.Error(w, "failed to update device", http.StatusInternalServerError)
		return
	}
	if !updated {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, s.withRelayIdentity(map[string]any{"ok": true, "deviceId": device.DeviceID, "transport": transport}))
}

// handleNotificationNativeMode switches native delivery between the relay-backed
// push mode and App Pull mode for the signed-in user.
func (s *Server) handleNotificationNativeMode(w http.ResponseWriter, r *http.Request) {
	store, err := s.storeFor(r)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != state.DeliveryModePush && mode != state.DeliveryModePull {
		http.Error(w, "mode must be \"push\" or \"pull\"", http.StatusBadRequest)
		return
	}
	if err := store.SetNativeDeliveryMode(mode); err != nil {
		http.Error(w, "failed to persist delivery mode", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deliveryMode": store.NativeDeliveryMode()})
}

// handleNotificationNativePull serves queued notifications to a paired mobile
// app polling over plain HTTP — the App Pull path that bypasses the Cloudflare
// relay and Firebase entirely. It is unauthenticated by web session; the
// device proves it is that specific still-paired device with its own
// deviceId + deviceSecret (minted at registration), sent via the
// X-Kypost-Device-Id/X-Kypost-Device-Secret headers (see device_auth.go). The
// client passes ?after=<cursor> to fetch only notifications newer than its
// last poll.
func (s *Server) handleNotificationNativePull(w http.ResponseWriter, r *http.Request) {
	userID, device, ok, retryAfter := s.deviceAuthFromRequest(r)
	if !ok {
		writeDeviceAuthFailure(w, retryAfter)
		return
	}
	store, err := s.userStore(userID)
	if err != nil {
		http.Error(w, "failed to open user state", http.StatusInternalServerError)
		return
	}

	var after int64
	if raw := strings.TrimSpace(r.URL.Query().Get("after")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			after = parsed
		}
	}
	notifications, cursor, err := store.PullNotificationsAfterStrict(device.DeviceID, after)
	if err != nil {
		http.Error(w, "failed to read notifications", http.StatusServiceUnavailable)
		return
	}
	if notifications == nil {
		notifications = []state.PullNotification{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deliveryMode":  store.NativeDeliveryMode(),
		"cursor":        cursor,
		"notifications": notifications,
	})
}

// Pairing tokens are minted for exactly one of these purposes and are only
// ever valid for that same purpose. Without this separation, a token minted
// for one flow (e.g. a low-stakes pickup link, mailed in plaintext to a
// recipient with no account) could be replayed against a different, more
// sensitive flow (e.g. native device pairing, which grants full mail sync
// and push-MFA-approval rights) if an attacker obtained it.
const (
	pairingPurposeNativeDevice = "native-device"
	pairingPurposePGPQRKey     = "pgp-qr-key"
	pairingPurposePickupLink   = "pickup-link"
	pairingPurposeKyPulse      = "kypulse-confirm"
)

type pairingTokenClaims struct {
	Sub     string `json:"sub"`
	Exp     int64  `json:"exp"`
	Nonce   string `json:"n"`
	Purpose string `json:"purpose"`
	// Direct marks a native-device token returned in the HTTP response to the
	// client that just proved the account credential (native sign-on, review
	// pairing), never rendered as a QR code or link. Only such a token
	// registers a device without approval. Signed, so it cannot be added.
	Direct bool `json:"direct,omitempty"`
	// Account is whose token it is, so that any server can redeem it. It only finds the
	// account: Sub must still be the account's present subscriber ID.
	Account string `json:"acct,omitempty"`
	// SSO binds a hosted multi-tenant pairing token to the SSO session that
	// minted it so back-channel logout revokes devices paired from it.
	SSO *sso.SessionIdentity `json:"sso,omitempty"`
	// Revocations is revocationMark+1 as read before the proof this native-device token was
	// minted for: a revocation that could not rotate the pairing ID (Sub) ends the token too.
	Revocations uint64 `json:"r,omitempty"`
}

func (s *Server) createPairingToken(subscriberID, purpose string, ttl time.Duration) (string, time.Time, error) {
	return s.mintToken(pairingTokenClaims{Sub: subscriberID, Purpose: purpose}, ttl)
}

// mintToken signs claims for ttl from now, under a new nonce.
func (s *Server) mintToken(claims pairingTokenClaims, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = 90 * time.Second
	}
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", time.Time{}, err
	}

	expiresAt := time.Now().UTC().Add(ttl)
	claims.Sub, claims.Exp, claims.Nonce = strings.TrimSpace(claims.Sub), expiresAt.Unix(), hex.EncodeToString(nonceBytes)
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}

	mac := hmac.New(sha256.New, []byte(s.pairingSecret))
	mac.Write(payload)
	sig := mac.Sum(nil)

	token := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, expiresAt, nil
}

// decodeAndVerifyPairingToken decodes token (in the shape produced by
// createPairingToken), verifies its HMAC signature, checks expiry, and
// checks that the token's purpose matches wantPurpose, returning its claims.
// The purpose check is a plain != — the purpose isn't secret, unlike the
// HMAC signature and (in validatePairingToken) the subject, which correctly
// stay constant-time comparisons. validatePairingToken additionally checks the
// subject against a caller-supplied expectation; the QR key and native
// registration handlers read the subject from the claims instead.
func (s *Server) decodeAndVerifyPairingToken(token, wantPurpose string, now time.Time) (pairingTokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return pairingTokenClaims{}, errors.New("invalid token format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return pairingTokenClaims{}, errors.New("invalid token payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return pairingTokenClaims{}, errors.New("invalid token signature")
	}

	mac := hmac.New(sha256.New, []byte(s.pairingSecret))
	mac.Write(payload)
	expectedSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(sig, expectedSig) != 1 {
		return pairingTokenClaims{}, errors.New("signature mismatch")
	}

	var claims pairingTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return pairingTokenClaims{}, errors.New("invalid token claims")
	}
	if claims.Exp <= 0 || now.UTC().Unix() > claims.Exp {
		return pairingTokenClaims{}, errors.New("token expired")
	}
	if claims.Purpose != wantPurpose {
		return pairingTokenClaims{}, errors.New("purpose mismatch")
	}

	return claims, nil
}

func (s *Server) validatePairingToken(subscriberID, token, wantPurpose string, now time.Time) error {
	claims, err := s.decodeAndVerifyPairingToken(token, wantPurpose, now)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(claims.Sub)), []byte(strings.TrimSpace(subscriberID))) != 1 {
		return errors.New("subscriber mismatch")
	}
	return nil
}
