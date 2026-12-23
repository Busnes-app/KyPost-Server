package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	webpush "github.com/SherClockHolmes/webpush-go"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

var ErrNativeDeviceStale = errors.New("native device token is stale")

const (
	// unifiedPushTTLSeconds bounds how long a distributor holds an undelivered
	// notification. Five minutes: a mail alert that arrives later is noise.
	unifiedPushTTLSeconds = 300
	// webPushSubscriber is the VAPID "sub" claim, matching SendWebPush's
	// existing convention — distributors do not act on it.
	webPushSubscriber = "mailto:noreply@localhost"

	// registerRetryInterval throttles send-time self-registration. On a failed
	// startup registration the sender resolves its key lazily, reading the key
	// file (which a sibling process may have written) on every send but only
	// attempting a fresh /register this often, so a disabled or busy relay, or a
	// lost one-key-per-IP race, does not become a registration storm.
	registerRetryInterval = 60 * time.Second
)

type NativePushMessage struct {
	Title string
	Body  string
	Data  map[string]string
	// Org is the account's org, for the direct FCM per-org limit; empty in single mode.
	// It is never sent.
	Org string
	// Since marks a repeat (state.PullNotification.Since), and Keep, when set,
	// is asked before each device and each request: false stops the fanout and
	// leaves the rest open. Neither is sent.
	Since time.Time
	Keep  func() bool
	// still is Keep and the device's own row, set by SendNativePushToDevices.
	still func() error
}

// Why a request to a device is not made; none is a failure of the relay, nor retried.
var (
	errPushStopped = errors.New("notifying stopped")
	errPushGone    = errors.New("the device is no longer paired")
	errPushUnknown = errors.New("cannot tell whether the device is still paired")
)

// mayStill says whether the message may still go to its device. Every sender asks right
// before each request, the repeated ones included: a failed attempt, a new relay key or a
// new access token can take many seconds.
func (m NativePushMessage) mayStill() error {
	if m.still == nil {
		return nil
	}
	return m.still()
}

// RelaySender forwards native push requests to the central Cloudflare Worker
// relay, which holds the single Firebase service account the published mobile
// app is built against. Self-hosted servers never talk to FCM directly; they
// authenticate to the relay with a per-server API key. The relay delivers to
// every platform (iOS and Android), so it is the only native sender.
type RelaySender struct {
	relayURL string
	client   *http.Client

	// prefix and log let the sender resolve its key lazily (ensureKey).
	prefix string
	log    *logging.Logger

	// mu guards apiKey and lastRegAttempt. The api and daemon run as separate
	// processes, so this only serialises concurrent sends within one process;
	// the key file is the hand-off between the processes.
	mu             sync.Mutex
	apiKey         string
	lastRegAttempt time.Time
}

// relaySendRequest is the JSON body POSTed to the relay's /send endpoint.
type relaySendRequest struct {
	Token    string            `json:"token"`
	Title    string            `json:"title"`
	Body     string            `json:"body"`
	Data     map[string]string `json:"data,omitempty"`
	Platform string            `json:"platform,omitempty"`
}

func logNativeSenderError(log *logging.Logger, reason, detail string) {
	if log == nil {
		return
	}
	log.Error("native push relay not configured", "reason", reason, "detail", detail)
}

// ValidateRelayURL refuses a relay base URL that would put the per-server relay
// key on the wire in cleartext. Every request this sender makes — /register and
// every /send — carries that key as a bearer token, alongside the notification
// title and body, so an http:// relay URL is not a weaker transport, it is a
// credential disclosure to anyone on the path.
//
// Checked at construction rather than at send time so a typo in PUSH_RELAY_URL
// fails loudly at startup, before auto-registration has already handed the
// freshly minted key to a plaintext endpoint.
//
// Loopback over http is allowed: it never leaves the host, and it is how the
// relay is exercised locally and in tests.
func ValidateRelayURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid relay URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("relay URL missing host")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("relay URL must use https (http is allowed only for loopback)")
	default:
		return fmt.Errorf("relay URL must use https, got scheme %q", u.Scheme)
	}
}

// newRelaySenderFromEnvWithPrefix builds a relay sender for the given prefix
// (e.g. "PUSH_RELAY" or "APNS_RELAY"). It returns nil only when the relay is not
// configured at all (no URL) or the URL is unusable (plaintext, no host).
//
// A missing key is NOT fatal. The sender resolves its key lazily at send time
// (ensureKey): an explicit key, then the key file a sibling process may have
// written, then a throttled self-registration. So a server whose startup
// registration lost the one-key-per-IP race to its sibling process still
// delivers push on its next send, without a restart.
func newRelaySenderFromEnvWithPrefix(log *logging.Logger, prefix string) *RelaySender {
	relayURL := strings.TrimRight(strings.TrimSpace(os.Getenv(prefix+"_URL")), "/")
	if relayURL == "" {
		return nil
	}
	if err := ValidateRelayURL(relayURL); err != nil {
		logNativeSenderError(log, prefix+"_URL is not usable", err.Error())
		return nil
	}
	client := &http.Client{Timeout: 15 * time.Second}
	s := &RelaySender{relayURL: relayURL, client: client, prefix: prefix, log: log}

	// Best-effort eager resolution: the configured and first-boot cases get their
	// key (and the "auto-registered with relay" log) at startup, as before. A
	// failure here is logged, not fatal; ensureKey retries at send time, which is
	// what lets the process that lost the startup race recover on its own.
	if apiKey, err := resolveRelayKeyWithPrefix(log, prefix, relayURL, client); err != nil {
		logNativeSenderError(log, prefix+" relay key unavailable at startup; will resolve at send time", err.Error())
		s.lastRegAttempt = time.Now()
	} else if apiKey != "" {
		s.apiKey = apiKey
	}
	return s
}

// ensureKey returns the per-server relay key, resolving it lazily the first time
// it is needed. The lookup order is the cached key, an explicit {prefix}_KEY,
// the persisted key file, then a throttled self-registration — the same order as
// the startup path, except the key file is re-read on every call so the process
// that lost the startup race picks up the key its sibling persisted. On a failed
// or backing-off resolution it returns an error, so the send is reported failed
// (health.RecordNativePushFailure) rather than silently dropped.
func (s *RelaySender) ensureKey(_ context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.apiKey != "" {
		return s.apiKey, nil
	}
	if key := strings.TrimSpace(os.Getenv(s.prefix + "_KEY")); key != "" {
		s.apiKey = key
		return key, nil
	}
	path := relayKeyFilePathWithPrefix(s.prefix)
	if b, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(b)); key != "" {
			s.apiKey = key
			if s.log != nil {
				s.log.Info("relay key read from key file", "prefix", s.prefix, "key_file", path)
			}
			return key, nil
		}
	}
	if err := cryptutil.RefuseCreate(path); err != nil {
		return "", err
	}
	if !s.lastRegAttempt.IsZero() && time.Since(s.lastRegAttempt) < registerRetryInterval {
		return "", fmt.Errorf("%s relay key unavailable (self-registration backing off)", s.prefix)
	}
	s.lastRegAttempt = time.Now()
	key, err := registerWithRelay(s.relayURL, s.client)
	if err != nil {
		return "", fmt.Errorf("%s relay self-registration failed: %w", s.prefix, err)
	}
	if werr := fsutil.AtomicWriteFile(path, []byte(key+"\n"), 0o600); werr != nil {
		if s.log != nil {
			s.log.Error("failed to persist auto-registered relay key", "prefix", s.prefix, "path", path, "error", werr.Error())
		}
	} else if s.log != nil {
		s.log.Info("auto-registered with relay", "prefix", s.prefix, "key_file", path)
	}
	s.apiKey = key
	return key, nil
}

// relayKeyFilePathWithPrefix is where an auto-registered key is persisted.
// Parameterized by prefix so distinct relays (PUSH_RELAY vs APNS_RELAY) store
// keys in distinct files and don't collide on disk.
func relayKeyFilePathWithPrefix(prefix string) string {
	if p := strings.TrimSpace(os.Getenv(prefix + "_KEY_FILE")); p != "" {
		return p
	}
	// e.g. "push_relay_key" for PUSH_RELAY, "apns_relay_key" for APNS_RELAY.
	name := strings.ToLower(strings.TrimSuffix(prefix, "_RELAY")) + "_relay_key"
	return filepath.Join(config.SecretDir(), name)
}

// resolveRelayKeyWithPrefix obtains the per-server relay key for a given relay prefix,
// in order of preference:
//  1. {prefix}_KEY (explicit env, e.g. an operator-issued key)
//  2. the persisted key file (a previous auto-registration)
//  3. auto-registration: POST /register, then persist the returned key
func resolveRelayKeyWithPrefix(log *logging.Logger, prefix, relayURL string, client *http.Client) (string, error) {
	if key := strings.TrimSpace(os.Getenv(prefix + "_KEY")); key != "" {
		return key, nil
	}

	path := relayKeyFilePathWithPrefix(prefix)
	if b, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(b)); key != "" {
			return key, nil
		}
	}

	if err := cryptutil.RefuseCreate(path); err != nil {
		return "", err
	}
	key, err := registerWithRelay(relayURL, client)
	if err != nil {
		return "", err
	}
	if err := fsutil.AtomicWriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		if log != nil {
			log.Error("failed to persist auto-registered relay key", "prefix", prefix, "path", path, "error", err.Error())
		}
	} else if log != nil {
		log.Info("auto-registered with relay", "prefix", prefix, "key_file", path)
	}
	return key, nil
}

// registerWithRelay self-issues a per-server key from the relay's public
// /register endpoint. No credentials are required; the relay ties one active
// key to the requesting IP.
func registerWithRelay(relayURL string, client *http.Client) (string, error) {
	label, _ := os.Hostname()
	if strings.TrimSpace(label) == "" {
		label = "kypost-server"
	}
	body, err := json.Marshal(map[string]string{"label": label})
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, relayURL+"/register", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("push relay registration failed: status=%d response=%s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("push relay registration returned invalid JSON: %w", err)
	}
	key := strings.TrimSpace(parsed.Key)
	if key == "" {
		return "", errors.New("push relay registration returned no key")
	}
	return key, nil
}

// errUnifiedPushNotEncrypted: the device has no WebPush keys or the server has
// no VAPID key, so the payload cannot be encrypted and is not sent.
var errUnifiedPushNotEncrypted = errors.New("unifiedpush: payload cannot be encrypted; not sent")

// UnifiedPushSender directly POSTs to UnifiedPush endpoints (e.g., ntfy.sh topics).
// Unlike FCM/APNs relays, there is no shared credential—the endpoint URL itself
// is public, and anyone who knows it can POST. See: https://unifiedpush.org/
//
// Because the endpoint is fully client-supplied at registration time, this is a
// classic SSRF surface: without validation, a malicious/compromised client could
// register an "endpoint" pointing at internal services (cloud metadata IPs,
// admin panels on the server's own network) and have this server dutifully POST
// to it on every notification. Defense is two-layered: ValidateUnifiedPushEndpointURL
// rejects obviously-unsafe endpoints at registration time, and the sender's own
// dial hook re-resolves and re-checks the IP immediately before every connection
// (registration-time DNS can be rebound to a private address afterward).
type UnifiedPushSender struct {
	client *http.Client
	// VAPID identity, shared with browser Web Push. Here it only signs the
	// Authorization JWT; most distributors do not check it. Empty
	// vapidPrivateKey means the key could not be loaded, and Send refuses.
	vapidPublicKey  string
	vapidPrivateKey string
}

// ValidateUnifiedPushEndpointURL rejects UnifiedPush endpoint URLs that are
// not safe to POST to from the server: non-https schemes, and hosts that
// resolve (or are given as IP literals) to a private/loopback/link-local
// address. Used at registration time so bad endpoints are rejected up front;
// see UnifiedPushSender for the send-time recheck against DNS rebinding.
func ValidateUnifiedPushEndpointURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("endpoint must use https")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("endpoint missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if netguard.IsPrivateOrReserved(ip) {
			return errors.New("endpoint resolves to a private or reserved address")
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("failed to resolve endpoint host: %w", err)
	}
	for _, ip := range ips {
		if netguard.IsPrivateOrReserved(ip) {
			return fmt.Errorf("endpoint host resolves to a private or reserved address (%s)", ip)
		}
	}
	return nil
}

// NewUnifiedPushSender constructs a direct HTTPS client for UnifiedPush endpoints,
// with dial-time SSRF protection (netguard.Dialer, no allowlist) and redirects disabled
// (a redirect target bypasses the pre-dial check otherwise).
func NewUnifiedPushSender(log *logging.Logger, vapidPublicKey, vapidPrivateKeyPath string) *UnifiedPushSender {
	// Never fail construction: FCM and APNs still work without a VAPID key.
	privateKey := ""
	if strings.TrimSpace(vapidPrivateKeyPath) != "" {
		loaded, err := config.LoadVAPIDPrivateKey(vapidPrivateKeyPath)
		if err != nil {
			if log != nil {
				log.Error("unifiedpush: VAPID private key unreadable, UnifiedPush delivery disabled", "path", vapidPrivateKeyPath, "error", err.Error())
			}
		} else {
			privateKey = loaded
		}
	}
	return &UnifiedPushSender{
		vapidPublicKey:  strings.TrimSpace(vapidPublicKey),
		vapidPrivateKey: privateKey,
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{DialContext: netguard.Dialer(nil)},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("redirects are not followed for UnifiedPush endpoints")
			},
		},
	}
}

// Send POSTs an encrypted JSON payload to the UnifiedPush endpoint. The endpoint URL
// (stored in device.PushToken) is a public URL like https://ntfy.sh/<topic>.
func (s *UnifiedPushSender) Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error {
	endpointURL := strings.TrimSpace(device.PushToken)
	if endpointURL == "" {
		return errors.New("missing UnifiedPush endpoint URL")
	}
	if !strings.HasPrefix(endpointURL, "https://") {
		return errors.New("UnifiedPush endpoint must use https")
	}
	// Never plaintext: the distributor is a third party, and clients drop
	// anything that does not decrypt.
	if device.P256DH == "" || device.Auth == "" || s.vapidPrivateKey == "" {
		return errUnifiedPushNotEncrypted
	}

	// Mirror the shape of pull-mode payloads for consistency on the client side.
	payload := map[string]any{
		"title": message.Title,
		"body":  message.Body,
	}
	if len(message.Data) > 0 {
		payload["data"] = message.Data
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	if err := message.mayStill(); err != nil {
		return err
	}
	return s.sendEncrypted(ctx, endpointURL, device, body)
}

// sendEncrypted POSTs an RFC 8291 (aes128gcm) payload the connector can open.
// It hands webpush-go this sender's own client, not the bare *http.Client
// webpush-go would otherwise build: the endpoint URL is user-supplied, so
// losing the netguard dialer and the redirect refusal here would reopen the SSRF
// hole UnifiedPushSender exists to close.
func (s *UnifiedPushSender) sendEncrypted(ctx context.Context, endpointURL string, device state.NativeDevice, body []byte) error {
	resp, err := webpush.SendNotificationWithContext(ctx, body, &webpush.Subscription{
		Endpoint: endpointURL,
		Keys:     webpush.Keys{Auth: device.Auth, P256dh: device.P256DH},
	}, &webpush.Options{
		Subscriber:      webPushSubscriber,
		VAPIDPublicKey:  s.vapidPublicKey,
		VAPIDPrivateKey: s.vapidPrivateKey,
		TTL:             unifiedPushTTLSeconds,
		HTTPClient:      s.client,
	})
	if err != nil {
		return fmt.Errorf("encrypted POST failed: %w", err)
	}
	defer resp.Body.Close()
	return interpretUnifiedPushResponse(resp)
}

// interpretUnifiedPushResponse maps the endpoint's status to this package's
// error vocabulary; 404/410 mark the endpoint stale.
func interpretUnifiedPushResponse(resp *http.Response) error {
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	trimmed := strings.TrimSpace(string(respBody))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	// Treat 404/410 as stale: the endpoint is no longer valid.
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return &relayStatusError{Code: resp.StatusCode, Body: trimmed, RetryAfter: parseRetryAfter(resp.Header), err: fmt.Errorf("%w: status=%d response=%s", ErrNativeDeviceStale, resp.StatusCode, trimmed)}
	}

	return &relayStatusError{Code: resp.StatusCode, Body: trimmed, RetryAfter: parseRetryAfter(resp.Header), err: fmt.Errorf("UnifiedPush endpoint failed: status=%d response=%s", resp.StatusCode, trimmed)}
}

// relayStatusError carries the far end's HTTP status as a FIELD, so
// classification never has to go looking for it in text.
//
// push_failure_reason.go used to recover the code with a regex over
// err.Error(). The comment there claimed that matching "status=NNN" meant
// matching only this package's own formatting — but FindStringSubmatch scans the
// whole string, and these errors carry up to 8 KiB of the remote server's
// response body, from a host the device's owner chose. A body containing
// "status=401" steered the published health field. The impact was bounded (the
// output is drawn from a closed vocabulary either way), but a parser reading
// attacker-supplied text to decide anything is the wrong shape.
type relayStatusError struct {
	Code int
	Body string
	// RetryAfter is the far end's Retry-After header, parsed, or zero when it
	// sent none. Honoured by sendWithRetry: a relay that says when to come back
	// knows better than any backoff curve we could pick.
	RetryAfter time.Duration
	err        error
}

// parseRetryAfter reads the delay form of Retry-After. The HTTP-date form is
// ignored on purpose: it needs a trusted clock at both ends, and every relay
// this talks to sends seconds.
//
// Bounded, because the value comes from the far end. An unbounded parse lets a
// hostile or broken relay park a goroutine for as long as it likes.
func parseRetryAfter(h http.Header) time.Duration {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds <= 0 {
		return 0
	}
	if d := time.Duration(seconds) * time.Second; d <= maxRelayRetryAfter {
		return d
	}
	return maxRelayRetryAfter
}

func (e *relayStatusError) Error() string { return e.err.Error() }
func (e *relayStatusError) Unwrap() error { return e.err }

// NativePushDispatcher routes native push notifications to the appropriate transport:
// UnifiedPush (direct HTTPS POST), FCM (direct or relay), or the APNs relay.
type NativePushDispatcher struct {
	fcmSender         *RelaySender
	fcmDirect         nativeSender
	apnsSender        *RelaySender
	unifiedPushSender *UnifiedPushSender
}

// NewNativePushDispatcher constructs a dispatcher with FCM (PUSH_RELAY_*, or direct with
// FCMServiceAccountFileEnv), APNs (APNS_RELAY_*), and UnifiedPush senders. Relay senders may
// be nil if not configured. The VAPID pair is the browser-push one (cfg.Notifications), reused
// here to encrypt UnifiedPush payloads — see NewUnifiedPushSender. limits is the global state
// store the direct FCM limits count in.
func NewNativePushDispatcher(log *logging.Logger, vapidPublicKey, vapidPrivateKeyPath string, limits *state.Store) *NativePushDispatcher {
	d := &NativePushDispatcher{unifiedPushSender: NewUnifiedPushSender(log, vapidPublicKey, vapidPrivateKeyPath)}
	// CheckPushConfig refused a bad configuration at startup; this error is a file changed
	// since, and leaves FCM and APNs unconfigured.
	fcm, err := loadFCMSender()
	if err != nil {
		logNativeSenderError(log, "push configuration unusable", err.Error())
		return d
	}
	d.apnsSender = newRelaySenderFromEnvWithPrefix(log, "APNS_RELAY")
	switch {
	case fcm != nil:
		d.fcmDirect = budgetedSender{fcm: fcm, budget: pushBudget{store: limits}}
	default:
		d.fcmSender = newRelaySenderFromEnvWithPrefix(log, "PUSH_RELAY")
	}
	return d
}

// FCMServiceAccountFileEnv names the Firebase service-account key file. Set, Android pushes
// go to FCM directly and the FCM relay is not used. KyIdentity's is KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE.
const FCMServiceAccountFileEnv = "KYPOST_FCM_SERVICE_ACCOUNT_FILE"

// CheckPushConfig refuses, at startup, a push configuration that cannot be used: a hosted
// build with a relay URL (hosted push stays off Cloudflare: direct, or none), both the direct
// sender and the FCM relay, or a service-account file that does not load.
func CheckPushConfig() error {
	_, err := loadFCMSender()
	return err
}

func loadFCMSender() (*FCMSender, error) {
	set := func(env string) bool { return strings.TrimSpace(os.Getenv(env)) != "" }
	if config.HostedBuild && (set("PUSH_RELAY_URL") || set("APNS_RELAY_URL")) {
		return nil, errors.New("this is a hosted build: push never goes through a relay; set PUSH_RELAY_URL and APNS_RELAY_URL empty (Android pushes go direct with " + FCMServiceAccountFileEnv + ")")
	}
	path := strings.TrimSpace(os.Getenv(FCMServiceAccountFileEnv))
	if path == "" {
		return nil, nil
	}
	if set("PUSH_RELAY_URL") {
		return nil, errors.New(FCMServiceAccountFileEnv + " and PUSH_RELAY_URL are both set; keep one")
	}
	raw, err := readPrivateFile(path, 16<<10)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FCMServiceAccountFileEnv, err)
	}
	s, err := NewFCMSender(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FCMServiceAccountFileEnv, err)
	}
	return s, nil
}

// readPrivateFile reads a nonempty file of at most max bytes that only its owner may write
// and only owner or group may read (a Kubernetes Secret with fsGroup). Errors never quote it.
func readPrivateFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the service account file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("expected a regular file readable only by owner or group and writable only by owner")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max || len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("expected a nonempty file of at most %d KiB", max>>10)
	}
	return raw, nil
}

// nativeSender is implemented by every native push transport (*RelaySender,
// *UnifiedPushSender, budgetedSender), letting selectSender return one without a type switch
// at each call site.
type nativeSender interface {
	Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error
}

// pushTransport is the device's explicit Transport, or the one its Platform implies (legacy).
func pushTransport(device state.NativeDevice) string {
	if transport := strings.ToLower(strings.TrimSpace(device.Transport)); transport != "" {
		return transport
	}
	switch strings.ToLower(strings.TrimSpace(device.Platform)) {
	case "ios", "macos":
		return "apns"
	default:
		return "fcm"
	}
}

const (
	// deviceField names the paired device a push is for, in its data.
	deviceField = "deviceId"
	// fcmMaxData is FCM's limit on a message's data, keys and values together, in bytes.
	fcmMaxData = 4096
	// fcmPreviewBytes is where shortening a preview starts, and fcmMinPreviewBytes where it
	// ends: a shorter one says nothing.
	fcmPreviewBytes    = 512
	fcmMinPreviewBytes = 64
)

// fcmPreviewFields are the fields a push can do without: what Content Preview adds to a new
// mail and to a sign-in request.
var fcmPreviewFields = []string{"sender", "senderName", "subject", "emailSubject", "title", "body", "Keywords", "userAgent"}

// namingDevice returns data with the paired device it is for. Firebase can hold a push for a
// phone that is paired with another account by the time it arrives, under another ID; the app
// drops one that names the wrong ID, so none goes without. Not the account's own ID, which
// would let the relay and Google link its phones. When all of it is more than FCM takes, the
// preview is shortened, and left out if that is not enough: what remains is the push somebody
// without previews gets. data itself stays as it is: the other devices and the pull queue have
// it too.
func namingDevice(data map[string]string, deviceID string) map[string]string {
	named := make(map[string]string, len(data)+1)
	for k, v := range data {
		named[k] = strings.ToValidUTF8(v, "\uFFFD") // as JSON has it, or the size is wrong
	}
	named[deviceField] = deviceID
	for limit := fcmPreviewBytes; fcmDataSize(named) > fcmMaxData; limit /= 2 {
		for _, k := range fcmPreviewFields {
			if limit < fcmMinPreviewBytes {
				delete(named, k)
			} else if v, ok := named[k]; ok {
				cut := cutAtRune(v, limit)
				if k == "Keywords" && cut != v { // whole keywords only: a part can be another one
					cut = cut[:max(0, strings.LastIndexByte(cut, ','))]
				}
				named[k] = cut
			}
		}
		if limit < fcmMinPreviewBytes {
			break
		}
	}
	return named
}

func fcmDataSize(data map[string]string) int {
	size := 0
	for k, v := range data {
		size += len(k) + len(v)
	}
	return size
}

// cutAtRune is the longest start of the valid UTF-8 text s that has at most limit bytes and
// ends with a whole character.
func cutAtRune(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// selectSender returns the appropriate sender for a device based on its Transport
// and Platform, or an error if no sender is available.
func (d *NativePushDispatcher) selectSender(device state.NativeDevice) (nativeSender, error) {
	switch transport := pushTransport(device); transport {
	case "unifiedpush":
		return d.unifiedPushSender, nil
	case "apns":
		if d.apnsSender != nil {
			return d.apnsSender, nil
		}
		return nil, fmt.Errorf("APNs relay not configured")
	case "fcm":
		if d.fcmDirect != nil {
			return d.fcmDirect, nil
		}
		if d.fcmSender != nil {
			return d.fcmSender, nil
		}
		return nil, fmt.Errorf("FCM relay not configured")
	default:
		return nil, fmt.Errorf("unknown transport %q", transport)
	}
}

// Send dispatches a native push to the appropriate sender based on device.Transport/Platform.
func (d *NativePushDispatcher) Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error {
	sender, err := d.selectSender(device)
	if err != nil {
		return err
	}
	// Only here: UnifiedPush encrypts to the keys of one registration, so a phone that has
	// another account by then can't read the message, and Apple's apps don't look.
	if pushTransport(device) == "fcm" {
		message.Data = namingDevice(message.Data, strings.TrimSpace(device.DeviceID))
	}
	return sender.Send(ctx, device, message)
}

func (s *RelaySender) Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error {
	registrationToken := strings.TrimSpace(device.PushToken)
	if registrationToken == "" {
		return errors.New("missing push token")
	}

	apiKey, err := s.ensureKey(ctx)
	if err != nil {
		return err
	}

	body, err := json.Marshal(relaySendRequest{
		Token:    registrationToken,
		Title:    message.Title,
		Body:     message.Body,
		Data:     message.Data,
		Platform: device.Platform,
	})
	if err != nil {
		return err
	}

	if err := message.mayStill(); err != nil {
		return err
	}
	code, trimmed, header, err := s.post(ctx, apiKey, body)
	if err != nil {
		return err
	}
	if relayKeyRenewable(code, trimmed) {
		renewed, rerr := s.renewKey(apiKey)
		if rerr != nil {
			return &relayStatusError{Code: code, Body: trimmed, RetryAfter: parseRetryAfter(header), err: fmt.Errorf("push relay send failed: status=%d response=%s; re-registration: %w", code, trimmed, rerr)}
		}
		if err := message.mayStill(); err != nil {
			return err
		}
		if code, trimmed, header, err = s.post(ctx, renewed, body); err != nil {
			return err
		}
	}
	if code >= 200 && code < 300 {
		return nil
	}
	if isRelayStaleResponse(code, trimmed) {
		return &relayStatusError{Code: code, Body: trimmed, RetryAfter: parseRetryAfter(header), err: fmt.Errorf("%w: status=%d response=%s", ErrNativeDeviceStale, code, trimmed)}
	}
	return &relayStatusError{Code: code, Body: trimmed, RetryAfter: parseRetryAfter(header), err: fmt.Errorf("push relay send failed: status=%d response=%s", code, trimmed)}
}

// post sends one /send request and returns the status, the trimmed body and the headers.
func (s *RelaySender) post(ctx context.Context, apiKey string, body []byte) (int, string, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.relayURL+"/send", bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, strings.TrimSpace(string(respBody)), resp.Header, nil
}

// relayKeyRenewable reports the relay's 401 for a key that registering again may replace:
// key_superseded (a later /register from this address replaced it) or key_unknown (the relay
// has no record of it). A plain 401 is a revocation and is not renewable.
func relayKeyRenewable(code int, body string) bool {
	if code != http.StatusUnauthorized {
		return false
	}
	var parsed struct {
		Code string `json:"code"`
	}
	if json.Unmarshal([]byte(body), &parsed) != nil {
		return false
	}
	return parsed.Code == "key_superseded" || parsed.Code == "key_unknown"
}

// renewKey replaces a self-registered key the relay refused as superseded or unknown. A key
// another send already replaced, here or in the sibling process's key file, is reused rather
// than registered over: each registration supersedes the last. An operator-supplied
// {prefix}_KEY is never replaced, and registration keeps its registerRetryInterval throttle.
func (s *RelaySender) renewKey(stale string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(os.Getenv(s.prefix+"_KEY")) != "" {
		return "", fmt.Errorf("%s_KEY is operator-supplied; not re-registering", s.prefix)
	}
	if s.apiKey != "" && s.apiKey != stale {
		return s.apiKey, nil
	}
	path := relayKeyFilePathWithPrefix(s.prefix)
	if b, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(b)); key != "" && key != stale {
			s.apiKey = key
			return key, nil
		}
	}
	if err := cryptutil.RefuseCreate(path); err != nil {
		return "", err
	}
	if !s.lastRegAttempt.IsZero() && time.Since(s.lastRegAttempt) < registerRetryInterval {
		return "", fmt.Errorf("%s relay re-registration backing off", s.prefix)
	}
	s.lastRegAttempt = time.Now()
	key, err := registerWithRelay(s.relayURL, s.client)
	if err != nil {
		return "", fmt.Errorf("%s relay re-registration failed: %w", s.prefix, err)
	}
	// The relay no longer honours the old key, so keep the new one even if persisting fails.
	s.apiKey = key
	if werr := fsutil.AtomicWriteFile(path, []byte(key+"\n"), 0o600); werr != nil {
		if s.log != nil {
			s.log.Error("failed to persist re-registered relay key", "prefix", s.prefix, "path", path, "error", werr.Error())
		}
	} else if s.log != nil {
		s.log.Info("re-registered with relay after its key was refused", "prefix", s.prefix, "key_file", path)
	}
	return key, nil
}

// isRelayStaleResponse reports whether the relay signalled that the device
// token is no longer registered. The relay returns HTTP 410 with
// {"stale":true} for unregistered tokens; we also match the underlying FCM
// wording defensively in case it is surfaced verbatim.
// Deliberately narrow: 410 AND the structured body, which is exactly what both
// relay Workers emit. The previous form matched a bare 410 with no body, and
// four substrings anywhere in an 8 KiB body at any non-2xx status, with nothing
// tying the response to the token that was sent. Since the consequence is
// retiring a device — and a device row carries its authentication secret, not
// just a push token — that handed the relay far more authority than delivering
// a notification requires.
func isRelayStaleResponse(statusCode int, response string) bool {
	if statusCode != http.StatusGone {
		return false
	}
	lower := strings.ToLower(response)
	return strings.Contains(lower, `"stale":true`) || strings.Contains(lower, `"stale": true`)
}
