package processor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// FCMSender sends Android pushes to FCM HTTP v1 itself, with a service account, instead of
// through the relay: the hosted cell, which keeps push off Cloudflare. It sends exactly what
// the relay sends (worker/src/fcm.ts): data only, high priority, no notification block.
// Matches KyIdentity's internal/mfa/push_fcm.go.
type FCMSender struct {
	email    string
	key      *rsa.PrivateKey
	tokenURL string
	sendURL  string
	client   *http.Client
	now      func() time.Time

	// One access token per replica; mu keeps concurrent sends to one mint.
	mu      sync.Mutex
	token   string
	expires time.Time
}

const (
	googleTokenURL = "https://oauth2.googleapis.com/token"
	fcmScope       = "https://www.googleapis.com/auth/firebase.messaging"
	fcmMinKeyBits  = 2048
	// A cached access token is dropped this long before Google says it expires.
	fcmTokenMargin = 5 * time.Minute
)

var projectIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{4,61}[a-z0-9]$`)

// NewFCMSender reads a Google service-account key file's JSON. Errors never quote it.
func NewFCMSender(serviceAccountJSON []byte) (*FCMSender, error) {
	var sa struct {
		Type        string `json:"type"`
		ProjectID   string `json:"project_id"`
		PrivateKey  string `json:"private_key"`
		ClientEmail string `json:"client_email"`
	}
	if err := json.Unmarshal(serviceAccountJSON, &sa); err != nil {
		return nil, errors.New("fcm service account: not JSON")
	}
	if sa.Type != "service_account" || !projectIDRE.MatchString(sa.ProjectID) || !strings.Contains(sa.ClientEmail, "@") {
		return nil, errors.New("fcm service account: expected type service_account with project_id and client_email")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("fcm service account: private_key is not a PEM PRIVATE KEY")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("fcm service account: private_key is not PKCS #8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < fcmMinKeyBits {
		return nil, fmt.Errorf("fcm service account: private_key must be RSA of at least %d bits", fcmMinKeyBits)
	}
	return &FCMSender{
		email:    sa.ClientEmail,
		key:      key,
		tokenURL: googleTokenURL,
		sendURL:  "https://fcm.googleapis.com/v1/projects/" + sa.ProjectID + "/messages:send",
		client:   &http.Client{Timeout: 15 * time.Second},
		now:      time.Now,
	}, nil
}

// Send posts one message. A 404 UNREGISTERED is ErrNativeDeviceStale, as the relay's 410 is;
// other failures are *relayStatusError so sendWithRetry treats 429 and 5xx as the relay's.
func (s *FCMSender) Send(ctx context.Context, device state.NativeDevice, message NativePushMessage) error {
	token := strings.TrimSpace(device.PushToken)
	if token == "" {
		return errors.New("missing push token")
	}
	data := message.Data
	if data == nil {
		data = map[string]string{}
	}
	body, err := json.Marshal(map[string]any{"message": map[string]any{
		"token":   token,
		"data":    data,
		"android": map[string]string{"priority": "HIGH"},
	}})
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		access, err := s.accessToken(ctx, attempt > 0)
		if err != nil {
			return err
		}
		if err := message.mayStill(); err != nil {
			return err
		}
		status, resp, header, err := s.post(ctx, access, body)
		if err != nil {
			return err
		}
		switch {
		case status >= 200 && status < 300:
			return nil
		case status == http.StatusUnauthorized && attempt == 0:
			continue // Google dropped the cached token early: mint one and retry once
		case fcmStale(status, resp):
			return &relayStatusError{Code: status, err: fmt.Errorf("%w: fcm status %d UNREGISTERED", ErrNativeDeviceStale, status)}
		}
		// The status and FCM's error enum only: the body may echo the request.
		return &relayStatusError{Code: status, RetryAfter: parseRetryAfter(header),
			err: fmt.Errorf("fcm send failed: status %d %s", status, fcmErrorCode(resp))}
	}
}

func (s *FCMSender) post(ctx context.Context, access string, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.sendURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, nil, redactURLError("fcm send", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	return resp.StatusCode, raw, resp.Header, nil
}

// accessToken returns the cached Google token, or mints one when it is near expiry or fresh
// is set.
func (s *FCMSender) accessToken(ctx context.Context, fresh bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && s.token != "" && s.now().Before(s.expires) {
		return s.token, nil
	}
	s.token = ""
	now := s.now()
	assertion, err := s.assertion(now)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", redactURLError("fcm oauth", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return "", &relayStatusError{Code: resp.StatusCode, err: fmt.Errorf("fcm oauth failed: status %d %s", resp.StatusCode, safeCode(e.Error))}
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	// Never wrap the decode error: it can quote the token.
	if json.Unmarshal(raw, &parsed) != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return "", errors.New("fcm oauth: response carried no access token")
	}
	life := time.Duration(parsed.ExpiresIn) * time.Second
	if life <= 0 {
		life = time.Hour
	}
	s.token, s.expires = strings.TrimSpace(parsed.AccessToken), now.Add(life-fcmTokenMargin)
	return s.token, nil
}

// assertion is the RS256 JWT a service account exchanges for an access token, scoped to
// sending FCM messages only.
func (s *FCMSender) assertion(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": s.email, "scope": fcmScope, "aud": googleTokenURL,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("fcm: signing the token request failed")
	}
	return input + "." + enc.EncodeToString(sig), nil
}

// fcmStale is FCM's verdict that the token is retired: 404 with errorCode UNREGISTERED in a
// structured detail, never a substring, so an error page cannot unpair a device (fcm.ts
// isStaleResponse).
func fcmStale(status int, body []byte) bool {
	if status != http.StatusNotFound {
		return false
	}
	var parsed struct {
		Error struct {
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return false
	}
	for _, d := range parsed.Error.Details {
		if d.ErrorCode == "UNREGISTERED" {
			return true
		}
	}
	return false
}

// fcmErrorCode is the error.status enum of an FCM error body, or a placeholder.
func fcmErrorCode(body []byte) string {
	var parsed struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &parsed)
	return safeCode(parsed.Error.Status)
}

var safeCodeRE = regexp.MustCompile(`^[A-Za-z_]{1,40}$`)

func safeCode(code string) string {
	if !safeCodeRE.MatchString(code) {
		return "unrecognised"
	}
	return code
}

// redactURLError keeps a transport failure a *url.Error, so sendWithRetry still retries it,
// with the request URL dropped: errors must never carry request data into the log.
func redactURLError(op string, err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return &url.Error{Op: op, URL: "", Err: u.Err}
	}
	return fmt.Errorf("%s: %w", op, err)
}
