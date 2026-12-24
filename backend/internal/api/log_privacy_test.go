package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

// TestNoMessageContentInInstanceWideLog is the api-package half of the same
// invariant processor/log_privacy_test.go enforces: instance-wide logs are
// served to any admin via GET /api/logs and collected centrally. Message
// content, correspondence metadata, raw IPs, User-Agents, credentials, and
// user-defined folder/mailbox/label/keyword/rule names must never appear here.
func TestNoMessageContentInInstanceWideLog(t *testing.T) {
	forbidden := map[string]string{
		"recipient":           "a recipient address is correspondence metadata",
		"sender":              "the sending address is correspondence metadata",
		"subject":             "a subject line is message content",
		"body":                "a body is message content",
		"snippet":             "a snippet is message content",
		"email":               "an email address is PII",
		"username":            "a username is PII; log opaque user_id instead",
		"ip":                  "never log raw IP addresses",
		"remote_ip":           "never log raw IP addresses",
		"client_ip":           "never log raw IP addresses",
		"peer":                "never log raw peer IP addresses",
		"header_reports":      "never log raw forwarded IP headers",
		"user_agent":          "never log raw User-Agent strings",
		"folder":              "folder names are user-defined metadata",
		"mailbox":             "mailbox names are user-defined metadata",
		"label":               "label names are user-defined metadata",
		"selected_label":      "label names are user-defined metadata",
		"raw_label":           "raw model output may echo message content or user-defined labels",
		"keywords":            "keywords are user-defined metadata",
		"message_keywords":    "keywords are user-defined metadata",
		"configured_keywords": "keywords are user-defined metadata",
		"rules_matched":       "rule names are user-defined metadata",
		// Deliberately NOT "to": in this package it names an API request
		// target often enough that the field is ambiguous rather than wrong.
		"password":      "never log a credential",
		"secret":        "never log a credential",
		"token":         "never log a credential",
		"device_secret": "never log a credential",
		"csrf_token":    "never log a credential",
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}

	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Info", "Warn", "Error", "Debug":
			default:
				return true
			}
			if !isAPILogReceiver(sel.X) {
				return true
			}
			for i := 1; i < len(call.Args); i += 2 {
				lit, ok := call.Args[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				key, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				if why, bad := forbidden[strings.ToLower(key)]; bad {
					t.Errorf("%s: log field %q must not reach app logs — %s.",
						fset.Position(lit.Pos()), key, why)
				}
			}
			return true
		})
	}
}

func isAPILogReceiver(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "logger" || x.Name == "log" || x.Name == "slog"
	case *ast.SelectorExpr:
		return x.Sel.Name == "logger" || x.Sel.Name == "log"
	case *ast.CallExpr:
		if s, ok := x.Fun.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Name == "slog" {
				return true
			}
		}
	}
	return false
}

func TestSMTPSendErrorRedactionInLogs(t *testing.T) {
	const canary = "canary-smtp-99@test.invalid"
	for _, route := range []string{"/api/mail/send", "/api/mail/send-pgp"} {
		t.Run(route, func(t *testing.T) {
			f := newScheduledFixture(t, "RCPT 550 5.7.1 <"+canary+"> policy rejection secret-provider-note")
			var logs bytes.Buffer
			var err error
			f.srv.logger, err = logging.NewWithOutput(&logs)
			if err != nil {
				t.Fatal(err)
			}
			clearMustChangePassword(t, f.srv, f.userID)
			var request any = map[string]any{"to": canary, "subject": "hi", "body": "hello"}
			if route == "/api/mail/send-pgp" {
				request = clientEncryptedSendRequest{
					Deliveries: []clientEncryptedDelivery{{
						Recipients: []string{canary},
						Ciphertext: scheduledPGPDelivery("alice@example.com", time.Now()),
					}},
					To: []string{canary},
				}
			}
			rec := f.post(route, request)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502: %s", rec.Code, rec.Body.String())
			}
			logged := logs.String()
			if !strings.Contains(logged, `"error_kind":"smtp_550"`) {
				t.Fatalf("expected sanitized smtp_550 error_kind in log:\n%s", logged)
			}
			for _, forbidden := range []string{canary, "secret-provider-note", "policy rejection"} {
				if strings.Contains(logged, forbidden) {
					t.Fatalf("remote SMTP reply %q escaped into app log:\n%s", forbidden, logged)
				}
			}
		})
	}
}

func TestProxyHeaderWarningUsesIPHashAndClosesOnShutdown(t *testing.T) {
	oldNets, oldHeader := trustedProxyNets, clientIPHeader
	t.Cleanup(func() {
		trustedProxyNets, clientIPHeader = oldNets, oldHeader
		unusedProxyHeaderWarning = sync.Once{}
		proxySelfHeaderWarning = sync.Once{}
	})

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{logger: logger, ipHasher: iphash.New()}

	// Case 1: unconfigured TRUSTED_PROXY_CIDRS with forwarding header present.
	trustedProxyNets, clientIPHeader = nil, ""
	unusedProxyHeaderWarning = sync.Once{}
	req1 := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	req1.RemoteAddr = "198.51.100.7:4321"
	req1.Header.Set("CF-Connecting-IP", "203.0.113.42")
	srv.warnOnUnusedProxyHeaders(req1)

	// Case 2: configured TRUSTED_PROXY_CIDRS where header reports proxy itself.
	_, cidr, err := net.ParseCIDR("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	trustedProxyNets, clientIPHeader = []*net.IPNet{cidr}, "X-Forwarded-For"
	proxySelfHeaderWarning = sync.Once{}
	req2 := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	req2.RemoteAddr = "198.51.100.7:4321"
	req2.Header.Set("X-Forwarded-For", "198.51.100.9")
	srv.warnOnUnusedProxyHeaders(req2)

	logged := logs.String()
	for _, rawIP := range []string{"198.51.100.7", "203.0.113.42", "198.51.100.9", `"peer"`, `"header_reports"`} {
		if strings.Contains(logged, rawIP) {
			t.Fatalf("proxy warning leaked raw IP/field %q:\n%s", rawIP, logged)
		}
	}
	if strings.Count(logged, `"ip_hash":"iph_`) != 2 {
		t.Fatalf("expected two ip_hash tokens in proxy warnings:\n%s", logged)
	}

	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := srv.hashIP("198.51.100.7"); got != "" {
		t.Fatalf("ipHasher still active after Shutdown: got %q, want empty", got)
	}
}

func TestNotificationsAndPendingDevicesDoNotPersistUserAgentOrIP(t *testing.T) {
	srv, u := newPendingServer(t)
	defer srv.Shutdown(context.Background())

	const (
		canaryUA = "CanaryUA/9.9 (SecretDevice)"
		canaryIP = "203.0.113.42"
	)

	// 1. WebPush subscription (notifications table).
	p256dh, auth := validWebPushKeys(t)
	subBody, _ := json.Marshal(map[string]any{
		"endpoint": "https://93.184.216.34/sub-1",
		"keys":     map[string]string{"p256dh": p256dh, "auth": auth},
	})
	subReq := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(subBody))
	subReq.Header.Set("Content-Type", "application/json")
	subReq.Header.Set("User-Agent", canaryUA)
	authRequestAs(srv, subReq, u.ID)
	subRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("subscribe status = %d: %s", subRec.Code, subRec.Body.String())
	}
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	subs, err := store.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 {
		t.Fatalf("subs = %+v, err = %v", subs, err)
	}
	if subs[0].UserAgent != "" {
		t.Fatalf("notifications.user_agent persisted %q, want empty", subs[0].UserAgent)
	}

	// 2. Pending native device (auth_challenges / pendingDevice) + approval into native_devices.
	mint := deviceGrantCall(t, srv, u.ID, http.MethodPost, "/api/notifications/pairing", pairingStepUpBody(t, srv, u.ID))
	var pairing struct {
		SubscriberID string `json:"subscriberId"`
		Token        string `json:"pairingToken"`
	}
	if mint.Code != http.StatusOK || json.Unmarshal(mint.Body.Bytes(), &pairing) != nil {
		t.Fatalf("mint pairing: %d %s", mint.Code, mint.Body.String())
	}
	regBody, _ := json.Marshal(map[string]any{
		"subscriberId": pairing.SubscriberID,
		"pairingToken": pairing.Token,
		"deviceToken":  "tok-privacy-1",
		"deviceId":     "dev-privacy-1",
		"platform":     "android",
		"deviceName":   "Pixel 9",
		"osVersion":    "Android 16",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("User-Agent", canaryUA)
	regReq.RemoteAddr = canaryIP + ":5555"
	regRec := httptest.NewRecorder()
	srv.routes().ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusAccepted {
		t.Fatalf("register status = %d: %s", regRec.Code, regRec.Body.String())
	}
	pendingList := deviceGrantCall(t, srv, u.ID, http.MethodGet, "/api/notifications/native/pending", "")
	if strings.Contains(pendingList.Body.String(), canaryUA) || strings.Contains(pendingList.Body.String(), canaryIP) {
		t.Fatalf("pending challenge persisted UA or IP: %s", pendingList.Body.String())
	}
	if approve := decide(t, srv, u.ID, "dev-privacy-1", "approve"); approve.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", approve.Code, approve.Body.String())
	}
	dev, found, err := store.GetNativeDevice("dev-privacy-1")
	if err != nil || !found {
		t.Fatalf("GetNativeDevice: found=%v err=%v", found, err)
	}
	if dev.UserAgent != "" {
		t.Fatalf("native_devices.user_agent persisted %q, want empty", dev.UserAgent)
	}
}

func TestFolderAndMailboxNamesOmittedFromAPILogs(t *testing.T) {
	const canaryFolder = "CanarySecretFolder99"
	// The adapter's SELECT failure names the mailbox; handlers must not log it.
	imapErr := errors.New(`imap select folder "` + canaryFolder + `": NO no such mailbox`)
	srv, userID := mailBodyServer(t, &fakeMailClient{bodiesErr: imapErr, attachmentsErr: imapErr})
	defer srv.Shutdown(context.Background())

	var logs bytes.Buffer
	var err error
	srv.logger, err = logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{
		"/api/mail/body?mailbox=" + canaryFolder + "&messageId=42",
		"/api/mail/attachments?mailbox=" + canaryFolder + "&messageId=42",
		"/api/mail/attachment?mailbox=" + canaryFolder + "&messageId=42&index=0",
		"/api/mail/pgp-payload?mailbox=" + canaryFolder + "&messageId=42",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		authRequestAs(srv, req, userID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("%s: status %d, want 502 from the failing fetch: %s", target, rec.Code, rec.Body.String())
		}
	}

	if strings.Contains(logs.String(), canaryFolder) {
		t.Fatalf("user-defined folder/mailbox name leaked into app logs:\n%s", logs.String())
	}
}

func TestWKDErrorsAndPGPHelperErrorsOmitEmailAddresses(t *testing.T) {
	const canary = "canary-wkd-99@example.invalid"

	if _, err := fetchWKDKeys(context.Background(), notHosted, "not-an-email-"+canary[:6]); err == nil || strings.Contains(err.Error(), "not-an-email") {
		t.Fatalf("invalid email error leaked input: %v", err)
	}
	if _, err := fetchWKDKeys(context.Background(), notHosted, "canary@bad_domain_name"); err == nil || strings.Contains(err.Error(), "bad_domain_name") {
		t.Fatalf("invalid WKD domain error leaked domain: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	oldOverride := wkdBaseURLOverride
	wkdBaseURLOverride = srv.URL
	t.Cleanup(func() { wkdBaseURLOverride = oldOverride })

	if _, err := fetchWKDKeys(context.Background(), notHosted, canary); err == nil || strings.Contains(err.Error(), "canary-wkd-99") || strings.Contains(err.Error(), "example.invalid") {
		t.Fatalf("fetchWKDKeys leaked email/URL into error: %v", err)
	}

	id, err := pgpmailtest.GenerateIdentity("Bob", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateDiscoveredKey(id.ArmoredPublicKey, canary); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("validateDiscoveredKey leaked email: %v", err)
	}

	if _, err := parseDeliveryRecipients([]string{"bad@" + canary}); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("parseDeliveryRecipients leaked email: %v", err)
	}

	_, err = buildPGPDeliveries([]byte("Subject: test\r\n\r\nhi"), pgpRecipientPlan{
		bccEmails: []string{canary},
		bccKeys:   []string{"not-a-valid-armored-key"},
	}, nil)
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("buildPGPDeliveries leaked BCC email: %v", err)
	}
}
