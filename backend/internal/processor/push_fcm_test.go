package processor

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const (
	fakeAccessToken = "ya29.FAKE-ACCESS-TOKEN-must-never-be-logged"
	fakePushToken   = "fcm-device-token-must-never-be-logged"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	if bits == 2048 {
		testKeyOnce.Do(func() { testKey, _ = rsa.GenerateKey(rand.Reader, 2048) })
		return testKey
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func serviceAccountJSON(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "device-streaming-test",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "push@device-streaming-test.iam.gserviceaccount.com",
	})
	return raw
}

// fakeGoogle is the token endpoint and FCM v1 in one server.
type fakeGoogle struct {
	t   *testing.T
	key *rsa.PublicKey

	mu         sync.Mutex
	mints      int
	sends      int
	sendBodies [][]byte
	// sendStatus answers each send; nil is 200.
	sendStatus func(n int) (int, string)
	tokenTTL   int
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/token":
		f.mints++
		form, _ := url.ParseQuery(string(raw))
		f.checkAssertion(form.Get("assertion"))
		ttl := f.tokenTTL
		if ttl == 0 {
			ttl = 3600
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fakeAccessToken, "expires_in": ttl})
	case "/send":
		f.sends++
		if r.Header.Get("Authorization") != "Bearer "+fakeAccessToken {
			f.t.Errorf("send Authorization = %q", r.Header.Get("Authorization"))
		}
		f.sendBodies = append(f.sendBodies, raw)
		if f.sendStatus != nil {
			code, body := f.sendStatus(f.sends)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	default:
		http.NotFound(w, r)
	}
}

// checkAssertion verifies the JWT's signature and that it asks for the messaging scope only.
func (f *fakeGoogle) checkAssertion(jwt string) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		f.t.Errorf("assertion has %d parts", len(parts))
		return
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.key, crypto.SHA256, sum[:], sig); err != nil {
		f.t.Errorf("assertion signature: %v", err)
	}
	claimsRaw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(claimsRaw, &claims)
	if claims["scope"] != "https://www.googleapis.com/auth/firebase.messaging" || claims["aud"] != googleTokenURL ||
		claims["iss"] != "push@device-streaming-test.iam.gserviceaccount.com" {
		f.t.Errorf("assertion claims = %v", claims)
	}
}

func newFakeFCM(t *testing.T) (*FCMSender, *fakeGoogle) {
	t.Helper()
	key := rsaKey(t, 2048)
	s, err := NewFCMSender(serviceAccountJSON(t, key))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGoogle{t: t, key: &key.PublicKey}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s.tokenURL, s.sendURL, s.client = srv.URL+"/token", srv.URL+"/send", srv.Client()
	return s, f
}

var androidDevice = state.NativeDevice{DeviceID: "dev-1", Platform: "android", PushToken: fakePushToken}

// The message is the relay's (worker/src/fcm.ts sendFcmMessage): token, data, high priority,
// and no notification block, title or body.
func TestFCMSenderSendsTheRelaysMessage(t *testing.T) {
	s, f := newFakeFCM(t)
	if u := mustSender(t).sendURL; u != "https://fcm.googleapis.com/v1/projects/device-streaming-test/messages:send" {
		t.Fatalf("default send URL = %q", u)
	}
	msg := NativePushMessage{Title: "From Alice", Body: "Subject", Data: map[string]string{"type": "new_mail", "messageId": "m1"}, Org: "org-1"}
	if err := s.Send(context.Background(), androidDevice, msg); err != nil {
		t.Fatal(err)
	}
	want := `{"message":{"android":{"priority":"HIGH"},"data":{"messageId":"m1","type":"new_mail"},"token":"` + fakePushToken + `"}}`
	if got := string(f.sendBodies[0]); got != want {
		t.Fatalf("FCM body\n got %s\nwant %s", got, want)
	}
	// No data still sends an object, as the relay's `data ?? {}` does.
	if err := s.Send(context.Background(), androidDevice, NativePushMessage{}); err != nil {
		t.Fatal(err)
	}
	if got := string(f.sendBodies[1]); !strings.Contains(got, `"data":{}`) {
		t.Fatalf("FCM body without data = %s", got)
	}
}

func mustSender(t *testing.T) *FCMSender {
	s, err := NewFCMSender(serviceAccountJSON(t, rsaKey(t, 2048)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// One token serves every send until five minutes before it expires; a 401 mints once more.
func TestFCMSenderCachesTheAccessToken(t *testing.T) {
	s, f := newFakeFCM(t)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	for range 3 {
		if err := s.Send(context.Background(), androidDevice, NativePushMessage{}); err != nil {
			t.Fatal(err)
		}
	}
	if f.mints != 1 || f.sends != 3 {
		t.Fatalf("mints %d sends %d, want 1 and 3", f.mints, f.sends)
	}
	now = now.Add(54 * time.Minute)
	_ = s.Send(context.Background(), androidDevice, NativePushMessage{})
	if f.mints != 1 {
		t.Fatalf("token re-minted at 54 min: %d", f.mints)
	}
	now = now.Add(2 * time.Minute)
	_ = s.Send(context.Background(), androidDevice, NativePushMessage{})
	if f.mints != 2 {
		t.Fatalf("token not re-minted inside the 5 min margin: %d", f.mints)
	}
	f.sendStatus = func(n int) (int, string) {
		if n == 6 {
			return http.StatusUnauthorized, `{"error":{"status":"UNAUTHENTICATED"}}`
		}
		return http.StatusOK, `{}`
	}
	if err := s.Send(context.Background(), androidDevice, NativePushMessage{}); err != nil {
		t.Fatal(err)
	}
	if f.mints != 3 || f.sends != 7 {
		t.Fatalf("after a 401: mints %d sends %d, want 3 and 7", f.mints, f.sends)
	}
}

// 404 with the structured UNREGISTERED detail retires the device, as the relay's 410 does;
// a 404 without it, or another code naming it in text, does not.
func TestFCMSenderStaleToken(t *testing.T) {
	s, f := newFakeFCM(t)
	unregistered := `{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`
	for _, c := range []struct {
		code  int
		body  string
		stale bool
	}{
		{404, unregistered, true},
		{404, `<html>UNREGISTERED</html>`, false},
		{404, `{"error":{"status":"NOT_FOUND"}}`, false},
		{400, `{"error":{"status":"INVALID_ARGUMENT","details":[{"errorCode":"UNREGISTERED"}]}}`, false},
	} {
		f.sendStatus = func(int) (int, string) { return c.code, c.body }
		err := s.Send(context.Background(), androidDevice, NativePushMessage{})
		if errors.Is(err, ErrNativeDeviceStale) != c.stale {
			t.Errorf("%d %s: %v, want stale=%v", c.code, c.body, err, c.stale)
		}
	}

	// End to end: the dispatcher removes the device, as for the relay's 410.
	t.Setenv("PUSH_RELAY_URL", "")
	t.Setenv(FCMServiceAccountFileEnv, "")
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNativeDevice(androidDevice); err != nil {
		t.Fatal(err)
	}
	f.sendStatus = func(int) (int, string) { return 404, unregistered }
	d := &NativePushDispatcher{fcmDirect: budgetedSender{fcm: s, budget: pushBudget{store: store}}}
	out, err := SendNativePush(context.Background(), d, health.NewService(), store, NativePushMessage{}, nil)
	if err != nil || out.Removed != 1 {
		t.Fatalf("outcome %+v, err %v; want the device removed", out, err)
	}
}

func TestFCMSenderRefusesSmallKeys(t *testing.T) {
	if _, err := NewFCMSender(serviceAccountJSON(t, rsaKey(t, 1024))); err == nil || !strings.Contains(err.Error(), "at least 2048 bits") {
		t.Fatalf("1024-bit key: %v", err)
	}
	if _, err := NewFCMSender(serviceAccountJSON(t, rsaKey(t, 2048))); err != nil {
		t.Fatalf("2048-bit key: %v", err)
	}
}

// Every error a send or a load can return is logged (onDeviceError, logNativeSenderError), so
// none may carry the access token, the device token, the key or a response body.
func TestFCMSenderErrorsCarryNoSecrets(t *testing.T) {
	key := rsaKey(t, 2048)
	saJSON := serviceAccountJSON(t, key)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyB64 := base64.StdEncoding.EncodeToString(der)[100:140]
	secrets := []string{fakeAccessToken, fakePushToken, keyB64, "echo-of-request"}
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", what)
			return
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error quotes a secret: %v", what, err)
			}
		}
	}

	s, f := newFakeFCM(t)
	f.sendStatus = func(int) (int, string) {
		return 400, `{"error":{"status":"INVALID_ARGUMENT","message":"echo-of-request ` + fakePushToken + " " + fakeAccessToken + `"}}`
	}
	err := s.Send(context.Background(), androidDevice, NativePushMessage{})
	check("send 400", err)
	if !strings.Contains(err.Error(), "status 400 INVALID_ARGUMENT") {
		t.Errorf("send 400 error lost its status and enum: %v", err)
	}
	var rse *relayStatusError
	if !errors.As(err, &rse) || rse.Body != "" {
		t.Errorf("send 400: relayStatusError body %+v", rse)
	}

	// The token endpoint refusing, or answering 200 with a body that is not JSON but holds a token.
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("bad") == "json" {
			_, _ = w.Write([]byte(fakeAccessToken + " not json"))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"echo-of-request ` + fakeAccessToken + `"}`))
	}))
	defer tokenSrv.Close()
	s.token = ""
	s.tokenURL = tokenSrv.URL
	err = s.Send(context.Background(), androidDevice, NativePushMessage{})
	check("oauth 400", err)
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("oauth 400 lost its enum: %v", err)
	}
	s.tokenURL = tokenSrv.URL + "?bad=json"
	check("oauth 200 not json", s.Send(context.Background(), androidDevice, NativePushMessage{}))

	// A transport failure drops the request URL but stays a *url.Error, so it is retried.
	s.token, s.expires = fakeAccessToken, time.Now().Add(time.Hour)
	s.sendURL = "http://127.0.0.1:1/echo-of-request/" + fakePushToken
	err = s.Send(context.Background(), androidDevice, NativePushMessage{})
	check("transport", err)
	if !retryablePushFailure(err) {
		t.Errorf("transport failure not retryable: %v", err)
	}

	// A file that does not load: the error names the variable, never the content.
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"truncated": saJSON[:len(saJSON)/2],
		"small":     serviceAccountJSON(t, rsaKey(t, 1024)),
		"notsa":     []byte(`{"type":"user","private_key":"` + keyB64 + `"}`),
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(FCMServiceAccountFileEnv, path)
		t.Setenv("PUSH_RELAY_URL", "")
		t.Setenv("APNS_RELAY_URL", "")
		err := CheckPushConfig()
		check("load "+name, err)
		if err != nil && !strings.HasPrefix(err.Error(), FCMServiceAccountFileEnv+": ") {
			t.Errorf("load %s: %v", name, err)
		}
	}
}

func TestPushConfig(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "sa.json")
	if err := os.WriteFile(good, serviceAccountJSON(t, rsaKey(t, 2048)), 0o640); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose.json")
	if err := os.WriteFile(loose, serviceAccountJSON(t, rsaKey(t, 2048)), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(loose, 0o644)
	hostedRefusal := "this is a hosted build: push never goes through a relay"
	for _, c := range []struct {
		name, fcm, relay, apns string
		want                   string // "" accepts; hosted builds refuse every relay first
	}{
		{"nothing", "", "", "", ""},
		{"relay only", "", "https://fcm.relay.example", "", ""},
		{"apns only", "", "", "https://apn.relay.example", ""},
		{"direct", good, "", "", ""},
		{"direct and apns", good, "", "https://apn.relay.example", ""},
		{"direct and relay", good, "https://fcm.relay.example", "", "are both set; keep one"},
		{"world-readable file", loose, "", "", "readable only by owner or group"},
		{"missing file", filepath.Join(dir, "none"), "", "", "cannot open"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(FCMServiceAccountFileEnv, c.fcm)
			t.Setenv("PUSH_RELAY_URL", c.relay)
			t.Setenv("APNS_RELAY_URL", c.apns)
			want := c.want
			if config.HostedBuild && (c.relay != "" || c.apns != "") {
				want = hostedRefusal
			}
			err := CheckPushConfig()
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Fatalf("got %v, want %q", err, want)
			}
			// The dispatcher agrees: direct replaces the FCM relay, a refusal configures neither.
			d := NewNativePushDispatcher(nil, "", "", nil)
			if (d.fcmDirect != nil) != (want == "" && c.fcm != "") || d.fcmSender != nil && c.fcm != "" ||
				want != "" && (d.fcmSender != nil || d.apnsSender != nil) {
				t.Fatalf("dispatcher direct=%v relay=%v apns=%v", d.fcmDirect != nil, d.fcmSender != nil, d.apnsSender != nil)
			}
		})
	}
}

func TestPushBudget(t *testing.T) {
	ctx := context.Background()
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := pushBudget{store: store}
	for i := range pushesPerOrgHour {
		if err := b.take(ctx, "org-a"); err != nil {
			t.Fatalf("org-a push %d: %v", i+1, err)
		}
	}
	if err := b.take(ctx, "org-a"); !errors.Is(err, errPushBudget) {
		t.Fatalf("org-a push %d: %v, want the limit", pushesPerOrgHour+1, err)
	}
	if err := b.take(ctx, "org-b"); err != nil {
		t.Fatalf("org-b: %v", err)
	}
	// org-a's refusals spent none of the install's day: 301 taken so far.
	hits, _, err := store.AttemptHits(ctx, "push-install")
	if err != nil || hits != pushesPerOrgHour+1 {
		t.Fatalf("install hits %d (%v), want %d", hits, err, pushesPerOrgHour+1)
	}
	// Fill the install's day; then every org is refused and its own push handed back.
	for range pushesPerInstallDay - hits {
		if _, _, ok, err := store.TakeAttempt(ctx, "push-install", pushesPerInstallDay, 24*time.Hour); err != nil || !ok {
			t.Fatalf("filling the install window: %v %v", ok, err)
		}
	}
	if err := b.take(ctx, "org-c"); !errors.Is(err, errPushBudget) {
		t.Fatalf("over the install limit: %v", err)
	}
	if err := b.take(ctx, ""); !errors.Is(err, errPushBudget) {
		t.Fatalf("single mode over the install limit: %v", err)
	}
	sum := sha256.Sum256([]byte("org-c"))
	if h, _, _ := store.AttemptHits(ctx, "push-org:"+hex.EncodeToString(sum[:])); h != 0 {
		t.Fatalf("org-c kept %d hits after the install refused", h)
	}
	// No store refuses.
	if err := (pushBudget{}).take(ctx, "org-a"); err == nil {
		t.Fatal("no store admitted a push")
	}
}

// Over the limit, the dispatcher sends nothing to FCM, does not retry, and logs no token.
func TestDirectPushOverTheLimitIsSkipped(t *testing.T) {
	s, f := newFakeFCM(t)
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for range pushesPerOrgHour {
		if err := (pushBudget{store: store}).take(context.Background(), "org-full"); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.UpsertNativeDevice(androidDevice); err != nil {
		t.Fatal(err)
	}
	d := &NativePushDispatcher{fcmDirect: budgetedSender{fcm: s, budget: pushBudget{store: store}}}
	var logged []error
	out, err := SendNativePushToDevices(context.Background(), d, health.NewService(), store, []state.NativeDevice{androidDevice},
		NativePushMessage{Org: "org-full"}, func(_ state.NativeDevice, _ string, err error) { logged = append(logged, err) })
	if err != nil || out.Sent != 0 || out.Failed != 1 || out.Removed != 0 {
		t.Fatalf("outcome %+v err %v", out, err)
	}
	if f.sends != 0 || f.mints != 0 {
		t.Fatalf("FCM was called over the limit: %d sends, %d mints", f.sends, f.mints)
	}
	if len(logged) != 1 || !errors.Is(logged[0], errPushBudget) || strings.Contains(logged[0].Error(), fakePushToken) {
		t.Fatalf("logged %v", logged)
	}
	// Another org still goes out.
	if _, err := SendNativePushToDevices(context.Background(), d, health.NewService(), store, []state.NativeDevice{androidDevice},
		NativePushMessage{Org: "org-free"}, nil); err != nil || f.sends != 1 {
		t.Fatalf("org-free: err %v, sends %d", err, f.sends)
	}
}

// A new-mail push is charged to the account's org (userCtx.kycalOrg): with that org's hour
// spent, nothing reaches Google and the install's day is untouched.
func TestNewMailPushChargesTheAccountsOrg(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "native mailbox fixture runs on SQLite")
	dir := filepath.Join(t.TempDir(), "mailbox")
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "one", Mailbox: "one"}
	mb, err := mailbox.Open(dir, owner, mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close()
	c, err := mailbox.NewClient(mb, "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.NewNative(filepath.Join(t.TempDir(), "state"), c.MailSourceIdentity())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNativeDevice(androidDevice); err != nil {
		t.Fatal(err)
	}
	limits, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for range pushesPerOrgHour {
		if err := (pushBudget{store: limits}).take(context.Background(), "org-full"); err != nil {
			t.Fatal(err)
		}
	}
	install, _, _ := limits.AttemptHits(context.Background(), "push-install")
	s, f := newFakeFCM(t)
	logger, err := logging.NewWithOutput(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	p := &Poller{log: logger, health: health.NewService(),
		nativePushDispatcher: &NativePushDispatcher{fcmDirect: budgetedSender{fcm: s, budget: pushBudget{store: limits}}}}
	uc := userCtx{id: "one", mail: c, store: st, kycalOrg: "org-full", settings: config.UserNotificationSettings{Mode: "all"}}
	p.maybeSendNativePushNotification(uc, imapadapter.Message{ID: "1", Sender: "sender@outside.test", Subject: "ordinary"}, "", nil)
	if after, _, _ := limits.AttemptHits(context.Background(), "push-install"); f.sends != 0 || after != install {
		t.Fatalf("sends %d, install hits %d -> %d: the push was not charged to its org", f.sends, install, after)
	}
}
