package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sesfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const (
	sesTestTopic     = "arn:aws:sns:eu-central-1:123456789012:ses-feedback"
	sesTestConfigSet = "kypost-cell-a"
	sesTestCertURL   = "https://sns.eu-central-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem"
)

// fakeSNS signs messages as SNS does and serves its certificate to the verifier.
type fakeSNS struct {
	key     *rsa.PrivateKey
	fetched []string
}

func enableSESFeedback(t *testing.T, srv *Server) *fakeSNS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sns.amazonaws.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	f := &fakeSNS{key: key}
	v, err := sesfeedback.NewVerifier(sesTestTopic, sesTestConfigSet)
	if err != nil {
		t.Fatal(err)
	}
	v.SetFetchForTest(func(_ context.Context, u string, _ int64) ([]byte, error) {
		f.fetched = append(f.fetched, u)
		if u == sesTestCertURL {
			return certPEM, nil
		}
		return []byte("ok"), nil
	}, time.Now)
	srv.sesVerifier = v
	return f
}

func (f *fakeSNS) post(t *testing.T, srv *Server, m map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	keys := []string{"Message", "MessageId", "Timestamp", "TopicArn", "Type"}
	if m["Type"] != "Notification" {
		keys = []string{"Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"}
	}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "\n" + m[k] + "\n")
	}
	digest := sha256.Sum256([]byte(b.String()))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if m["Signature"] == "" {
		m["Signature"] = base64.StdEncoding.EncodeToString(sig)
	}
	m["SignatureVersion"], m["SigningCertURL"] = "2", sesTestCertURL
	raw, _ := json.Marshal(m)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ses/sns", bytes.NewReader(raw)))
	return rec
}

func sesNotification(id, message string) map[string]string {
	return map[string]string{"Type": "Notification", "MessageId": id, "TopicArn": sesTestTopic, "Message": message, "Timestamp": time.Now().UTC().Format(time.RFC3339)}
}

func sesBounce(sesID, kind string, addrs ...string) string {
	var r []string
	for _, a := range addrs {
		r = append(r, `{"emailAddress":"`+a+`"}`)
	}
	return `{"eventType":"Bounce","mail":{"messageId":"` + sesID + `","tags":{"ses:configuration-set":["` + sesTestConfigSet + `"]}},"bounce":{"bounceType":"` + kind + `","bouncedRecipients":[` + strings.Join(r, ",") + `]}}`
}

// Transport configuration cannot disable retained suppression and pause policy.
func TestFeedbackWithoutSES(t *testing.T) {
	t.Setenv("KYPOST_SES_SNS_TOPIC_ARN", "")
	t.Setenv("KYPOST_SES_CONFIGURATION_SET", "")
	f := newScheduledFixture(t, "250 queued")
	rec := httptest.NewRecorder()
	f.srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ses/sns", strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("endpoint with feedback off: %d", rec.Code)
	}
	if _, err := f.srv.globalStore.RecordSESEvent(context.Background(), "n:0", f.userID, "", state.SESHard, "bob@example.com", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if code := sendNow(f); code != http.StatusUnprocessableEntity {
		t.Fatalf("send to retained suppression without SES: %d", code)
	}
	ctx, now := context.Background(), time.Now().Unix()
	if err := f.srv.globalStore.RecordSESMessage(ctx, "historical", f.userID, "", 50, now); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"a@example.com", "b@example.com"} {
		if _, err := f.srv.globalStore.RecordSESEvent(ctx, address, f.userID, "historical", state.SESHard, address, now); err != nil {
			t.Fatal(err)
		}
	}
	if code := f.post("/api/mail/send", map[string]any{"to": "new@example.com", "subject": "x", "body": "x", "mode": "plain"}).Code; code != http.StatusForbidden {
		t.Fatalf("send from paused account without SES: %d", code)
	}
	if _, data := f.smtp.counts(); data != 0 {
		t.Fatalf("%d messages reached SMTP", data)
	}
}

// Every send path goes through chargeSend, which refuses a suppressed recipient
// before charging or dialling.
func TestSESSuppressionRefusesEverySendPath(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	ctx := context.Background()
	at := sendTime()
	scheduled := f.schedule(t, at, nil) // to bob@example.com, charged when it goes out
	if _, err := f.srv.globalStore.RecordSESEvent(ctx, "n:0", f.userID, "", state.SESHard, "Bob@Example.com", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	rec := f.post("/api/mail/send", map[string]any{"to": "carol@example.com", "bcc": "bob@example.com", "subject": "now", "body": "hi", "mode": "plain"})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "bob@example.com") {
		t.Fatalf("compose to a suppressed address: %d %s", rec.Code, rec.Body)
	}
	u := convertedUser(t, f.srv)
	if _, err := f.srv.globalStore.RecordSESEvent(ctx, "n:1", u.ID, "", state.SESComplaint, "bob@example.com", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	owner := f.userID
	f.useAccount(t, u.ID)
	delivery := scheduledPGPDelivery("alice@example.com", time.Now())
	generation := uint64(1)
	rec = f.post("/api/mail/send-pgp", clientEncryptedSendRequest{
		Deliveries: []clientEncryptedDelivery{{Recipients: []string{"bob@example.com"}, Ciphertext: delivery}},
		To:         []string{"bob@example.com"}, SentCopy: delivery, SentCopyEncrypted: true, MaterialGeneration: &generation,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("client-encrypted send to a suppressed address: %d %s", rec.Code, rec.Body)
	}
	f.useAccount(t, owner)
	f.srv.sweepScheduledSends(ctx, clockAt(at))
	if row := f.row(t, scheduled); !strings.HasPrefix(row.Status, "return") || !strings.Contains(row.Reason, "suppression list") {
		t.Fatalf("scheduled send to a suppressed address: %+v", row)
	}
	// KyCalendar invites, KyPulse alerts and send-as probes charge through chargeSend too.
	var sup *state.SuppressedError
	if _, err := f.srv.chargeSend(ctx, "kycalendar:x", owner, []string{"bob@example.com"}, time.Now()); !errors.As(err, &sup) {
		t.Fatalf("chargeSend: %v", err)
	}
	if _, data := f.smtp.counts(); data != 0 {
		t.Fatalf("%d messages reached SMTP", data)
	}
	if n, _ := f.srv.globalStore.UserRows(ctx, []string{owner}); n != 3 { // the scheduled row, the bounce event and its suppression: nothing charged
		t.Fatalf("rows for the account: %d", n)
	}
}

func TestSESOwnSuppressionList(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	ctx, now := context.Background(), time.Now().Unix()
	_, _ = f.srv.globalStore.RecordSESEvent(ctx, "n:0", f.userID, "", state.SESHard, "bounced@example.com", now)
	_, _ = f.srv.globalStore.RecordSESEvent(ctx, "n:1", f.userID, "", state.SESComplaint, "angry@example.com", now)
	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		authRequestAs(f.srv, req, f.userID)
		rec := httptest.NewRecorder()
		f.srv.routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := call(http.MethodGet, "/api/send/suppressions"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "angry@example.com") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := call(http.MethodDelete, "/api/send/suppressions/angry@example.com"); rec.Code != http.StatusForbidden {
		t.Fatalf("user removed a complaint: %d %s", rec.Code, rec.Body)
	}
	if rec := call(http.MethodDelete, "/api/send/suppressions/bounced@example.com"); rec.Code != http.StatusOK {
		t.Fatalf("remove bounce: %d %s", rec.Code, rec.Body)
	}
	if code := f.post("/api/mail/send", map[string]any{"to": "bounced@example.com", "subject": "x", "body": "x", "mode": "plain"}).Code; code != http.StatusOK {
		t.Fatalf("send after removal: %d", code)
	}
}

// A verified bounce suppresses and counts once; a third hard bounce in 100
// recipients (3%) pauses the account; staff lift the pause with step-up.
func TestSESNotificationPausesAndStaffLift(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	sns := enableSESFeedback(t, srv)
	ctx := context.Background()
	if err := srv.globalStore.RecordSESMessage(ctx, "ses-msg-1", member.ID, "", 100, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	first := sesNotification("sns-1", sesBounce("ses-msg-1", "Permanent", "a@example.org", "b@example.org"))
	for range 2 { // the second is SNS redelivering it
		if rec := sns.post(t, srv, first); rec.Code != http.StatusOK {
			t.Fatalf("bounce: %d %s", rec.Code, rec.Body)
		}
		first["Signature"] = ""
	}
	var sup *state.SuppressedError
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"a@example.org"}, time.Now().Unix()); !errors.As(err, &sup) {
		t.Fatalf("hard-bounced address not suppressed: %v", err)
	}
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"new@example.org"}, time.Now().Unix()); err != nil {
		t.Fatalf("2%% (once, though delivered twice) paused: %v", err)
	}
	forged := sesNotification("sns-forged", sesBounce("ses-msg-1", "Permanent", "c@example.org"))
	forged["Signature"] = base64.StdEncoding.EncodeToString([]byte("not a signature"))
	if rec := sns.post(t, srv, forged); rec.Code != http.StatusForbidden {
		t.Fatalf("forged notification: %d", rec.Code)
	}
	if rec := sns.post(t, srv, sesNotification("sns-2", sesBounce("no-mapping", "Permanent", "c@example.org"))); rec.Code != http.StatusAccepted {
		t.Fatalf("unmapped notification: %d", rec.Code)
	}
	if rec := sns.post(t, srv, sesNotification("sns-3", sesBounce("ses-msg-1", "Transient", "c@example.org"))); rec.Code != http.StatusOK {
		t.Fatalf("soft bounce: %d", rec.Code)
	}
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"c@example.org"}, time.Now().Unix()); err != nil {
		t.Fatalf("forged, unmapped or soft bounce acted on: %v", err)
	}
	if rec := sns.post(t, srv, sesNotification("sns-4", sesBounce("ses-msg-1", "Permanent", "c@example.org"))); rec.Code != http.StatusOK {
		t.Fatalf("third hard bounce: %d", rec.Code)
	}
	if _, err := srv.chargeSend(ctx, "paused-1", member.ID, []string{"new@example.org"}, time.Now()); !errors.Is(err, state.ErrSendPaused) {
		t.Fatalf("3%% did not pause: %v", err)
	}
	if rec := httptest.NewRecorder(); srv.admitSend(rec, ctx, member.ID, []string{"new@example.org"}) || rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "paused") {
		t.Fatalf("paused send answer: %d %s", rec.Code, rec.Body)
	}
	call := func(method, path string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		authRequestAs(srv, req, admin.ID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := call(http.MethodGet, "/api/admin/send-pauses", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), member.ID) {
		t.Fatalf("pause list: %d %s", rec.Code, rec.Body)
	}
	lift := "/api/users/" + member.ID + "/send-pause/lift"
	if rec := call(http.MethodPost, lift, map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("lift without step-up: %d", rec.Code)
	}
	stepUp := map[string]any{"adminAuthSecret": authSecretFor(srv, "session-tester-testpassword")}
	if rec := call(http.MethodPost, lift, stepUp); rec.Code != http.StatusOK {
		t.Fatalf("lift: %d %s", rec.Code, rec.Body)
	}
	if rec := call(http.MethodPost, lift, stepUp); rec.Code != http.StatusNotFound {
		t.Fatalf("second lift: %d", rec.Code)
	}
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"new@example.org"}, time.Now().Unix()); err != nil {
		t.Fatalf("lifted account still refused: %v", err)
	}
	// Staff remove a complaint entry the user cannot (also step-up).
	_, _ = srv.globalStore.RecordSESEvent(ctx, "n:c", member.ID, "", state.SESComplaint, "angry@example.org", time.Now().Unix())
	remove := "/api/users/" + member.ID + "/suppressions/remove"
	if rec := call(http.MethodPost, remove, map[string]any{"address": "angry@example.org"}); rec.Code != http.StatusForbidden {
		t.Fatalf("staff removal without step-up: %d", rec.Code)
	}
	stepUp["address"] = "angry@example.org"
	if rec := call(http.MethodPost, remove, stepUp); rec.Code != http.StatusOK {
		t.Fatalf("staff removal: %d %s", rec.Code, rec.Body)
	}
}

func TestSESSubscriptionConfirmation(t *testing.T) {
	srv := newTestServer(t)
	sns := enableSESFeedback(t, srv)
	subscribe := "https://sns.eu-central-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn=x&Token=tok"
	m := map[string]string{"Type": "SubscriptionConfirmation", "MessageId": "sns-sub", "TopicArn": sesTestTopic, "Token": "tok",
		"Message": "confirm", "SubscribeURL": subscribe, "Timestamp": time.Now().UTC().Format(time.RFC3339)}
	if rec := sns.post(t, srv, m); rec.Code != http.StatusOK || sns.fetched[len(sns.fetched)-1] != subscribe {
		t.Fatalf("confirmation: %d %v", rec.Code, sns.fetched)
	}
	m["TopicArn"], m["Signature"] = "arn:aws:sns:eu-central-1:123456789012:someone-else", ""
	if rec := sns.post(t, srv, m); rec.Code != http.StatusBadRequest {
		t.Fatalf("other topic: %d", rec.Code)
	}
}

// SNS retries a 5xx but not a 403, so an unreachable certificate is 503.
func TestSESEndpointRetriesWhenCertificateUnavailable(t *testing.T) {
	srv := newTestServer(t)
	sns := enableSESFeedback(t, srv)
	srv.sesVerifier.SetFetchForTest(func(context.Context, string, int64) ([]byte, error) {
		return nil, errors.New("aws 503")
	}, time.Now)
	if rec := sns.post(t, srv, sesNotification("sns-x", sesBounce("m", "Permanent", "a@example.org"))); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("certificate unavailable: %d", rec.Code)
	}
}

// One bounce delivered in two SNS messages (identity notifications and a
// configuration set on the same topic) counts once.
func TestSESSameBounceTwoEnvelopesCountsOnce(t *testing.T) {
	srv, _, member := adminAndMember(t)
	sns := enableSESFeedback(t, srv)
	ctx := context.Background()
	_ = srv.globalStore.RecordSESMessage(ctx, "ses-dup", member.ID, "", 100, time.Now().Unix())
	for _, env := range []string{"sns-identity", "sns-configset"} {
		if rec := sns.post(t, srv, sesNotification(env, sesBounce("ses-dup", "Permanent", "a@example.org", "b@example.org"))); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", env, rec.Code)
		}
	}
	// 2 of 100 is 2%, not above it; counted twice it would be 4% and pause.
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"new@example.org"}, time.Now().Unix()); err != nil {
		t.Fatalf("duplicate envelopes double-counted: %v", err)
	}
}

// Owner D4: a notice from another cell's configuration set, or an identity
// notification, is dropped unstored; this cell's own unmapped notice is held.
func TestSESForeignNoticeDropped(t *testing.T) {
	srv, _, member := adminAndMember(t)
	sns := enableSESFeedback(t, srv)
	ctx := context.Background()
	foreign := strings.Replace(sesBounce("m-foreign", "Permanent", "f@example.org"), sesTestConfigSet, "kypost-cell-b", 1)
	identity := `{"notificationType":"Bounce","mail":{"messageId":"m-identity"},"bounce":{"bounceType":"Permanent","bouncedRecipients":[{"emailAddress":"i@example.org"}]}}`
	for i, msg := range []string{foreign, identity, sesBounce("m-own", "Permanent", "o@example.org")} {
		want := http.StatusOK // foreign notices are dropped, not held
		if i == 2 {
			want = http.StatusAccepted
		}
		if rec := sns.post(t, srv, sesNotification("sns-d"+strconv.Itoa(i), msg)); rec.Code != want {
			t.Fatalf("notice %d: %d, want %d", i, rec.Code, want)
		}
	}
	now := time.Now().Unix()
	for _, id := range []string{"m-foreign", "m-identity", "m-own"} {
		if err := srv.globalStore.RecordSESMessage(ctx, id, member.ID, "", 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"f@example.org", "i@example.org"}, now); err != nil {
		t.Fatalf("a foreign notice was stored: %v", err)
	}
	var sup *state.SuppressedError
	if err := srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"o@example.org"}, now); !errors.As(err, &sup) {
		t.Fatalf("this cell's held notice was lost: %v", err)
	}
}

// Platform staff lift an org or cell breaker with step-up; anything else is 400.
func TestSESBreakerLift(t *testing.T) {
	srv, admin, _ := adminAndMember(t)
	enableSESFeedback(t, srv)
	ctx, now := context.Background(), time.Now().Unix()
	_ = srv.globalStore.RecordSESMessage(ctx, "org-msg", "someone", "org-a", 100, now)
	for i := range 3 {
		_, _ = srv.globalStore.RecordSESEvent(ctx, "e"+strconv.Itoa(i), "someone", "org-msg", state.SESHard, "r"+strconv.Itoa(i)+"@example.org", now)
	}
	if scope, _, _ := srv.globalStore.EvaluateSESPause(ctx, "nobody", "org-a", now); scope != state.OrgPauseKey("org-a") {
		t.Fatalf("org not paused: %q", scope)
	}
	call := func(body map[string]any) int {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/admin/send-pauses/lift", bytes.NewReader(raw))
		authRequestAs(srv, req, admin.ID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec.Code
	}
	secret := authSecretFor(srv, "session-tester-testpassword")
	if code := call(map[string]any{"scope": "org", "orgId": "org-a"}); code != http.StatusForbidden {
		t.Fatalf("lift without step-up: %d", code)
	}
	for _, bad := range []map[string]any{{"scope": "org"}, {"scope": "cell", "orgId": "org-a"}, {"scope": "account"},
		{"scope": "cell", "domainId": "b1"}, {"scope": "org", "orgId": "org-a", "domainId": "b1"}, {"scope": "domain", "orgId": "org-a"}, {"scope": "domain", "domainId": "b1"}} {
		bad["adminAuthSecret"] = secret
		if code := call(bad); code != http.StatusBadRequest {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	if code := call(map[string]any{"scope": "org", "orgId": "org-a", "adminAuthSecret": secret}); code != http.StatusOK {
		t.Fatalf("org lift: %d", code)
	}
	if code := call(map[string]any{"scope": "cell", "adminAuthSecret": secret}); code != http.StatusNotFound {
		t.Fatalf("cell lift when not paused: %d", code)
	}
	_ = srv.globalStore.RecordSESMessage(ctx, "domain-msg", "someone", "org-a", 100, now)
	if err := srv.globalStore.BindDomainMessage(ctx, "domain-msg", "b1"); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		_, _ = srv.globalStore.RecordSESEvent(ctx, "d"+strconv.Itoa(i), "someone", "domain-msg", state.SESHard, "r"+strconv.Itoa(i)+"@example.org", now)
	}
	if err := srv.globalStore.DomainRefusal(ctx, "org-a", "b1", nil, time.Now()); !errors.Is(err, state.ErrSendPaused) {
		t.Fatalf("domain not paused: %v", err)
	}
	for _, c := range []struct {
		org  string
		want int
	}{{"org-b", http.StatusNotFound}, {"org-a", http.StatusOK}, {"org-a", http.StatusNotFound}} {
		if code := call(map[string]any{"scope": "domain", "orgId": c.org, "domainId": "b1", "adminAuthSecret": secret}); code != c.want {
			t.Fatalf("domain lift for %s: %d, want %d", c.org, code, c.want)
		}
	}
	if err := srv.globalStore.DomainRefusal(ctx, "org-a", "b1", nil, time.Now()); err != nil {
		t.Fatalf("after the lift: %v", err)
	}
}

// H12g: one client address is throttled before any parsing or fetching.
func TestSESEndpointRateLimited(t *testing.T) {
	srv, _, _ := adminAndMember(t)
	enableSESFeedback(t, srv)
	at := time.Now()
	srv.sesLimiter.now = func() time.Time { return at } // no refill mid-test
	codes := map[int]int{}
	for range sesRateBurst + 1 {
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ses/sns", strings.NewReader(`{}`)))
		codes[rec.Code]++
		if rec.Code == http.StatusServiceUnavailable && rec.Header().Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
	}
	if codes[http.StatusBadRequest] != sesRateBurst || codes[http.StatusServiceUnavailable] != 1 {
		t.Fatalf("codes: %v", codes)
	}
}

func TestRootStateKeysAddOrgBreaker(t *testing.T) {
	snap := tenancy.PurgeSnapshot{Users: []string{"u1"}}
	if got := rootStateKeys(snap, tenancy.PurgeScope{Org: "o"}); !slices.Equal(got, []string{"u1", state.OrgPauseKey("o")}) {
		t.Fatalf("org purge: %v", got)
	}
	if got := rootStateKeys(snap, tenancy.PurgeScope{Org: "o", Subject: "s"}); !slices.Equal(got, []string{"u1"}) {
		t.Fatalf("member purge: %v", got)
	}
}

func TestSESComplaintCandidatesDoNotCountAsDistinctComplainants(t *testing.T) {
	srv, _, member := adminAndMember(t)
	sns := enableSESFeedback(t, srv)
	ctx, now := context.Background(), time.Now().Unix()
	post := func(id, recipients string, count int) {
		t.Helper()
		if err := srv.globalStore.RecordSESMessage(ctx, id, member.ID, "", count, now); err != nil {
			t.Fatal(err)
		}
		payload := `{"eventType":"Complaint","mail":{"messageId":"` + id + `","tags":{"ses:configuration-set":["` + sesTestConfigSet + `"]}},"complaint":{"complainedRecipients":[` + recipients + `]}}`
		if rec := sns.post(t, srv, sesNotification("sns-"+id, payload)); rec.Code != http.StatusOK {
			t.Fatalf("complaint returned %d: %s", rec.Code, rec.Body)
		}
	}
	const alice = `{"emailAddress":"alice@example.org"}`
	const bob = `{"emailAddress":"bob@example.org"}`
	post("ambiguous", alice+","+bob, 50)
	list, err := srv.globalStore.Suppressions(ctx, member.ID, now)
	if err != nil || len(list) != 2 || list[0].Reason != "complaint" || list[1].Reason != "complaint" {
		t.Fatalf("candidate suppressions: %v, %v", list, err)
	}
	refusal := func() error {
		return srv.globalStore.SendRefusal(ctx, member.ID, "", []string{"unrelated@example.org"}, now)
	}
	if err := refusal(); err != nil {
		t.Fatalf("one ambiguous complaint paused sending: %v", err)
	}
	post("first", alice, 1)
	if err := refusal(); err != nil {
		t.Fatalf("only one distinct complainant is known: %v", err)
	}
	post("second", bob, 1)
	if err := refusal(); !errors.Is(err, state.ErrSendPaused) {
		t.Fatalf("two distinct complainants should pause sending: %v", err)
	}
}
