package processor

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// fakeRelay is a local push relay: it answers status (503 unless set) for the
// tokens in fail and records every request's token, in order, in seq, and the
// message in sent.
type fakeRelay struct {
	mu     sync.Mutex
	fail   map[string]bool
	status int
	sent   []relayRequest
	seq    *events
	onSend func(token string)
}

type relayRequest struct {
	Token, Title, Body string
	Data               map[string]string
}

// events is an ordered record shared by the relay and the log.
type events struct {
	mu  sync.Mutex
	got []string
}

func (e *events) add(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.got = append(e.got, s)
}

func (e *events) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.got)
}

func (e *events) count(s string) int {
	n := 0
	for _, g := range e.list() {
		if g == s {
			n++
		}
	}
	return n
}

// logEvents records "web" when the web channel logs its outcome.
type logEvents struct{ seq *events }

func (l logEvents) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("new-email push notification")) {
		l.seq.add("web")
	}
	return len(b), nil
}

// newNotifyPoller is a poller whose native channel posts to a local fake
// relay (PUSH_RELAY_URL; APNS_RELAY_URL stays empty) and whose web channel has
// no subscriptions, with every log line recorded in order with the relay's.
func newNotifyPoller(t *testing.T) (*Poller, *fakeRelay) {
	t.Helper()
	seq := &events{}
	relay := &fakeRelay{fail: map[string]bool{}, seq: seq}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req relayRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		relay.mu.Lock()
		fail, onSend, status := relay.fail[req.Token], relay.onSend, cmp.Or(relay.status, http.StatusServiceUnavailable)
		relay.sent = append(relay.sent, req)
		relay.mu.Unlock()
		if onSend != nil {
			onSend(req.Token)
		}
		seq.add(req.Token)
		if fail {
			w.WriteHeader(status)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)
	t.Setenv("PUSH_RELAY_URL", ts.URL)
	t.Setenv("PUSH_RELAY_KEY", "test-api-key")
	t.Setenv("APNS_RELAY_URL", "")
	dispatcher := NewNativePushDispatcher(nil, "", "", nil)
	dispatcher.fcmSender.client = ts.Client()
	logger, err := logging.NewWithOutput(logEvents{seq: seq})
	if err != nil {
		t.Fatal(err)
	}
	return &Poller{log: logger, health: health.NewService(), nativePushDispatcher: dispatcher}, relay
}

func (r *fakeRelay) set(token string, fail bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail[token] = fail
}

// notifyMail is the mailbox a resend reads: due maps a message ID to whether
// it is still unread in INBOX.
type notifyMail struct {
	imapadapter.Client
	mu  sync.Mutex
	due map[string]bool
}

func (m *notifyMail) NotifyMessage(_ context.Context, id string) (imapadapter.Message, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return imapadapter.Message{ID: id, Sender: "now@example.test", Subject: "read at send time"}, m.due[id], nil
}

// sharedNotifyScope opens scope u1 on the shared layout with two paired
// devices and notifications on for all mail.
func sharedNotifyScope(t *testing.T) (*sharedv2test.Env, userCtx, *notifyMail) {
	t.Helper()
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := mailbox.PrepareShared(ctx, "orgA", mailbox.Owner{Issuer: "https://id.example", Subject: "sub-u1", Mailbox: "u1"}, mailbox.NativeLimits(1<<30), true); err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenShared(ctx, "orgA", "u1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, d := range []string{"a", "b"} {
		if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "dev-" + d, Platform: "android", PushToken: "token-" + d}); err != nil {
			t.Fatal(err)
		}
	}
	mail := &notifyMail{due: map[string]bool{}}
	return e, userCtx{id: "u1", store: store, primary: store, mail: mail, settings: config.UserNotificationSettings{Mode: "all"}}, mail
}

func expirePending(t *testing.T, e *sharedv2test.Env) {
	t.Helper()
	if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_user_state.pending_notifications SET lease_until = 0`); err != nil {
		t.Fatal(err)
	}
}

func pendingRow(t *testing.T, e *sharedv2test.Env, id string) (openNative, openWeb string, leaseLeft int64, found bool) {
	t.Helper()
	err := e.Super.QueryRow(context.Background(), `SELECT COALESCE(array_to_string(open_native, ','), 'NULL'), COALESCE(array_to_string(open_web, ','), 'NULL'),
 lease_until - floor(date_part('epoch', now()))::bigint FROM kypost_user_state.pending_notifications WHERE message_id = $1`, id).Scan(&openNative, &openWeb, &leaseLeft)
	if err != nil {
		return "", "", 0, false
	}
	return openNative, openWeb, leaseLeft, true
}

// The relay fails one of two devices: the delivered one is done, the failed
// one stays open and is retried after a pause; once the relay recovers the
// resend reaches only it, with content read from the message, and the row
// goes. A relay that stays down is retried with growing pauses until the
// notification stops being timely, then dropped.
func TestSharedNotificationRetriesOnlyTheOpenDestinations(t *testing.T) {
	e, uc, mail := sharedNotifyScope(t)
	p, relay := newNotifyPoller(t)
	relay.set("token-b", true)
	msg := imapadapter.Message{ID: "m1", Sender: "s@example.test", Subject: "Hi"}
	if err := p.recordNotifying(uc, state.Decision{MessageID: "m1", Status: "applied"}, msg, "", nil); err != nil {
		t.Fatal(err)
	}
	if relay.seq.count("token-a") != 1 || relay.seq.count("token-b") != pushRetryAttempts {
		t.Fatalf("first send: %v", relay.seq.list())
	}
	native, web, lease, ok := pendingRow(t, e, "m1")
	if !ok || native != "dev-b" || web != "" || lease < 50 || lease > 60 {
		t.Fatalf("after one failed device: native %q web %q lease %d found %v", native, web, lease, ok)
	}
	// Still paused: a pass sends nothing, and is not clean.
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	if err := passEnd(uc.store, nil, nil); err == nil {
		t.Fatal("a pass with a notification waiting for its retry is clean")
	}
	relay.set("token-b", false)
	mail.due["m1"] = true
	expirePending(t, e)
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	if relay.seq.count("token-a") != 1 || relay.seq.count("token-b") != pushRetryAttempts+1 {
		t.Fatalf("the resend went beyond the open device: %v", relay.seq.list())
	}
	if _, _, _, ok := pendingRow(t, e, "m1"); ok {
		t.Fatal("a notification with every destination reached is still pending")
	}

	// The relay stays down: pauses grow, and an old notification is dropped.
	relay.set("token-a", true)
	relay.set("token-b", true)
	mail.due["m2"] = true
	if err := p.recordNotifying(uc, state.Decision{MessageID: "m2", Status: "applied"}, imapadapter.Message{ID: "m2"}, "", nil); err != nil {
		t.Fatal(err)
	}
	expirePending(t, e)
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	if native, _, lease, ok := pendingRow(t, e, "m2"); !ok || native != "dev-a,dev-b" || lease < 110 || lease > 120 {
		t.Fatalf("second attempt's pause: native %q lease %d found %v", native, lease, ok)
	}
	expirePending(t, e)
	if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_user_state.pending_notifications SET created_at = created_at - $1`,
		int64((notificationMaxAge-2*time.Minute)/time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := pendingRow(t, e, "m2"); ok {
		t.Fatal("a notification whose next attempt would be past its useful age is still pending")
	}
}

// The relay is down for two hours while several messages arrive: each is tried
// again and again, always under the same messageId, and the pull queue holds
// exactly one entry per message and device.
func TestSharedNotificationRepeatsQueueOnePullEntry(t *testing.T) {
	e, uc, mail := sharedNotifyScope(t)
	p, relay := newNotifyPoller(t)
	relay.status = http.StatusBadRequest // refused without the in-request retries' pauses
	relay.set("token-a", true)
	relay.set("token-b", true)
	const messages = 5
	for i := range messages {
		id := fmt.Sprintf("m%d", i)
		mail.due[id] = true
		if err := p.recordNotifying(uc, state.Decision{MessageID: id, Status: "applied"}, imapadapter.Message{ID: id}, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	attempts := 1
	for age := time.Duration(0); e.Int(t, `SELECT count(*) FROM kypost_user_state.pending_notifications`) > 0; attempts++ {
		pause := notificationRetry(attempts)
		if age += pause; age > notificationMaxAge+notificationRetryMax {
			t.Fatal("still pending after its useful age")
		}
		for _, q := range []string{ // pause passes
			`UPDATE kypost_user_state.pending_notifications SET lease_until = 0, created_at = created_at - $1::bigint`,
			`UPDATE kypost_user_state.pull_notifications SET created_at = to_char((created_at::timestamptz - make_interval(secs => $1::bigint)) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`,
		} {
			if _, err := e.Super.Exec(context.Background(), q, int64(pause/time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
			t.Fatal(err)
		}
	}
	if attempts < 7 {
		t.Fatalf("%d attempts in two hours", attempts)
	}
	for _, device := range []string{"dev-a", "dev-b"} {
		got, cursor, err := uc.store.PullNotificationsAfterStrict(device, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, g := range got {
			ids = append(ids, g.Data["messageId"])
		}
		slices.Sort(ids)
		if !slices.Equal(ids, []string{"m0", "m1", "m2", "m3", "m4"}) || cursor != messages {
			t.Fatalf("%s's pull queue holds %v (cursor %d), want one entry per message", device, ids, cursor)
		}
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	for _, r := range relay.sent {
		if !mail.due[r.Data["messageId"]] {
			t.Fatalf("a repeat went out under another messageId: %+v", r)
		}
	}
}

// A hosted message's first notification shows no subject (recordImportVerdict),
// so its resend does not either, whatever the mailbox still stores.
func TestSharedHostedResendShowsNoSubject(t *testing.T) {
	e, uc, mail := sharedNotifyScope(t)
	p, relay := newNotifyPoller(t)
	p.SetOrgGate(denyOrgGate{})
	for _, d := range []string{"a", "b"} { // a hosted phone without a live sign-in hears nothing
		if err := uc.store.UpsertNativeDevice(state.NativeDevice{DeviceID: "dev-" + d, Platform: "android", PushToken: "token-" + d,
			SSOIssuer: "https://id.example", SSOClientID: "kypost", SSOSubject: "sub-u1", SSOSID: "sid-" + d, SSOIssuedAt: time.Now().Unix()}); err != nil {
			t.Fatal(err)
		}
	}
	uc.settings.ContentPreview = true
	mail.due["m1"] = true
	n := &state.PendingNotification{MessageID: "m1"}
	if err := uc.store.RecordProcessedDecisionNotifying(nil, state.Decision{MessageID: "m1"}, n); err != nil {
		t.Fatal(err)
	}
	expirePending(t, e)
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if len(relay.sent) != 2 || strings.Contains(fmt.Sprint(relay.sent), "read at send time") || strings.Contains(fmt.Sprint(relay.sent), "now@example.test") {
		t.Fatalf("resent %+v, want two generic notifications", relay.sent)
	}
}

// The web fanout asks before every subscription, and on "no"
// leaves the rest open. (netguard refuses a loopback push service, so whether
// one was reached cannot be seen here; what is asked and left open can.)
func TestWebPushStopsWhenNotKept(t *testing.T) {
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keyPath, _ := writeVAPIDKeyFile(t)
	var subs []state.NotificationSubscription
	var keys []string
	for i := range 4 {
		sub := state.NotificationSubscription{Endpoint: fmt.Sprintf("https://127.0.0.1:1/%d", i)}
		if err := store.UpsertNotificationSubscription(sub); err != nil {
			t.Fatal(err)
		}
		subs, keys = append(subs, sub), append(keys, WebPushKey(sub.Endpoint))
	}
	asked := 0
	out, err := SendWebPushTo(context.Background(), store, subs, "public", keyPath, 60, []byte("{}"), func() bool {
		asked++
		return asked < 2
	})
	if err != nil || asked != 2 || !slices.Equal(out.Open, keys) || out.Failed != 4 {
		t.Fatalf("asked %d times, outcome %+v, %v", asked, out, err)
	}
}

// A sender whose claim was taken sends nothing more and writes nothing: it
// checks the claim before every destination, and its settle needs it.
func TestSharedNotificationStopsOnceItsClaimIsTaken(t *testing.T) {
	e, uc, _ := sharedNotifyScope(t)
	p, relay := newNotifyPoller(t)
	take := func() {
		if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_user_state.pending_notifications SET claim = 'other'`); err != nil {
			t.Error(err)
		}
	}
	// Taken during the first device's send: the second device is left to the
	// new holder, and the sender's settle is refused.
	relay.mu.Lock()
	relay.onSend = func(string) { take() }
	relay.mu.Unlock()
	if err := p.recordNotifying(uc, state.Decision{MessageID: "m1", Status: "applied"}, imapadapter.Message{ID: "m1"}, "", nil); err != nil {
		t.Fatal(err)
	}
	if native, web, _, ok := pendingRow(t, e, "m1"); !ok || native != "NULL" || web != "NULL" {
		t.Fatalf("a sender that lost its claim settled the new holder's row: native %q web %q found %v", native, web, ok)
	}
	if a, b := relay.seq.count("token-a"), relay.seq.count("token-b"); a != 1 || b != 0 {
		t.Fatalf("sent to a %d times and b %d times after the claim was taken during a's send", a, b)
	}
	// Taken before it sends: no channel goes out.
	relay.mu.Lock()
	relay.onSend = nil
	relay.mu.Unlock()
	before := len(relay.seq.list())
	n := &state.PendingNotification{MessageID: "m2"}
	if err := uc.store.RecordProcessedDecisionNotifying(nil, state.Decision{MessageID: "m2"}, n); err != nil {
		t.Fatal(err)
	}
	take()
	p.sendPending(uc, n, imapadapter.Message{ID: "m2"})
	if got := relay.seq.list()[before:]; slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "token-") }) {
		t.Fatalf("a sender without its claim sent: %v", got)
	}
}

// A resend checks the message first: read, moved or expunged mail (and a
// notification nobody asked for any more) is dropped without a push.
func TestSharedNotificationResendChecksTheMessage(t *testing.T) {
	e, uc, mail := sharedNotifyScope(t)
	p, relay := newNotifyPoller(t)
	for _, id := range []string{"read", "moved", "expunged"} {
		n := &state.PendingNotification{MessageID: id}
		if err := uc.store.RecordProcessedDecisionNotifying(nil, state.Decision{MessageID: id}, n); err != nil {
			t.Fatal(err)
		}
		mail.due[id] = false
	}
	expirePending(t, e)
	if err := p.resumePendingNotifications(context.Background(), uc); err != nil {
		t.Fatal(err)
	}
	if got := relay.seq.list(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "token-") }) {
		t.Fatalf("a notification for mail no longer due was sent: %v", got)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.pending_notifications`); n != 0 {
		t.Fatalf("%d notifications for mail no longer due still pending", n)
	}
}

// Today's layout keeps its order, web then native; the shared layout sends
// both side by side, so a slow relay does not hold the web channel back.
func TestNotificationChannelOrder(t *testing.T) {
	t.Run("today's layout: web first", func(t *testing.T) {
		p, relay := newNotifyPoller(t)
		store, err := state.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "dev-a", Platform: "android", PushToken: "token-a"}); err != nil {
			t.Fatal(err)
		}
		uc := userCtx{id: "u1", store: store, primary: store, settings: config.UserNotificationSettings{Mode: "all"}}
		if err := p.recordNotifying(uc, state.Decision{MessageID: "1", Status: "applied"}, imapadapter.Message{ID: "1"}, "", nil); err != nil {
			t.Fatal(err)
		}
		if got := relay.seq.list(); len(got) < 2 || got[0] != "web" || !slices.Contains(got, "token-a") {
			t.Fatalf("order %v, want web before the native relay", got)
		}
	})
	t.Run("shared layout: side by side", func(t *testing.T) {
		_, uc, _ := sharedNotifyScope(t)
		p, relay := newNotifyPoller(t)
		waited := make(chan bool, 4)
		relay.mu.Lock()
		relay.onSend = func(string) {
			// The relay answers only once the web channel has finished.
			deadline := time.Now().Add(5 * time.Second)
			for !slices.Contains(relay.seq.list(), "web") && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			waited <- slices.Contains(relay.seq.list(), "web")
		}
		relay.mu.Unlock()
		if err := p.recordNotifying(uc, state.Decision{MessageID: "m1", Status: "applied"}, imapadapter.Message{ID: "m1"}, "", nil); err != nil {
			t.Fatal(err)
		}
		if !<-waited {
			t.Fatal("the web channel waited for the native relay")
		}
	})
}
