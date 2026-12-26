package processor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type fixedOrgGate struct{ err error }

func (g fixedOrgGate) Serve(context.Context, string) error { return g.err }

// Before each push both channels look at the person and their organisation, as a request from
// the phone would: nothing for somebody deactivated, or for a phone past its sign-in. While
// the organisation is stopped, or its status too old or unreadable, it stays to be sent.
func TestPushLooksAtItsRecipient(t *testing.T) {
	for _, c := range []struct {
		name        string
		gate        error
		single      bool
		deactivated bool
		paused      bool
		signedIn    time.Duration // ago
		sent, open  bool
	}{
		{name: "served", sent: true},
		{name: "organisation list out of date", gate: tenancy.ErrStale, open: true},
		{name: "suspended", gate: tenancy.ErrNotServed, open: true},
		{name: "organisations unreadable", gate: errors.New("unreadable"), open: true},
		{name: "deactivated", deactivated: true},
		{name: "app off for the person", paused: true, open: true},
		{name: "past its sign-in", signedIn: 31 * 24 * time.Hour},
		{name: "self-hosted", single: true, signedIn: 31 * 24 * time.Hour, sent: true},
		{name: "self-hosted, deactivated", single: true, deactivated: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, uc, _ := incomingPollerForTest(t)
			if !c.single {
				p.SetOrgGate(fixedOrgGate{c.gate})
			}
			signIn := time.Now().Add(-c.signedIn).Unix()
			if err := uc.store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone", Platform: "android", PushToken: "t", SSOSubject: "alice", SSOIssuedAt: signIn}); err != nil {
				t.Fatal(err)
			}
			if err := uc.store.SetNativeDeliveryMode(state.DeliveryModePull); err != nil {
				t.Fatal(err)
			}
			if err := uc.store.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push.example/1", SSOSubject: "alice", SSOIssuedAt: signIn}); err != nil {
				t.Fatal(err)
			}
			if c.deactivated {
				if _, err := p.users.Create(t.Context(), "second-admin", "second-admin-password", users.RoleAdmin); err != nil {
					t.Fatal(err)
				}
				if _, err := p.users.Deactivate(uc.id); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.users.SetPaused(uc.id, c.paused); err != nil {
				t.Fatal(err)
			}
			uc.settings = config.UserNotificationSettings{Mode: "all"}
			msg := imapadapter.Message{ID: "INBOX:1", Sender: "bob@example.com"}

			native := p.nativePushTo(uc, msg, "Primary", nil, pushTo{})
			queued, _, err := uc.store.PullNotificationsAfterStrict("phone", 0)
			if err != nil {
				t.Fatal(err)
			}
			if (len(queued) == 1) != c.sent || (native == nil) != c.open {
				t.Errorf("phone: %d queued, still open %v; want sent %v, open %v", len(queued), native == nil, c.sent, c.open)
			}
			// No VAPID key is configured, so a subscription it would send to is handed back.
			web := p.webPushTo(uc, msg, "Primary", nil, pushTo{})
			if (len(web) == 1) != c.sent || (web == nil) != c.open {
				t.Errorf("browser: %q; want sent %v, open %v", web, c.sent, c.open)
			}
		})
	}
}

// The recipient is asked for before each destination, the first included: an organisation
// stopped during a fanout ends it there and leaves the rest to be sent.
func TestPushAsksBeforeEachDestination(t *testing.T) {
	// The questions: before the pull queue, before the first phone, before the second.
	for allowed := range 4 {
		p, uc, _ := incomingPollerForTest(t)
		asked := 0
		p.SetOrgGate(orgGateFunc(func() error {
			if asked++; asked > allowed {
				return tenancy.ErrNotServed
			}
			return nil
		}))
		devices := []state.NativeDevice{{DeviceID: "one", Platform: "android", PushToken: "t1"}, {DeviceID: "two", Platform: "android", PushToken: "t2"}}
		for _, d := range devices {
			if err := uc.store.UpsertNativeDeviceByID(d); err != nil {
				t.Fatal(err)
			}
		}
		// No relay is configured, so every phone it turns to fails and is counted here.
		tried := 0
		out, err := SendNativePushToDevices(t.Context(), NewNativePushDispatcher(p.log, "", "", nil), p.health, uc.store, devices,
			NativePushMessage{Title: "t", Body: "b", Keep: p.keepNotifying(uc, nil)}, func(state.NativeDevice, string, error) { tried++ })
		if err != nil {
			t.Fatal(err)
		}
		queued, _, err := uc.store.PullNotificationsAfterStrict("one", 0)
		if err != nil {
			t.Fatal(err)
		}
		if tried != max(allowed-1, 0) || len(out.Open) != 2 || (len(queued) == 1) != (allowed > 0) {
			t.Errorf("allowed %d: tried %d, still open %q, queued %d", allowed, tried, out.Open, len(queued))
		}
	}
}

type orgGateFunc func() error

func (f orgGateFunc) Serve(context.Context, string) error { return f() }

// A browser signed out, or a phone removed, after the fanout listed it is not sent to. When
// its row cannot be read it stays to be sent. A push service that calls an endpoint gone ends
// the subscription that was sent to, not one a later visit stored under it.
func TestPushReachesOnlyWhatIsStillThere(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	device := keyedUnifiedPushDevice(t)
	keyPath, public := writeVAPIDKeyFile(t)
	previous := webPushDial
	webPushDial = (&net.Dialer{}).DialContext
	t.Cleanup(func() { webPushDial = previous })
	for _, c := range []struct {
		name          string
		answer        int
		before        func(t *testing.T, s *state.Store, sub state.NotificationSubscription)
		during        func(t *testing.T, s *state.Store, sub state.NotificationSubscription)
		reached, open int
		left          int
	}{
		{name: "there", answer: http.StatusCreated, reached: 1, left: 1},
		{name: "signed out since it was listed", answer: http.StatusCreated, before: func(t *testing.T, s *state.Store, sub state.NotificationSubscription) {
			if _, err := s.RemoveNotificationSubscription(sub.Endpoint); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unreadable", answer: http.StatusCreated, before: func(t *testing.T, s *state.Store, _ state.NotificationSubscription) {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}, open: 1, left: -1},
		{name: "gone", answer: http.StatusGone, reached: 1},
		{name: "gone, stored again meanwhile", answer: http.StatusGone, during: func(t *testing.T, s *state.Store, sub state.NotificationSubscription) {
			sub.UpdatedAt = "later"
			if err := s.UpsertNotificationSubscription(sub); err != nil {
				t.Error(err)
			}
		}, reached: 1, left: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, err := state.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			var sub state.NotificationSubscription
			reached := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached++
				if c.during != nil {
					c.during(t, store, sub)
				}
				w.WriteHeader(c.answer)
			}))
			t.Cleanup(server.Close)
			sub = state.NotificationSubscription{Endpoint: server.URL + "/1", P256DH: device.P256DH, Auth: device.Auth, UpdatedAt: "first"}
			if err := store.UpsertNotificationSubscription(sub); err != nil {
				t.Fatal(err)
			}
			if c.before != nil {
				c.before(t, store, sub)
			}
			out, err := SendWebPushTo(t.Context(), store, []state.NotificationSubscription{sub}, public, keyPath, 60, []byte(`{}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if reached != c.reached || len(out.Open) != c.open {
				t.Errorf("reached %d, open %d; want %d, %d", reached, len(out.Open), c.reached, c.open)
			}
			if c.left >= 0 {
				if subs, err := store.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != c.left {
					t.Errorf("%d left (%v), want %d", len(subs), err, c.left)
				}
			}
		})
	}

	// The same for a phone: removed, or paired again with another secret, since it was listed.
	p, uc, _ := incomingPollerForTest(t)
	listed := []state.NativeDevice{{DeviceID: "kept", Platform: "android", PushToken: "1", SecretHash: "a"}, {DeviceID: "removed", Platform: "android", PushToken: "2", SecretHash: "b"}, {DeviceID: "again", Platform: "android", PushToken: "3", SecretHash: "c"}}
	for _, d := range listed {
		if d.DeviceID == "removed" {
			continue
		}
		if d.DeviceID == "again" {
			d.SecretHash = "new"
		}
		if err := uc.store.UpsertNativeDeviceByID(d); err != nil {
			t.Fatal(err)
		}
	}
	var tried []string
	if _, err := SendNativePushToDevices(t.Context(), NewNativePushDispatcher(p.log, "", "", nil), p.health, uc.store, listed, NativePushMessage{Title: "t"},
		func(d state.NativeDevice, _ string, _ error) { tried = append(tried, d.DeviceID) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tried, []string{"kept"}) {
		t.Errorf("tried %q, want only the phone still paired", tried)
	}
}

// A first attempt can fail and a second follow seconds later: after a pause, with a new relay
// key or with a new access token. Whoever was removed or stopped meanwhile gets none.
func TestPushAsksAgainBeforeEachAttempt(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	refused := func(code int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { w.WriteHeader(code); _, _ = w.Write([]byte(body)) }
	}
	senders := map[string]struct {
		first  func(http.ResponseWriter)
		sender func(t *testing.T, ts *httptest.Server) (*NativePushDispatcher, state.NativeDevice)
	}{}
	relay := func(t *testing.T, ts *httptest.Server) (*NativePushDispatcher, state.NativeDevice) {
		s, _ := renewTestSender(t, ts.URL)
		s.client = ts.Client()
		return &NativePushDispatcher{fcmSender: s}, state.NativeDevice{Platform: "android", PushToken: "token"}
	}
	fcm := func(t *testing.T, ts *httptest.Server) (*NativePushDispatcher, state.NativeDevice) {
		s, _ := newFakeFCM(t)
		s.tokenURL, s.sendURL, s.client = ts.URL+"/token", ts.URL+"/send", ts.Client()
		return &NativePushDispatcher{fcmDirect: s}, androidDevice
	}
	unified := func(t *testing.T, ts *httptest.Server) (*NativePushDispatcher, state.NativeDevice) {
		keyPath, public := writeVAPIDKeyFile(t)
		s := NewUnifiedPushSender(nil, public, keyPath)
		s.client = ts.Client()
		d := keyedUnifiedPushDevice(t)
		d.PushToken = ts.URL + "/up"
		return &NativePushDispatcher{unifiedPushSender: s}, d
	}
	add := func(name string, first func(http.ResponseWriter), sender func(*testing.T, *httptest.Server) (*NativePushDispatcher, state.NativeDevice)) {
		senders[name] = struct {
			first  func(http.ResponseWriter)
			sender func(t *testing.T, ts *httptest.Server) (*NativePushDispatcher, state.NativeDevice)
		}{first, sender}
	}
	add("relay, failed", refused(503, ""), relay)
	add("relay, new key", refused(401, `{"code":"key_superseded"}`), relay)
	add("direct, failed", refused(503, ""), fcm)
	add("direct, new access token", refused(401, ""), fcm)
	add("UnifiedPush, failed", refused(503, ""), unified)
	for name, c := range senders {
		for what, want := range map[string]struct{ sends, open int }{"nothing changed": {3, 0}, "removed": {2, 0}, "stopped": {1, 2}} {
			t.Run(name+", "+what, func(t *testing.T) {
				store := must1(state.New(t.TempDir()))
				t.Cleanup(func() { _ = store.Close() })
				var mu sync.Mutex
				sends, stopped := 0, false
				var devices []state.NativeDevice
				ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/register":
						w.WriteHeader(http.StatusCreated)
						_, _ = w.Write([]byte(`{"key":"key-1"}`))
						return
					case "/token":
						_, _ = w.Write([]byte(`{"access_token":"a","expires_in":3600}`))
						return
					}
					mu.Lock()
					defer mu.Unlock()
					if sends++; sends > 1 {
						w.WriteHeader(http.StatusOK)
						return
					}
					switch what {
					case "removed":
						if _, err := store.RemoveNativeDevice(devices[0].DeviceID); err != nil {
							t.Error(err)
						}
					case "stopped":
						stopped = true
					}
					c.first(w)
				}))
				t.Cleanup(ts.Close)
				dispatcher, device := c.sender(t, ts)
				for _, id := range []string{"first", "second"} {
					device.DeviceID, device.SecretHash = id, id
					if err := store.UpsertNativeDeviceByID(device); err != nil {
						t.Fatal(err)
					}
					devices = append(devices, device)
				}
				out, err := SendNativePushToDevices(t.Context(), dispatcher, health.NewService(), store, devices, NativePushMessage{Title: "t", Keep: func() bool {
					mu.Lock()
					defer mu.Unlock()
					return !stopped
				}}, nil)
				if err != nil || sends != want.sends || len(out.Open) != want.open {
					t.Fatalf("%d requests, %q open (%v), want %d, %d", sends, out.Open, err, want.sends, want.open)
				}
			})
		}
	}
}
