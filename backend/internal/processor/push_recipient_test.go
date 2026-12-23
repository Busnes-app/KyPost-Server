package processor

import (
	"context"
	"errors"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
		signedIn    time.Duration // ago
		sent, open  bool
	}{
		{name: "served", sent: true},
		{name: "organisation list out of date", gate: tenancy.ErrStale, open: true},
		{name: "suspended", gate: tenancy.ErrNotServed, open: true},
		{name: "organisations unreadable", gate: errors.New("unreadable"), open: true},
		{name: "deactivated", deactivated: true},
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
