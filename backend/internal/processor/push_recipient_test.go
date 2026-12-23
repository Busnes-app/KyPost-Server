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
// the phone would: nothing for somebody deactivated or suspended, or for a phone past its
// sign-in. Whatever is not known now stays to be sent.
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
		{name: "organisation list out of date", gate: tenancy.ErrStale, sent: true},
		{name: "suspended", gate: tenancy.ErrNotServed},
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
