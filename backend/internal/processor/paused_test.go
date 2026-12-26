//go:build linux

package processor

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/redaction"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// pausedFixture is a native account with a rule, KyCalendar and a phone, polled by tick.
type pausedFixture struct {
	p      *Poller
	fake   *fakeKyCalendar
	user   users.User
	extra  string
	state  *state.Store
	append func(mailboxID string) // an invitation, as storing accepted mail does it
}

func newPausedFixture(t *testing.T) pausedFixture {
	t.Helper()
	t.Setenv("SECRET_DIR", t.TempDir())
	p, _, u, m := nativeMailboxFixture(t)
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	forwarder, fake := newForwardPoller(t)
	p.SetKyCalendar(forwarder.itip.client)
	on := true
	if err := config.UpdateUserSettings(p.userSettingsPath(u.ID), func(s *config.UserSettings) error { s.KyCalendar = &on; return nil }); err != nil {
		t.Fatal(err)
	}
	list, err := p.userRulesStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Upsert(rules.Rule{Name: "ruled", Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "from", Comparator: "contains", Value: "alice"}}},
		Actions: []rules.Action{{Type: "keyword", Value: "Ruled"}, {Type: "stop"}}}); err != nil {
		t.Fatal(err)
	}
	st := tickStore(t, p, u)
	if err := st.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone", Platform: "android", PushToken: "synthetic"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNativeDeliveryMode(state.DeliveryModePull); err != nil {
		t.Fatal(err)
	}
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	f := pausedFixture{p: p, fake: fake, user: u, extra: m.ID, state: st}
	f.append = func(id string) {
		t.Helper()
		a, _, err := p.nativeMailboxAssignment(context.Background(), u.ID, id)
		if err != nil {
			t.Fatal(err) // a paused person's mailbox still takes accepted mail
		}
		store, err := mailbox.OpenExisting(filepath.Join(a.Dir(p.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if _, err := store.Append(context.Background(), "INBOX", bytes.NewReader(inviteMail("alice@example.com", forwardICS)), false); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f pausedFixture) pause(t *testing.T, on bool) {
	t.Helper()
	if _, err := f.p.users.SetPaused(f.user.ID, on); err != nil {
		t.Error(err)
	}
}

// want checks what was sent to KyCalendar, ruled in the primary mailbox, and queued for the phone.
func (f pausedFixture) want(t *testing.T, when string, forwards, ruled, notified int) {
	t.Helper()
	queued, _, err := f.state.PullNotificationsAfterStrict("phone", 0)
	if err != nil {
		t.Fatal(err)
	}
	d := mustDecisions(t, f.state, 10)
	for _, x := range d {
		if x.Status != "applied" || x.Detail != "rule(s) applied: ruled" {
			t.Errorf("%s: decision %+v", when, x)
		}
	}
	f.fake.mu.Lock()
	defer f.fake.mu.Unlock()
	if len(f.fake.bodies) != forwards || len(d) != ruled || len(queued) != notified {
		t.Errorf("%s: %d forwarded, %d ruled, %d notified, want %d, %d, %d", when, len(f.fake.bodies), len(d), len(queued), forwards, ruled, notified)
	}
}

// Nothing works on a paused person's mail: what is stored meanwhile, in every mailbox, waits
// and gets its rules, forwarding and notification once they are back.
func TestPausedPersonsMailWaitsAndIsThenSorted(t *testing.T) {
	f := newPausedFixture(t)
	f.append("")
	f.p.tick()
	f.want(t, "before", 1, 1, 1)
	f.pause(t, true)
	f.append("")
	f.append(f.extra)
	f.p.tick()
	f.p.TriggerNow()
	f.want(t, "paused", 1, 1, 1)
	f.pause(t, false)
	f.p.tick()
	f.want(t, "back", 3, 2, 3)
	f.p.tick()
	f.want(t, "once each", 3, 2, 3)
}

// The pause arrives while a tick is under way: it stops before the next step that acts for
// the person, and the rest is done once they are back.
func TestPauseStopsARunningTick(t *testing.T) {
	t.Run("before the next message", func(t *testing.T) {
		f := newPausedFixture(t)
		f.append("")
		f.append("")
		f.fake.onPost = func() int { f.pause(t, true); return http.StatusOK }
		f.p.tick()
		f.want(t, "paused by the first forward", 1, 0, 0)
		f.fake.mu.Lock()
		f.fake.onPost = nil
		f.fake.mu.Unlock()
		f.pause(t, false)
		f.p.tick()
		f.want(t, "back", 3, 2, 2) // the first is sent again under its own event ID
		if f.fake.ids[0] != f.fake.ids[1] || f.fake.ids[1] == f.fake.ids[2] {
			t.Errorf("event IDs %v", f.fake.ids)
		}
	})
	t.Run("before the invitation is sent", func(t *testing.T) {
		f := newPausedFixture(t)
		f.append("")
		f.fake.inboxKey = func() (int, string) { f.pause(t, true); return http.StatusNotFound, "" }
		f.p.tick()
		f.want(t, "paused while KyCalendar was asked", 0, 0, 0)
		f.fake.mu.Lock()
		f.fake.inboxKey = nil
		f.fake.mu.Unlock()
		f.pause(t, false)
		f.p.tick()
		if len(f.fake.ids) == 0 || f.fake.ids[0] != f.fake.ids[len(f.fake.ids)-1] {
			t.Errorf("event IDs %v, want the one invitation", f.fake.ids)
		}
		f.want(t, "back", len(f.fake.ids), 1, 1)
	})
	t.Run("before a repeat", func(t *testing.T) {
		f := newPausedFixture(t)
		f.append("")
		f.fake.status = http.StatusServiceUnavailable
		f.p.tick()
		f.want(t, "not taken", 1, 1, 1)
		f.p.itip.mu.Lock()
		f.p.itip.pending[0].next = time.Now().Add(-time.Second)
		size := f.p.itip.bytes
		f.p.itip.mu.Unlock()
		f.pause(t, true)
		f.p.retryForwards(t.Context(), userCtx{id: f.user.ID, kycalSub: f.user.SSOSub, kycalIssuer: f.user.SSOIssuer})
		f.want(t, "paused", 1, 1, 1)
		if len(f.p.itip.pending) != 1 || f.p.itip.bytes != size {
			t.Fatalf("the repeat was dropped: %d pending, %d bytes", len(f.p.itip.pending), f.p.itip.bytes)
		}
	})
}

// An account that cannot be read, or whose access ended, is not acted for either.
func TestMayAct(t *testing.T) {
	f := newPausedFixture(t)
	if !f.p.mayAct(f.user.ID) || f.p.mayAct("nobody") {
		t.Fatal("active account refused, or an unknown one served")
	}
	if _, err := f.p.users.Deactivate(f.user.ID); err != nil {
		t.Fatal(err)
	}
	if f.p.mayAct(f.user.ID) {
		t.Fatal("deactivated account served")
	}
}

// The model can take minutes: an answer that comes back after the pause labels nothing, and
// the message is not counted as failed.
func TestPauseDuringClassification(t *testing.T) {
	f := newPausedFixture(t)
	var pause atomic.Bool
	var asked atomic.Int32
	pause.Store(true)
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); bytes.Contains(body, []byte(`"enum"`)) {
			asked.Add(1)
			f.pause(t, pause.Load())
		}
		_, _ = w.Write([]byte(`{"response":"\"Promotions\"","done":true}`))
	}))
	defer llm.Close()
	f.p.classifier = classifier.NewHTTPClient(llm.URL, "", "/api/generate", "", 5*time.Second)
	f.p.redaction = must1(redaction.New(config.Default().Redaction.Patterns))
	f.p.globalStore = must1(state.New(t.TempDir()))
	if err := config.UpdateUserSettings(f.p.userSettingsPath(f.user.ID), func(s *config.UserSettings) error {
		s.Labels.AutoApplyEnabled, s.Labels.Allowlist = true, []string{"Primary", "Promotions"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	list, err := f.p.userRulesStore(f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range must1(list.List()) {
		if _, err := list.Delete(r.ID); err != nil {
			t.Fatal(err)
		}
	}
	f.append("")
	f.p.tick()
	if d := mustDecisions(t, f.state, 10); len(d) != 0 || asked.Load() != 1 {
		t.Fatalf("model asked %d times, decided after the pause: %+v", asked.Load(), d)
	}
	pause.Store(false)
	f.pause(t, false)
	f.p.tick()
	if d := mustDecisions(t, f.state, 10); len(d) != 1 || d[0].Status != "applied" || d[0].Label != "Promotions" {
		t.Fatalf("back: %+v", d)
	}
}

// noticeBox pauses its owner when a notice is put into the inbox.
type noticeBox struct {
	imapadapter.Client
	onAppend func()
	notices  int
}

func (b *noticeBox) AppendInbox(context.Context, []byte) error {
	b.notices++
	if b.onAppend != nil {
		b.onAppend()
	}
	return nil
}

// An invitation whose time is up waits as well: its person is told once they are back.
func TestPauseKeepsExpiredInvitations(t *testing.T) {
	f := newPausedFixture(t)
	previous := ownAddressOf
	ownAddressOf = func(*Poller, string) string { return "runtime@example.test" }
	t.Cleanup(func() { ownAddressOf = previous })
	box := &noticeBox{}
	uc := userCtx{id: f.user.ID, kycalSub: f.user.SSOSub, kycalIssuer: f.user.SSOIssuer, mail: box}
	for _, id := range []string{"one", "two"} {
		if err := f.p.deferred(uc).Hold(kycalendar.DeferredItem{EventID: id, From: "alice@example.com", Method: "REQUEST", ICS: []byte(forwardICS)}, time.Now().Add(-60*24*time.Hour), false); err != nil {
			t.Fatal(err)
		}
	}
	left := func(when string, notices, held int) {
		t.Helper()
		f.p.processDeferred(t.Context(), uc)
		expired, _, err := f.p.deferred(uc).Pending(time.Now())
		if err != nil || box.notices != notices || len(expired) != held {
			t.Fatalf("%s: %d told, %d held (%v), want %d, %d", when, box.notices, len(expired), err, notices, held)
		}
	}
	f.pause(t, true)
	left("paused", 0, 2)
	f.pause(t, false)
	box.onAppend = func() { f.pause(t, true) }
	left("paused by the first notice", 1, 1)
	box.onAppend = nil
	f.pause(t, false)
	left("back", 2, 0)
}
