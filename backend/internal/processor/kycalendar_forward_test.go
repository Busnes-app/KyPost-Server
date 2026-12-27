package processor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type inviteMailClient struct {
	*noopMailClient
	raw map[int][]byte
}

func (c inviteMailClient) FetchRawMessage(_ context.Context, mailbox string, uid int) ([]byte, error) {
	if mailbox != "" {
		return nil, nil
	}
	return c.raw[uid], nil
}

const forwardICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:e1@example.com\r\nORGANIZER:mailto:alice@example.com\r\nATTENDEE:mailto:bob@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

func inviteMail(from, ics string) []byte {
	return []byte("From: " + from + "\r\nTo: bob@x.test\r\nSubject: Planning\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nInvite\r\n" +
		"--b\r\nContent-Type: text/calendar; method=REQUEST; charset=UTF-8\r\n\r\n" + ics + "--b--\r\n")
}

type fakeKyCalendar struct {
	mu     sync.Mutex
	bodies []map[string]any
	ids    []string
	status int
	// inboxKey answers POST /api/kypost/inbox-key; nil answers 404, as a KyCalendar
	// without end-to-end encryption does.
	inboxKey func() (int, string)
	keyAsks  int
	// onPost, when set, chooses each inbound post's status.
	onPost func() int
	// answer, when set, is each inbound post's body.
	answer string
}

func newForwardPoller(t *testing.T) (*Poller, *fakeKyCalendar) {
	t.Helper()
	logger, err := logging.New()
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeKyCalendar{status: http.StatusOK}
	secret := []byte(strings.Repeat("k", kycalendar.MinSecretBytes))
	var receiver *kycalendar.Client
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/api/kypost/inbox-key" {
			if _, err := receiver.Verify(r, kycalendar.EventInboxKey, body); err != nil {
				t.Errorf("inbox-key request: %v", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			fake.keyAsks++
			if fake.inboxKey == nil {
				http.NotFound(w, r)
				return
			}
			status, answer := fake.inboxKey()
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
			return
		}
		ev, err := receiver.Verify(r, kycalendar.EventInbound, body)
		if err != nil || r.URL.Path != "/api/itip/inbound" {
			t.Errorf("KyCalendar got %s: %v", r.URL.Path, err)
		}
		var v map[string]any
		_ = json.Unmarshal(body, &v)
		fake.mu.Lock()
		defer fake.mu.Unlock()
		fake.bodies = append(fake.bodies, v)
		fake.ids = append(fake.ids, ev.ID)
		receiver.Forget(ev.ID) // so a retry is seen, not deduplicated
		status := fake.status
		if fake.onPost != nil {
			status = fake.onPost()
		}
		w.WriteHeader(status)
		answer := fake.answer
		if answer == "" {
			answer = `{"outcome":"applied"}`
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	receiver = kycalendar.New(base, secret, srv.Client().Transport)
	p := &Poller{log: logger, stateDir: t.TempDir(), configDir: t.TempDir()}
	p.SetKyCalendar(kycalendar.New(base, secret, srv.Client().Transport))
	return p, fake
}

func stubAlignment(t *testing.T, aligned map[string]string) {
	previous := dkimAlignedFrom
	dkimAlignedFrom = func(raw []byte) string {
		for marker, from := range aligned {
			if strings.Contains(string(raw), marker) {
				return from
			}
		}
		return ""
	}
	t.Cleanup(func() { dkimAlignedFrom = previous })
}

// A REQUEST is forwarded only when its From is DKIM-aligned and the user
// turned KyCalendar on; only an organizer who signed it themselves is recorded
// as provenance for a later REPLY.
func TestForwardInvitation(t *testing.T) {
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com", "From: relay@other.test": "relay@other.test"})
	user := users.User{ID: "u1", SSOSub: "sub-1", SSOIssuer: "https://id.example.com"}
	for name, tc := range map[string]struct {
		enabled   bool
		user      users.User
		raw       []byte
		forwarded bool
		recorded  bool
	}{
		"aligned":            {enabled: true, user: user, raw: inviteMail("alice@example.com", forwardICS), forwarded: true, recorded: true},
		"setting off":        {enabled: false, user: user, raw: inviteMail("alice@example.com", forwardICS)},
		"no sso link":        {enabled: true, user: users.User{ID: "u1"}, raw: inviteMail("alice@example.com", forwardICS)},
		"revoked link":       {enabled: true, user: users.User{ID: "u1", SSOSub: "s", SSOIssuer: "i", SSOLinkRevokedAt: 1}, raw: inviteMail("alice@example.com", forwardICS)},
		"not aligned":        {enabled: true, user: user, raw: inviteMail("mallory@example.com", forwardICS)},
		"aligned, other org": {enabled: true, user: user, raw: inviteMail("relay@other.test", forwardICS), forwarded: true},
		"not an invitation":  {enabled: true, user: user, raw: inviteMail("alice@example.com", strings.Replace(forwardICS, "METHOD:REQUEST", "METHOD:PUBLISH", 1))},
	} {
		t.Run(name, func(t *testing.T) {
			p, fake := newForwardPoller(t)
			uc := userCtx{id: "u1", mail: inviteMailClient{&noopMailClient{}, map[int][]byte{7: tc.raw}}}
			uc.kycalSub, uc.kycalIssuer = p.kyCalendarIdentity(tc.user, config.UserSettings{KyCalendar: &tc.enabled})
			p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true})
			if got := len(fake.bodies) == 1; got != tc.forwarded {
				t.Fatalf("forwarded = %v (%d), want %v", got, len(fake.bodies), tc.forwarded)
			}
			if tc.forwarded {
				b := fake.bodies[0]
				if b["sub"] != "sub-1" || b["issuer"] != "https://id.example.com" || b["dkim_aligned"] != true ||
					b["ics"] != forwardICS || !strings.HasPrefix(fake.ids[0], "kypost-inbound-") {
					t.Fatalf("forwarded %v as %s", b, fake.ids[0])
				}
			}
			recorded, err := kycalendar.OpenInvitations(p.userStateDir("u1")).Has("e1@example.com", "alice@example.com")
			if err != nil || recorded != tc.recorded {
				t.Fatalf("recorded = %v %v, want %v", recorded, err, tc.recorded)
			}
		})
	}
}

// What the receipt says came to a masked address stays out of the calendar, tagged or not, and so
// does mail nobody can check.
func TestForwardInvitationSkipsMaskedDelivery(t *testing.T) {
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	p, fake := newForwardPoller(t)
	path := config.UserSettingsPath(p.configDir, "u1")
	if err := config.UpdateUserSettings(path, func(s *config.UserSettings) error {
		s.MaskedAddresses = []config.MaskedAddress{{Address: "quiet.otter.4821@x.test", State: "active"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	uc := userCtx{id: "u1", kycalSub: "sub-1", kycalIssuer: "iss", mail: inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", forwardICS)}}}
	forward := func(to ...string) int {
		fake.bodies = nil
		p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true, DeliveredTo: to})
		return len(fake.bodies)
	}
	if forward("quiet.otter.4821@x.test") != 0 || forward("bob@x.test", "quiet.otter.4821+x@x.test") != 0 {
		t.Fatal("mail to a masked address handed over")
	}
	if forward() != 0 {
		t.Fatal("mail without a receipt handed over")
	}
	if forward("bob@x.test") != 1 {
		t.Fatal("mail to the main address held back")
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if forward("bob@x.test") != 0 {
		t.Fatal("handed over with unreadable settings")
	}
}

// A multi-tenant account's org_id rides on the forward (KyCalendar tenancy D10); a
// single-tenant account has none, so its body is unchanged.
func TestForwardInvitationCarriesTheOrg(t *testing.T) {
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	for org, want := range map[string]any{"": nil, "1a2b3c4d-0000-4000-8000-00000000000a": "1a2b3c4d-0000-4000-8000-00000000000a"} {
		p, fake := newForwardPoller(t)
		uc := userCtx{id: "u1", kycalSub: "sub-1", kycalIssuer: "iss", kycalOrg: org, mail: inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", forwardICS)}}}
		p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true})
		if len(fake.bodies) != 1 || fake.bodies[0]["org_id"] != want {
			t.Fatalf("org %q: forwarded %v", org, fake.bodies)
		}
	}
}

// A forward KyCalendar answers with 503 (as it does while its own account copy is
// out of date) is kept and posted again, with the same event ID, once its growing
// pause is due, and delivered when KyCalendar answers again; one that never gets
// through is dropped forwardRetryFor after its first attempt.
func TestForwardInvitationRetriesBounded(t *testing.T) {
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	p, fake := newForwardPoller(t)
	fake.status = http.StatusServiceUnavailable
	uc := userCtx{id: "u1", kycalSub: "sub-1", kycalIssuer: "iss", mail: inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", forwardICS)}}}
	p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true})
	pending := func() []pendingForward {
		p.itip.mu.Lock()
		defer p.itip.mu.Unlock()
		return slices.Clone(p.itip.pending)
	}
	// due moves every queued forward's pause (and, by back, its first attempt) into the past.
	due := func(back time.Duration) {
		p.itip.mu.Lock()
		defer p.itip.mu.Unlock()
		for i := range p.itip.pending {
			p.itip.pending[i].next = time.Now().Add(-time.Second)
			p.itip.pending[i].first = p.itip.pending[i].first.Add(-back)
		}
	}
	for want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		q := pending()
		if len(q) != 1 {
			t.Fatalf("attempt %d: %d pending", want+1, len(q))
		}
		if pause := time.Until(q[0].next); pause < time.Minute<<want-5*time.Second || pause > time.Minute<<want {
			t.Fatalf("attempt %d: pause %v, want %v", want+1, pause, time.Minute<<want)
		}
		p.retryForwards(t.Context(), uc) // not due yet: nothing posted
		if len(fake.ids) != want+1 {
			t.Fatalf("posted before its pause ended: %d", len(fake.ids))
		}
		due(0)
		p.retryForwards(t.Context(), uc)
	}
	fake.mu.Lock()
	fake.status = http.StatusOK
	fake.mu.Unlock()
	due(0)
	p.retryForwards(t.Context(), uc)
	if len(fake.ids) != 5 || len(pending()) != 0 {
		t.Fatalf("after KyCalendar recovered: %d posts, %d pending", len(fake.ids), len(pending()))
	}
	for _, id := range fake.ids {
		if id != fake.ids[0] {
			t.Fatalf("event ID changed across retries: %v", fake.ids)
		}
	}

	// Never taken: dropped once forwardRetryFor has passed since the first attempt.
	fake.mu.Lock()
	fake.status = http.StatusServiceUnavailable
	fake.mu.Unlock()
	p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true})
	due(forwardRetryFor - time.Minute)
	p.retryForwards(t.Context(), uc)
	if len(pending()) != 1 {
		t.Fatal("dropped before forwardRetryFor")
	}
	due(time.Minute)
	p.retryForwards(t.Context(), uc)
	if len(pending()) != 0 {
		t.Fatalf("still pending after forwardRetryFor: %d", len(pending()))
	}
}

// The queue is bounded per user and in all, and checked before each post: one
// user filling their share leaves room for another's invitation, an expired
// forward is dropped unposted (with every user's on any pass), and a forward for
// an account linked anew since is dropped, never posted under the old identity.
func TestForwardQueueBounds(t *testing.T) {
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	p, fake := newForwardPoller(t)
	fake.status = http.StatusServiceUnavailable
	user := func(id string, n int) userCtx {
		mail := map[int][]byte{}
		for i := range n {
			mail[i+1] = inviteMail("alice@example.com", strings.Replace(forwardICS, "UID:", "UID:"+id+strconv.Itoa(i), 1))
		}
		return userCtx{id: id, kycalSub: "sub-" + id, kycalIssuer: "iss", mail: inviteMailClient{&noopMailClient{}, mail}}
	}
	count := func(id string) int {
		p.itip.mu.Lock()
		defer p.itip.mu.Unlock()
		return p.itip.countLocked(id)
	}
	due := func(back time.Duration) {
		p.itip.mu.Lock()
		defer p.itip.mu.Unlock()
		for i := range p.itip.pending {
			p.itip.pending[i].next = time.Now().Add(-time.Second)
			p.itip.pending[i].first = p.itip.pending[i].first.Add(-back)
		}
	}
	posts := func() int {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.ids)
	}

	a, b := user("ua", maxForwardPerUser+4), user("ub", 1)
	for i := range maxForwardPerUser + 4 {
		p.forwardInvitation(t.Context(), a, imapadapter.Message{ID: strconv.Itoa(i + 1), HasAttachments: true})
	}
	p.forwardInvitation(t.Context(), b, imapadapter.Message{ID: "1", HasAttachments: true})
	if count("ua") != maxForwardPerUser || count("ub") != 1 {
		t.Fatalf("queued: ua %d (cap %d), ub %d", count("ua"), maxForwardPerUser, count("ub"))
	}
	fake.mu.Lock()
	fake.status = http.StatusOK
	fake.mu.Unlock()
	due(0)
	before := posts()
	p.retryForwards(t.Context(), b)
	if posts() != before+1 || count("ub") != 0 {
		t.Fatalf("the other user's invitation: %d posts, %d pending", posts()-before, count("ub"))
	}

	// Expired: dropped on another user's pass, before anything is posted.
	due(forwardRetryFor)
	before = posts()
	p.retryForwards(t.Context(), b)
	p.retryForwards(t.Context(), a)
	if count("ua") != 0 || posts() != before {
		t.Fatalf("expired forwards: %d pending, %d posted", count("ua"), posts()-before)
	}

	// Linked anew: the queued forward names the old account and is dropped.
	fake.mu.Lock()
	fake.status = http.StatusServiceUnavailable
	fake.mu.Unlock()
	p.forwardInvitation(t.Context(), b, imapadapter.Message{ID: "1", HasAttachments: true})
	fake.mu.Lock()
	fake.status = http.StatusOK
	fake.mu.Unlock()
	due(0)
	b.kycalSub = "sub-ub-relinked"
	before = posts()
	p.retryForwards(t.Context(), b)
	if posts() != before || count("ub") != 0 {
		t.Fatalf("relinked: %d posted, %d pending", posts()-before, count("ub"))
	}
}

// Paired through KyIdentity, invitations are forwarded for a user who never
// chose, and not for one whose settings hold kyCalendar: false from before.
func TestForwardDefaultFollowsKyIdentityPairing(t *testing.T) {
	p, _ := newForwardPoller(t)
	base, _ := url.Parse("https://cal.example.com")
	p.SetKyCalendar(kycalendar.NewKyIdentityForTest(base, []byte(strings.Repeat("k", kycalendar.MinSecretBytes)), http.DefaultTransport))
	user := users.User{ID: "u1", SSOSub: "sub-1", SSOIssuer: "https://id.example.com"}
	path := filepath.Join(t.TempDir(), "config.yaml")
	for file, want := range map[string]string{"": "sub-1", "kyCalendar: false\n": "", "kyCalendar: true\n": "sub-1"} {
		if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		settings, err := config.LoadUserSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		if sub, _ := p.kyCalendarIdentity(user, settings); sub != want {
			t.Errorf("%q: forwarding as %q, want %q", file, sub, want)
		}
	}
}
