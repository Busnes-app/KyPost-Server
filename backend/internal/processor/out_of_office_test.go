package processor

import (
	"bytes"
	"context"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const oooBase = "From: Alice <alice@example.com>\r\nTo: bob@x.test\r\nSubject: Lunch?\r\nMessage-ID: <m1@example.com>\r\nReferences: <r0@example.com>\r\n"

func oooHeader(t *testing.T, head string) mail.Header {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(head + "\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	return m.Header
}

func TestOOOEligible(t *testing.T) {
	own := map[string]bool{"bob@x.test": true, "bob.alias@x.test": true}
	refused := map[string]string{
		"auto-submitted":       oooBase + "Auto-Submitted: auto-replied\r\n",
		"auto-generated":       oooBase + "Auto-Submitted: auto-generated\r\n",
		"precedence bulk":      oooBase + "Precedence: bulk\r\n",
		"precedence list":      oooBase + "Precedence: list\r\n",
		"precedence junk":      oooBase + "Precedence: junk\r\n",
		"precedence autoreply": oooBase + "Precedence: auto_reply\r\n",
		"list-id":              oooBase + "List-Id: <l.example.com>\r\n",
		"list-unsubscribe":     oooBase + "List-Unsubscribe: <mailto:u@example.com>\r\n",
		"list-post":            oooBase + "List-Post: <mailto:l@example.com>\r\n",
		"suppress":             oooBase + "X-Auto-Response-Suppress: OOF\r\n",
		"x-autoreply":          oooBase + "X-Autoreply: yes\r\n",
		"null return-path":     "Return-Path: <>\r\n" + oooBase,
		"spam flag":            oooBase + "X-Spam-Flag: YES\r\n",
		"spam status":          oooBase + "X-Spam-Status: Yes, score=9\r\n",
		"mailer-daemon":        strings.Replace(oooBase, "alice@example.com", "MAILER-DAEMON@example.com", 1),
		"noreply":              strings.Replace(oooBase, "alice@example.com", "noreply@example.com", 1),
		"no-reply":             strings.Replace(oooBase, "alice@example.com", "billing-no-reply@example.com", 1),
		"own sender":           strings.Replace(oooBase, "alice@example.com", "Bob.Alias@x.test", 1),
		"bcc only":             strings.Replace(oooBase, "To: bob@x.test", "To: carol@x.test", 1),
		"two from":             strings.Replace(oooBase, "From: Alice <alice@example.com>", "From: a@example.com, b@example.com", 1),
		"no message-id":        strings.Replace(oooBase, "Message-ID: <m1@example.com>\r\n", "", 1),
	}
	for name, head := range refused {
		if _, reason := oooEligible(oooHeader(t, head), own); reason == "" {
			t.Errorf("%s: eligible, want refused", name)
		}
	}
	for name, head := range map[string]string{
		"to":                oooBase,
		"cc":                strings.Replace(oooBase, "To: bob@x.test", "To: carol@x.test\r\nCc: Bob <BOB@x.test>", 1),
		"auto-submitted no": oooBase + "Auto-Submitted: no\r\n",
		"spam flag no":      oooBase + "X-Spam-Flag: NO\r\n",
	} {
		orig, reason := oooEligible(oooHeader(t, head), own)
		if reason != "" || orig.sender != "alice@example.com" || orig.messageID != "<m1@example.com>" {
			t.Errorf("%s: %+v %q, want eligible", name, orig, reason)
		}
	}
}

type oooSent struct {
	from string
	to   []string
	raw  []byte
}

type oooMailClient struct {
	*noopMailClient
	raw   map[int][]byte
	saved *[][]byte
}

func (c oooMailClient) FetchRawMessage(_ context.Context, _ string, uid int) ([]byte, error) {
	return c.raw[uid], nil
}

func (c oooMailClient) SaveSent(_ context.Context, d imapadapter.DraftMessage) error {
	*c.saved = append(*c.saved, d.Raw)
	return nil
}

type oooHarness struct {
	p      *Poller
	userID string
	sent   []oooSent
	saved  [][]byte
	queued []mailbox.OutboundJob
	member bool
	store  *state.Store
}

func newOOOHarness(t *testing.T) *oooHarness {
	t.Helper()
	p, userID := newTestPollerWithUsers(t)
	p.configDir = t.TempDir()
	p.imapKeyPath = filepath.Join(t.TempDir(), "imap-config.key")
	writeTestIMAPConfig(t, p.configDir, p.imapKeyPath, userID, "bob@x.test", "hunter2")
	global, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = global.Close() })
	p.globalStore = global
	p.cfg = config.Default()
	h := &oooHarness{p: p, userID: userID}
	prevSMTP, prevNative, prevMember := oooSendSMTP, oooQueueNative, oooSuiteMember
	oooSendSMTP = func(_ string, _ int, _, _, _, from string, to []string, raw []byte) error {
		h.sent = append(h.sent, oooSent{from, to, raw})
		return nil
	}
	oooQueueNative = func(_ context.Context, _ *Poller, _ *sso.NativeDomainStore, _, _ string, job mailbox.OutboundJob) error {
		h.queued = append(h.queued, job)
		return nil
	}
	oooSuiteMember = func(context.Context, *Poller, users.User, string) bool { return h.member }
	t.Cleanup(func() { oooSendSMTP, oooQueueNative, oooSuiteMember = prevSMTP, prevNative, prevMember })
	stubAlignment(t, map[string]string{"alice@example.com": "alice@example.com"})
	return h
}

func (h *oooHarness) ctx(t *testing.T, ooo config.OutOfOffice, raw ...[]byte) userCtx {
	t.Helper()
	if h.store == nil {
		var err error
		if h.store, err = state.New(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.store.Close() })
	}
	store := h.store
	m := map[int][]byte{}
	for i, r := range raw {
		m[i+1] = r
	}
	return userCtx{id: h.userID, store: store, mail: oooMailClient{&noopMailClient{}, m, &h.saved}, ooo: ooo, knownSenders: map[string]bool{}}
}

func oooOn() config.OutOfOffice {
	return config.OutOfOffice{Enabled: true, LocalMessage: "Away, back Monday.", Remote: config.RemoteOff, RemoteMessage: "I am away.", Period: "p1"}
}

func TestOutOfOfficeReplyLocal(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	uc := h.ctx(t, oooOn(), []byte("Date: "+time.Now().Format(time.RFC1123Z)+"\r\n"+oooBase+"\r\nprivate body\r\n"), []byte(strings.Replace(oooBase, "<m1@", "<m2@", 1)+"\r\nagain\r\n"),
		[]byte(strings.Replace(oooBase, "<m1@", "<m3@", 1)+"\r\nlater\r\n"))
	h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1", Subject: "Lunch?\r\nBcc: x@evil.test"}, "bob@x.test")
	if len(h.sent) != 1 || len(h.saved) != 1 {
		t.Fatalf("sent %d, saved %d; want 1 and 1", len(h.sent), len(h.saved))
	}
	s := h.sent[0]
	if s.from != "bob@x.test" || len(s.to) != 1 || s.to[0] != "alice@example.com" {
		t.Fatalf("envelope %s -> %v", s.from, s.to)
	}
	m, err := mail.ReadMessage(bytes.NewReader(s.raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("Auto-Submitted") != "auto-replied" || m.Header.Get("In-Reply-To") != "<m1@example.com>" ||
		!strings.Contains(m.Header.Get("References"), "<r0@example.com>") || !strings.Contains(m.Header.Get("References"), "<m1@example.com>") {
		t.Fatalf("headers %v", m.Header)
	}
	if got := m.Header.Get("Subject"); got != "Automatic reply: Lunch?  Bcc: x@evil.test" || m.Header.Get("Bcc") != "" {
		t.Fatalf("subject %q", got)
	}
	if strings.Contains(string(s.raw), "private body") {
		t.Fatal("original body quoted")
	}
	// Replayed message, and a second message from the same sender: no reply.
	h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1"}, "bob@x.test")
	h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "2"}, "bob@x.test")
	if len(h.sent) != 1 {
		t.Fatalf("sent %d replies, want 1", len(h.sent))
	}
	// A new period answers the same sender again.
	uc.ooo.Period = "p2"
	h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "3"}, "bob@x.test")
	if len(h.sent) != 2 {
		t.Fatalf("new period: sent %d, want 2", len(h.sent))
	}
}

// Somebody who writes from address after address of their own, by a tag, gets one reply.
func TestOutOfOfficeReplyCountsAPersonOnce(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	var raw [][]byte
	stubAlignment(t, map[string]string{"alice+1@example.com": "alice+1@example.com", "alice+2@example.com": "alice+2@example.com", "alice@example.com": "alice@example.com"})
	for i, from := range []string{"alice+1@example.com", "alice+2@example.com", "alice@example.com"} {
		raw = append(raw, []byte(strings.ReplaceAll(strings.Replace(oooBase, "<m1@", fmt.Sprintf("<m%d@", i), 1), "alice@example.com", from)+"\r\nhi\r\n"))
	}
	uc := h.ctx(t, oooOn(), raw...)
	for _, id := range []string{"1", "2", "3"} {
		h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: id}, "bob@x.test")
	}
	if len(h.sent) != 1 || h.sent[0].to[0] != "alice+1@example.com" {
		t.Fatalf("%d replies, want one, to the address used: %+v", len(h.sent), h.sent)
	}
}

// What waits for a reply is the header of an encrypted message, or a readable one that is small.
func TestLocalArrivalKeepsLittle(t *testing.T) {
	const sealed = "From: a@x.test\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n"
	big := strings.Repeat("x", 1<<20)
	for name, tc := range map[string]struct {
		raw, unfit string
		sealed     bool
		kept       int
	}{
		"encrypted":            {raw: sealed + "\r\n" + big, sealed: true, kept: len(sealed) + 2},
		"readable":             {raw: "From: a@x.test\r\n\r\nhi\r\n", kept: 22},
		"readable and large":   {raw: "From: a@x.test\r\n\r\n" + big, unfit: "too_large"},
		"a large header":       {raw: sealed + "X: " + big[:maxInlineHeaderBytes] + "\r\n\r\nx", unfit: "too_large"},
		"nothing but a header": {raw: "From: a@x.test " + big, unfit: "unreadable"},
	} {
		a := trimArrival(sso.LocalArrival{Raw: []byte(tc.raw)})
		if a.unfit != tc.unfit || a.sealed != tc.sealed || len(a.Raw) != tc.kept || cap(a.Raw) > tc.kept+64 {
			t.Errorf("%s: %q, sealed %v, %d of %d bytes kept", name, a.unfit, a.sealed, len(a.Raw), cap(a.Raw))
		}
	}
}

// Replies end only when they are told to: not with the server's own signal to stop, since mail
// still arrives then. What waits is answered first, and nothing runs afterwards.
func TestLocalRepliesEndLast(t *testing.T) {
	h := newOOOHarness(t)
	var log bytes.Buffer
	logger, err := logging.NewWithOutput(&log)
	if err != nil {
		t.Fatal(err)
	}
	h.p.log = logger
	ctx, cancel := context.WithCancel(t.Context())
	take, stop := h.p.LocalReplies(ctx, nil)
	cancel()
	for range 5 {
		take(sso.LocalArrival{Raw: []byte("From: a@x.test\r\n\r\nhi\r\n")})
	}
	stop()
	if n := strings.Count(log.String(), `"reason":"account"`); n != 5 {
		t.Fatalf("%d of 5 were looked at: %s", n, log.String())
	}
	stop() // twice does no harm
}

func TestOutOfOfficeReplyRemote(t *testing.T) {
	msg := []byte(oooBase + "\r\nhi\r\n")
	for name, tc := range map[string]struct {
		allowed bool
		remote  string
		contact bool
		want    string
	}{
		"admin off":            {allowed: false, remote: config.RemoteOn},
		"user off":             {allowed: true, remote: config.RemoteOff},
		"on":                   {allowed: true, remote: config.RemoteOn, want: "I am away."},
		"contacts, stranger":   {allowed: true, remote: config.RemoteContacts},
		"contacts, in contact": {allowed: true, remote: config.RemoteContacts, contact: true, want: "I am away."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOOOHarness(t)
			h.p.cfg.OutOfOfficeRemote = tc.allowed
			ooo := oooOn()
			ooo.Remote = tc.remote
			uc := h.ctx(t, ooo, msg)
			uc.knownSenders["alice@example.com"] = tc.contact
			h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1"}, "bob@x.test")
			if tc.want == "" {
				if len(h.sent) != 0 {
					t.Fatal("remote reply sent")
				}
				return
			}
			if len(h.sent) != 1 {
				t.Fatalf("sent %d, want 1", len(h.sent))
			}
			m, _ := mail.ReadMessage(bytes.NewReader(h.sent[0].raw))
			body := new(bytes.Buffer)
			_, _ = body.ReadFrom(m.Body)
			if !strings.Contains(body.String(), "SSBhbSBhd2F5Lg==") { // base64 "I am away."
				t.Fatalf("body %q", body.String())
			}
		})
	}
}

func TestOutOfOfficeReplyNotSent(t *testing.T) {
	msg := []byte(oooBase + "\r\nhi\r\n")
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	for name, tc := range map[string]func(*oooHarness, *userCtx){
		"off":         func(_ *oooHarness, uc *userCtx) { uc.ooo.Enabled = false },
		"not started": func(_ *oooHarness, uc *userCtx) { uc.ooo.Start = future },
		"ended":       func(_ *oooHarness, uc *userCtx) { uc.ooo.End = past },
		"extra mailbox": func(_ *oooHarness, uc *userCtx) {
			uc.mailbox = "extra-1"
		},
		"unauthenticated": func(_ *oooHarness, uc *userCtx) {
			uc.mail = oooMailClient{&noopMailClient{}, map[int][]byte{1: []byte(strings.ReplaceAll(oooBase, "alice@example.com", "mallory@example.com") + "\r\nhi\r\n")}, new([][]byte)}
		},
		"old mail": func(_ *oooHarness, uc *userCtx) {
			uc.mail = oooMailClient{&noopMailClient{}, map[int][]byte{1: []byte("Date: Mon, 2 Jan 2006 15:04:05 -0700\r\n" + oooBase + "\r\nhi\r\n")}, new([][]byte)}
		},
		"rule marks spam": func(_ *oooHarness, uc *userCtx) {
			uc.rules = []rules.Rule{{ID: "r", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "from", Comparator: "contains", Value: "alice"}}}, Actions: []rules.Action{{Type: "spam"}}}}
		},
		"rule moves to Junk": func(_ *oooHarness, uc *userCtx) {
			uc.rules = []rules.Rule{{ID: "r", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "from", Comparator: "contains", Value: "alice"}}}, Actions: []rules.Action{{Type: "move", Value: "junk"}}}}
		},
		"quota spent": func(h *oooHarness, _ *userCtx) {
			q := h.p.cfg.SendQuota
			if _, err := h.p.globalStore.AdmitSend(context.Background(), "x", h.userID, q.RecipientsPerDay, q.MessagesPerHour, q.RecipientsPerDay, time.Now().Unix()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOOOHarness(t)
			h.member = true
			uc := h.ctx(t, oooOn(), msg)
			tc(h, &uc)
			h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1", Sender: "alice@example.com"}, "bob@x.test")
			if len(h.sent)+len(h.queued) != 0 {
				t.Fatal("reply sent")
			}
		})
	}
}

// A native primary mailbox queues the reply in the outbox, which files Sent.
func TestOutOfOfficeReplyNativeQueues(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	uc := h.ctx(t, oooOn(), []byte(oooBase+"\r\nhi\r\n"))
	uc.mailbox = h.userID
	h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1"}, "bob@x.test")
	if len(h.queued) != 1 || len(h.sent) != 0 {
		t.Fatalf("queued %d, smtp %d", len(h.queued), len(h.sent))
	}
	j := h.queued[0]
	if j.From != "bob@x.test" || len(j.Deliveries) != 1 || j.Deliveries[0].Recipients[0] != "alice@example.com" || len(j.Sent) == 0 || !j.AutoReply {
		t.Fatalf("job %+v", j)
	}
	if left := time.Until(time.Unix(j.ExpiresAt, 0)); left < maxOOOWait-time.Minute || left > maxOOOWait {
		t.Fatalf("it may wait for %v", left)
	}
	now := time.Now()
	for end, want := range map[time.Duration]time.Duration{time.Minute: time.Minute, 48 * time.Hour: maxOOOWait} {
		if got := oooExpiry(config.OutOfOffice{End: now.Add(end).Format(time.RFC3339)}, now).Sub(now).Round(time.Minute); got != want {
			t.Errorf("away for %v more: the reply may wait for %v, want %v", end, got, want)
		}
	}
}

// Only an established native domain makes a sender local; a retired or
// unproven domain falls back to the suite directory.
func TestOutOfOfficeLocalNeedsEstablishedDomain(t *testing.T) {
	token := strings.Repeat("ab", 32)
	proof := func(established string) string {
		return `{"example.com":{"token":"` + token + `","expiresAt":1,"established":` + established + `,"verifiedUntil":0}}`
	}
	for name, tc := range map[string]struct {
		domains, retired string
		want             int
	}{
		"established": {proof("true"), `[]`, 1},
		"unproven":    {proof("false"), `[]`, 0},
		"retired":     {`{}`, `["example.com"]`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOOOHarness(t)
			set := `{"version":1,"issuer":"https://id.x.test","domains":` + tc.domains + `,"retired":` + tc.retired + `}`
			if err := os.WriteFile(filepath.Join(h.p.configDir, sso.NativeDomainsFile), []byte(set), 0o600); err != nil {
				t.Fatal(err)
			}
			uc := h.ctx(t, oooOn(), []byte(oooBase+"\r\nhi\r\n"))
			uc.mailbox = h.userID
			h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1"}, "bob@x.test")
			if len(h.queued)+len(h.sent) != tc.want {
				t.Fatalf("replies %d, want %d", len(h.queued)+len(h.sent), tc.want)
			}
		})
	}
}

// Mail to a masked address never gets an automatic reply (it would come from
// the account address); a plus tag on an own address still does.
func TestOOOMaskedAndPlusAddresses(t *testing.T) {
	own := map[string]bool{"bob@x.test": true}
	settings := config.UserSettings{MaskedAddresses: []config.MaskedAddress{{Address: "quiet.otter.4821@x.test", State: "active"}}}
	nativeOwn(own, []sso.NativeMailbox{{Addresses: []sso.NativeAddress{
		{Address: "quiet.otter.4821@x.test", Mailbox: "m", State: "active"},
		{Address: "sales@x.test", Mailbox: "m", State: "active"},
		{Address: "paused@x.test", Mailbox: "m", State: "reserved"},
	}}, {Addresses: []sso.NativeAddress{{Address: "theirs@x.test", Mailbox: "other", State: "active"}}}}, "m", settings)
	if len(own) != 2 || !own["sales@x.test"] {
		t.Fatalf("own %v", own)
	}
	masked := strings.Replace(oooBase, "To: bob@x.test", "To: quiet.otter.4821@x.test", 1)
	if _, reason := oooEligible(oooHeader(t, masked), own); reason != "not_addressed" {
		t.Fatal("masked address answered", reason)
	}
	tagged := strings.Replace(oooBase, "To: bob@x.test", "To: Bob+Lists@x.test", 1)
	if _, reason := oooEligible(oooHeader(t, tagged), own); reason != "" {
		t.Fatal("plus address not answered", reason)
	}
}

// A native delivery whose receipt names a masked address, or that has none,
// gets no reply even when To names a regular owned address; the same mail
// delivered to the regular address is answered.
func TestOutOfOfficeSkipsMaskedDelivery(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	if err := config.UpdateUserSettings(config.UserSettingsPath(h.p.configDir, h.userID), func(s *config.UserSettings) error {
		s.MaskedAddresses = []config.MaskedAddress{{Address: "quiet.otter.4821@x.test", State: "active"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The answered one comes last: a message is answered once, which would hide a wrong reply after it.
	for _, tc := range []struct {
		delivered []string
		want      int
	}{{[]string{"quiet.otter.4821@x.test"}, 0}, {[]string{"Quiet.Otter.4821+shop@x.test"}, 0}, {nil, 0}, {[]string{"bob@x.test"}, 1}} {
		delivered, want := tc.delivered, tc.want
		h.queued = nil
		uc := h.ctx(t, oooOn(), []byte(oooBase+"\r\nhi\r\n"))
		uc.mailbox = h.userID
		h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1", DeliveredTo: delivered}, "bob@x.test")
		if len(h.queued) != want {
			t.Fatalf("delivered to %v: %d replies, want %d", delivered, len(h.queued), want)
		}
	}
}

// Auto-replies enforce retained feedback even without a notification provider.
func TestOutOfOfficeReplyFeedbackWithoutSES(t *testing.T) {
	t.Setenv(config.SESTopicARNEnv, "")
	t.Setenv(config.SESConfigSetEnv, "")
	now := time.Now().Unix()
	for name, tc := range map[string]struct {
		setup func(h *oooHarness)
		want  int
	}{
		"clean": {func(*oooHarness) {}, 1},
		"sender suppressed": {func(h *oooHarness) {
			if _, err := h.p.globalStore.RecordSESEvent(context.Background(), "n:0", h.userID, "", state.SESHard, "Alice@example.com", now); err != nil {
				t.Fatal(err)
			}
		}, 0},
		"account paused": {func(h *oooHarness) {
			ctx := context.Background()
			_ = h.p.globalStore.RecordSESMessage(ctx, "m", h.userID, "", 50, now)
			_, _ = h.p.globalStore.RecordSESEvent(ctx, "n:0", h.userID, "m", state.SESComplaint, "other@example.com", now)
			_, _ = h.p.globalStore.RecordSESEvent(ctx, "n:1", h.userID, "m", state.SESComplaint, "third@example.com", now)
			if paused, _, err := h.p.globalStore.EvaluateSESPause(ctx, h.userID, "", now); paused == "" || err != nil {
				t.Fatal(paused, err)
			}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOOOHarness(t)
			h.member = true
			uc := h.ctx(t, oooOn(), []byte(oooBase+"\r\nhi\r\n"))
			tc.setup(h)
			h.p.outOfOfficeReply(t.Context(), uc, imapadapter.Message{ID: "1", Sender: "alice@example.com"}, "bob@x.test")
			if got := len(h.sent) + len(h.queued); got != tc.want {
				t.Fatalf("replies %d, want %d", got, tc.want)
			}
		})
	}
}
