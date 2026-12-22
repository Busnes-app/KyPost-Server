package processor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// deferMarker is invitation content only: it must never reach KyCalendar readable, a log or a
// file KyPost writes.
const deferMarker = "HELD-AGENDA-91c2"

const deferICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:d1@example.com\r\nDTSTART:20261215T150000Z\r\nDTEND:20261215T160000Z\r\nSUMMARY:" + deferMarker + "\r\nORGANIZER;CN=Alice:mailto:alice@example.com\r\nATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION:mailto:bob@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

// Both real mail clients can take the expiry notice; without this a wrapper or a rename
// would quietly turn every notice into a log line.
var (
	_ deferredNoticeSink = (*imapadapter.APIClient)(nil)
	_ deferredNoticeSink = (*mailbox.Client)(nil)
)

type deferredNoticeSink interface {
	AppendInbox(context.Context, []byte) error
}

// appendingClient records what KyPost appends to the user's inbox.
type appendingClient struct {
	inviteMailClient
	mu       *sync.Mutex
	appended *[][]byte
	failures *int // appends to refuse first
}

func (c appendingClient) AppendInbox(_ context.Context, raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures != nil && *c.failures > 0 {
		*c.failures--
		return errors.New("mailbox unavailable")
	}
	*c.appended = append(*c.appended, raw)
	return nil
}

type deferFixture struct {
	p        *Poller
	fake     *fakeKyCalendar
	uc       userCtx
	priv     xwing.PrivateKey
	enrolled bool
	appended [][]byte
	// appendFailures makes the next appends fail.
	appendFailures int
}

func newDeferFixture(t *testing.T) *deferFixture {
	t.Helper()
	t.Setenv("SECRET_DIR", t.TempDir())
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	previous := ownAddressOf
	ownAddressOf = func(*Poller, string) string { return "bob@x.test" }
	t.Cleanup(func() { ownAddressOf = previous })
	p, fake := newForwardPoller(t)
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f := &deferFixture{p: p, fake: fake, priv: priv}
	fake.inboxKey = func() (int, string) {
		if !f.enrolled {
			return http.StatusOK, `{"enrolled":false}`
		}
		b, _ := json.Marshal(map[string]any{"enrolled": true, "cell": "us-east-2", "org_id": "org-1", "account": "acct-1",
			"inbox_key_version": 4, "inbox_key": priv.Public().Bytes()})
		return http.StatusOK, string(b)
	}
	mu := &sync.Mutex{}
	mail := appendingClient{inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", deferICS)}}, mu, &f.appended, &f.appendFailures}
	f.uc = userCtx{id: "u1", kycalSub: "sub-1", kycalIssuer: "iss", mail: mail}
	return f
}

func (f *deferFixture) forward(t *testing.T) {
	t.Helper()
	f.p.forwardInvitation(t.Context(), f.uc, imapadapter.Message{ID: "7", HasAttachments: true})
}

// checkSealed opens a sealed inbound body with the recipient's inbox key and the contract's AAD.
func (f *deferFixture) checkSealed(t *testing.T, b map[string]any, eventID string) {
	t.Helper()
	if _, ok := b["ics"]; ok {
		t.Fatal("an end-to-end encrypted KyCalendar got the object in plaintext")
	}
	skeleton, _ := b["skeleton"].(string)
	if strings.Contains(skeleton, deferMarker) || strings.Contains(skeleton, "CN=") || !strings.Contains(skeleton, "DTSTART:20261215T150000Z") ||
		!strings.Contains(skeleton, "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@x.test") || b["inbox_key_version"] != float64(4) || b["method"] != "REQUEST" {
		t.Fatalf("sealed body %v", b)
	}
	sealed, _ := base64.StdEncoding.DecodeString(b["sealed"].(string))
	var aad []byte
	for _, field := range []string{"us-east-2", "org-1", "acct-1", "alice@example.com", eventID, "4"} {
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(field)))
		aad = append(aad, field...)
	}
	plain, err := xwing.Open(f.priv, []byte(kycalendar.InboundInfo), aad, sealed)
	if err != nil || string(plain) != deferICS {
		t.Fatalf("sealed object: %v %q", err, plain)
	}
}

// noTrace fails if the invitation's content is readable in anything KyPost wrote.
func (f *deferFixture) noTrace(t *testing.T) {
	t.Helper()
	_ = filepath.WalkDir(f.p.stateDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			raw, _ := os.ReadFile(path)
			if bytes.Contains(raw, []byte(deferMarker)) {
				t.Errorf("invitation content at rest in %s", path)
			}
			var held struct{ Items []struct{ Sealed []byte } } // base64 in JSON: check the stored bytes
			if filepath.Base(path) == "kycalendar-deferred.json" && json.Unmarshal(raw, &held) == nil {
				for _, i := range held.Items {
					if bytes.Contains(i.Sealed, []byte(deferMarker)) {
						t.Errorf("invitation content at rest in %s", path)
					}
				}
			}
		}
		return nil
	})
}

// An enrolled account's invitation is sealed to its inbox key at KyPost's edge, with only
// the readable skeleton beside it.
func TestForwardInvitationSealsForEnrolledAccount(t *testing.T) {
	f := newDeferFixture(t)
	f.enrolled = true
	f.forward(t)
	if len(f.fake.bodies) != 1 {
		t.Fatalf("posted %d", len(f.fake.bodies))
	}
	f.checkSealed(t, f.fake.bodies[0], f.fake.ids[0])
	f.noTrace(t)
}

// P5 cross-repo test, KyPost's half: inbound iTIP for an account that hasn't enrolled is
// deferred (held, unreadable at rest, nothing sent), delivered sealed when the account
// enrolls, and fails visibly to the recipient when retention ends.
func TestInboundDeferredUntilEnrolled(t *testing.T) {
	f := newDeferFixture(t)
	f.forward(t)
	if len(f.fake.bodies) != 0 {
		t.Fatal("an unenrolled account's invitation was sent", f.fake.bodies)
	}
	f.noTrace(t)
	// Not due and checked just now: a tick doesn't ask again.
	asks := f.fake.keyAsks
	f.p.processDeferred(t.Context(), f.uc)
	if f.fake.keyAsks != asks || len(f.fake.bodies) != 0 {
		t.Fatal("asked or sent before the check interval", f.fake.keyAsks, f.fake.bodies)
	}
	// Enrollment: KyCalendar's hand-off marks it due; the next tick delivers it sealed.
	f.enrolled = true
	d := f.p.deferred(f.uc)
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("mark due", held, err)
	}
	f.p.processDeferred(t.Context(), f.uc)
	if len(f.fake.bodies) != 1 {
		t.Fatalf("delivered %d at enrollment", len(f.fake.bodies))
	}
	f.checkSealed(t, f.fake.bodies[0], f.fake.ids[0])
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("delivered item still held", held, err)
	}
	if len(f.appended) != 0 {
		t.Fatal("a delivered invitation told the recipient it failed")
	}
}

func TestInboundDeferralExpiryTellsRecipient(t *testing.T) {
	f := newDeferFixture(t)
	f.forward(t)
	// Age the held item past its 30 days.
	d := f.p.deferred(f.uc)
	expired, live, err := d.Pending(time.Now().Add(kycalendar.DeferRetention + time.Minute))
	if err != nil || len(expired) != 1 || len(live) != 0 || d.Done(expired[0].EventID) != nil {
		t.Fatal("pending", expired, live, err)
	}
	item := expired[0]
	item.At, item.Expires = time.Now().Add(-31*24*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
	// The sender chose a quoted local part: the notice names only the domain.
	item.From = `"Your account is locked, call 555"@example.com`
	if err := d.Hold(item, time.Now(), false); err != nil {
		t.Fatal(err)
	}
	f.enrolled = true // too late: retention ended first
	f.p.processDeferred(t.Context(), f.uc)
	if len(f.fake.bodies) != 0 {
		t.Fatal("an expired invitation was delivered")
	}
	if len(f.appended) != 1 {
		t.Fatalf("notices %d", len(f.appended))
	}
	msg, err := mail.ReadMessage(bytes.NewReader(f.appended[0]))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(noticeBody(t, f.appended[0]))
	if !strings.Contains(string(body), "An invitation from a sender at example.com couldn't") || strings.Contains(string(body), "locked") || msg.Header.Get("To") != "bob@x.test" ||
		!strings.Contains(msg.Header.Get("Subject"), "couldn't be added to your calendar") ||
		bytes.Contains(f.appended[0], []byte(deferMarker)) || bytes.Contains(body, []byte(deferMarker)) {
		t.Fatalf("notice:\n%s\n%s", f.appended[0], body)
	}
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("expired item still held", held, err)
	}
	f.noTrace(t)
}

// KyCalendar unreachable when the invitation arrives: it is held, due, and goes on the next
// tick; an end-to-end encrypted KyCalendar never gets it in plaintext meanwhile.
func TestInboundHeldWhileKyCalendarFails(t *testing.T) {
	f := newDeferFixture(t)
	f.fake.inboxKey = func() (int, string) { return http.StatusServiceUnavailable, `{}` }
	f.forward(t)
	if len(f.fake.bodies) != 0 {
		t.Fatal("sent while KyCalendar failed", f.fake.bodies)
	}
	f.enrolled = true
	f.fake.inboxKey = func() (int, string) {
		b, _ := json.Marshal(map[string]any{"enrolled": true, "cell": "us-east-2", "org_id": "org-1", "account": "acct-1",
			"inbox_key_version": 4, "inbox_key": f.priv.Public().Bytes()})
		return http.StatusOK, string(b)
	}
	f.p.processDeferred(t.Context(), f.uc)
	if len(f.fake.bodies) != 1 {
		t.Fatalf("delivered %d after recovery", len(f.fake.bodies))
	}
	f.checkSealed(t, f.fake.bodies[0], f.fake.ids[0])
}

func TestNoticeSender(t *testing.T) {
	for from, want := range map[string]string{
		"alice@example.com":                "alice@example.com",
		"a.b+tag@mail.example.co.uk":       "a.b+tag@mail.example.co.uk",
		`"Call 555 now"@example.com`:       "a sender at example.com",
		"two  spaces@example.com":          "a sender at example.com",
		"a@b":                              "an outside sender",
		"x@exa mple.com":                   "an outside sender",
		"no-at-sign":                       "an outside sender",
		strings.Repeat("a", 65) + "@x.com": "a sender at x.com",
	} {
		if got := noticeSender(from); got != want {
			t.Errorf("noticeSender(%q) = %q, want %q", from, got, want)
		}
	}
}

// Once this install has seen KyCalendar answer the inbox-key route, a bare 404 (a proxy, a
// half-done deploy) holds the invitation; only an explicit e2ee_off sends plaintext.
func TestInboundBare404AfterE2EEHolds(t *testing.T) {
	f := newDeferFixture(t)
	f.uc.mail.(appendingClient).raw[8] = inviteMail("alice@example.com", strings.Replace(deferICS, "UID:d1@", "UID:d2@", 1))
	f.uc.mail.(appendingClient).raw[9] = inviteMail("alice@example.com", strings.Replace(deferICS, "UID:d1@", "UID:d3@", 1))
	f.forward(t) // enrolled:false: held, and the install now knows KyCalendar is end-to-end
	f.fake.inboxKey = func() (int, string) { return http.StatusNotFound, "<html>404 Not Found</html>" }
	f.p.forwardInvitation(t.Context(), f.uc, imapadapter.Message{ID: "8", HasAttachments: true})
	if len(f.fake.bodies) != 0 {
		t.Fatal("a bare 404 after end-to-end answers sent the invitation", f.fake.bodies)
	}
	_, live, err := f.p.deferred(f.uc).Pending(time.Now().Add(kycalendar.DeferCheckEvery))
	if err != nil || len(live) != 2 {
		t.Fatal("not held", live, err)
	}
	// A fresh poller (a restart) reads the marker from disk.
	p2, fake2 := newForwardPoller(t)
	p2.configDir = f.p.configDir
	fake2.inboxKey = func() (int, string) { return http.StatusNotFound, "" }
	p2.forwardInvitation(t.Context(), f.uc, imapadapter.Message{ID: "9", HasAttachments: true})
	if len(fake2.bodies) != 0 {
		t.Fatal("a restarted poller forgot the marker", fake2.bodies)
	}
	// An explicit e2ee_off is KyCalendar saying so: the plaintext forward applies.
	f.fake.inboxKey = func() (int, string) { return http.StatusNotFound, `{"error":"off","code":"e2ee_off"}` }
	f.p.forwardInvitation(t.Context(), f.uc, imapadapter.Message{ID: "9", HasAttachments: true})
	if len(f.fake.bodies) != 1 || f.fake.bodies[0]["ics"] == nil {
		t.Fatal("e2ee_off did not forward", f.fake.bodies)
	}
}

// One sending domain can't fill the queue, and a full queue tells the recipient once a day
// without naming whoever filled it.
func TestInboundQueueFullNoticeOnceADay(t *testing.T) {
	f := newDeferFixture(t)
	for n := range 25 {
		f.p.hold(t.Context(), f.uc, kycalendar.DeferredItem{EventID: "ev-" + strconv.Itoa(n), From: `"Pay now"@spam.example`, Method: "REQUEST", ICS: []byte(deferICS)}, false)
	}
	f.p.hold(t.Context(), f.uc, kycalendar.DeferredItem{EventID: "real", From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS)}, false)
	_, live, err := f.p.deferred(f.uc).Pending(time.Now().Add(kycalendar.DeferCheckEvery))
	if err != nil || len(live) != 21 || live[20].EventID != "real" {
		t.Fatalf("held %d %v", len(live), err)
	}
	if len(f.appended) != 1 {
		t.Fatalf("notices %d, want 1", len(f.appended))
	}
	body := noticeBody(t, f.appended[0])
	if !strings.Contains(body, "too many are waiting") || strings.Contains(body, "spam.example") || strings.Contains(body, "Pay") {
		t.Fatalf("full notice names the sender:\n%s", body)
	}
}

// noticeBody decodes a KyPost-written notice's base64 text body.
func noticeBody(t *testing.T, raw []byte) string {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := io.ReadAll(msg.Body)
	body, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(encoded), "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// An item leaves the queue only once delivered: KyCalendar failing on the second of three
// leaves it and the third held, due for the next tick.
func TestInboundHeldUntilDelivered(t *testing.T) {
	f := newDeferFixture(t)
	d := f.p.deferred(f.uc)
	for _, id := range []string{"ev-1", "ev-2", "ev-3"} {
		if err := d.Hold(kycalendar.DeferredItem{EventID: id, From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS)}, time.Now(), true); err != nil {
			t.Fatal(err)
		}
	}
	f.enrolled = true
	posts := 0
	f.fake.status = http.StatusOK
	f.fake.onPost = func() int {
		posts++
		if posts == 2 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}
	f.p.processDeferred(t.Context(), f.uc)
	_, live, err := d.Pending(time.Now())
	if err != nil || len(live) != 2 || live[0].EventID != "ev-2" || live[1].EventID != "ev-3" {
		t.Fatalf("held after a failed delivery: %+v %v", live, err)
	}
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal(held, err)
	}
	f.p.processDeferred(t.Context(), f.uc)
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("delivered items still held", held, err)
	}
}

// An expired item whose notice can't be delivered stays held and is told on a later tick.
func TestInboundExpiryNoticeRetried(t *testing.T) {
	f := newDeferFixture(t)
	d := f.p.deferred(f.uc)
	item := kycalendar.DeferredItem{EventID: "old", From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS),
		At: time.Now().Add(-31 * 24 * time.Hour).Unix(), Expires: time.Now().Add(-time.Hour).Unix()}
	if err := d.Hold(item, time.Now(), false); err != nil {
		t.Fatal(err)
	}
	f.appendFailures = 1
	f.p.processDeferred(t.Context(), f.uc)
	if held, err := d.MarkDue(); !held || err != nil || len(f.appended) != 0 {
		t.Fatal("an undelivered notice dropped the item", held, err, len(f.appended))
	}
	f.p.processDeferred(t.Context(), f.uc)
	if held, err := d.MarkDue(); held || err != nil || len(f.appended) != 1 {
		t.Fatal("notice not retried", held, err, len(f.appended))
	}
}

func TestSealedDone(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		done   bool
	}{
		{200, "applied", true}, {202, "", true}, {404, "no_user", true}, {422, "bad_itip", true}, {400, "bad_body", true},
		{401, "bad_signature", false}, {403, "", false}, {404, "", false}, {409, "stale_key", false}, {429, "rate_limited", false}, {503, "", false},
	} {
		if got := sealedDone(tc.status, tc.code); got != tc.done {
			t.Errorf("sealedDone(%d, %q) = %v", tc.status, tc.code, got)
		}
	}
}

// A 401 (say, during a pair-secret rotation) keeps a held invitation for a later tick.
func TestInboundHeldThroughBadSignature(t *testing.T) {
	f := newDeferFixture(t)
	d := f.p.deferred(f.uc)
	if err := d.Hold(kycalendar.DeferredItem{EventID: "ev-1", From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS)}, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	f.enrolled = true
	f.fake.onPost = func() int { return http.StatusUnauthorized }
	f.p.processDeferred(t.Context(), f.uc)
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("a 401 dropped the held invitation", held, err)
	}
}

// A held item KyPost can no longer open (its key changed) is never delivered, and stays
// held so that at the retention end its recipient is told.
func TestInboundUnreadableItemKeptForNotice(t *testing.T) {
	f := newDeferFixture(t)
	// Held under another user's key: this user's key can't open it.
	other := kycalendar.OpenDeferred(f.p.userStateDir(f.uc.id), "someone-else", kycalendar.DeferredKeyPath())
	if err := other.Hold(kycalendar.DeferredItem{EventID: "ev-x", From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS)}, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	f.enrolled = true
	f.p.processDeferred(t.Context(), f.uc)
	if len(f.fake.bodies) != 0 {
		t.Fatal("an unreadable item was posted", f.fake.bodies)
	}
	d := f.p.deferred(f.uc)
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("an unreadable item was dropped without a notice", held, err)
	}
	expired, _, err := d.Pending(time.Now().Add(kycalendar.DeferRetention + time.Minute))
	if err != nil || len(expired) != 1 || expired[0].ICS != nil {
		t.Fatal("unreadable item not expiring", expired, err)
	}
}

// Only a transient answer (409, 429, 5xx) marks the queue due; any other refusal waits for
// DeferCheckEvery instead of retrying on every tick (contract section 4b). Covers both the
// new-arrival path and the queue sweep, and a 429 is never retried within its tick.
func TestSealedPostFailureDueOnlyWhenTransient(t *testing.T) {
	for status, due := range map[int]bool{
		http.StatusUnauthorized: false, http.StatusForbidden: false, http.StatusNotFound: false,
		http.StatusConflict: true, http.StatusTooManyRequests: true, http.StatusInternalServerError: true, http.StatusBadGateway: true,
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			// New arrival.
			f := newDeferFixture(t)
			f.enrolled = true
			f.fake.onPost = func() int { return status }
			f.forward(t)
			_, live, err := f.p.deferred(f.uc).Pending(time.Now())
			if err != nil || (len(live) == 1) != due {
				t.Fatalf("arrival: due=%v want %v, %v", len(live) == 1, due, err)
			}
			// Queue sweep: due now, so the first post fails and the rest wait.
			f = newDeferFixture(t)
			d := f.p.deferred(f.uc)
			for _, id := range []string{"ev-1", "ev-2"} {
				if err := d.Hold(kycalendar.DeferredItem{EventID: id, From: "alice@example.com", Method: "REQUEST", ICS: []byte(deferICS)}, time.Now(), true); err != nil {
					t.Fatal(err)
				}
			}
			f.enrolled = true
			posts := 0
			f.fake.onPost = func() int { posts++; return status }
			f.p.processDeferred(t.Context(), f.uc)
			if posts != 1 {
				t.Fatalf("posted %d in one tick", posts)
			}
			if _, live, err = d.Pending(time.Now()); err != nil || (len(live) == 2) != due {
				t.Fatalf("sweep: due=%v want %v, %v", len(live) == 2, due, err)
			}
		})
	}
}

// An invitation KyCalendar answers with 503 (as it does while its own account copy
// is out of date) stays held on disk, whether the inbox key or the sealed post got
// the 503, and is delivered by a later sweep once KyCalendar answers again.
func TestSealedInvitationDeliveredAfter503(t *testing.T) {
	for _, stage := range []string{"inbox key", "sealed post"} {
		t.Run(stage, func(t *testing.T) {
			f := newDeferFixture(t)
			f.enrolled = true
			down := true
			enrolled := f.fake.inboxKey
			f.fake.inboxKey = func() (int, string) {
				if down && stage == "inbox key" {
					return http.StatusServiceUnavailable, `{"error":"unavailable"}`
				}
				return enrolled()
			}
			f.fake.onPost = func() int {
				if down {
					return http.StatusServiceUnavailable
				}
				return http.StatusOK
			}
			f.forward(t) // answered 503: held and marked due (Pending would consume the mark)
			d := f.p.deferred(f.uc)
			f.fake.mu.Lock()
			down = false
			before := len(f.fake.bodies)
			f.fake.mu.Unlock()
			f.p.processDeferred(t.Context(), f.uc)
			f.fake.mu.Lock()
			posted := f.fake.bodies[before:]
			f.fake.mu.Unlock()
			if _, live, err := d.Pending(time.Now()); err != nil || len(live) != 0 || len(posted) != 1 {
				t.Fatalf("after KyCalendar recovered: %d held, %d posted, %v", len(live), len(posted), err)
			}
			f.checkSealed(t, posted[0], f.fake.ids[len(f.fake.ids)-1])
		})
	}
}
