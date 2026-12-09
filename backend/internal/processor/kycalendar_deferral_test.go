package processor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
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
}

func (c appendingClient) AppendInbox(_ context.Context, raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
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
	mail := appendingClient{inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", deferICS)}}, mu, &f.appended}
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
	expired, live, err := d.Take(time.Now().Add(kycalendar.DeferRetention + time.Minute))
	if err != nil || len(expired) != 1 || len(live) != 0 {
		t.Fatal("take", expired, live, err)
	}
	item := expired[0]
	item.At, item.Expires = time.Now().Add(-31*24*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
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
	encoded, _ := io.ReadAll(msg.Body)
	body, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(encoded), "\r\n", ""))
	if !strings.Contains(string(body), "alice@example.com") || msg.Header.Get("To") != "bob@x.test" ||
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
