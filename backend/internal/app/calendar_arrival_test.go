//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
)

const arrivalMarker = "GUEST-COMMENT-41d7"

const arrivalReply = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:one@krotri.test\r\nDTSTAMP:20261225T100000Z\r\n" +
	"ORGANIZER:mailto:one@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:guest@guests.test\r\nCOMMENT:" + arrivalMarker + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

// arrivalFixture is the hosted receiving process with calendar parts on, and a guest's signing key.
type arrivalFixture struct {
	r    *receivingRuntime
	one  string
	priv xwing.PrivateKey
	sign ed25519.PrivateKey
}

func newArrivalFixture(t *testing.T) *arrivalFixture {
	t.Helper()
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	f := &arrivalFixture{r: r, one: assignment(t, r, created[0]).Owner.Mailbox}
	if f.one != created[0].ID {
		t.Fatal("the primary mailbox isn't named after its account")
	}
	var err error
	if r.calendarTags, err = kycalendar.NewTags(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if f.priv, err = xwing.Generate(); err != nil {
		t.Fatal(err)
	}
	if _, f.sign, err = ed25519.GenerateKey(nil); err != nil {
		t.Fatal(err)
	}
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(f.sign.Public().(ed25519.PublicKey))
	f.dns(t, func(context.Context) ([]string, error) { return []string{record}, nil })
	return f
}

func (f *arrivalFixture) dns(t *testing.T, answer func(context.Context) ([]string, error)) {
	t.Helper()
	previous := calendarLookupTXT
	calendarLookupTXT = func(ctx context.Context) func(string) ([]string, error) {
		return func(string) ([]string, error) { return answer(ctx) }
	}
	t.Cleanup(func() { calendarLookupTXT = previous })
}

func (f *arrivalFixture) setKey(t *testing.T) kycalendar.InboxKey {
	t.Helper()
	ctx := context.Background()
	pub := f.priv.Public().Bytes()
	sum := sha256.Sum256(pub)
	k := kycalendar.InboxKey{Cell: "us-east-2", OrgID: receivingOrgA, Account: "acct", Version: 4, Key: pub, Hash: hex.EncodeToString(sum[:])}
	if err := f.r.holding.WantCalendarKey(ctx, f.one, receivingOrgA); err != nil {
		t.Fatal(err)
	}
	if asked, err := f.r.holding.ClaimCalendarKeys(ctx, time.Now(), 5); err != nil || len(asked) != 1 {
		t.Fatal(asked, err)
	}
	if err := f.r.holding.SetCalendarKey(ctx, ingress.CalendarKey{Owner: f.one, Cell: k.Cell, Account: k.Account, Version: k.Version, Key: k.Key, Hash: k.Hash}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *arrivalFixture) mail(t *testing.T, ics string) []byte {
	t.Helper()
	method := "REPLY"
	if strings.Contains(ics, "METHOD:REQUEST") {
		method = "REQUEST"
	}
	raw := "From: guest@guests.test\r\nTo: one@example.test\r\nSubject: answer\r\nMIME-Version: 1.0\r\nContent-Type: text/calendar; method=" + method + "; charset=utf-8\r\n\r\n" + ics
	var out bytes.Buffer
	if err := dkim.Sign(&out, strings.NewReader(raw), &dkim.SignOptions{Domain: "guests.test", Selector: "s", Signer: f.sign, HeaderKeys: []string{"From", "MIME-Version", "Content-Type"}}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// arrives accepts raw for the addresses and requires that the mail itself is there.
func (f *arrivalFixture) arrives(t *testing.T, id string, raw []byte, to ...string) {
	t.Helper()
	ctx := context.Background()
	for _, address := range to {
		if err := f.r.bind(ctx, id, "guest@guests.test", address); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.r.accept(ctx, id, "guest@guests.test", bytes.NewReader(raw)); err != nil {
		t.Fatalf("the mail was refused: %v", err)
	}
	if d, err := f.r.holding.Get(ctx, receivingGateway, id); err != nil || d.State != "pending" || len(d.Copies) != len(to) {
		t.Fatalf("the mail isn't stored: %s, %d copies, %v", d.State, len(d.Copies), err)
	}
}

func (f *arrivalFixture) part(t *testing.T) *ingress.WaitingPart {
	t.Helper()
	p, err := f.r.holding.ClaimCalendarPart(context.Background(), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A guest's signed answer waits for KyCalendar, sealed to the organizer, in the transaction that
// stored the mail. The database never holds what it says.
func TestCalendarPartAtArrival(t *testing.T) {
	f := newArrivalFixture(t)
	k := f.setKey(t)
	f.arrives(t, "answer", f.mail(t, arrivalReply), "one@example.test", "two@example.test")
	p := f.part(t)
	if p == nil || p.Owner != f.one || p.Org != receivingOrgA {
		t.Fatalf("part %+v", p)
	}
	if bytes.Contains(p.Sealed, []byte("guest@guests.test")) || bytes.Contains(p.Sealed, []byte("one@krotri.test")) {
		t.Fatal("the row is readable")
	}
	row, err := openOrg(context.Background(), "", "", "", receivingOrgA, kycalendar.ArrivalAAD(receivingOrgA, f.one, p.ID), p.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	var a kycalendar.Arrival
	if err := json.Unmarshal(row, &a); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row, []byte(arrivalMarker)) || strings.Contains(a.Skeleton, "ATTENDEE") || !strings.Contains(a.Skeleton, "UID:one@krotri.test\r\n") {
		t.Fatalf("readable for KyPost: %s", row)
	}
	if a.From != "guest@guests.test" || a.Method != "REPLY" || a.Proof != "sender" || a.KeyVersion != k.Version || a.KeyHash != k.Hash {
		t.Fatalf("%+v", a)
	}
	again, err := kycalendar.SealArrival(k, p.ID, a, nil)
	if err != nil || len(again.Sealed) >= len(a.Sealed) {
		t.Fatal("nothing was sealed", err)
	}
	if f.part(t) != nil {
		t.Fatal("more than one part")
	}
	// Nobody knows a key for the second person: KyCalendar is asked for it.
	if wanted, err := f.r.holding.ClaimCalendarKeys(context.Background(), time.Now(), 5); err != nil || len(wanted) != 1 || wanted[0] == f.one {
		t.Fatal(wanted, err)
	}
}

// Both invitations are handed over; only the one its organizer signed may be answered later.
func TestCalendarInvitationIsRecordedForItsOrganizer(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	invitation := func(uid, organizer string) string {
		return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:" + uid + "\r\nDTSTAMP:20261225T120000Z\r\n" +
			"DTSTART:20270113T100000Z\r\nORGANIZER:" + organizer + "\r\nATTENDEE:mailto:one@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	}
	rows := func() int {
		n, err := f.r.holding.CalendarRows(context.Background(), []string{f.one})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := rows()
	f.arrives(t, "third-party", f.mail(t, invitation("a", "mailto:someone@else.test")), "one@example.test")
	if n := rows() - before; n != 1 {
		t.Fatalf("%d rows for an invitation of somebody else, want the part alone", n)
	}
	f.arrives(t, "organizer", f.mail(t, invitation("b", "MAILTO:Guest@guests.test")), "one@example.test")
	if n := rows() - before; n != 3 {
		t.Fatalf("%d rows after the organizer's own, want two parts and the record", n)
	}
}

// Nothing about the calendar part may refuse, change or hold up the mail.
func TestCalendarPartNeverHoldsUpTheMail(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	other := strings.Replace(arrivalReply, "mailto:guest@", "mailto:other@", 1)
	f.arrives(t, "other-guest", f.mail(t, other), "one@example.test")
	unsigned := f.mail(t, arrivalReply)
	f.arrives(t, "unsigned", unsigned[bytes.Index(unsigned, []byte("From:")):], "one@example.test")
	f.arrives(t, "unreadable", f.mail(t, "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\n"), "one@example.test")
	f.dns(t, func(context.Context) ([]string, error) { panic("resolver") })
	f.arrives(t, "panic", f.mail(t, arrivalReply), "one@example.test")
	f.dns(t, func(ctx context.Context) ([]string, error) {
		time.Sleep(calendarArrivalLimit + 3*time.Second)
		return nil, ctx.Err()
	})
	start := time.Now()
	f.arrives(t, "slow", f.mail(t, arrivalReply), "one@example.test")
	if took := time.Since(start); took > calendarArrivalLimit+2*time.Second {
		t.Fatalf("the mail waited %s", took)
	}
	if p := f.part(t); p != nil {
		t.Fatalf("a part was taken: %+v", p)
	}
}

// Without calendar-hash.key nothing is looked for, and mail for Junk brings nothing.
func TestCalendarPartsAreOffOrJunk(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	tags := f.r.calendarTags
	f.r.calendarTags = nil
	f.arrives(t, "off", f.mail(t, arrivalReply), "one@example.test")
	f.r.calendarTags = tags
	d := ingress.Delivery{State: "staged", Bindings: []ingress.Binding{{Mailbox: f.one}}}
	if parts := f.r.calendarParts(context.Background(), d, f.mail(t, arrivalReply), ingress.ScanSuspect); parts != nil {
		t.Fatal("spam was searched")
	}
	d.State = "archived"
	if parts := f.r.calendarParts(context.Background(), d, f.mail(t, arrivalReply), ingress.ScanClean); parts != nil {
		t.Fatal("a mail that is already stored was searched again")
	}
	if p := f.part(t); p != nil {
		t.Fatal("a part was taken")
	}
}

// The keys that open mail for the calendar stay out of the process that reads strangers' mail.
func TestReceivingRefusesTheSendingKeys(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	r := &receivingRuntime{}
	if err := r.openCalendarParts(); err != nil || r.calendarTags != nil {
		t.Fatal("without its key it is simply off", err)
	}
	t.Setenv("KYPOST_CALENDAR_SENDING_KEYS_FILE", "/run/keys")
	if err := r.openCalendarParts(); err == nil {
		t.Fatal("started with the sending keys")
	}
}
