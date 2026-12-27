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
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/Busnes-app/ky-primitives/xwing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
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
	f.r.calendarTXT = func(ctx context.Context) func(string) ([]string, error) {
		return func(string) ([]string, error) { return answer(ctx) }
	}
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
	if err := f.r.holding.SetCalendarKey(ctx, ingress.CalendarKey{Owner: f.one, Cell: k.Cell, Account: k.Account, Version: k.Version, Key: k.Key, Hash: k.Hash}); err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *arrivalFixture) mail(t *testing.T, ics string) []byte {
	t.Helper()
	return f.signed(t, "guests.test", ics)
}

// signed is a mail from guest at domain.
func (f *arrivalFixture) signed(t *testing.T, domain, ics string) []byte {
	t.Helper()
	method := "REPLY"
	if strings.Contains(ics, "METHOD:REQUEST") {
		method = "REQUEST"
	}
	raw := "From: guest@" + domain + "\r\nTo: one@example.test\r\nSubject: answer\r\nMIME-Version: 1.0\r\nContent-Type: text/calendar; method=" + method + "; charset=utf-8\r\n\r\n" + ics
	var out bytes.Buffer
	if err := dkim.Sign(&out, strings.NewReader(raw), &dkim.SignOptions{Domain: domain, Selector: "s", Signer: f.sign, HeaderKeys: []string{"From", "MIME-Version", "Content-Type"}}); err != nil {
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

// What comes to a masked address brings the calendar nothing, whether its owner's key is known or
// not, also when the same mail comes to the main address; the poller looks at the receipt itself.
func TestCalendarPartNeverForAMaskedAddress(t *testing.T) {
	f := newArrivalFixture(t)
	ctx := context.Background()
	const masked = "quiet.otter.4821@example.test"
	if _, err := f.r.life.AddNativeAlias(ctx, f.r.stateDir, f.one, masked); err != nil {
		t.Fatal(err)
	}
	setAddressSettings(t, f.r, f.one, func(s *config.UserSettings) {
		s.MaskedAddresses = []config.MaskedAddress{{Address: masked, State: "active", CreatedAt: time.Now().Unix()}}
	})
	invitation := f.mail(t, strings.Replace(arrivalReply, "METHOD:REPLY", "METHOD:REQUEST", 1))
	f.arrives(t, "no-key", invitation, masked)
	if wanted, err := f.r.holding.ClaimCalendarKeys(ctx, time.Now(), 5); err != nil || len(wanted) != 0 {
		t.Fatal("KyCalendar would be asked", wanted, err)
	}
	f.setKey(t)
	f.arrives(t, "masked", f.mail(t, arrivalReply), masked)
	if err := f.r.bind(ctx, "both", "guest@guests.test", "one@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := f.r.bind(ctx, "both", "guest@guests.test", "quiet.otter.4821+x@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := f.r.accept(ctx, "both", "guest@guests.test", bytes.NewReader(f.mail(t, arrivalReply))); err != nil {
		t.Fatal(err)
	}
	if p := f.part(t); p != nil {
		t.Fatalf("part %+v", p)
	}
	f.arrives(t, "main", f.mail(t, arrivalReply), "one@example.test")
	if f.part(t) == nil {
		t.Fatal("no part for the main address")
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

// marked imports what waits and says, for each subject in the first person's inbox, whether the
// stored mail carries the mark that it was searched.
func (f *arrivalFixture) marked(t *testing.T) map[string]bool {
	t.Helper()
	pass(t, f.r, "worker")
	a, found, err := f.r.life.NativeMailboxAssignment(f.one)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	s, err := mailbox.OpenExisting(filepath.Join(a.Dir(f.r.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	list, err := s.List(context.Background(), "INBOX", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, m := range list {
		out[m.Sender+" "+strconv.FormatInt(m.ID, 10)] = slices.Contains(m.Labels, imapadapter.CalendarKeyword)
	}
	return out
}

// What the search did is written with the mail and stays with it into the mailbox. Without that mark
// the main process looks for the invitation itself.
func TestCalendarLookedReachesTheMailbox(t *testing.T) {
	f := newArrivalFixture(t)
	next := func(id string, raw []byte, want bool) {
		t.Helper()
		before := f.marked(t)
		f.arrives(t, id, raw, "one@example.test")
		after := f.marked(t)
		if len(after) != len(before)+1 {
			t.Fatalf("%s: %d mails, before %d", id, len(after), len(before))
		}
		for m, marked := range after {
			if _, old := before[m]; !old && marked != want {
				t.Fatalf("%s: marked %v", id, marked)
			}
		}
	}
	next("no-key", f.mail(t, arrivalReply), false)
	f.setKey(t)
	next("taken", f.mail(t, arrivalReply), true)
	next("of-another-day", bytes.Replace(f.mail(t, arrivalReply), []byte("To: "), []byte("Date: Mon, 01 Jan 2024 10:00:00 +0000\r\nTo: "), 1), true)
	next("unreadable", f.mail(t, "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\n"), true)
	next("plain", []byte("From: guest@guests.test\r\nTo: one@example.test\r\nSubject: hello\r\n\r\nhello\r\n"), false)
	f.dns(t, func(ctx context.Context) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() })
	next("no-time", f.mail(t, arrivalReply), false)
	for range cap(calendarSlots) {
		calendarSlots <- struct{}{}
	}
	next("no-room", f.mail(t, arrivalReply), false)
	for range cap(calendarSlots) {
		<-calendarSlots
	}
}

// A DNS server that never answers holds up its own domain's lookups alone. Nobody holds a slot while
// waiting, a mail beside them still gets its part, and each goes on after two seconds at the latest.
func TestCalendarSlowDNSHoldsUpNobodyElse(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	release := make(chan struct{})
	var asked atomic.Int32
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(f.sign.Public().(ed25519.PublicKey))
	f.r.calendarTXT = func(context.Context) func(string) ([]string, error) {
		return func(name string) ([]string, error) {
			if strings.HasSuffix(name, ".slow.test") {
				asked.Add(1)
				<-release
			}
			return []string{record}, nil
		}
	}
	d := ingress.Delivery{State: "staged", Bindings: f.bindings(t)}
	good := f.mail(t, arrivalReply)
	many := calendarLookupsDomain + 4
	var all sync.WaitGroup
	for i := range many {
		// Another name below the same domain each time.
		raw := f.signed(t, fmt.Sprintf("n%d.slow.test", i), strings.Replace(arrivalReply, "guests.test", fmt.Sprintf("n%d.slow.test", i), 1))
		all.Go(func() {
			start := time.Now()
			if parts := f.r.calendarParts(context.Background(), d, raw, ingress.ScanClean); parts != nil {
				t.Error("a search that wasn't finished says something")
			}
			if took := time.Since(start); took > calendarArrivalLimit+time.Second {
				t.Errorf("a mail waited %s", took)
			}
		})
		// Each gets past its own search and waits for DNS, as long as there is a place for the lookup.
		eventually(t, "the lookups don't start", func() bool {
			return int(asked.Load()) == min(i+1, calendarLookupsDomain) && len(calendarSlots) == 0
		})
	}
	start := time.Now()
	parts := f.r.calendarParts(context.Background(), d, good, ingress.ScanClean)
	if p := parts[f.one]; p == nil || p.ID == "" {
		t.Fatalf("a mail from another domain has no part: %+v", p)
	}
	if took := time.Since(start); took > calendarArrivalLimit/2 {
		t.Fatalf("it waited %s", took)
	}
	all.Wait()
	if n := int(asked.Load()); n != calendarLookupsDomain {
		t.Fatalf("%d lookups for one domain", n)
	}
	// The mails have gone on, the lookups still hang and keep their places.
	if end := startLookup("s._domainkey.new.slow.test"); end != nil {
		t.Fatal("a place was given back before its lookup ended")
	}
	close(release)
	eventually(t, "places stay taken", func() bool {
		lookingUp.Lock()
		defer lookingUp.Unlock()
		return lookingUp.all == 0 && len(lookingUp.of) == 0 && len(calendarSlots) == 0
	})
}

func TestCalendarLookupsAreBounded(t *testing.T) {
	var ends []func()
	for i := range calendarLookups {
		end := startLookup(fmt.Sprintf("s._domainkey.d%d.test", i))
		if end == nil {
			t.Fatal("no place for", i)
		}
		ends = append(ends, end)
	}
	if startLookup("s._domainkey.more.test") != nil {
		t.Fatal("more lookups than the process may have")
	}
	for _, end := range ends {
		end()
	}
	if end := startLookup("s._domainkey.more.test"); end == nil {
		t.Fatal("no place after all ended")
	} else {
		end()
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

func (f *arrivalFixture) bindings(t *testing.T) []ingress.Binding {
	t.Helper()
	a, found, err := f.r.life.NativeMailboxAssignment(f.one)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	return []ingress.Binding{{Address: "one@example.test", Issuer: a.Owner.Issuer, Subject: a.Owner.Subject, Mailbox: f.one, Generation: 1}}
}

// Mails made to cost much, five of them at once, and an ordinary one beside them: all arrive in time.
func TestCalendarMailMadeToCostMuch(t *testing.T) {
	f := newArrivalFixture(t)
	f.setKey(t)
	folds := append([]byte("X-Long: 1\r\n"+strings.Repeat(" \r\n", 500000)), f.mail(t, arrivalReply)...)
	values := f.mail(t, strings.Replace(arrivalReply, "DTSTAMP:", "RECURRENCE-ID;TZID=x"+strings.Repeat(",x", 127000)+":20270113T100000\r\nDTSTAMP:", 1))
	f.arrives(t, "warm-up", []byte("From: guest@guests.test\r\nTo: one@example.test\r\n\r\nhello\r\n"), "one@example.test")
	for name, raw := range map[string][]byte{"folds": folds, "values": values} {
		start := time.Now()
		var all sync.WaitGroup
		for range 5 {
			all.Go(func() {
				f.r.calendarParts(context.Background(), ingress.Delivery{State: "staged", Bindings: f.bindings(t)}, raw, ingress.ScanClean)
			})
		}
		f.arrives(t, name+"-ordinary", []byte("From: guest@guests.test\r\nTo: one@example.test\r\n\r\nhello\r\n"), "one@example.test")
		if took := time.Since(start); took > calendarArrivalLimit {
			t.Fatalf("%s: an ordinary mail beside five of them took %s", name, took)
		}
		all.Wait()
		if took := time.Since(start); took > calendarArrivalLimit+time.Second {
			t.Fatalf("%s: %s", name, took)
		}
		f.arrives(t, name, raw, "one@example.test")
	}
	if p := f.part(t); p != nil {
		t.Fatal("a part was taken")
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
