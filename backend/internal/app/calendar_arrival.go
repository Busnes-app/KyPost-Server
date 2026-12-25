package app

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// calendarArrivalLimit is all the time a mail's calendar part may take, DNS included.
const calendarArrivalLimit = 2 * time.Second

// lookupTXT reads the DNS records of signatures.
func lookupTXT(ctx context.Context) func(string) ([]string, error) {
	return func(name string) ([]string, error) { return net.DefaultResolver.LookupTXT(ctx, name) }
}

// openCalendarParts turns the search for calendar parts on where its key is provided. The sending
// keys must stay out of this process (contract 4.6): it is the one that reads strangers' mail.
func (r *receivingRuntime) openCalendarParts() error {
	if os.Getenv("KYPOST_CALENDAR_SENDING_KEYS_FILE") != "" {
		return errors.New("KYPOST_CALENDAR_SENDING_KEYS_FILE must not be set for the receiving process")
	}
	tags, err := kycalendar.LoadTags()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("calendar parts of arriving mail are off: calendar-hash.key is unusable")
		}
		return nil
	}
	r.calendarTags, r.calendarTXT = tags, lookupTXT
	return nil
}

// calendarSlots are the searches that may run at a time in this process. A mail that finds none free
// goes on at once without a part. While a search waits for DNS it holds none.
var calendarSlots = make(chan struct{}, 4)

// calendarSlot is one search's place among calendarSlots, for its goroutine alone.
type calendarSlot struct{ held bool }

func (s *calendarSlot) giveBack() {
	if s.held {
		<-calendarSlots
		s.held = false
	}
}

// takeAgain waits for a place until ctx ends.
func (s *calendarSlot) takeAgain(ctx context.Context) bool {
	select {
	case calendarSlots <- struct{}{}:
		s.held = true
	case <-ctx.Done():
	}
	return s.held
}

// How many lookups may run at a time in this process, and how many of them for one registered
// domain, so that a slow DNS server holds up only its own.
const (
	calendarLookups       = 64
	calendarLookupsDomain = 8
)

var lookingUp = struct {
	sync.Mutex
	all int
	of  map[string]int
}{of: map[string]int{}}

// startLookup takes a place for looking up name; end gives it back. nil: there is none.
func startLookup(name string) (end func()) {
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		domain = name
	}
	lookingUp.Lock()
	defer lookingUp.Unlock()
	if lookingUp.all >= calendarLookups || lookingUp.of[domain] >= calendarLookupsDomain {
		return nil
	}
	lookingUp.all++
	lookingUp.of[domain]++
	return func() {
		lookingUp.Lock()
		defer lookingUp.Unlock()
		lookingUp.all--
		if lookingUp.of[domain]--; lookingUp.of[domain] == 0 {
			delete(lookingUp.of, domain)
		}
	}
}

type keyRecords struct {
	name    string
	records []string
	err     error
}

// senderKeys looks up names, all at once, and returns when all are answered or ctx ends. complete is
// false when one of them found no place.
func (r *receivingRuntime) senderKeys(ctx context.Context, names []string) (found map[string]keyRecords, complete bool) {
	found, complete = map[string]keyRecords{}, true
	answers, asked := make(chan keyRecords, len(names)), 0
	for _, name := range names {
		end := startLookup(name)
		if end == nil {
			complete = false
			continue
		}
		asked++
		go func() {
			defer end() // when the lookup has really ended, not when the mail goes on
			a := keyRecords{name: name, err: errors.New("no answer")}
			defer func() { _ = recover(); answers <- a }()
			records, err := r.calendarTXT(ctx)(name)
			a.records, a.err = records, err
		}()
	}
	for range asked {
		select {
		case a := <-answers:
			found[a.name] = a
		case <-ctx.Done():
			return found, false
		}
	}
	return found, complete
}

// calendarParts prepares, for each mailbox of d, what the mail brings for its owner's calendar. It
// runs before any lock is taken, and whatever goes wrong in it, the mail arrives without a part.
func (r *receivingRuntime) calendarParts(ctx context.Context, d ingress.Delivery, raw []byte, scan ingress.ScanVerdict) map[string]*ingress.CalendarPart {
	if r.tenancy == nil || r.calendarTags == nil || d.State != "staged" || scan == ingress.ScanSuspect || !calpart.Mentions(raw) {
		return nil
	}
	select {
	case calendarSlots <- struct{}{}:
	default:
		logCalendarPart("", string(calpart.Busy))
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, calendarArrivalLimit)
	done := make(chan map[string]*ingress.CalendarPart, 1)
	go func() {
		// The slot is free again only when the work has really ended, not when the mail goes on.
		slot := &calendarSlot{held: true}
		defer slot.giveBack()
		defer cancel()
		var parts map[string]*ingress.CalendarPart
		defer func() {
			if recover() != nil {
				parts = nil
				logCalendarPart("", string(calpart.Unreadable))
			}
			done <- parts
		}()
		parts = r.findCalendarParts(ctx, slot, d, raw)
	}()
	select {
	case parts := <-done:
		return parts
	case <-ctx.Done():
		// The work may have ended at the same moment; without it the mail simply has no part.
		select {
		case parts := <-done:
			return parts
		default:
			return nil
		}
	}
}

// findCalendarParts searches raw. What it says about an owner whose key is known is Looked, whatever
// it finds; without that the main process looks for the invitation itself, as it always did.
func (r *receivingRuntime) findCalendarParts(ctx context.Context, slot *calendarSlot, d ingress.Delivery, raw []byte) map[string]*ingress.CalendarPart {
	object, code := calpart.Find(ctx, raw)
	parts := map[string]*ingress.CalendarPart{}
	keys := map[string]kycalendar.InboxKey{}
	owners := map[string]mailbox.Owner{}
	for _, b := range d.Bindings {
		if parts[b.Mailbox] != nil || code == calpart.Busy {
			continue
		}
		// Only a person's own mailbox, never a shared or an extra one.
		a, found, err := r.life.NativeMailboxAssignment(b.Mailbox)
		if err != nil || !found || !forwardSource(d, a) {
			continue
		}
		org, err := tenancy.SubjectOrg(ctx, r.tenancy, b.Issuer, b.Subject)
		if err != nil || org == "" {
			continue
		}
		k, err := r.holding.CalendarKeyOf(ctx, b.Mailbox)
		if err != nil {
			continue
		}
		if k.Hash == "" || k.Org != org {
			if object != nil {
				parts[b.Mailbox] = &ingress.CalendarPart{Owner: b.Mailbox, Org: org, Ask: true}
				logCalendarPart("", "no_key")
			}
			continue
		}
		parts[b.Mailbox] = &ingress.CalendarPart{Owner: b.Mailbox, Org: org, Looked: true}
		keys[b.Mailbox] = kycalendar.InboxKey{Cell: k.Cell, OrgID: k.Org, Account: k.Account, Version: k.Version, Key: k.Key, Hash: k.Hash}
		owners[b.Mailbox] = a.Owner
	}
	var from string
	var proof calpart.Proof
	var skeleton []byte
	if object != nil && len(keys) > 0 {
		names := calpart.SenderKeys(ctx, raw)
		slot.giveBack()
		known, complete := r.senderKeys(ctx, names)
		if !slot.takeAgain(ctx) {
			logCalendarPart("", string(calpart.Busy))
			return nil
		}
		from, proof = calpart.CheckSender(ctx, raw, func(name string) ([]string, error) {
			if a, ok := known[strings.ToLower(name)]; ok {
				return a.records, a.err
			}
			return nil, errors.New("not looked up")
		})
		if !complete && proof != calpart.Sender {
			logCalendarPart("", string(calpart.Busy))
			return nil // a key nobody asked for says nothing about the sender
		}
		if proof == "" {
			code = calpart.NotSigned
		} else if object.Method == "REPLY" && object.Attendee != from {
			code = calpart.NotAMeeting
		} else {
			skeleton, code = object.Skeleton(ctx)
		}
	}
	if ctx.Err() != nil {
		logCalendarPart("", string(calpart.Busy))
		return nil // cut short, it says nothing
	}
	if code != calpart.None {
		logCalendarPart("", string(code))
		return parts
	}
	if object == nil {
		return parts
	}
	for owner, key := range keys {
		part, err := r.sealCalendarPart(ctx, owners[owner], key, object, skeleton, from, proof)
		if err != nil {
			delete(parts, owner)
			continue
		}
		parts[owner] = part
	}
	return parts
}

func (r *receivingRuntime) sealCalendarPart(ctx context.Context, o mailbox.Owner, key kycalendar.InboxKey, object *calpart.Object, skeleton []byte, from string, proof calpart.Proof) (*ingress.CalendarPart, error) {
	owner, id := o.Mailbox, kycalendar.NewArrivalID()
	a, err := kycalendar.SealArrival(key, id, kycalendar.Arrival{From: from, Method: object.Method, Proof: string(proof),
		Skeleton: string(skeleton), At: time.Now().Unix()}, object.ICS)
	if err != nil {
		return nil, err
	}
	row, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	sealed, err := sealOrg(ctx, r.stateDir, o.Issuer, o.Subject, key.OrgID, kycalendar.ArrivalAAD(key.OrgID, owner, id), row)
	if err != nil {
		return nil, err
	}
	part := &ingress.CalendarPart{ID: id, Org: key.OrgID, Owner: owner, Looked: true, Sealed: sealed, Sender: r.calendarTags.Sender(owner, from),
		Domain: r.calendarTags.Domain(owner, from[strings.IndexByte(from, '@')+1:])}
	if object.Recorded(from, proof) {
		part.Invitation = r.calendarTags.Invitation(owner, object.UID, object.Organizer)
	}
	return part, nil
}

// startCalendarHandOver runs the main process's half: the parts that wait in holding go to
// KyCalendar. Without calendar-hash.key there should be none. wait ends it.
func startCalendarHandOver(ctx context.Context, holding *ingress.Store, poller *processor.Poller) (wait func()) {
	if _, err := kycalendar.LoadTags(); err != nil {
		why := "unusable"
		if errors.Is(err, fs.ErrNotExist) {
			why = "missing"
		}
		slog.Warn("calendar parts of arriving mail aren't handed over: calendar-hash.key can't be read here", "task_id", "calendar-parts", "reason", why)
		return func() {}
	}
	poller.SetCalendarParts(holding)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			poller.HandOverCalendarParts(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(processor.CalendarPartsEvery):
			}
		}
	}()
	return func() { cancel(); <-done }
}

// logCalendarPart logs a part's random ID and one code of a fixed list, never anything else.
func logCalendarPart(id, code string) {
	slog.Info("calendar part", "task_id", "calendar-parts", "event_id", id, "result", code)
}
