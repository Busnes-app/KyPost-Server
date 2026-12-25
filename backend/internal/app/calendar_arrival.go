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
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// calendarArrivalLimit is all the time a mail's calendar part may take, DNS included.
const calendarArrivalLimit = 2 * time.Second

// calendarLookupTXT reads the DNS records of signatures, a var so that tests need no DNS.
var calendarLookupTXT = func(ctx context.Context) func(string) ([]string, error) {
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
	r.calendarTags = tags
	return nil
}

// calendarParts prepares, for each mailbox of d, what the mail brings for its owner's calendar. It
// runs before any lock is taken, and whatever goes wrong in it, the mail arrives without a part.
func (r *receivingRuntime) calendarParts(ctx context.Context, d ingress.Delivery, raw []byte, scan ingress.ScanVerdict) map[string]*ingress.CalendarPart {
	if r.tenancy == nil || r.calendarTags == nil || d.State != "staged" || scan == ingress.ScanSuspect {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, calendarArrivalLimit)
	done := make(chan map[string]*ingress.CalendarPart, 1)
	go func() {
		defer cancel()
		var parts map[string]*ingress.CalendarPart
		defer func() {
			if recover() != nil {
				parts = nil
				logCalendarPart("", string(calpart.Unreadable))
			}
			done <- parts
		}()
		parts = r.findCalendarParts(ctx, d, raw)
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

func (r *receivingRuntime) findCalendarParts(ctx context.Context, d ingress.Delivery, raw []byte) map[string]*ingress.CalendarPart {
	object, code := calpart.Find(raw)
	if object == nil {
		if code != calpart.None {
			logCalendarPart("", string(code))
		}
		return nil
	}
	parts := map[string]*ingress.CalendarPart{}
	keys := map[string]kycalendar.InboxKey{}
	owners := map[string]mailbox.Owner{}
	for _, b := range d.Bindings {
		if _, seen := parts[b.Mailbox]; seen || keys[b.Mailbox].Hash != "" {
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
			parts[b.Mailbox] = &ingress.CalendarPart{Owner: b.Mailbox, Org: org, Ask: true}
			logCalendarPart("", "no_key")
			continue
		}
		keys[b.Mailbox] = kycalendar.InboxKey{Cell: k.Cell, OrgID: k.Org, Account: k.Account, Version: k.Version, Key: k.Key, Hash: k.Hash}
		owners[b.Mailbox] = a.Owner
	}
	if len(keys) == 0 {
		return parts
	}
	from, proof := calpart.CheckSender(raw, calendarLookupTXT(ctx))
	if proof == "" {
		logCalendarPart("", string(calpart.NotSigned))
		return parts
	}
	if object.Method == "REPLY" && object.Attendee != from {
		logCalendarPart("", string(calpart.NotAMeeting))
		return parts
	}
	skeleton, code := object.Skeleton()
	if code != calpart.None {
		logCalendarPart("", string(code))
		return parts
	}
	for owner, key := range keys {
		id := kycalendar.NewArrivalID()
		a, err := kycalendar.SealArrival(key, id, kycalendar.Arrival{From: from, Method: object.Method, Proof: string(proof),
			Skeleton: string(skeleton), At: time.Now().Unix()}, object.ICS)
		if err != nil {
			continue
		}
		row, err := json.Marshal(a)
		if err != nil {
			continue
		}
		sealed, err := sealOrg(ctx, r.stateDir, owners[owner].Issuer, owners[owner].Subject, key.OrgID, kycalendar.ArrivalAAD(key.OrgID, owner, id), row)
		if err != nil {
			continue
		}
		part := &ingress.CalendarPart{ID: id, Org: key.OrgID, Owner: owner, Sealed: sealed, Sender: r.calendarTags.Sender(owner, from),
			Domain: r.calendarTags.Domain(owner, from[strings.IndexByte(from, '@')+1:])}
		if object.Method == "REQUEST" && proof != calpart.Provider {
			part.Invitation = r.calendarTags.Invitation(owner, object.UID, object.Organizer)
		}
		parts[owner] = part
	}
	return parts
}

// startCalendarHandOver runs the main process's half: the parts that wait go to KyCalendar. Without
// calendar-hash.key there are none. wait ends it and closes its store.
func startCalendarHandOver(ctx context.Context, d runDeps, poller *processor.Poller) (wait func(), err error) {
	if _, err := kycalendar.LoadTags(); d.tenancy == nil || !d.nativeReceiving || err != nil {
		return func() {}, nil
	}
	r, err := openReceivingRuntime(ctx, false)
	if err != nil {
		return nil, err
	}
	poller.SetCalendarParts(r.holding)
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
	return func() { cancel(); <-done; _ = r.close() }, nil
}

// logCalendarPart logs a part's random ID and one code of a fixed list, never anything else.
func logCalendarPart(id, code string) {
	slog.Info("calendar part", "task_id", "calendar-parts", "event_id", id, "result", code)
}
