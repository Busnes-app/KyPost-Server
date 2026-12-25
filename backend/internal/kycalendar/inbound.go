package kycalendar

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Inbound iTIP for an end-to-end encrypted KyCalendar (docs/calendar-sealed-send.md section 4):
// KyPost seals an invitation that arrived by mail to the recipient's inbox key, with a
// readable skeleton, or holds it until the account enrolls.

// Event types of the inbound flow.
const (
	EventInboxKey = "kypost.calendar.inbox_key"
	EventEnrolled = "kycalendar.account.enrolled"
)

// InboundInfo is the HPKE info of an invitation sealed at KyPost's edge.
const InboundInfo = "kycalendar/e2ee/v2/kypost-inbound"

// InboxKey is an enrolled account's current inbox key, as KyCalendar answered it.
type InboxKey struct {
	Cell    string `json:"cell"`
	OrgID   string `json:"org_id"`
	Account string `json:"account"`
	Version uint64 `json:"inbox_key_version"`
	Key     []byte `json:"inbox_key"`
	// Hash is SHA-256 of Key in small hex. Only a KyCalendar that takes parts sealed at arrival
	// sends it (arrival.go).
	Hash string `json:"inbox_key_hash"`
}

// SealInbound seals the object as mailed to k, bound to bind(cell, org_id, account, from,
// event ID, inbox key version).
func SealInbound(k InboxKey, from, eventID string, ics []byte) ([]byte, error) {
	pub, err := xwing.ParsePublicKey(k.Key)
	if err != nil || k.Version == 0 || k.Cell == "" || k.OrgID == "" || k.Account == "" {
		return nil, errors.New("kycalendar: unusable inbox key")
	}
	return xwing.Seal(pub, []byte(InboundInfo), bind(k.Cell, k.OrgID, k.Account, from, eventID, strconv.FormatUint(k.Version, 10)), ics)
}

func bind(fields ...string) []byte {
	var b []byte
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// The readable set: KyCalendar's readableV2 (internal/skeleton/v2.go) without X- properties.
// Every other component, property and parameter is content and is dropped.
var (
	eventProps = []string{"UID", "DTSTART", "DTEND", "DUE", "DURATION", "RRULE", "RDATE", "EXDATE", "RECURRENCE-ID",
		"SEQUENCE", "DTSTAMP", "CREATED", "LAST-MODIFIED", "STATUS", "TRANSP", "CLASS", "PRIORITY", "COMPLETED",
		"PERCENT-COMPLETE", "ORGANIZER", "ATTENDEE"}
	zoneRule = []string{"DTSTART", "TZOFFSETFROM", "TZOFFSETTO", "RRULE", "RDATE"}
	readable = map[string][]string{
		"VCALENDAR": {"VERSION", "PRODID", "CALSCALE", "METHOD"},
		"VEVENT":    eventProps, "VTODO": eventProps,
		"VTIMEZONE": {"TZID", "LAST-MODIFIED"},
		"STANDARD":  zoneRule, "DAYLIGHT": zoneRule,
	}
	// parents names where each readable component may sit.
	parents         = map[string]string{"VCALENDAR": "", "VEVENT": "VCALENDAR", "VTODO": "VCALENDAR", "VTIMEZONE": "VCALENDAR", "STANDARD": "VTIMEZONE", "DAYLIGHT": "VTIMEZONE"}
	schedulingParam = []string{"PARTSTAT", "ROLE", "RSVP", "CUTYPE", "SCHEDULE-AGENT", "SCHEDULE-STATUS"}
)

// Skeleton cuts an iCalendar object (already checked by mailmsg.ParseITIP) down to the
// readable set. Lines are unfolded; a component outside the set drops with everything in it.
func Skeleton(ics []byte) []byte {
	var out strings.Builder
	var stack []string // components open; "" marks a dropped one
	kept := func() bool { return len(stack) > 0 && stack[len(stack)-1] != "" }
	// mailmsg.ParseITIP already joins lines with CRLF; bare LF is accepted too, so a
	// different caller can't turn the whole object into one dropped line.
	text := strings.ReplaceAll(string(ics), "\r\n", "\n")
	for _, line := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\n ", ""), "\n\t", ""), "\n") {
		name, params, value, ok := splitLine(line)
		if !ok {
			continue
		}
		switch name {
		case "BEGIN":
			comp := strings.ToUpper(value)
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			if p, ok := parents[comp]; !ok || p != parent || (len(stack) > 0 && !kept()) {
				comp = ""
			}
			stack = append(stack, comp)
			if comp != "" {
				out.WriteString("BEGIN:" + comp + "\r\n")
			}
			continue
		case "END":
			if len(stack) == 0 {
				continue
			}
			if kept() {
				out.WriteString("END:" + stack[len(stack)-1] + "\r\n")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if !kept() || !slices.Contains(readable[stack[len(stack)-1]], name) {
			continue
		}
		out.WriteString(name)
		for _, p := range params {
			pname, _, _ := strings.Cut(p, "=")
			if (name == "ORGANIZER" || name == "ATTENDEE") && !slices.Contains(schedulingParam, strings.ToUpper(pname)) {
				continue
			}
			out.WriteString(";" + p)
		}
		out.WriteString(":" + value + "\r\n")
	}
	return []byte(out.String())
}

// splitLine splits a content line into its upper-case name, its parameters and its value,
// honouring quoted parameter values, which may hold ':' and ';'.
func splitLine(line string) (name string, params []string, value string, ok bool) {
	quoted, start := false, 0
	var parts []string
	for i, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
		case !quoted && r == ';':
			parts = append(parts, line[start:i])
			start = i + 1
		case !quoted && r == ':':
			parts = append(parts, line[start:i])
			if parts[0] == "" {
				return "", nil, "", false
			}
			return strings.ToUpper(parts[0]), parts[1:], line[i+1:], true
		}
	}
	return "", nil, "", false
}

// Deferral bounds (contract section 4c).
const (
	DeferRetention   = 30 * 24 * time.Hour
	DeferCheckEvery  = 15 * time.Minute
	maxDeferredItems = 200
	maxDeferredBytes = 8 << 20
	// maxDeferredPerDomain and maxDeferredDomainBytes keep one sending domain from filling
	// a user's queue, by count or by size.
	maxDeferredPerDomain   = 20
	maxDeferredDomainBytes = maxDeferredBytes / 4
	// fullNoticeEvery is how often a full queue may tell the recipient.
	fullNoticeEvery = 24 * time.Hour
)

// Deferred is one user's held inbound invitations, kycalendar-deferred.json in their state
// directory. Each object is encrypted under a key derived from the server's deferral key for
// this user; the sender, times and event ID are readable.
type Deferred struct{ path, userID, keyPath string }

// DeferredItem is one held invitation.
type DeferredItem struct {
	EventID string `json:"event_id"`
	From    string `json:"from"`
	Method  string `json:"method"`
	At      int64  `json:"at"`
	Expires int64  `json:"expires"`
	ICS     []byte `json:"-"`
	Sealed  []byte `json:"sealed"`
}

type deferredFile struct {
	// Due asks the next tick to try delivery now (set at enrollment or after a failure).
	Due bool `json:"due,omitempty"`
	// Checked is when KyCalendar was last asked for the inbox key.
	Checked int64 `json:"checked,omitempty"`
	// FullNoticed is when the recipient was last told the queue was full.
	FullNoticed int64          `json:"full_noticed,omitempty"`
	Items       []DeferredItem `json:"items"`
}

// senderDomain is the lower-cased domain of a held item's From.
func senderDomain(from string) string {
	return strings.ToLower(from[strings.LastIndexByte(from, '@')+1:])
}

// DeferredKeyPath is the server key held invitations are encrypted under: the scheduled-send
// key, already provisioned on every replica, with this purpose's own HKDF label.
func DeferredKeyPath() string { return filepath.Join(config.SecretDir(), "scheduled-send.key") }

// OpenDeferred names a user's held invitations; keyPath is the server's deferral key file.
func OpenDeferred(userStateDir, userID, keyPath string) Deferred {
	return Deferred{path: filepath.Join(userStateDir, "kycalendar-deferred.json"), userID: userID, keyPath: keyPath}
}

func (d Deferred) key() ([]byte, error) {
	master, err := cryptutil.LoadOrCreateKey(d.keyPath)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, master, nil, "kypost/kycalendar-deferred/v1\x00"+d.userID, 32)
}

// update applies fn under the document lock and writes only when fn reports a change; a
// queue left empty is removed, so a tick with nothing held reads and writes nothing.
func (d Deferred) update(fn func(*deferredFile) (bool, error)) error {
	doc := vol.OpenDocument(d.path)
	if err := doc.Mkdir(0o700); err != nil {
		return err
	}
	return doc.Update(func() error {
		var f deferredFile
		raw, err := doc.Read()
		exists := err == nil
		if exists {
			err = json.Unmarshal(raw, &f)
		} else if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			return err
		}
		changed, err := fn(&f)
		if err != nil || !changed {
			return err
		}
		if len(f.Items) == 0 {
			if !exists {
				return nil
			}
			if err := doc.Remove(); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		if raw, err = json.Marshal(f); err != nil {
			return err
		}
		return doc.Write(raw)
	})
}

// Done removes the named items, once they are delivered or their recipient was told.
func (d Deferred) Done(eventIDs ...string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	return d.update(func(f *deferredFile) (bool, error) {
		n := len(f.Items)
		f.Items = slices.DeleteFunc(f.Items, func(i DeferredItem) bool { return slices.Contains(eventIDs, i.EventID) })
		return len(f.Items) != n, nil
	})
}

// absent reports that nothing was ever held, reading through the document store (in table
// mode the file lives in the database, not on this host's disk), so a tick writes nothing.
func (d Deferred) absent() (bool, error) {
	_, err := vol.OpenDocument(d.path).Read()
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

// ClaimFullNotice reports whether the recipient may be told now that the queue is full, at
// most once per fullNoticeEvery, and records it.
func (d Deferred) ClaimFullNotice(now time.Time) (bool, error) {
	claimed := false
	err := d.update(func(f *deferredFile) (bool, error) {
		if len(f.Items) > 0 && now.Unix()-f.FullNoticed >= int64(fullNoticeEvery/time.Second) {
			f.FullNoticed, claimed = now.Unix(), true
		}
		return claimed, nil
	})
	return claimed && err == nil, err
}

// E2EEMarker records, install-wide, that KyCalendar has answered the inbox-key route. After
// that a 404 without code e2ee_off is a fault to wait out, never a reason to forward an
// invitation in plaintext. Only an operator removing the file undoes it.
type E2EEMarker struct{ path string }

// OpenE2EEMarker names the marker in configDir ("" keeps nothing on disk).
func OpenE2EEMarker(configDir string) E2EEMarker {
	if configDir == "" {
		return E2EEMarker{}
	}
	return E2EEMarker{path: filepath.Join(configDir, "kycalendar-e2ee.json")}
}

// Seen reports whether the marker is set; an unreadable marker counts as set.
func (m E2EEMarker) Seen() bool {
	if m.path == "" {
		return false
	}
	_, err := vol.OpenDocument(m.path).Read()
	return !errors.Is(err, os.ErrNotExist)
}

// Mark sets the marker.
func (m E2EEMarker) Mark(now time.Time) error {
	if m.path == "" {
		return nil
	}
	doc := vol.OpenDocument(m.path)
	return doc.Update(func() error {
		if _, err := doc.Read(); err == nil {
			return nil
		}
		raw, _ := json.Marshal(map[string]int64{"since": now.Unix()})
		return doc.Write(raw)
	})
}

// ErrDeferFull is a hold refused because the user's queue, or its sender domain's share of
// it, is full.
var ErrDeferFull = errors.New("kycalendar: deferred invitations full")

// Hold keeps item, encrypting its object; due asks the next tick to try again at once. An
// event ID already held is kept as it is.
func (d Deferred) Hold(item DeferredItem, now time.Time, due bool) error {
	key, err := d.key()
	if err != nil {
		return err
	}
	env, err := cryptutil.SealAssociated(item.ICS, key, []byte(item.EventID))
	if err != nil {
		return err
	}
	if item.Sealed, err = json.Marshal(env); err != nil {
		return err
	}
	if item.At == 0 {
		item.At, item.Expires = now.Unix(), now.Add(DeferRetention).Unix()
	}
	item.ICS = nil
	return d.update(func(f *deferredFile) (bool, error) {
		if slices.ContainsFunc(f.Items, func(i DeferredItem) bool { return i.EventID == item.EventID }) {
			changed := due && !f.Due
			f.Due = f.Due || due
			return changed, nil
		}
		size, domain, fromDomain, domainSize := len(item.Sealed), senderDomain(item.From), 0, len(item.Sealed)
		for _, i := range f.Items {
			size += len(i.Sealed)
			if senderDomain(i.From) == domain {
				fromDomain++
				domainSize += len(i.Sealed)
			}
		}
		if len(f.Items) >= maxDeferredItems || size > maxDeferredBytes || fromDomain >= maxDeferredPerDomain || domainSize > maxDeferredDomainBytes {
			return false, ErrDeferFull
		}
		f.Due = f.Due || due
		if f.Checked == 0 {
			f.Checked = now.Unix() // the first hold follows an inbox-key ask
		}
		f.Items = append(f.Items, item)
		return true, nil
	})
}

// MarkDue asks the next tick to deliver now, and reports whether anything is held.
func (d Deferred) MarkDue() (held bool, err error) {
	if none, err := d.absent(); none || err != nil {
		return false, err
	}
	err = d.update(func(f *deferredFile) (bool, error) {
		held = len(f.Items) > 0
		changed := held && !f.Due
		f.Due = f.Due || held
		return changed, nil
	})
	return held, err
}

// Pending returns, decrypted, the expired items and, when the queue is due or was last
// checked DeferCheckEvery ago, the live ones too (then marking it checked and not due). It
// removes nothing: the caller calls Done for each item it finished, so a crash or a failed
// delivery leaves the item held. Nothing held: no file is written.
func (d Deferred) Pending(now time.Time) (expired, live []DeferredItem, err error) {
	if none, err := d.absent(); none || err != nil {
		return nil, nil, err
	}
	key, err := d.key()
	if err != nil {
		return nil, nil, err
	}
	err = d.update(func(f *deferredFile) (bool, error) {
		check := f.Due || now.Unix()-f.Checked >= int64(DeferCheckEvery/time.Second)
		for _, i := range f.Items {
			switch {
			case now.Unix() >= i.Expires:
				expired = append(expired, i)
			case check:
				live = append(live, i)
			}
		}
		if check && len(live) > 0 {
			f.Due, f.Checked = false, now.Unix()
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, nil, err
	}
	open := func(items []DeferredItem) {
		for n := range items {
			var env cryptutil.EncryptedPayload
			if json.Unmarshal(items[n].Sealed, &env) == nil {
				items[n].ICS, _ = cryptutil.OpenAssociated(env, key, []byte(items[n].EventID))
			}
		}
	}
	open(expired)
	open(live)
	return expired, live, nil
}
