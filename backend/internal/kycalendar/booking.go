package kycalendar

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Booking mail (docs/calendar-sealed-send.md section 5, KyCalendar EE14): a visitor's browser
// seals only bind(UID, name, note, manage link) to KyPost's sending key; KyPost writes the rest
// of the message from its template.

// EventBooking is the booking-mail route's event type.
const EventBooking = "kycalendar.booking.sealed"

// BookingInfo is the HPKE info a booking payload uses.
const BookingInfo = "kycalendar/e2ee/v2/booking-mail"

// Booking is a booking-mail call's public fields, as KyCalendar signs them.
type Booking struct {
	Kind            string `json:"kind"`
	UID             string `json:"uid"`
	Sequence        int64  `json:"sequence"`
	TypeName        string `json:"type_name"`
	HostName        string `json:"host_name"`
	Start           string `json:"start"`
	End             string `json:"end"`
	TZID            string `json:"tzid"`
	ManagePrefix    string `json:"manage_prefix"`
	AccessTokenHash string `json:"access_token_hash"`
	GuestLink       string `json:"guest_link"`
}

var (
	bookingUID   = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
	bookingHex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bookingToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// bookingMethod is the iTIP method each kind is sent with.
var bookingMethod = map[string]string{"confirmed": "REQUEST", "rescheduled": "REQUEST", "cancelled": "CANCEL"}

// ValidBooking checks a booking-mail call's fields (section 5b): m's as section 3 without a
// sender account, and b's.
func (m SealedMail) ValidBooking(b Booking) bool {
	return m.SenderAccount == "" && m.routeOK() && b.Valid(m.Method)
}

// Valid checks the public fields against method (section 5b). It doesn't check guest_link,
// which needs the cell's rooms (GuestLinkOK).
func (b Booking) Valid(method string) bool {
	start, end, ok := b.times()
	if !ok || bookingMethod[b.Kind] != method || method == "" || !bookingUID.MatchString(b.UID) ||
		b.Sequence < 0 || b.Sequence > 1<<31-1 || !publicName(b.TypeName) || b.HostName != "" && !publicName(b.HostName) ||
		end.Sub(start) > 7*24*time.Hour || !bookingHex.MatchString(b.AccessTokenHash) || b.Kind == "cancelled" && b.GuestLink != "" {
		return false
	}
	if z, err := time.LoadLocation(b.TZID); err != nil || z == time.Local || b.TZID == "" || len(b.TZID) > 64 {
		return false
	}
	u, err := url.Parse(b.ManagePrefix)
	return err == nil && len(b.ManagePrefix) <= 512 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Opaque == "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == b.UID+"." && strings.HasSuffix(b.ManagePrefix, "#"+b.UID+".") &&
		!strings.ContainsFunc(b.ManagePrefix, func(r rune) bool { return r <= ' ' || r >= 0x7f })
}

func (b Booking) times() (start, end time.Time, ok bool) {
	start, err1 := time.Parse(time.RFC3339, b.Start)
	end, err2 := time.Parse(time.RFC3339, b.End)
	// The exact form only: UTC, whole seconds, "Z".
	ok = err1 == nil && err2 == nil && start.UTC().Format(time.RFC3339) == b.Start && end.UTC().Format(time.RFC3339) == b.End && end.After(start)
	return start.UTC(), end.UTC(), ok
}

// hidden is KyCalendar's booking.CleanName/CleanNote hidden-rune set.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// plainName is CleanName's output rule: valid UTF-8, 1..max runes, trimmed, no '"', nothing hidden.
func plainName(s string, max int) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= 1 && n <= max && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, func(r rune) bool { return r == '"' || hidden(r) })
}

// publicName is a type title or host display name: valid UTF-8, 1..200 runes, trimmed,
// nothing hidden; '"' is allowed, and RenderBooking escapes it.
func publicName(s string) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= 1 && n <= 200 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, hidden)
}

// plainNote is CleanNote's output rule: valid UTF-8, at most 1000 runes, trimmed, nothing
// hidden but newline and tab.
func plainNote(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 1000 && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && hidden(r) })
}

// GuestLinkOK reports whether link is empty or the cell's guest-link format:
// the cell's KyMessages console origin, "/meet#", then a 43-character token.
func (k *SealedKeys) GuestLinkOK(cell, link string) bool {
	if link == "" {
		return true
	}
	origin := ""
	if k != nil {
		origin = k.rooms[cell]
	}
	tok, ok := strings.CutPrefix(link, origin+"/meet#")
	return origin != "" && ok && bookingToken.MatchString(tok)
}

// BookingPayload is an opened payload's fields.
type BookingPayload struct{ Name, Note, Link string }

// ErrBooking is a payload that opened but isn't this booking's, or breaks a rule. Nothing more.
var ErrBooking = errors.New("kycalendar: booking payload refused")

// BookingAAD is bind(cell, org_id, UID, from, recipient, kind, key version): everything the
// browser knows when it seals, so a stored payload can't be sent to anyone else (section 5a).
func BookingAAD(m SealedMail, b Booking) []byte {
	return bind(m.Cell, m.OrgID, b.UID, m.From, m.Recipient, b.Kind, strconv.FormatUint(m.KeyVersion, 10))
}

// OpenBooking opens sealed under m's cell and key version with BookingAAD, then checks it
// against b (section 5a). ErrSealed: it doesn't open; ErrBooking: it opened but is
// refused.
func (k *SealedKeys) OpenBooking(m SealedMail, b Booking, sealed []byte, now time.Time) (BookingPayload, error) {
	key, ok := k.key(m, now)
	if !ok {
		return BookingPayload{}, ErrSealed
	}
	plain, err := xwing.Open(key.priv, []byte(BookingInfo), BookingAAD(m, b), sealed)
	if err != nil {
		return BookingPayload{}, ErrSealed
	}
	f, ok := unbind(plain, 4)
	if !ok || f[0] != b.UID || !plainName(f[1], 100) || !plainNote(f[2]) {
		return BookingPayload{}, ErrBooking
	}
	secret, ok := strings.CutPrefix(f[3], b.ManagePrefix)
	token, copyKey, _ := strings.Cut(secret, ".")
	sum := sha256.Sum256([]byte(token))
	if !ok || !bookingHex.MatchString(token) || !bookingToken.MatchString(copyKey) ||
		subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(b.AccessTokenHash)) != 1 {
		return BookingPayload{}, ErrBooking
	}
	return BookingPayload{Name: f[1], Note: f[2], Link: f[3]}, nil
}

// unbind splits b into exactly n bind fields.
func unbind(b []byte, n int) ([]string, bool) {
	var out []string
	for len(b) > 0 && len(out) < n {
		if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
			return nil, false
		}
		l := binary.BigEndian.Uint32(b)
		out = append(out, string(b[4:4+l]))
		b = b[4+l:]
	}
	return out, len(b) == 0 && len(out) == n
}

var bookingSubject = map[string]string{"confirmed": "Booking confirmed: ", "rescheduled": "Booking moved: ", "cancelled": "Booking cancelled: "}

var bookingLead = map[string]string{
	"confirmed":   "Your booking is confirmed.",
	"rescheduled": "Your booking has moved to a new time.",
	"cancelled":   "Your booking has been cancelled.",
}

// RenderBooking is the booking template (section 5c): the whole message for b, sent from
// from to recipient at now. b and p must have passed Valid, GuestLinkOK and OpenBooking.
func RenderBooking(b Booking, p BookingPayload, from, recipient string, now time.Time) mailmsg.Message {
	start, end, _ := b.times()
	zone, _ := time.LoadLocation(b.TZID)
	ls, le := start.In(zone), end.In(zone)
	when := ls.Format("Monday 2 January 2006, 15:04") + " to "
	if le.Format("20060102") == ls.Format("20060102") {
		when += le.Format("15:04")
	} else {
		when += le.Format("Monday 2 January 2006, 15:04")
	}
	with := b.HostName
	if with == "" {
		with = from
	}
	var links []string
	if b.GuestLink != "" {
		links = append(links, "Join as a guest: "+b.GuestLink, "")
	}
	if b.Kind != "cancelled" {
		links = append(links, "To change or cancel this booking, open:", p.Link, "")
	}
	text := []string{"Hello " + p.Name + ",", "", bookingLead[b.Kind], "", "What: " + b.TypeName, "With: " + with,
		"When: " + when + " (" + b.TZID + ")", ""}
	if p.Note != "" {
		text = append(text, "Your note:")
		for _, l := range strings.Split(p.Note, "\n") {
			text = append(text, "  "+l)
		}
		text = append(text, "")
	}
	text = append(text, links...)

	method, status := bookingMethod[b.Kind], "CONFIRMED"
	if method == "CANCEL" {
		status = "CANCELLED"
	}
	organizer := "ORGANIZER"
	if b.HostName != "" {
		organizer += `;CN="` + cn.Replace(b.HostName) + `"`
	}
	const stamp = "20060102T150405Z"
	ics := []string{"BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//KyPost//Booking//EN", "METHOD:" + method, "BEGIN:VEVENT",
		"UID:" + b.UID, "SEQUENCE:" + strconv.FormatInt(b.Sequence, 10), "DTSTAMP:" + now.UTC().Format(stamp),
		"DTSTART:" + start.Format(stamp), "DTEND:" + end.Format(stamp), "SUMMARY:" + icsText(b.TypeName),
		organizer + ":mailto:" + from,
		`ATTENDEE;CN="` + cn.Replace(p.Name) + `";ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=FALSE:mailto:` + recipient,
		"STATUS:" + status}
	if len(links) > 0 {
		ics = append(ics, "DESCRIPTION:"+icsText(strings.TrimSuffix(strings.Join(links, "\n"), "\n")))
	}
	ics = append(ics, "END:VEVENT", "END:VCALENDAR")
	var cal strings.Builder
	for _, l := range ics {
		cal.WriteString(fold(l))
	}
	return mailmsg.Message{From: from, To: []string{recipient}, Subject: bookingSubject[b.Kind] + b.TypeName,
		Body: strings.Join(text, "\r\n"), Calendar: []byte(cal.String()), CalendarMethod: method, Date: now,
		AutoSource: "kycalendar-booking"}
}

// cn escapes a quoted CN parameter value (RFC 6868).
var cn = strings.NewReplacer("^", "^^", `"`, "^'")

// icsText escapes an iCalendar TEXT value (RFC 5545 3.3.11).
func icsText(s string) string {
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`).Replace(s)
}

// fold ends line with CRLF, folded at 75 octets on rune boundaries (RFC 5545 3.1).
func fold(line string) string {
	var b strings.Builder
	n := 0
	for _, r := range line {
		if w := utf8.RuneLen(r); n+w > 75 {
			b.WriteString("\r\n ")
			n = 1
		}
		b.WriteRune(r)
		n += utf8.RuneLen(r)
	}
	return b.String() + "\r\n"
}
