// Package calpart takes the calendar part out of a mail as it arrives (docs/calendar-sealed-send.md
// section 4): it finds the one iTIP object, checks who signed the mail, and cuts the readable
// skeleton. It stores and logs nothing; every refusal is one Code from a closed list.
package calpart

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// Code says why no part was taken. It is all that may be logged or counted.
type Code string

const (
	None        Code = "" // no calendar part in the mail
	NotSigned   Code = "not_signed"
	TwoParts    Code = "two_parts"
	TooLarge    Code = "too_large"
	Unreadable  Code = "unreadable"
	NotAMeeting Code = "not_a_meeting"
)

// Bounds of the search (contract 4.2a).
const (
	maxDepth      = 10
	maxParts      = 100
	maxDecoded    = 1 << 20
	MaxObject     = 256 << 10
	maxLevels     = 4
	maxComponents = 500
	maxParamValue = 1 << 10
	maxEvents     = 100
	MaxSkeleton   = 64 << 10
)

// Object is the calendar object of a mail, checked for its shape but not for its sender.
type Object struct {
	Method    string // REQUEST, CANCEL or REPLY
	UID       string // as written
	Organizer string // bare address, small letters
	Attendee  string // of a REPLY: who answers, bare address, small letters
	ICS       []byte // in the one form of 4.2a: UTF-8, CRLF, one line end at the end
	root      *component
}

// Find returns the mail's calendar object. Without one it returns nil and the reason.
func Find(raw []byte) (*Object, Code) {
	fields, body, ok := splitMail(raw)
	if !ok {
		return nil, None
	}
	w := walker{}
	header := textproto.MIMEHeader{}
	for _, f := range fields {
		header.Add(f.name, f.value)
	}
	if code := w.part(header, bytes.NewReader(body), 1); code != None {
		return nil, code
	}
	if len(w.found) == 0 {
		return nil, None
	}
	method := ""
	for _, f := range w.found {
		switch {
		case f.method == "":
		case method == "":
			method = f.method
		case method != f.method:
			return nil, NotAMeeting
		}
		if !bytes.Equal(f.ics, w.found[0].ics) {
			return nil, TwoParts
		}
	}
	if method == "" {
		return nil, NotAMeeting
	}
	return meeting(w.found[0].ics, method)
}

type foundPart struct {
	method string // the method= of a text/calendar part, in capitals
	ics    []byte
}

type walker struct {
	parts, decoded int
	found          []foundPart
}

func (w *walker) part(h textproto.MIMEHeader, body io.Reader, depth int) Code {
	if w.parts++; w.parts > maxParts || depth > maxDepth {
		return TooLarge
	}
	types := h.Values("Content-Type")
	if len(types) == 0 {
		return None // text/plain
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil && media == "" {
		return None
	}
	if len(types) > 1 || len(h.Values("Content-Transfer-Encoding")) > 1 {
		return Unreadable
	}
	switch {
	case media == "multipart/signed" || media == "multipart/encrypted":
		return None
	case strings.HasPrefix(media, "multipart/"):
		if params["boundary"] == "" {
			return None
		}
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return None // the end, or a cut mail: what was found so far counts
			}
			if code := w.part(p.Header, p, depth+1); code != None {
				return code
			}
		}
	case media != "text/calendar" && media != "application/ics":
		return None
	}
	ics, code := w.decode(h.Get("Content-Transfer-Encoding"), params["charset"], body)
	if code != None {
		return code
	}
	method := ""
	if media == "text/calendar" {
		method = strings.ToUpper(strings.TrimSpace(params["method"]))
	}
	w.found = append(w.found, foundPart{method: method, ics: ics})
	return None
}

// decode brings a part into the one form in which copies are compared and sealed.
func (w *walker) decode(encoding, charset string, body io.Reader) ([]byte, Code) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "7bit", "8bit", "binary":
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	default:
		return nil, Unreadable
	}
	raw, err := io.ReadAll(io.LimitReader(body, int64(maxDecoded-w.decoded)+1))
	if err != nil {
		return nil, Unreadable
	}
	if w.decoded += len(raw); w.decoded > maxDecoded {
		return nil, TooLarge
	}
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "", "utf-8":
	case "us-ascii":
		if bytes.ContainsFunc(raw, func(r rune) bool { return r > 0x7f }) {
			return nil, Unreadable
		}
	case "iso-8859-1":
		raw, err = charmap.ISO8859_1.NewDecoder().Bytes(raw)
	case "iso-8859-15":
		raw, err = charmap.ISO8859_15.NewDecoder().Bytes(raw)
	case "windows-1252":
		raw, err = charmap.Windows1252.NewDecoder().Bytes(raw)
	default:
		return nil, Unreadable
	}
	if err != nil {
		return nil, Unreadable
	}
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(raw))
	text = strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\r\n") + "\r\n"
	if len(text) > MaxObject {
		return nil, TooLarge
	}
	return []byte(text), None
}

// Parse reads an object that is already out of its mail, as one held for an account without a key.
func Parse(ics []byte, method string) (*Object, Code) {
	if len(ics) > MaxObject {
		return nil, TooLarge
	}
	return meeting(ics, method)
}

// meeting parses ics and checks that it is one iTIP message about one meeting.
func meeting(ics []byte, method string) (*Object, Code) {
	root, code := parse(ics)
	if code != None {
		return nil, code
	}
	m := root.values("METHOD")
	if len(m) != 1 || !strings.EqualFold(m[0], method) || method != "REQUEST" && method != "CANCEL" && method != "REPLY" {
		return nil, NotAMeeting
	}
	o := &Object{Method: method, ICS: ics, root: root}
	events := 0
	for _, c := range root.children {
		if c.name == "VTIMEZONE" {
			continue
		}
		uid, organizer := c.values("UID"), c.values("ORGANIZER")
		if c.name == "VEVENT" && (len(uid) > 1 || len(organizer) > 1) {
			return nil, Unreadable
		}
		if events++; c.name != "VEVENT" || events > maxEvents || len(uid) != 1 || strings.TrimSpace(uid[0]) == "" || len(organizer) != 1 {
			return nil, NotAMeeting
		}
		address := mailto(organizer[0])
		if address == "" || events > 1 && (uid[0] != o.UID || address != o.Organizer) {
			return nil, NotAMeeting
		}
		o.UID, o.Organizer = uid[0], address
		if method == "REPLY" {
			attendee := c.values("ATTENDEE")
			if len(attendee) != 1 || events > 1 {
				return nil, NotAMeeting
			}
			if o.Attendee = mailto(attendee[0]); o.Attendee == "" {
				return nil, NotAMeeting
			}
		}
	}
	if events == 0 {
		return nil, NotAMeeting
	}
	return o, None
}

// mailto is the bare address of a CAL-ADDRESS in small letters, "" when it isn't a plain one.
func mailto(value string) string {
	if len(value) < 7 || !strings.EqualFold(value[:7], "mailto:") || !BareAddress(value[7:]) {
		return ""
	}
	return lowerASCII(value[7:])
}

// BareAddress reports whether a is one address without a name, quotes, spaces or controls.
func BareAddress(a string) bool {
	at := strings.IndexByte(a, '@')
	return at > 0 && at < len(a)-1 && len(a) <= 320 && strings.Count(a, "@") == 1 &&
		!strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`<>()[],;:"\`, r) })
}

func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
