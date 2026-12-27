package calpart

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

const replyICS = `BEGIN:VCALENDAR
PRODID:-//Example//EN
VERSION:2.0
METHOD:REPLY
BEGIN:VEVENT
UID:one@example.net
ORGANIZER;CN="Host, H.":MAILTO:Host@Krotri.test
ATTENDEE;PARTSTAT=ACCEPTED;CN=Guest:mailto:guest@example.org
DTSTAMP:20261225T100000Z
SEQUENCE:2
SUMMARY:Dinner
COMMENT:Looking forward
END:VEVENT
END:VCALENDAR
`

const requestICS = `BEGIN:VCALENDAR
BEGIN:VTIMEZONE
TZID:Unused
BEGIN:STANDARD
DTSTART:19700101T000000
TZOFFSETFROM:+0000
TZOFFSETTO:+0000
END:STANDARD
END:VTIMEZONE
BEGIN:VTIMEZONE
TZID:W. Europe Standard Time
X-LIC-LOCATION:Europe/Berlin
BEGIN:DAYLIGHT
TZOFFSETTO:+0200
TZOFFSETFROM:+0100
TZNAME:CEST
DTSTART:19700329T020000
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU
END:DAYLIGHT
END:VTIMEZONE
METHOD:REQUEST
version:2.0
BEGIN:VEVENT
SUMMARY:Secret title
DESCRIPTION:Secret notes
LOCATION:Secret place
URL:https://secret.example
DTSTART;VALUE=DATE-TIME;X-ODD=1;TZID="W. Europe Standard Time":20261228T190000
DTEND;TZID=W. Europe Standard Time:20261228T200000
UID:two@example.net
SEQUENCE:0
DTSTAMP:20261225T100000Z
EXDATE;TZID=W. Europe Standard Time:20270104T190000
EXDATE;TZID=W. Europe Standard Time:20270111T190000
RRULE:FREQ=WEEKLY
ORGANIZER;CN=Host;SENT-BY="mailto:x@example.org":mailto:Host@Example.org
ATTENDEE;ROLE=REQ-PARTICIPANT;CN=Secret Name;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:Anna@Krotri.test
ATTENDEE;CUTYPE=ROOM:invalid:nomail
STATUS:CONFIRMED
BEGIN:VALARM
TRIGGER:-PT15M
END:VALARM
END:VEVENT
END:VCALENDAR
`

func part(mediaType, encoding, body string) string {
	h := "Content-Type: " + mediaType + "\r\n"
	if encoding != "" {
		h += "Content-Transfer-Encoding: " + encoding + "\r\n"
	}
	return h + "\r\n" + body
}

func mixed(parts ...string) string {
	return "From: Guest <guest@example.org>\r\nTo: host@krotri.test\r\nSubject: x\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\n" + strings.Join(parts, "\r\n--b1\r\n") + "\r\n--b1--\r\n"
}

func b64(s string) string {
	e := base64.StdEncoding.EncodeToString([]byte(s))
	var b strings.Builder
	for len(e) > 76 {
		b.WriteString(e[:76] + "\r\n")
		e = e[76:]
	}
	return b.String() + e
}

func TestFind(t *testing.T) {
	reply, request := crlf(replyICS), crlf(requestICS)
	calendar := part("text/calendar; charset=UTF-8; method=REPLY", "", reply)
	big := strings.Replace(reply, "COMMENT:", "COMMENT:"+strings.Repeat("x", MaxObject), 1)
	nested := func(depth int) string {
		body := calendar
		for i := range depth {
			body = fmt.Sprintf("Content-Type: multipart/mixed; boundary=n%d\r\n\r\n--n%d\r\n%s\r\n--n%d--", i, i, body, i)
		}
		return mixed(body)
	}
	many := make([]string, maxParts)
	for i := range many {
		many[i] = part("text/plain", "", "x")
	}
	edit := func(old, new string) string {
		return mixed(part("text/calendar; method=REPLY", "", strings.Replace(reply, old, new, 1)))
	}
	for name, c := range map[string]struct {
		mail string
		want Code
		ok   bool
	}{
		"inline":                       {mail: mixed(calendar), ok: true},
		"nothing":                      {mail: mixed(part("text/plain", "", "hello"))},
		"the same twice":               {mail: mixed(calendar, part("application/ics; name=invite.ics", "base64", b64("\ufeff"+replyICS+"\n\n"))), ok: true},
		"two different":                {mail: mixed(calendar, part("application/ics", "", strings.Replace(reply, "Dinner", "Lunch", 1))), want: TwoParts},
		"no method on any":             {mail: mixed(part("text/calendar", "", reply)), want: NotAMeeting},
		"only as a file":               {mail: mixed(part("application/ics", "", reply)), want: NotAMeeting},
		"another method outside":       {mail: mixed(part("text/calendar; method=REQUEST", "", reply)), want: NotAMeeting},
		"quoted-printable":             {mail: mixed(part("text/calendar; method=reply", "quoted-printable", strings.ReplaceAll(reply, "=", "=3D"))), ok: true},
		"unknown encoding":             {mail: mixed(part("text/calendar; method=REPLY", "x-uuencode", reply)), want: Unreadable},
		"unknown charset":              {mail: mixed(part("text/calendar; method=REPLY; charset=utf-16", "", reply)), want: Unreadable},
		"ascii that isn't":             {mail: mixed(part("text/calendar; method=REPLY; charset=us-ascii", "", strings.Replace(reply, "Dinner", "Döner", 1))), want: Unreadable},
		"utf-8 that isn't":             {mail: edit("Dinner", "D\xf6ner"), want: Unreadable},
		"latin":                        {mail: mixed(part("text/calendar; method=REPLY; charset=iso-8859-1", "", strings.Replace(reply, "Dinner", "D\xf6ner", 1))), ok: true},
		"folded inside a letter":       {mail: edit("Dinner", "D\xc3\r\n \xb6ner"), ok: true},
		"cut off":                      {mail: strings.TrimSuffix(mixed(calendar), "\r\n--b1--\r\n"), want: Unreadable},
		"a parameter twice":            {mail: mixed(part("text/calendar; method=REPLY; method=REQUEST", "", reply)), want: Unreadable},
		"a boundary twice":             {mail: mixed(part("multipart/mixed; boundary=a; boundary=b", "", calendar)), want: Unreadable},
		"a broken header of a part":    {mail: mixed(calendar, "no header\r\n\r\nx"), want: Unreadable},
		"a header not in ASCII":        {mail: "X-\xc3\xb6: 1\r\n" + mixed(calendar), want: Unreadable},
		"a guest's address too long":   {mail: edit("guest@", strings.Repeat("g", 250)+"@"), want: NotAMeeting},
		"a guest's address with dots":  {mail: edit("guest@", "guest..x@"), want: NotAMeeting},
		"a space before the address":   {mail: edit(":mailto:guest", ": mailto:guest"), ok: true},
		"two types on the part":        {mail: mixed("Content-Type: text/calendar; method=REPLY\r\n" + calendar), want: Unreadable},
		"inside a forwarded mail":      {mail: mixed("Content-Type: message/rfc822\r\n\r\n" + strings.ReplaceAll(mixed(calendar), "b1", "inner"))},
		"inside a signed part":         {mail: mixed("Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\n" + calendar + "\r\n--s--")},
		"nine levels":                  {mail: nested(8), ok: true},
		"eleven levels":                {mail: nested(10), want: TooLarge},
		"too many parts":               {mail: mixed(append(many, calendar)...), want: TooLarge},
		"too large":                    {mail: mixed(part("text/calendar; method=REPLY", "", big)), want: TooLarge},
		"two answers in one":           {mail: edit("END:VCALENDAR", reply[strings.Index(reply, "BEGIN:VEVENT"):]), want: NotAMeeting},
		"two guests answer":            {mail: edit("DTSTAMP", "ATTENDEE:mailto:other@example.org\r\nDTSTAMP"), want: NotAMeeting},
		"a second guest without mail":  {mail: edit("DTSTAMP", "ATTENDEE:tel:123\r\nDTSTAMP"), want: NotAMeeting},
		"a guest without mail":         {mail: edit("mailto:guest@example.org", "tel:123"), want: NotAMeeting},
		"two organizers":               {mail: edit("DTSTAMP", "ORGANIZER:mailto:host@krotri.test\r\nDTSTAMP"), want: Unreadable},
		"no organizer":                 {mail: edit("ORGANIZER", "X-ORGANIZER"), want: NotAMeeting},
		"METHOD twice":                 {mail: edit("VERSION:2.0", "METHOD:REPLY"), want: NotAMeeting},
		"a task":                       {mail: mixed(part("text/calendar; method=REPLY", "", strings.ReplaceAll(reply, "VEVENT", "VTODO"))), want: NotAMeeting},
		"a zone in front of METHOD":    {mail: mixed(part("text/calendar; method=REQUEST", "", request)), ok: true},
		"two calendars":                {mail: edit("END:VCALENDAR\r\n", "END:VCALENDAR\r\n"+reply), want: Unreadable},
		"a line that is none":          {mail: edit("SEQUENCE:2", "SEQUENCE"), want: Unreadable},
		"never closed":                 {mail: edit("END:VEVENT\r\n", ""), want: Unreadable},
		"a parameter too long":         {mail: edit("CN=Guest", "CN="+strings.Repeat("x", maxParamValue+1)), want: TooLarge},
		"five levels":                  {mail: edit("END:VEVENT", "BEGIN:A\r\nBEGIN:B\r\nBEGIN:C\r\nEND:C\r\nEND:B\r\nEND:A\r\nEND:VEVENT"), want: TooLarge},
		"a mail without an empty line": {mail: "From: a@b.test\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			o, code := Find(t.Context(), []byte(c.mail))
			if (o != nil) != c.ok || code != c.want {
				t.Fatalf("found %v, code %q", o != nil, code)
			}
			if o != nil && (!bytes.HasSuffix(o.ICS, []byte("END:VCALENDAR\r\n")) || bytes.Contains(o.ICS, []byte("\ufeff"))) {
				t.Fatalf("not in the one form: %q", o.ICS)
			}
		})
	}
	o, _ := Find(t.Context(), []byte(mixed(calendar)))
	if o.Method != "REPLY" || o.UID != "one@example.net" || o.Organizer != "host@krotri.test" || o.Attendee != "guest@example.org" || string(o.ICS) != reply {
		t.Fatalf("%+v", o)
	}
}

func skeleton(t *testing.T, ics, method string) (string, Code) {
	t.Helper()
	o, code := Find(t.Context(), []byte(mixed(part("text/calendar; method="+method, "", crlf(ics)))))
	if code != None {
		t.Fatal(code)
	}
	s, code := o.Skeleton(t.Context())
	return string(s), code
}

func TestSkeleton(t *testing.T) {
	got, code := skeleton(t, replyICS, "REPLY")
	if want := crlf(`BEGIN:VCALENDAR
METHOD:REPLY
VERSION:2.0
BEGIN:VEVENT
DTSTAMP:20261225T100000Z
ORGANIZER:mailto:host@krotri.test
SEQUENCE:2
UID:one@example.net
END:VEVENT
END:VCALENDAR
`); code != None || got != want {
		t.Fatalf("%q\n%s", code, got)
	}
	got, code = skeleton(t, requestICS, "REQUEST")
	if want := crlf(`BEGIN:VCALENDAR
METHOD:REQUEST
VERSION:2.0
BEGIN:VTIMEZONE
TZID:W. Europe Standard Time
BEGIN:DAYLIGHT
DTSTART:19700329T020000
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU
TZOFFSETFROM:+0100
TZOFFSETTO:+0200
END:DAYLIGHT
END:VTIMEZONE
BEGIN:VEVENT
ATTENDEE;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:anna@k
 rotri.test
DTEND;TZID=W. Europe Standard Time:20261228T200000
DTSTAMP:20261225T100000Z
DTSTART;TZID=W. Europe Standard Time;VALUE=DATE-TIME:20261228T190000
EXDATE;TZID=W. Europe Standard Time:20270104T190000
EXDATE;TZID=W. Europe Standard Time:20270111T190000
ORGANIZER:mailto:host@example.org
RRULE:FREQ=WEEKLY
SEQUENCE:0
STATUS:CONFIRMED
UID:two@example.net
END:VEVENT
END:VCALENDAR
`); code != None || got != want {
		t.Fatalf("%q\n%s", code, got)
	}
	for old, want := range map[string]Code{
		"SEQUENCE:0":                                      None,
		"SEQUENCE:0\nstatus:X":                            Unreadable,
		"SEQUENCE:0\x01":                                  Unreadable,
		"SEQUENCE:0;X-A=\"\t\":0":                         None,
		"SEQUENCE:0\nRRULE:FREQ=DAILY":                    Unreadable,
		"SEQUENCE:0\t":                                    None,
		"SEQUENCE:0\nVERSION:3":                           None, // not a property of an event's skeleton
		"SEQUENCE;X-A=1;x-a=2:0":                          Unreadable,
		"SEQUENCE;X-A=\x01:0":                             Unreadable,
		"SEQUENCE:0\nATTENDEE;X-A=1;X-A=2:tel:1":          Unreadable, // also on one that is left out
		"SEQUENCE:0\nATTENDEE:tel:\x01":                   Unreadable,
		"SEQUENCE:0\nATTENDEE;CN=\x01:tel:1":              Unreadable,
		"SEQUENCE:0\nCOMMENT;X-A=1;X-A=2:\x01\nCOMMENT:b": None, // not in the table: ignored
	} {
		if _, code := skeleton(t, strings.Replace(requestICS, "SEQUENCE:0", old, 1), "REQUEST"); code != want {
			t.Errorf("%q: %q", old, code)
		}
	}
	for old, put := range map[string]string{
		"METHOD:REQUEST":                   "METHOD;X-A=1;X-A=2:REQUEST",
		"version:2.0":                      "version;X-A=\x01:2.0",
		"TZID:Unused":                      "TZID:Unused\nTZID:Other",
		"X-LIC-LOCATION:Europe/Berlin":     "TZID:W. Europe Standard Time",
		"END:VTIMEZONE\nMETHOD":            "END:VTIMEZONE\nVERSION:2.0\nMETHOD",
		"TZID:W. Europe Standard Time\nX-": "TZID;X-A=\x02:W. Europe Standard Time\nX-",
	} {
		changed := strings.Replace(requestICS, old, put, 1)
		if _, code := skeleton(t, changed, "REQUEST"); changed == requestICS || code != Unreadable {
			t.Errorf("%q: %q", put, code)
		}
	}
	// The parameter that names a zone has no escapes: with one it names another zone, or none.
	escaped := strings.ReplaceAll(requestICS, `"W. Europe Standard Time"`, `W.\ Europe Standard Time`)
	escaped = strings.ReplaceAll(escaped, "TZID=W. Europe", `TZID=W.\\ Europe`)
	escaped = strings.ReplaceAll(escaped, "TZID:W. Europe", `TZID:W.\\ Europe`)
	if got, code := skeleton(t, escaped, "REQUEST"); code != None || strings.Count(got, "BEGIN:VTIMEZONE") != 1 {
		t.Errorf("%q\n%s", code, got)
	}
	escaped = strings.Replace(requestICS, `"W. Europe Standard Time"`, `W.\\ Europe Standard Time`, 1)
	escaped = strings.ReplaceAll(escaped, "TZID=W. Europe", `TZID=W.\\ Europe`)
	escaped = strings.Replace(escaped, "TZID:W. Europe", `TZID:W.\\ Europe`, 1)
	if got, code := skeleton(t, escaped, "REQUEST"); code != None || strings.Contains(got, "BEGIN:VTIMEZONE") {
		t.Errorf("%q\n%s", code, got)
	}
	// A zone's own name is a text with escapes, the parameter that names it isn't.
	comma := strings.ReplaceAll(strings.ReplaceAll(requestICS, "TZID:W. Europe", `TZID:W.\, Europe`), `"W. Europe Standard Time"`, `"W., Europe Standard Time"`)
	if got, code := skeleton(t, comma, "REQUEST"); code != None || strings.Count(got, `TZID:W.\, Europe Standard Time`) != 1 {
		t.Errorf("%q\n%s", code, got)
	}
	long := strings.Replace(replyICS, "one@example.net", strings.Repeat("ü", 60), 1)
	got, _ = skeleton(t, long, "REPLY")
	for line := range strings.SplitSeq(got, "\r\n") {
		if len(line) > 75 || strings.ToValidUTF8(line, "?") != line {
			t.Errorf("line %q has %d bytes", line, len(line))
		}
	}
	if !strings.Contains(strings.ReplaceAll(got, "\r\n ", ""), "UID:"+strings.Repeat("ü", 60)) {
		t.Error("folding changed a value")
	}
}

type signer struct {
	domain, agent string
	headers       []string
}

func TestCheckSender(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	lookup := func(string) ([]string, error) { return []string{record}, nil }
	sign := func(raw string, s signer) string {
		var out bytes.Buffer
		if err := dkim.Sign(&out, strings.NewReader(raw), &dkim.SignOptions{Domain: s.domain, Selector: "s", Signer: key, Identifier: s.agent, HeaderKeys: s.headers}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	all := []string{"From", "Content-Type", "MIME-Version"}
	plain := mixed(part("text/calendar; method=REPLY", "", crlf(replyICS)))
	encoded := strings.Replace(plain, "MIME-Version", "Content-Transfer-Encoding: 7bit\r\nMIME-Version", 1)
	junk := strings.Repeat("DKIM-Signature: v=1; d=other.test; a=x\r\n", 12)
	for name, c := range map[string]struct {
		mail string
		want Proof
	}{
		"whole":                          {sign(plain, signer{domain: "example.org", headers: all}), Sender},
		"agent is the sender":            {sign(plain, signer{domain: "example.org", agent: "Guest@example.org", headers: all}), Sender},
		"agent is somebody else":         {sign(plain, signer{domain: "example.org", agent: "other@example.org", headers: all}), ""},
		"agent of a subdomain":           {sign(plain, signer{domain: "example.org", agent: "guest@mail.example.org", headers: all}), ""},
		"nobody at a subdomain":          {sign(plain, signer{domain: "example.org", agent: "@mail.example.org", headers: all}), ""},
		"agent with two at signs":        {sign(plain, signer{domain: "example.org", agent: "guest@x@example.org", headers: all}), ""},
		"only From":                      {sign(plain, signer{domain: "example.org", headers: []string{"From"}}), SenderPartly},
		"encoding not covered":           {sign(encoded, signer{domain: "example.org", headers: all}), SenderPartly},
		"encoding covered":               {sign(encoded, signer{domain: "example.org", headers: append([]string{"Content-Transfer-Encoding"}, all...)}), Sender},
		"no MIME-Version":                {sign(strings.Replace(plain, "MIME-Version: 1.0\r\n", "", 1), signer{domain: "example.org", headers: all}), SenderPartly},
		"a parent domain":                {sign(strings.Replace(plain, "guest@example.org", "guest@mail.example.org", 1), signer{domain: "example.org", headers: all}), ""},
		"Google for a customer":          {sign(plain, signer{domain: "example-org.20230601.gappssmtp.com", headers: all}), Provider},
		"Google for another customer":    {sign(plain, signer{domain: "other-org.20230601.gappssmtp.com", headers: all}), ""},
		"Microsoft":                      {sign(plain, signer{domain: "contoso.onmicrosoft.com", headers: all}), Provider},
		"a name below Microsoft's":       {sign(plain, signer{domain: "a.contoso.onmicrosoft.com", headers: all}), ""},
		"Apple for me.com":               {sign(strings.Replace(plain, "guest@example.org", "guest@me.com", 1), signer{domain: "icloud.com", headers: all}), Provider},
		"Apple for others":               {sign(plain, signer{domain: "icloud.com", headers: all}), ""},
		"changed text":                   {strings.Replace(sign(plain, signer{domain: "example.org", headers: all}), "Dinner", "Lunchs", 1), ""},
		"a second From in front":         {"From: x@evil.test\r\n" + sign(plain, signer{domain: "example.org", headers: all}), ""},
		"a second From, oddly written":   {"From : x@evil.test\r\n" + sign(plain, signer{domain: "example.org", headers: all}), ""},
		"a second Content-Type":          {"Content-Type: text/plain\r\n" + sign(plain, signer{domain: "example.org", headers: all}), ""},
		"two senders":                    {sign(strings.Replace(plain, "Guest <guest@example.org>", "guest@example.org, b@example.org", 1), signer{domain: "example.org", headers: all}), ""},
		"behind twelve others":           {junk + sign(plain, signer{domain: "example.org", headers: all}), Sender},
		"provider behind twelve others":  {junk + sign(plain, signer{domain: "contoso.onmicrosoft.com", headers: all}), ""},
		"provider first, then the owner": {sign(sign(plain, signer{domain: "example.org", headers: all}), signer{domain: "contoso.onmicrosoft.com", headers: all}), Sender},
	} {
		t.Run(name, func(t *testing.T) {
			from, proof := CheckSender(t.Context(), []byte(c.mail), lookup)
			if proof != c.want || (from == "") != (c.want == "") {
				t.Fatalf("%q by %q", from, proof)
			}
		})
	}
	huge := "DKIM-Signature: v=1; d=example.org; x=" + strings.Repeat("a", maxSignature) + "\r\n"
	if _, proof := CheckSender(t.Context(), []byte(strings.Repeat(huge, 12)+sign(plain, signer{domain: "example.org", headers: all})), lookup); proof != Sender {
		t.Errorf("behind twelve huge ones: %q", proof)
	}
	signed := sign(plain, signer{domain: "example.org", headers: all})
	withLength := strings.Replace(signed, "v=1;", "v=1; l=10;", 1)
	if _, proof := CheckSender(t.Context(), []byte(withLength), lookup); proof != "" {
		t.Error("a signature over a part of the body counted")
	}
	if _, proof := CheckSender(t.Context(), []byte(signed), func(string) ([]string, error) { return nil, errors.New("timeout") }); proof != "" {
		t.Error("counted without DNS")
	}
}

// The name beside the address may be written in any way. More than one address in any form isn't
// one sender.
func TestOneSender(t *testing.T) {
	for value, want := range map[string]string{
		"guest@example.org":                                      "guest@example.org",
		"Guest@Example.org (Guest, away)":                        "guest@example.org",
		"<guest@example.org>":                                    "guest@example.org",
		"=?koi8-r?B?98HT0Q==?= <guest@example.org>":              "guest@example.org",
		"=?x-unknown?Q?a?= <guest@example.org>":                  "guest@example.org",
		"=?utf-8?B?!!?= <guest@example.org>":                     "guest@example.org",
		"J\xf6rg <guest@example.org>":                            "guest@example.org",
		`"Guest, \"A\"; <x@evil.test>:" <guest@example.org>`:     "guest@example.org",
		"Guest <guest@example.org> (a (nested \\) one))":         "guest@example.org",
		"Guest <guest@example.org>, b@example.org":               "",
		", guest@example.org":                                    "",
		"guest@example.org,":                                     "",
		"Friends: guest@example.org;":                            "",
		"Friends:;":                                              "",
		"Guest <guest@example.org> <b@example.org>":              "",
		"Guest <guest@example.org> x":                            "",
		"Guest <guest@example.org":                               "",
		`"Guest <guest@example.org>`:                             "",
		"(Guest <guest@example.org>":                             "",
		`"guest"@example.org`:                                    "",
		"gu(x)est@example.org":                                   "",
		"guest @example.org":                                     "",
		"guest@example.org\x00":                                  "",
		strings.Repeat("g", 243) + "@example.org <guest@a.test>": "guest@a.test",
		strings.Repeat("g", 243) + "@example.org":                "",
		"": "",
	} {
		if got := oneSender(value); got != want {
			t.Errorf("%q: %q", value, got)
		}
	}
}

func TestMentions(t *testing.T) {
	for raw, want := range map[string]bool{
		"Content-Type: Text/Calendar":    true,
		"Content-Type: APPLICATION/ICS":  true,
		`name="Invite.ICS"`:              true,
		"text/calenda":                   false,
		"xt/calendar and tion/ics":       false,
		"/ics .ic / .":                   false,
		"text/plain a.b/c text/calendar": true,
		"":                               false,
	} {
		if got := Mentions([]byte(raw)); got != want {
			t.Errorf("%q: %v", raw, got)
		}
	}
}

func FuzzFind(f *testing.F) {
	f.Add([]byte(mixed(part("text/calendar; method=REPLY", "", crlf(replyICS)))))
	f.Add([]byte(mixed(part("text/calendar; method=REQUEST", "", crlf(requestICS)))))
	f.Fuzz(func(t *testing.T, raw []byte) {
		o, code := Find(t.Context(), raw)
		if code != None && code != TooLarge && code != Unreadable && !Mentions(raw) {
			t.Fatalf("%q for a mail that mentions no calendar", code)
		}
		if o == nil {
			return
		}
		if !Mentions(raw) {
			t.Fatal("the cheap look misses a calendar part")
		}
		s, code := o.Skeleton(t.Context())
		if code != None {
			return
		}
		// The skeleton of a skeleton is itself, for all but an answer, whose guest it leaves out.
		if o.Method == "REPLY" {
			return
		}
		again, code := meeting(t.Context(), s, o.Method)
		if code != None {
			t.Fatalf("the skeleton doesn't read: %q\n%s", code, s)
		}
		if twice, _ := again.Skeleton(t.Context()); !bytes.Equal(twice, s) {
			t.Fatalf("not stable:\n%s\n%s", s, twice)
		}
	})
}
