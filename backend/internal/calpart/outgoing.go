package calpart

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MaxOutgoing bounds an object KyCalendar's browser sealed for one guest (contract 2).
const MaxOutgoing = 40960

// What an outgoing object is refused with.
const (
	BadICS       Code = "bad_ics"
	BadRecipient Code = "bad_recipient"
)

// rule says how often a property stands in its component, which parameters it may have, and the
// form of its value (nil: any text).
type rule struct {
	min, max int
	params   []string
	form     *regexp.Regexp
}

const many = 1 << 20

var (
	timeParams = []string{"TZID", "VALUE"}

	formAny      = regexp.MustCompile(`.`)
	formVersion  = regexp.MustCompile(`^2\.0$`)
	formScale    = regexp.MustCompile(`^GREGORIAN$`)
	formNumber   = regexp.MustCompile(`^[0-9]{1,9}$`)
	formStamp    = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
	formTime     = regexp.MustCompile(`^[0-9]{8}(T[0-9]{6}Z?)?$`)
	formTimes    = regexp.MustCompile(`^[0-9]{8}(T[0-9]{6}Z?(/([0-9]{8}T[0-9]{6}Z?|P[0-9WDTHMS]+))?)?(,[0-9]{8}(T[0-9]{6}Z?(/([0-9]{8}T[0-9]{6}Z?|P[0-9WDTHMS]+))?)?)*$`)
	formDates    = regexp.MustCompile(`^[0-9]{8}(T[0-9]{6}Z?)?(,[0-9]{8}(T[0-9]{6}Z?)?)*$`)
	formLocal    = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}$`)
	formDuration = regexp.MustCompile(`^P([0-9]{1,4}W|[0-9]{1,5}D(T([0-9]{1,5}H)?([0-9]{1,5}M)?([0-9]{1,5}S)?)?|T([0-9]{1,5}H)?([0-9]{1,5}M)?([0-9]{1,5}S)?)$`)
	formRepeat   = regexp.MustCompile(`^FREQ=[A-Z]+(;[A-Z]+=[A-Z0-9,+-]+)*$`)
	formOffset   = regexp.MustCompile(`^[+-][0-9]{4}([0-9]{2})?$`)
	formLive     = regexp.MustCompile(`^(CONFIRMED|TENTATIVE)$`)
	formEnded    = regexp.MustCompile(`^CANCELLED$`)
	formTransp   = regexp.MustCompile(`^(OPAQUE|TRANSPARENT)$`)
)

// The tables of contract 2a. A property that isn't named here is refused.
var (
	outCalendar = map[string]rule{"VERSION": {1, 1, nil, formVersion}, "PRODID": {1, 1, nil, formAny},
		"METHOD": {1, 1, nil, formAny}, "CALSCALE": {0, 1, nil, formScale}}
	outRequest = map[string]rule{"UID": {1, 1, nil, formAny}, "SEQUENCE": {1, 1, nil, formNumber}, "DTSTAMP": {1, 1, nil, formStamp},
		"DTSTART": {1, 1, timeParams, formTime}, "ORGANIZER": {1, 1, []string{"CN"}, nil}, "STATUS": {1, 1, nil, formLive},
		"ATTENDEE": {1, 1, []string{"CN", "ROLE", "PARTSTAT", "RSVP", "CUTYPE"}, nil},
		"DTEND":    {0, 1, timeParams, formTime}, "DURATION": {0, 1, nil, formDuration}, "TRANSP": {0, 1, nil, formTransp},
		"SUMMARY": {0, 1, nil, nil}, "LOCATION": {0, 1, nil, nil}, "DESCRIPTION": {0, 1, nil, nil}, "URL": {0, 1, nil, nil},
		"CONFERENCE": {0, 1, []string{"VALUE"}, nil}, "RRULE": {0, 1, nil, formRepeat},
		"RDATE": {0, many, timeParams, formTimes}, "EXDATE": {0, many, timeParams, formDates}, "RECURRENCE-ID": {0, 1, timeParams, formTime}}
	outCancel = with(outRequest, map[string]rule{"STATUS": {1, 1, nil, formEnded}}, "TRANSP", "LOCATION", "DESCRIPTION", "URL", "CONFERENCE")
	outReply  = with(outRequest, map[string]rule{"SEQUENCE": {0, 1, nil, formNumber}, "DTSTART": {0, 1, timeParams, formTime}, "COMMENT": {0, 1, nil, nil}},
		"STATUS", "TRANSP", "LOCATION", "DESCRIPTION", "URL", "CONFERENCE", "RRULE", "RDATE", "EXDATE")
	outZone = map[string]rule{"TZID": {1, 1, nil, formAny}}
	outRule = map[string]rule{"DTSTART": {1, 1, nil, formLocal}, "TZOFFSETFROM": {1, 1, nil, formOffset}, "TZOFFSETTO": {1, 1, nil, formOffset},
		"RRULE": {0, 1, nil, formRepeat}, "RDATE": {0, many, nil, formDates}}
)

func with(base, change map[string]rule, without ...string) map[string]rule {
	out := map[string]rule{}
	for name, r := range base {
		if !slices.Contains(without, name) {
			out[name] = r
		}
	}
	for name, r := range change {
		out[name] = r
	}
	return out
}

// Outgoing is an object that may leave as calendar mail: one event for one person.
type Outgoing struct {
	Method string
	UID    string
	event  *component   // the event, or the first one's series
	dates  []*component // the changed dates of a series
}

// CheckOutgoing reads an opened object and refuses everything contract 2a doesn't name, so nothing
// but this event for this one person can leave.
func CheckOutgoing(ctx context.Context, ics []byte, method, from, recipient string) (*Outgoing, Code) {
	var events map[string]rule
	switch method {
	case "REQUEST":
		events = outRequest
	case "CANCEL":
		events = outCancel
	case "REPLY":
		events = outReply
	}
	if events == nil || len(ics) > MaxOutgoing || !strings.HasSuffix(string(ics), "\r\n") || strings.Contains(string(ics), "\r\n\r\n") {
		return nil, BadICS
	}
	root, code := parse(ctx, ics)
	if code == Busy {
		return nil, Busy
	}
	if code != None || !root.obeys(outCalendar) || root.values("METHOD")[0] != method {
		return nil, BadICS
	}
	o := &Outgoing{Method: method}
	named, defined := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	right := true
	for _, c := range root.children {
		switch c.name {
		case "VTIMEZONE":
			id := c.first("TZID").value
			if !c.obeys(outZone) || len(c.children) == 0 || defined[unescape(id)] {
				return nil, BadICS
			}
			defined[unescape(id)] = true
			for _, r := range c.children {
				if r.name != "STANDARD" && r.name != "DAYLIGHT" || !r.obeys(outRule) || len(r.children) > 0 {
					return nil, BadICS
				}
			}
		case "VEVENT":
			if !c.obeys(events) || len(c.children) > 0 || c.has("DTEND") && c.has("DURATION") || !c.timesOK(named, method) {
				return nil, BadICS
			}
			guest, organizer := c.first("ATTENDEE"), c.first("ORGANIZER")
			switch {
			case method == "REQUEST" && (guest.param("ROLE") != "REQ-PARTICIPANT" || guest.param("PARTSTAT") != "NEEDS-ACTION" || guest.param("RSVP") != "TRUE"),
				method == "REPLY" && answers[guest.param("PARTSTAT")] == (answer{}):
				return nil, BadICS
			case method == "REPLY":
				right = right && mailto(guest.value) == from && mailto(organizer.value) == recipient
			default:
				right = right && mailto(guest.value) == recipient && mailto(organizer.value) == from
			}
			uid, date := c.first("UID").value, c.first("RECURRENCE-ID").line()
			if o.UID != "" && o.UID != uid || seen[date] {
				return nil, BadICS
			}
			o.UID, seen[date] = uid, true
			if date == "" || method == "REPLY" {
				if o.event != nil {
					return nil, BadICS
				}
				o.event = c
			} else {
				o.dates = append(o.dates, c)
			}
		default:
			return nil, BadICS
		}
	}
	if o.event == nil || method == "REPLY" && len(o.dates) > 0 || len(named) != len(defined) {
		return nil, BadICS
	}
	for id := range named {
		if !defined[id] {
			return nil, BadICS
		}
	}
	if !right {
		return nil, BadRecipient
	}
	return o, None
}

// obeys reports whether c holds only the properties of rules, as often, with the parameters and in
// the form named there.
func (c *component) obeys(rules map[string]rule) bool {
	if c.loose {
		return false
	}
	count := map[string]int{}
	for _, p := range c.props {
		r, ok := rules[p.name]
		if count[p.name]++; !ok || count[p.name] > r.max || hasControl(p.value) || r.form != nil && !r.form.MatchString(p.value) {
			return false
		}
		for i, q := range p.params {
			if !slices.Contains(r.params, q.name) || len(q.values) != 1 || hasControl(q.values[0]) ||
				slices.ContainsFunc(p.params[:i], func(k param) bool { return k.name == q.name }) {
				return false
			}
		}
	}
	for name, r := range rules {
		if count[name] < r.min {
			return false
		}
	}
	return true
}

// timesOK checks that the times' parameters fit their values and that each says where its clock
// stands, that an end is of the start's kind and that a length is one, and adds the zones they name.
// Only the date an answer is for is taken as it came.
func (c *component) timesOK(named map[string]bool, method string) bool {
	if c.has("DURATION") && !lengthOK(c.first("DURATION").value) ||
		c.has("DTEND") && (!c.has("DTSTART") || strings.Contains(c.first("DTEND").value, "T") != strings.Contains(c.first("DTSTART").value, "T")) {
		return false
	}
	for _, p := range c.props {
		if !slices.Contains([]string{"DTSTART", "DTEND", "RECURRENCE-ID", "RDATE", "EXDATE"}, p.name) {
			continue
		}
		zone, kind := p.param("TZID"), p.param("VALUE")
		if p.has("TZID") {
			if zone == "" {
				return false
			}
			named[zone] = true
		}
		for _, v := range strings.Split(p.value, ",") {
			want := "DATE-TIME"
			switch {
			case !strings.Contains(v, "T"):
				want = "DATE"
			case strings.Contains(v, "/"):
				want = "PERIOD"
			}
			if kind != want && (want != "DATE-TIME" || p.has("VALUE")) || zone != "" && (want == "DATE" || strings.Contains(v, "Z")) {
				return false
			}
			start, end, period := strings.Cut(v, "/")
			if want != "DATE" && zone == "" && (p.name != "RECURRENCE-ID" || method != "REPLY") {
				if !strings.HasSuffix(start, "Z") || period && !strings.HasPrefix(end, "P") && !strings.HasSuffix(end, "Z") {
					return false
				}
			}
			if _, ok := readMoment(start, zone); !ok {
				return false
			}
			if period && strings.HasPrefix(end, "P") {
				if !lengthOK(end) {
					return false
				}
			} else if period {
				if _, ok := readMoment(end, zone); !ok {
					return false
				}
			}
		}
	}
	return true
}

// lengthOK reports whether v is a length of time that isn't zero.
func lengthOK(v string) bool {
	return formDuration.MatchString(v) && !strings.HasSuffix(v, "T") && strings.ContainsAny(v, "123456789")
}

func (c *component) has(name string) bool {
	return slices.ContainsFunc(c.props, func(p property) bool { return p.name == name })
}

// first is c's property called name, or an empty one.
func (c *component) first(name string) property {
	for _, p := range c.props {
		if p.name == name {
			return p
		}
	}
	return property{}
}

func (p property) has(name string) bool {
	return slices.ContainsFunc(p.params, func(q param) bool { return q.name == name })
}

// param is the value of p's parameter called name, or "".
func (p property) param(name string) string {
	for _, q := range p.params {
		if q.name == name {
			return strings.Join(q.values, ",")
		}
	}
	return ""
}

// line is what p says about a date: its value with the zone.
func (p property) line() string {
	if p.name == "" {
		return ""
	}
	return p.param("TZID") + ":" + p.value
}

var durationParts = regexp.MustCompile(`([0-9]+)([WDHMS])`)

// Ends is when the event is over, and whether it has more than one date. A time that names a zone,
// or none, is read as in the zone where it ends last: this bounds how long KyPost remembers an
// invitation, and no guest sees it.
func (o *Outgoing) Ends() (end time.Time, repeats bool) {
	repeats = o.event.has("RRULE") || o.event.has("RDATE") || len(o.dates) > 0
	p := o.event.first("DTEND")
	if p.name == "" {
		p = o.event.first("DTSTART")
	}
	m, _ := readMoment(p.value, p.param("TZID"))
	end = m.at
	if m.allDay && p.name == "DTSTART" && !o.event.has("DURATION") {
		end = end.AddDate(0, 0, 1)
	}
	for _, d := range durationParts.FindAllStringSubmatch(o.event.first("DURATION").value, -1) {
		n, _ := strconv.Atoi(d[1])
		end = end.Add(time.Duration(n) * map[string]time.Duration{"W": 7 * 24 * time.Hour, "D": 24 * time.Hour, "H": time.Hour, "M": time.Minute, "S": time.Second}[d[2]])
	}
	if !strings.HasSuffix(p.value, "Z") {
		end = end.Add(12 * time.Hour)
	}
	return end, repeats
}

// Meeting names the event of a skeleton: its UID as written, and the organizer.
func Meeting(ctx context.Context, skeleton []byte) (uid, organizer string) {
	root, code := parse(ctx, skeleton)
	if code != None {
		return "", ""
	}
	for _, c := range root.children {
		if c.name == "VEVENT" {
			return c.first("UID").value, mailto(c.first("ORGANIZER").value)
		}
	}
	return "", ""
}
