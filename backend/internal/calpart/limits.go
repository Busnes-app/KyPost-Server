package calpart

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// What KyPost's limits (contract 3c) read from an object. KyCalendar has the other files, not this one.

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
