package calpart

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The words of a calendar mail (contract 3d). KyCalendar's page shows the same text before it is
// sent, from a copy of this file, so it uses nothing from the rest of KyPost, and every change here is
// a change of the shared examples too.

// maxSubjectTitle bounds the event's title in a subject, in characters.
const maxSubjectTitle = 120

// maxListedDates bounds the changed dates a mail names one by one.
const maxListedDates = 10

type answer struct{ subject, lead string }

var answers = map[string]answer{
	"ACCEPTED":  {"Accepted", " has accepted your invitation."},
	"TENTATIVE": {"Maybe", " may come: the answer to your invitation is Maybe."},
	"DECLINED":  {"Declined", " has declined your invitation."},
}

// Text is the subject and the readable text of the mail that carries o. changed: the organizer's page
// says this person was invited to the event before; it only matters for a REQUEST.
func (o *Outgoing) Text(changed bool) (subject, text string) {
	e := o.event
	title := clean(e.first("SUMMARY").value)
	if title == "" {
		title = "(no title)"
	}
	who := e.first("ORGANIZER")
	if o.Method == "REPLY" {
		who = e.first("ATTENDEE")
	}
	sender := mailto(who.value)
	if name := cleanText(who.param("CN")); name != "" && !strings.EqualFold(name, sender) {
		sender = name + " (" + sender + ")"
	}
	lines := []string{}
	add := func(label, value string) {
		if value != "" {
			lines = append(lines, label+": "+value)
		}
	}
	block := func(label, value string) {
		value = strings.TrimSpace(strings.Map(visible, unescape(value)))
		if value == "" {
			return
		}
		lines = append(lines, "", label+":")
		for _, l := range strings.Split(value, "\n") {
			lines = append(lines, strings.TrimRight("  "+l, " \t"))
		}
	}
	switch o.Method {
	case "REPLY":
		a := answers[who.param("PARTSTAT")]
		subject = a.subject
		lines = append(lines, sender+a.lead, "")
		add("What", title)
		add("When", e.when())
		if p := e.first("RECURRENCE-ID"); p.name != "" {
			add("Only for", span(p, property{}, ""))
		}
		block("Note", e.first("COMMENT").value)
	case "CANCEL":
		subject = "Cancelled"
		lines = append(lines, sender+" has cancelled this event for you.", "")
		add("What", title)
		add("When", e.when())
		add("Repeats", e.repeats())
		lines = append(lines, "", "Your calendar program can take it out of your calendar.")
	default:
		subject = "Invitation"
		lead, hint := " invites you to an event.", "To answer, use your mail program's own button, such as Yes or Accept. You can also reply to this mail."
		if changed {
			subject = "Changed"
			lead, hint = " has changed an event you are invited to.", "This replaces the earlier invitation. "+hint
		}
		lines = append(lines, sender+lead, "")
		add("What", title)
		add("When", e.when())
		add("Repeats", e.repeats())
		if e.first("STATUS").value == "TENTATIVE" {
			add("Status", "not confirmed yet")
		}
		add("Where", clean(e.first("LOCATION").value))
		add("Join", clean(e.first("CONFERENCE").value))
		add("Link", clean(e.first("URL").value))
		if dates := o.changedDates(); len(dates) > 0 {
			lines = append(lines, "", "Different dates:")
			lines = append(lines, dates...)
		}
		// Before the description, which could say anything.
		lines = append(lines, "", hint)
		block("Description", e.first("DESCRIPTION").value)
	}
	if t := []rune(title); len(t) > maxSubjectTitle {
		title = strings.TrimSpace(string(t[:maxSubjectTitle])) + "…"
	}
	return subject + ": " + title, strings.Join(lines, "\r\n") + "\r\n"
}

// changedDates names the dates that aren't like the rest of the series. Calendar puts the newest of each kind
// first (EXDATE, and the changed dates), so what this mail is about is among those named.
func (o *Outgoing) changedDates() []string {
	each := func(name, label string) (out []string) {
		for _, p := range o.event.props {
			if p.name != name {
				continue
			}
			for _, v := range strings.Split(p.value, ",") {
				one := property{params: p.params, value: v}
				if start, period, ok := strings.Cut(v, "/"); ok {
					one.value = start
					if strings.HasPrefix(period, "P") {
						out = append(out, "  "+label+span(one, property{}, period))
					} else {
						out = append(out, "  "+label+span(one, property{params: p.params, value: period}, ""))
					}
					continue
				}
				out = append(out, "  "+label+span(one, property{}, ""))
			}
		}
		return out
	}
	kinds := [][]string{each("EXDATE", "Not on "), each("RDATE", "Also on "), nil}
	for _, d := range o.dates {
		line := "  " + span(d.first("RECURRENCE-ID"), property{}, "") + " is now " + d.when()
		for _, x := range []struct{ name, label string }{{"SUMMARY", "What"}, {"LOCATION", "Where"}} {
			if v := clean(d.first(x.name).value); v != "" && v != clean(o.event.first(x.name).value) {
				line += ", " + x.label + ": " + v
			}
		}
		kinds[2] = append(kinds[2], line)
	}
	more := len(slices.Concat(kinds...)) - maxListedDates
	for range more { // from the longest, so every kind keeps its first
		i := 0
		for j := range kinds {
			if len(kinds[j]) > len(kinds[i]) {
				i = j
			}
		}
		kinds[i] = kinds[i][:len(kinds[i])-1]
	}
	out := slices.Concat(kinds...)
	if more > 0 {
		out = append(out, "  and "+strconv.Itoa(more)+" more. Your calendar program shows them.")
	}
	return out
}

// clean is a TEXT value on one line.
func clean(v string) string { return cleanText(unescape(v)) }

func cleanText(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r = visible(r); r == '\n' {
			return ' '
		}
		return r
	}, s)), " ")
}

// visible drops what could hide or turn around text: control characters and direction marks.
func visible(r rune) rune {
	switch {
	case r == '\n', r == '\u2028', r == '\u2029':
		return '\n'
	case r == '\t':
		return ' '
	case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r):
		return -1
	}
	return r
}

// moment is a date or time as it is written, with the name of its zone.
type moment struct {
	at     time.Time // the clock's numbers, whatever the zone
	allDay bool
	zone   string // as it is shown; "" for a time without one
}

func readMoment(v, zone string) (moment, bool) {
	for _, f := range []string{"20060102", "20060102T150405", "20060102T150405Z"} {
		if at, err := time.Parse(f, v); err == nil {
			if strings.HasSuffix(f, "Z") {
				zone = "UTC"
			}
			return moment{at, f == "20060102", cleanText(zone)}, true
		}
	}
	return moment{}, false
}

func (e *component) when() string {
	return span(e.first("DTSTART"), e.first("DTEND"), e.first("DURATION").value)
}

const (
	dayForm  = "Monday 2 January 2006"
	timeForm = "15:04"
)

// span words a time and its end or length. The clock's numbers are taken as written: a length stays
// a length, so nothing has to be worked out over a change of the clock. In the hour that repeats in
// autumn an end can read earlier than its start; it is left out.
func span(start, end property, length string) string {
	if start.name == "" && start.value == "" {
		return ""
	}
	s, ok := readMoment(start.value, start.param("TZID"))
	if !ok {
		return ""
	}
	e, hasEnd := readMoment(end.value, end.param("TZID"))
	hasEnd = hasEnd && e.allDay == s.allDay
	out := s.at.Format(dayForm)
	if s.allDay {
		if last := e.at.AddDate(0, 0, -1); hasEnd && last.After(s.at) {
			out += " to " + last.Format(dayForm)
		}
		if length != "" {
			out += ", for " + lengthWords(length)
		}
		return out + " (all day)"
	}
	zone := func(m moment) string {
		if m.zone == "" {
			return ""
		}
		return " (" + m.zone + ")"
	}
	out += ", " + s.at.Format(timeForm)
	switch {
	case hasEnd && (e.zone != s.zone || e.at.After(s.at)):
		if e.zone != s.zone {
			out += zone(s)
		}
		out += " to "
		if e.at.Format(dayForm) != s.at.Format(dayForm) {
			out += e.at.Format(dayForm) + ", "
		}
		out += e.at.Format(timeForm) + zone(e)
	case length != "" && strings.Trim(length, "PT0WDHMS") != "":
		out += zone(s) + ", for " + lengthWords(length)
	default:
		out += zone(s)
	}
	return out
}

// lengthWords words a DURATION: "1 hour and 30 minutes".
func lengthWords(v string) string {
	units := map[byte]string{'W': "week", 'D': "day", 'H': "hour", 'M': "minute", 'S': "second"}
	var out []string
	n := 0
	for i := range len(v) {
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			n = n*10 + int(c-'0')
		case units[c] != "":
			if n > 0 {
				out = append(out, count(n, units[c]))
			}
			n = 0
		}
	}
	return and(out)
}

func count(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

func and(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

var (
	repeatUnits = map[string]string{"DAILY": "day", "WEEKLY": "week", "MONTHLY": "month", "YEARLY": "year"}
	weekdays    = []string{"MO", "TU", "WE", "TH", "FR", "SA", "SU"}
	dayNames    = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
)

// repeats words the common rules; every other one is left to the guest's calendar program, rather
// than worded wrongly.
func (e *component) repeats() string {
	rule := e.first("RRULE").value
	if rule == "" {
		return ""
	}
	const other = "yes. Your calendar program shows the dates."
	start, _ := readMoment(e.first("DTSTART").value, e.first("DTSTART").param("TZID"))
	parts := map[string]string{}
	for _, p := range strings.Split(rule, ";") {
		k, v, _ := strings.Cut(p, "=")
		if parts[k] != "" {
			return other
		}
		parts[k] = v
	}
	unit := repeatUnits[parts["FREQ"]]
	if unit == "" {
		return other
	}
	out := "every " + unit
	if v := parts["INTERVAL"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 999 {
			return other
		}
		if n > 1 {
			out = "every " + count(n, unit)
		}
	}
	if v := parts["BYDAY"]; v != "" {
		days := strings.Split(v, ",")
		var names []string
		for i, d := range weekdays {
			if slices.Contains(days, d) {
				names = append(names, dayNames[i])
			}
		}
		if unit != "week" || len(names) != len(days) {
			return other
		}
		out += " on " + and(names)
	}
	if v := parts["BYMONTHDAY"]; v != "" && (unit != "month" && unit != "year" || v != strconv.Itoa(start.at.Day())) {
		return other
	}
	if v := parts["BYMONTH"]; v != "" && (unit != "year" || v != strconv.Itoa(int(start.at.Month()))) {
		return other
	}
	if v := parts["COUNT"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 99999 || parts["UNTIL"] != "" {
			return other
		}
		out += ", " + count(n, "time")
	}
	if v := parts["UNTIL"]; v != "" {
		until, ok := readMoment(v, "")
		if !ok {
			return other
		}
		// The rule's end is in UTC; the last day is the one on the event's own clock.
		if until.zone == "UTC" && start.zone != "UTC" {
			zone, err := time.LoadLocation(start.zone)
			if err != nil || start.zone == "" || start.zone == "Local" {
				return other
			}
			until.at = until.at.In(zone)
		}
		out += ", until " + until.at.Format("2 January 2006")
	}
	for k := range parts {
		if !slices.Contains([]string{"FREQ", "INTERVAL", "BYDAY", "BYMONTHDAY", "BYMONTH", "COUNT", "UNTIL", "WKST"}, k) {
			return other
		}
	}
	return out
}
