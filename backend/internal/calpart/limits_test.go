package calpart

import (
	"strings"
	"testing"
	"time"
)

func TestOutgoingEnds(t *testing.T) {
	for name, c := range map[string]struct {
		times, want string
		repeats     bool
	}{
		"end":          {"DTSTART:20270112T120000Z|DTEND:20270112T130000Z", "2027-01-12T13:00:00Z", false},
		"length":       {"DTSTART:20270112T120000Z|DURATION:P1DT2H30M", "2027-01-13T14:30:00Z", false},
		"start alone":  {"DTSTART:20270112T120000Z", "2027-01-12T12:00:00Z", false},
		"a day":        {"DTSTART;VALUE=DATE:20270112", "2027-01-13T12:00:00Z", false},
		"days":         {"DTSTART;VALUE=DATE:20270112|DTEND;VALUE=DATE:20270115", "2027-01-15T12:00:00Z", false},
		"days, length": {"DTSTART;VALUE=DATE:20270112|DURATION:P1W", "2027-01-19T12:00:00Z", false},
		"rule":         {"DTSTART:20270112T120000Z|RRULE:FREQ=DAILY", "2027-01-12T12:00:00Z", true},
		"more dates":   {"DTSTART:20270112T120000Z|RDATE:20270113T120000Z", "2027-01-12T12:00:00Z", true},
	} {
		ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:u\r\nSEQUENCE:0\r\nDTSTAMP:20261225T090000Z\r\n" + strings.ReplaceAll(c.times, "|", "\r\n") +
			"\r\nSTATUS:CONFIRMED\r\nORGANIZER:mailto:a@example.test\r\nATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:b@outside.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
		o, code := CheckOutgoing(t.Context(), []byte(ics), "REQUEST", "a@example.test", "b@outside.test")
		if code != None {
			t.Fatal(name, code)
		}
		if end, repeats := o.Ends(); end.Format(time.RFC3339) != c.want || repeats != c.repeats {
			t.Errorf("%s: %s %v", name, end, repeats)
		}
		if uid, organizer := Meeting(t.Context(), []byte(ics)); uid != "u" || organizer != "a@example.test" {
			t.Error(name, uid, organizer)
		}
	}
}
