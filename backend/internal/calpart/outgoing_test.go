package calpart

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type outgoingExample struct {
	Name, Method, From, Recipient string
	Lines                         []string
	Changes                       []struct{ Name, Find, Put, Answer string }
}

func outgoingExamples(t *testing.T) map[string]outgoingExample {
	t.Helper()
	raw, err := os.ReadFile("../../../testdata/calendar-sealed-send-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Objects []outgoingExample }
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Objects) != 5 {
		t.Fatal(len(file.Objects), err)
	}
	out := map[string]outgoingExample{}
	for _, o := range file.Objects {
		out[o.Name] = o
	}
	return out
}

// Every object of the shared examples gets the answer named there.
func TestCheckOutgoingSharedExamples(t *testing.T) {
	for _, x := range outgoingExamples(t) {
		ics := strings.Join(x.Lines, "\r\n") + "\r\n"
		if _, code := CheckOutgoing([]byte(ics), x.Method, x.From, x.Recipient); code != None {
			t.Errorf("%s: %s", x.Name, code)
		}
		for _, c := range x.Changes {
			if _, code := CheckOutgoing([]byte(strings.Replace(ics, c.Find, c.Put, 1)), x.Method, x.From, x.Recipient); string(code) != c.Answer {
				t.Errorf("%s, %s: %q, want %q", x.Name, c.Name, code, c.Answer)
			}
		}
	}
}

// Text nobody would look for can't travel in the object's own structure either.
func TestCheckOutgoingRefusesHiddenText(t *testing.T) {
	x := outgoingExamples(t)["request"]
	ics := strings.Join(x.Lines, "\r\n") + "\r\n"
	for name, c := range map[string][2]string{
		"parameter on BEGIN":         {"BEGIN:VEVENT", "BEGIN;X-A=b:VEVENT"},
		"parameter on END":           {"END:VEVENT", "END;X-A=b:VEVENT"},
		"parameter on a plain line":  {"UID:", "UID;X-A=b:"},
		"parameter twice":            {"ORGANIZER;CN=", "ORGANIZER;CN=Eve;CN="},
		"two values":                 {"CN=Anna Beispiel", "CN=Anna,Eve"},
		"text as a time":             {"DTSTAMP:20261225T090000Z", "DTSTAMP:hello"},
		"text as a length":           {"DTEND;TZID=Europe/Berlin:20270112T130000", "DURATION:hello"},
		"no such day":                {"20270112T120000", "20270231T120000"},
		"text as an extra date":      {"STATUS:", "RDATE:hello\r\nSTATUS:"},
		"text as a rule":             {"STATUS:", "RRULE:FREQ=DAILY;hello\r\nSTATUS:"},
		"UTC and a zone":             {"20270112T120000", "20270112T120000Z"},
		"a day called a time":        {"DTSTART;TZID=Europe/Berlin:20270112T120000", "DTSTART;TZID=Europe/Berlin:20270112"},
		"another VALUE":              {"DTSTART;TZID", "DTSTART;VALUE=TEXT;TZID"},
		"control character":          {"SUMMARY:Lunch", "SUMMARY:Lun\x07ch"},
		"bare line end":              {"SUMMARY:Lunch", "SUMMARY:Lunch\nX-A:b"},
		"empty line":                 {"SUMMARY:Lunch\r\n", "SUMMARY:Lunch\r\n\r\n"},
		"a rule's own X- line":       {"TZOFFSETTO:+0100", "TZOFFSETTO:+0100\r\nX-A:b"},
		"the event twice":            {"END:VCALENDAR", ics[strings.Index(ics, "BEGIN:VEVENT"):]},
		"zone twice":                 {"BEGIN:VEVENT", ics[strings.Index(ics, "BEGIN:VTIMEZONE"):strings.Index(ics, "BEGIN:VEVENT")] + "BEGIN:VEVENT"},
		"a line without a value":     {"SUMMARY:Lunch", "SUMMARY"},
		"too large":                  {"SUMMARY:Lunch", "SUMMARY:" + strings.Repeat("a", MaxOutgoing)},
		"nothing after the calendar": {"END:VCALENDAR\r\n", "END:VCALENDAR"},
	} {
		changed := strings.Replace(ics, c[0], c[1], 1)
		if changed == ics {
			t.Errorf("%s: nothing changed", name)
		}
		if _, code := CheckOutgoing([]byte(changed), x.Method, x.From, x.Recipient); code != BadICS {
			t.Errorf("%s: %q", name, code)
		}
	}
}
