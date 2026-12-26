package calpart

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

type outgoingExample struct {
	Name, Method, From, Recipient string
	Lines                         []string
	Changes                       []struct{ Name, Find, Put, Answer string }
}

// sharedFile reads the examples KyCalendar has too.
func sharedFile(t *testing.T, into any) {
	t.Helper()
	raw, err := os.ReadFile("../../../testdata/calendar-sealed-send-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func outgoingExamples(t *testing.T) map[string]outgoingExample {
	t.Helper()
	var file struct{ Objects []outgoingExample }
	if sharedFile(t, &file); len(file.Objects) != 5 {
		t.Fatal(len(file.Objects))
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
		if _, code := CheckOutgoing(t.Context(), []byte(ics), x.Method, x.From, x.Recipient); code != None {
			t.Errorf("%s: %s", x.Name, code)
		}
		for _, c := range x.Changes {
			if _, code := CheckOutgoing(t.Context(), []byte(strings.Replace(ics, c.Find, c.Put, 1)), x.Method, x.From, x.Recipient); string(code) != c.Answer {
				t.Errorf("%s, %s: %q, want %q", x.Name, c.Name, code, c.Answer)
			}
		}
	}
}

// Every mail of the shared examples reads as written there: KyCalendar's page showed the same.
func TestTextSharedExamples(t *testing.T) {
	var file struct {
		Mails []struct {
			Name, Object, Record, Subject, Answer string
			Changes                               []struct{ Find, Put string }
			Text                                  []string
		}
	}
	if sharedFile(t, &file); len(file.Mails) == 0 {
		t.Fatal("no mails")
	}
	objects := outgoingExamples(t)
	for _, m := range file.Mails {
		if m.Answer != "" {
			continue // the record is wrong, not the object
		}
		x := objects[m.Object]
		ics := strings.Join(x.Lines, "\r\n") + "\r\n"
		for _, c := range m.Changes {
			if strings.Count(ics, c.Find) != 1 {
				t.Errorf("%s: %q doesn't stand there once", m.Name, c.Find)
			}
			ics = strings.Replace(ics, c.Find, c.Put, 1)
		}
		o, code := CheckOutgoing(t.Context(), []byte(ics), x.Method, x.From, x.Recipient)
		if code != None {
			t.Errorf("%s: %s", m.Name, code)
			continue
		}
		if subject, text := o.Text(m.Record == "changed"); subject != m.Subject || text != strings.Join(m.Text, "\r\n")+"\r\n" {
			t.Errorf("%s:\n%s\n%s", m.Name, subject, text)
		}
	}
}

// Every signed mail of the shared examples proves what is written there.
func TestCheckSenderSharedExamples(t *testing.T) {
	var file struct {
		Senders struct {
			DNS   map[string]string
			Mails []struct {
				Name, From string
				Proof      Proof
				Lines      []string
			}
		}
	}
	if sharedFile(t, &file); len(file.Senders.Mails) == 0 {
		t.Fatal("no mails")
	}
	lookup := func(name string) ([]string, error) {
		if v := file.Senders.DNS[name]; v != "" {
			return []string{v}, nil
		}
		return nil, nil
	}
	for _, m := range file.Senders.Mails {
		from, proof := CheckSender(t.Context(), []byte(strings.Join(m.Lines, "\r\n")+"\r\n"), lookup)
		if proof != m.Proof || proof != "" && from != m.From {
			t.Errorf("%s: %q by %q, want %q", m.Name, from, proof, m.Proof)
		}
		// The keys named beforehand are enough for the same answer.
		raw := []byte(strings.Join(m.Lines, "\r\n") + "\r\n")
		names := SenderKeys(t.Context(), raw)
		named := func(name string) ([]string, error) {
			if !slices.Contains(names, strings.ToLower(name)) {
				return nil, errors.New("not named")
			}
			return lookup(name)
		}
		if _, again := CheckSender(t.Context(), raw, named); again != proof {
			t.Errorf("%s: %q with the keys %q alone, want %q", m.Name, again, names, proof)
		}
	}
}

// Text nobody would look for can't travel in the object's own structure either.
func TestCheckOutgoingRefusesHiddenText(t *testing.T) {
	x := outgoingExamples(t)["request"]
	ics := strings.Join(x.Lines, "\r\n") + "\r\n"
	period := strings.Replace(ics, "STATUS:", "RDATE;VALUE=PERIOD:20270113T120000Z/PT1H30M,20270114T120000Z/20270114T130000Z\r\nSTATUS:", 1)
	if _, code := CheckOutgoing(t.Context(), []byte(period), x.Method, x.From, x.Recipient); code != None {
		t.Error("extra dates as periods:", code)
	}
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
		"no length":                  {"DTEND;TZID=Europe/Berlin:20270112T130000", "DURATION:PT0S"},
		"a length without a number":  {"DTEND;TZID=Europe/Berlin:20270112T130000", "DURATION:PT"},
		"a day as a time's end":      {"DTEND;TZID=Europe/Berlin:20270112T130000", "DTEND;VALUE=DATE:20270113"},
		"a period that never ends":   {"STATUS:", "RDATE;VALUE=PERIOD:20270113T120000Z/P99999999999D\r\nSTATUS:"},
		"a period without a length":  {"STATUS:", "RDATE;VALUE=PERIOD:20270113T120000Z/PT0M\r\nSTATUS:"},
		"a period to no such day":    {"STATUS:", "RDATE;VALUE=PERIOD:20270113T120000Z/20270231T120000Z\r\nSTATUS:"},
		"a period left out":          {"STATUS:", "EXDATE;VALUE=PERIOD:20270113T120000Z/PT1H\r\nSTATUS:"},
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
		if _, code := CheckOutgoing(t.Context(), []byte(changed), x.Method, x.From, x.Recipient); code != BadICS {
			t.Errorf("%s: %q", name, code)
		}
	}
}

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
