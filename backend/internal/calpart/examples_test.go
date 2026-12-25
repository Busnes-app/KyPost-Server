package calpart

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The mail parts of the examples shared with KyCalendar give exactly the skeleton or the code named
// there: the recipient's browser cuts the same skeleton and compares it byte by byte.
func TestSharedExamples(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/calendar-sealed-send-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples struct {
		Skeletons []struct {
			Name, From, Code string
			Parts            []struct {
				Type, Method, Charset string
				Lines                 []string
				Base64                []byte
			}
			Skeleton []string
		}
		Invitations []struct {
			Name, Method, From, Organizer string
			Proof                         Proof
			Recorded                      bool
		}
	}
	if err := json.Unmarshal(raw, &examples); err != nil || len(examples.Skeletons) == 0 || len(examples.Invitations) == 0 {
		t.Fatal(len(examples.Skeletons), len(examples.Invitations), err)
	}
	for _, x := range examples.Invitations {
		t.Run(x.Name, func(t *testing.T) {
			ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:" + x.Method + "\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20261225T120000Z\r\n" +
				"DTSTART:20270113T100000Z\r\nORGANIZER:" + x.Organizer + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
			o, code := Find(t.Context(), []byte(mixed(part("text/calendar; method="+x.Method, "", ics))))
			if o == nil {
				t.Fatal(code)
			}
			if got := o.Recorded(x.From, x.Proof); got != x.Recorded {
				t.Fatalf("recorded %v, want %v", got, x.Recorded)
			}
		})
	}
	for _, x := range examples.Skeletons {
		t.Run(x.Name, func(t *testing.T) {
			var parts []string
			for _, p := range x.Parts {
				kind := p.Type + "; charset=" + p.Charset
				if p.Method != "" {
					kind += "; method=" + p.Method
				}
				body := string(p.Base64)
				if body == "" {
					body = strings.Join(p.Lines, "\r\n") + "\r\n"
				}
				parts = append(parts, part(kind, "base64", b64(body)))
			}
			o, code := Find(t.Context(), []byte(mixed(parts...)))
			var got []byte
			if o != nil {
				if got, code = o.Skeleton(t.Context()); o.Method == "REPLY" && o.Attendee != x.From {
					code = NotAMeeting // as the receiving process compares it
				}
			}
			if string(code) != x.Code {
				t.Fatalf("code %q, want %q", code, x.Code)
			}
			if want := strings.Join(x.Skeleton, "\r\n") + "\r\n"; code == None && string(got) != want {
				t.Fatalf("got\n%s\nwant\n%s", got, want)
			}
		})
	}
}
