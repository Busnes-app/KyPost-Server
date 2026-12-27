package calpart

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// exampleSignature is how a signature of an example mail is made: the domain, the header names in
// their order, how long it holds and a tag of its own.
type exampleSignature struct {
	D, Tag string
	H      []string
	Days   int
}

// sign gives the DKIM-Signature field for raw (simple/simple). A name that stands more often in H
// than in the mail signs that there is no further one.
func (x exampleSignature) sign(raw string, key ed25519.PrivateKey) string {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	var fields []string
	for line := range strings.SplitSeq(head, "\r\n") {
		if n := len(fields); n > 0 && strings.TrimLeft(line, "\t ") != line {
			fields[n-1] += "\r\n" + line
		} else {
			fields = append(fields, line)
		}
	}
	signed := sha256.New()
	for _, name := range x.H {
		for i, f := range slices.Backward(fields) {
			if n, _, _ := strings.Cut(f, ":"); strings.EqualFold(n, name) {
				signed.Write([]byte(f + "\r\n"))
				fields = slices.Delete(fields, i, i+1)
				break
			}
		}
	}
	sum, now := sha256.Sum256([]byte(body)), time.Now().Unix()
	sig := fmt.Sprintf("DKIM-Signature: v=1; a=ed25519-sha256; c=simple/simple; d=%s; s=test; t=%d;", x.D, now)
	if x.Days > 0 {
		sig += fmt.Sprintf(" x=%d;", now+int64(x.Days)*24*3600)
	}
	if x.Tag != "" {
		sig += " " + x.Tag + ";"
	}
	sig += "\r\n h=" + strings.Join(x.H, ":\r\n ") + ";\r\n bh=" + base64.StdEncoding.EncodeToString(sum[:]) + ";\r\n b="
	signed.Write([]byte(sig))
	return sig + base64.StdEncoding.EncodeToString(ed25519.Sign(key, signed.Sum(nil))) + "\r\n"
}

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
		Mails []struct {
			Name       string
			CalendarOf string `json:"calendar_of"`
			Signatures []exampleSignature
			Proof      Proof
			Lines      []string
		} `json:"arrived_mails"`
	}
	if err := json.Unmarshal(raw, &examples); err != nil || len(examples.Skeletons) == 0 || len(examples.Invitations) == 0 || len(examples.Mails) == 0 {
		t.Fatal(len(examples.Skeletons), len(examples.Invitations), len(examples.Mails), err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	lookup := func(string) ([]string, error) {
		return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}, nil
	}
	for _, x := range examples.Mails {
		t.Run(x.Name, func(t *testing.T) {
			raw, fields := strings.Join(x.Lines, "\r\n")+"\r\n", ""
			for _, s := range x.Signatures {
				fields += s.sign(raw, key)
			}
			if !Mentions([]byte(raw)) {
				t.Error("the first look finds no calendar part")
			}
			from, proof := CheckSender(t.Context(), []byte(fields+raw), lookup)
			if proof != x.Proof {
				t.Fatalf("proof %q, want %q", proof, x.Proof)
			}
			o, code := Find(t.Context(), []byte(fields+raw))
			if o == nil || o.Attendee != from {
				t.Fatal(o, code, from)
			}
			got, code := o.Skeleton(t.Context())
			for _, s := range examples.Skeletons {
				if s.Name == x.CalendarOf && string(got) == strings.Join(s.Skeleton, "\r\n")+"\r\n" {
					return
				}
			}
			t.Fatalf("not the skeleton of %q: %q\n%s", x.CalendarOf, code, got)
		})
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
