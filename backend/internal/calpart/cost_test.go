package calpart

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// allocated is how many bytes f takes from the heap.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A mail made of very many tiny pieces costs no more than its size many times over.
func TestCostStaysInProportion(t *testing.T) {
	event := func(param string) []byte {
		return []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART" + param +
			":20270113T100000Z\r\nORGANIZER:mailto:a@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	}
	values := event(";TZID=x" + strings.Repeat(",x", 128000))
	o, code := Parse(t.Context(), values, "REQUEST")
	if code != None {
		t.Fatal(code)
	}
	if n := allocated(func() { _, code = o.Skeleton(t.Context()) }); code != TooLarge || n > 60*MaxObject {
		t.Fatalf("many values: %q, %d bytes", code, n)
	}

	var many strings.Builder
	for i := range 30000 {
		fmt.Fprintf(&many, ";X%x=", i)
	}
	if o, code = Parse(t.Context(), event(many.String()), "REQUEST"); code != None {
		t.Fatal(code)
	}
	if _, code = o.Skeleton(t.Context()); code != None {
		t.Fatalf("many parameters that go: %q", code)
	}

	raw := []byte("From: a@example.test\r\nX-Long: 1\r\n" + strings.Repeat(" \r\n", 43000) + "To: b@example.test\r\n\r\nbody")
	var fields []field
	if n := allocated(func() { fields, _, _ = splitMail(t.Context(), raw) }); n > 60*uint64(len(raw)) {
		t.Fatalf("folds: %d bytes for %d", n, len(raw))
	}
	if len(fields) != 3 || fields[1].value != "1" || !bytes.Equal(slices.Concat(fields[0].raw, fields[1].raw, fields[2].raw), raw[:len(raw)-6]) {
		t.Fatalf("%d fields", len(fields))
	}
	raw = []byte("From: a@example.test\r\nX-Long: 1\r\n" + strings.Repeat(" \r\n", 500000) + "\r\nbody")
	if n := allocated(func() { _, _, code = splitMail(t.Context(), raw) }); code != TooLarge || n > 4*maxHeader {
		t.Fatalf("500,000 folds: %q, %d bytes", code, n)
	}
}

func TestSplitMail(t *testing.T) {
	fields, body, code := splitMail(t.Context(), []byte("Subject : one \r\n two\n\tthree\r\nX\r\n a:b\r\nEmpty:\r\n\r\nrest\r\n"))
	if code != None || string(body) != "rest\r\n" || len(fields) != 3 {
		t.Fatal(code, len(fields), string(body))
	}
	for i, want := range []field{{name: "subject", value: "one two\tthree"}, {name: "x", value: "a:b"}, {name: "empty"}} {
		if fields[i].name != want.name || fields[i].value != want.value {
			t.Errorf("%q: %q", fields[i].name, fields[i].value)
		}
	}
	size := func(n int) string { return "A: " + strings.Repeat("x", n-5) + "\r\n\r\n" }
	for name, c := range map[string]struct {
		raw  string
		want Code
	}{
		"folded first":          {" folded first\r\n\r\n", Unreadable},
		"no end":                {"From: a@b.test\r\n", None},
		"a name not in ASCII":   {"X-\xf6: 1\r\n\r\n", Unreadable},
		"a value not in ASCII":  {"X: \xf6\r\n\r\n", None},
		"a header at the limit": {size(maxHeader), None},
		"one over":              {size(maxHeader + 1), TooLarge},
		"fields at the limit":   {strings.Repeat("A: b\r\n", maxFields) + "\r\n", None},
		"one field over":        {strings.Repeat("A: b\r\n", maxFields+1) + "\r\n", TooLarge},
	} {
		if _, body, code := splitMail(t.Context(), []byte(c.raw)); code != c.want || name != "no end" && c.want == None && body == nil {
			t.Errorf("%s: %q", name, code)
		}
	}
}

// Everything stops with its context: no work goes on for a mail that has already been stored.
func TestEverythingStopsWithItsContext(t *testing.T) {
	raw := []byte(mixed(part("text/calendar; method=REPLY", "", crlf(replyICS))))
	o, code := Find(t.Context(), raw)
	if code != None {
		t.Fatal(code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, code := splitMail(ctx, raw); code != Busy {
		t.Errorf("header: %q", code)
	}
	if _, code := Parse(ctx, o.ICS, "REPLY"); code != Busy {
		t.Errorf("lines: %q", code)
	}
	if _, code := o.Skeleton(ctx); code != Busy {
		t.Errorf("components: %q", code)
	}
	w := walker{ctx: ctx}
	if code := w.part(map[string][]string{"Content-Type": {"multipart/mixed; boundary=b1"}}, stopReader{ctx, bytes.NewReader(raw)}, 1); code != Busy {
		t.Errorf("parts: %q", code)
	}
	if _, code := w.decode("", "", stopReader{ctx, strings.NewReader("x")}); code != Busy {
		t.Errorf("text: %q", code)
	}
}

// signedByHand signs raw (simple/simple), and with length only as much of the body as there is now.
func signedByHand(raw string, key ed25519.PrivateKey, length bool) string {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	sum := sha256.Sum256([]byte(body))
	l := ""
	if length {
		l = fmt.Sprintf(" l=%d;", len(body))
	}
	h := sha256.New()
	for _, name := range []string{"From", "Content-Type", "MIME-Version"} {
		for line := range strings.SplitSeq(head, "\r\n") {
			if strings.HasPrefix(line, name+":") {
				h.Write([]byte(line + "\r\n"))
			}
		}
	}
	sig := "DKIM-Signature: v=1; a=ed25519-sha256; c=simple/simple; d=example.org; s=test;" + l + "\r\n h=From:Content-Type:MIME-Version;\r\n bh=" +
		base64.StdEncoding.EncodeToString(sum[:]) + ";\r\n b="
	h.Write([]byte(sig))
	return sig + base64.StdEncoding.EncodeToString(ed25519.Sign(key, h.Sum(nil))) + "\r\n" + raw
}

// A signature that is right for the length it names still says nothing about what stands behind it.
func TestSignatureOverALengthNeverCounts(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	lookup := func(string) ([]string, error) { return []string{record}, nil }
	plain := mixed(part("text/calendar; method=REPLY", "", crlf(replyICS)))
	for name, c := range map[string]struct {
		mail string
		want Proof
	}{
		"whole":               {signedByHand(plain, key, false), Sender},
		"with l=":             {signedByHand(plain, key, true), ""},
		"with l= and an end":  {signedByHand(plain, key, true) + "added\r\n", ""},
		"many lines at last":  {signedByHand(plain, key, false) + strings.Repeat("\r\n", 1000), Sender},
		"too many empty ones": {signedByHand(plain, key, false) + strings.Repeat("\r\n", maxEmptyLines), ""},
		"and text after them": {signedByHand(plain, key, false) + strings.Repeat("\r\n", maxEmptyLines) + "added\r\n", ""},
	} {
		if _, proof := CheckSender(t.Context(), []byte(c.mail), lookup); proof != c.want {
			t.Errorf("%s: %q", name, proof)
		}
	}
	long := func(string) ([]string, error) {
		return []string{record + "; n=" + strings.Repeat("x", maxKeyRecord)}, nil
	}
	if _, proof := CheckSender(t.Context(), []byte(signedByHand(plain, key, false)), long); proof != "" {
		t.Errorf("a huge key record: %q", proof)
	}
}

// The largest mail that is taken, with ten signatures, is checked in proportion to its size, and a
// check that is stopped leaves no goroutine behind.
func TestCheckSenderOfTheLargestMail(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	lookup := func(string) ([]string, error) { return []string{record}, nil }
	line := strings.Repeat("x", 76) + "\r\n"
	raw := mixed(part("text/calendar; method=REPLY", "", crlf(replyICS)), part("application/octet-stream", "", strings.Repeat(line, 64<<20/len(line))))
	signed := signedByHand(raw, key, false)
	field := signed[:len(signed)-len(raw)]
	mail := []byte(strings.Repeat(field, 9) + signed)
	var proof Proof
	if n := allocated(func() { _, proof = CheckSender(t.Context(), mail, lookup) }); proof != Sender || n > 40*uint64(len(mail)) {
		t.Fatalf("%q, %d bytes for %d", proof, n, len(mail))
	}
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	if _, proof := CheckSender(ctx, mail, lookup); proof != "" {
		t.Fatalf("a check that was stopped: %q", proof)
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, before %d", runtime.NumGoroutine(), before)
		}
	}
}
