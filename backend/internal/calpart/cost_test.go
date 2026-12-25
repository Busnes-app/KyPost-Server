package calpart

import (
	"bytes"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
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
	values := event(";TZID=x" + strings.Repeat(",x", MaxObject/2-200))
	o, code := Parse(values, "REQUEST")
	if code != None {
		t.Fatal(code)
	}
	if n := allocated(func() { _, code = o.Skeleton() }); code != TooLarge || n > 60*MaxObject {
		t.Fatalf("many values: %q, %d bytes", code, n)
	}

	var many strings.Builder
	for i := range 30000 {
		fmt.Fprintf(&many, ";X%x=", i)
	}
	if o, code = Parse(event(many.String()), "REQUEST"); code != None {
		t.Fatal(code)
	}
	if _, code = o.Skeleton(); code != None {
		t.Fatalf("many parameters that go: %q", code)
	}

	raw := []byte("From: a@example.test\r\nX-Long: 1\r\n" + strings.Repeat(" \r\n", 43000) + "To: b@example.test\r\n\r\nbody")
	var fields []field
	if n := allocated(func() { fields, _, _ = splitMail(raw) }); n > 60*uint64(len(raw)) {
		t.Fatalf("folds: %d bytes for %d", n, len(raw))
	}
	if len(fields) != 3 || fields[1].value != "1" || !bytes.Equal(slices.Concat(fields[0].raw, fields[1].raw, fields[2].raw), raw[:len(raw)-6]) {
		t.Fatalf("%d fields", len(fields))
	}
}

func TestSplitMailUnfolds(t *testing.T) {
	fields, body, ok := splitMail([]byte("Subject : one \r\n two\n\tthree\r\nX\r\n a:b\r\nEmpty:\r\n\r\nrest\r\n"))
	if !ok || string(body) != "rest\r\n" || len(fields) != 3 {
		t.Fatal(ok, len(fields), string(body))
	}
	for i, want := range []field{{name: "subject", value: "one two\tthree"}, {name: "x", value: "a:b"}, {name: "empty"}} {
		if fields[i].name != want.name || fields[i].value != want.value {
			t.Errorf("%q: %q", fields[i].name, fields[i].value)
		}
	}
	for _, bad := range []string{" folded first\r\n\r\n", "From: a@b.test\r\n"} {
		if _, _, ok := splitMail([]byte(bad)); ok {
			t.Errorf("%q was read", bad)
		}
	}
}
