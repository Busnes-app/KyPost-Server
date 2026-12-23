package outboundscan

import (
	"os"
	"strings"
	"testing"
)

// Beyond OnlyCiphertext, the envelope around a member's copy says nothing.
func TestSealedMail(t *testing.T) {
	file, err := os.ReadFile("../../../testdata/pgp-mime-web.eml")
	if err != nil {
		t.Fatal(err)
	}
	head, body, _ := strings.Cut(string(file), "\r\n\r\n")
	contentType := head[strings.Index(head, "Content-Type:"):]
	with := func(old, line string) string {
		h := "From: me@local.test\r\nTo: you@local.test\r\nSubject: [Encrypted] Email sent by Krotri Mail\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
		if !strings.Contains(h, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(h, old, line, 1) + contentType + "\r\n\r\n" + body
	}
	const to, subject, date = "To: you@local.test\r\n", "Subject: [Encrypted] Email sent by Krotri Mail\r\n", "Date: Wed, 23 Dec 2026 10:00:00 +0000\r\n"
	for name, raw := range map[string]string{
		"Krotri":           with("", ""),
		"Ky":               with(subject, "Subject: [Encrypted] Email Sent by KyPost\r\n"),
		"angle brackets":   with(to, "To: <you@local.test>,\r\n b@x.test\r\nCc: c@x.test\r\n"),
		"only blind ones":  with(to, "To: \r\n"),
		"quoted address":   with(to, "To: \"a b\"@x.test\r\n"),
		"threaded":         with(to, to+"In-Reply-To: <1@x.test>\r\nReferences: <0@x.test>\r\n <1@x.test>\r\n"),
		"names taken away": string(WithoutNames([]byte(with(to, "To: You There <you@local.test>, \"B, C\" <b@x.test>\r\ncc: =?utf-8?q?S=C3=B8?= <s@x.test>\r\n")))),
	} {
		if !SealedMail([]byte(raw)) {
			t.Errorf("%s: refused:\n%.400s", name, raw)
		}
	}
	// Written by the apps' own code (see TestOnlyCiphertext).
	for _, name := range []string{"pgp-mime-android.eml", "pgp-mime-apple.eml", "pgp-mime-linux.eml"} {
		if raw, err := os.ReadFile("../../../testdata/" + name); err != nil || !SealedMail(raw) {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, raw := range map[string]string{
		"a real subject":        with(subject, "Subject: confidential\r\n"),
		"more than the subject": with(subject, "Subject: [Encrypted] Email sent by Krotri Mail: text\r\n"),
		"three dots":            with(subject, "Subject: ...\r\n"),
		"an empty subject":      with(subject, "Subject: \r\n"),
		"no subject":            with(subject, ""),
		"a name in From":        with("From: me@local.test", "From: Me <me@local.test>"),
		"two senders":           with("From: me@local.test", "From: me@local.test, you@local.test"),
		"no sender":             with("From: me@local.test\r\n", ""),
		"a name in To":          with(to, "To: text <you@local.test>\r\n"),
		"a comment in To":       with(to, "To: you@local.test (text)\r\n"),
		"text in To":            with(to, "To: text\r\n"),
		"a name in Cc":          with(to, to+"Cc: text <c@x.test>\r\n"),
		"text as the date":      with(date, "Date: text\r\n"),
		"no date":               with(date, ""),
		"another version":       with("MIME-Version: 1.0", "MIME-Version: 1.0 (text)"),
		"text as threading":     with(to, to+"In-Reply-To: text\r\n"),
		"text in References":    with(to, to+"References: <1@x.test> text\r\n"),
		"an unknown header":     with(to, to+"X-Anything: text\r\n"),
	} {
		if SealedMail([]byte(raw)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Only the names go; every other byte stays, and a header that isn't addresses too.
func TestWithoutNames(t *testing.T) {
	for in, want := range map[string]string{
		"From: Me <me@x.test>\r\nTo: You <you@x.test>,\r\n\t\"B, C\" <b@x.test>\r\nSubject: To: You <you@x.test>\r\n\r\nTo: You <you@x.test>\r\n": "From: Me <me@x.test>\r\nTo: you@x.test,\r\n b@x.test\r\nSubject: To: You <you@x.test>\r\n\r\nTo: You <you@x.test>\r\n",
		"to: You <you@x.test>\nCC: C <c@x.test>\n\nbody": "To: you@x.test\nCc: c@x.test\n\nbody",
		"To: a@x.test,  b@x.test\r\n\r\n":                "To: a@x.test,  b@x.test\r\n\r\n",
		"To: text\r\n\r\nbody":                           "To: text\r\n\r\nbody",
		"To: You <you@x.test>":                           "To: you@x.test\n",
		"":                                               "",
	} {
		if got := string(WithoutNames([]byte(in))); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

// A draft may be saved while an address is half typed.
func TestDraftWithoutNames(t *testing.T) {
	for in, want := range map[string]string{
		"To: \"B, C\" <b@x.test>, bo\r\nCc: C <c@x.test>\r\nSubject: text\r\n\r\nTo: bo\r\n": "To: \r\nCc: c@x.test\r\nSubject: text\r\n\r\nTo: bo\r\n",
		"To: \r\nCc: a@x.test\r\n\r\n": "To: \r\nCc: a@x.test\r\n\r\n",
	} {
		if got := string(DraftWithoutNames([]byte(in))); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}
