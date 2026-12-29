package imap

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
)

func textMessage(contentType, body string) []byte {
	if contentType != "" {
		contentType = "Content-Type: " + contentType + "\r\n"
	}
	return []byte("From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n" + contentType +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(body)) + "\r\n")
}

func encoded(t testing.TB, e encoding.Encoding, s string) string {
	t.Helper()
	out, err := e.NewEncoder().String(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A text that says plainly what it is reads as it says, and every other text as before.
func TestStoredTextWithAPlainCharsetIsNotGuessed(t *testing.T) {
	english := strings.Repeat("The meeting has moved to the small room on the second floor. ", 5)
	german := "Für das Treffen am Montag brauchen wir noch jemanden mit einem Auto. " + strings.Repeat("Bitte melde dich bei mir oder bei Anna, wenn du Zeit hast. ", 5)
	many := strings.Repeat("Schöne Grüße aus Köln, wir möchten nächste Woche über die Verträge sprechen. ", 5)
	japanese1 := strings.Repeat("会議は二階の小さい部屋に移りました。", 10)
	for _, c := range []struct {
		name, contentType, body, want string
		guessed                       bool // nothing differs from ParseRawContent
	}{
		{"english utf-8", "text/plain; charset=utf-8", english, english, false},
		{"english ascii", "text/plain; charset=us-ascii", english, english, false},
		{"english latin", "text/plain; charset=ISO-8859-1", english, english, false},
		{"html utf-8", "text/html; charset=utf-8", "<p>" + many + "</p>", "<p>" + many + "</p>", false},
		{"few umlauts", "text/plain; charset=utf-8", german, german, false},
		{"many umlauts", "text/plain; charset=UTF-8", many, many, false},
		{"japanese utf-8", "text/plain; charset=utf-8", japanese1, japanese1, false},
		{"latin says utf-8", "text/plain; charset=utf-8", encoded(t, charmap.ISO8859_1, many), many, true},
		{"utf-8 says ascii", "text/plain; charset=us-ascii", many, many, true},
		{"utf-8 says latin", "text/plain; charset=iso-8859-1", many, many, true},
		{"no declaration", "", many, many, true},
		{"no charset", "text/plain", many, many, true},
		{"iso-2022-jp says ascii", "text/plain; charset=us-ascii", encoded(t, japanese.ISO2022JP, japanese1), "", true},
		{"latin", "text/plain; charset=iso-8859-1", encoded(t, charmap.ISO8859_1, many), many, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := textMessage(c.contentType, c.body)
			before, err := ParseRawContent(raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseStoredContent(raw)
			if err != nil {
				t.Fatal(err)
			}
			if c.guessed && !reflect.DeepEqual(got, before) {
				t.Errorf("read as %.90q, before %.90q", got.Text, before.Text)
			}
			read := got.Text
			if got.HTML != "" {
				read = got.HTML
			}
			if c.want != "" && strings.TrimSpace(read) != strings.TrimSpace(c.want) {
				t.Errorf("read as %.90q", read)
			}
		})
	}
}

// One text in doubt, wherever it is, and every text of the message reads as before.
func TestStoredTextInDoubtGuessesTheWholeMessage(t *testing.T) {
	latin := strings.Repeat("Sch\xf6ne Gr\xfc\xdfe aus K\xf6ln, wir m\xf6chten \xfcber die Vertr\xe4ge sprechen. ", 5)
	plain := strings.Repeat("The meeting has moved to the small room. ", 5)
	part := func(contentType, body string) string {
		return "--b\r\nContent-Type: " + contentType + "\r\n\r\n" + body + "\r\n"
	}
	for name, parts := range map[string]string{
		"second part":      part("text/plain; charset=utf-8", plain) + part("text/html; charset=utf-8", "<p>"+latin+"</p>"),
		"attached text":    part("text/plain; charset=utf-8", plain) + part("text/plain; charset=utf-8; name=a.txt\r\nContent-Disposition: attachment; filename=a.txt", latin),
		"two charsets":     part("text/plain; charset=utf-8; charset=iso-8859-1", latin),
		"unknown charset":  part("text/plain; charset=x-none", latin),
		"nul bytes":        part("text/plain; charset=us-ascii", "a\x00b\x00c\x00d\x00"),
		"utf-7":            part("text/plain; charset=utf-7", "+AGEAYg- "+plain),
		"meta contradicts": part("text/html; charset=utf-8", `<meta charset="iso-8859-1"><p>`+latin+"</p>"),
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte("From: a@example.org\r\nTo: b@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" + parts + "--b--\r\n")
			before, errBefore := ParseRawContent(raw)
			got, err := ParseStoredContent(raw)
			if !errors.Is(err, errBefore) || !reflect.DeepEqual(got, before) {
				t.Errorf("read as %.90q %.90q (%v), before %.90q %.90q (%v)", got.Text, got.HTML, err, before.Text, before.HTML, errBefore)
			}
		})
	}
}

func BenchmarkParseStoredContent(b *testing.B) {
	raw := textMessage("text/plain; charset=utf-8", strings.Repeat("The meeting has moved to the small room on the second floor. ", 600))
	for b.Loop() {
		if _, err := ParseStoredContent(raw); err != nil {
			b.Fatal(err)
		}
	}
}
