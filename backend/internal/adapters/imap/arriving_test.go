package imap

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/inbucket/html2text"
)

func multipartMail(parts ...string) []byte {
	return []byte("From: a@example.com\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\n" +
		strings.Join(parts, "\r\n--XX\r\n") + "\r\n--XX--\r\n")
}

// A large message that has only HTML gets a text that says what the page says.
func TestLargePageHasAText(t *testing.T) {
	head := "From: a@example.com\r\nSubject: s\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
	page := "<html><head><title>Not shown</title><style>p{color:red}</style></head><body><p>Hello &amp; welcome</p>" +
		`<p>Read <a href="https://example.com/x">this</a> and <a href="https://example.com/y">https://example.com/y</a></p>` +
		"<script>var hidden</script><ul><li>one</li><li>two</li></ul>" + strings.Repeat("<p>filling words</p>\n", 60_000) + "</body></html>"
	for name, parse := range map[string]func([]byte) (ParsedContent, error){"arriving": ParseRawContent, "stored": ParseStoredContent} {
		p, err := parse([]byte(head + page))
		if err != nil {
			t.Fatal(name, err)
		}
		if strings.TrimSpace(p.HTML) != page {
			t.Errorf("%s: the page changed", name)
		}
		start := "Hello & welcome\n\nRead this ( https://example.com/x ) and https://example.com/y\n\n\none\n\ntwo\n\n\nfilling words\n"
		if !strings.HasPrefix(p.Text, start) || !strings.HasSuffix(p.Text, "filling words") {
			t.Errorf("%s: text starts %q", name, p.Text[:min(len(p.Text), 200)])
		}
	}
	small, err := ParseRawContent([]byte(head + "<p>Hello</p>"))
	if err != nil || small.Text != "Hello" {
		t.Errorf("small page: %q, %v", small.Text, err)
	}
	plain, err := ParseRawContent(multipartMail("Content-Type: text/plain\r\n\r\nthe text", "Content-Type: text/html\r\n\r\n"+page))
	if err != nil || strings.TrimSpace(plain.Text) != "the text" {
		t.Errorf("a text of its own: %q, %v", plain.Text[:min(len(plain.Text), 80)], err)
	}
}

// pageText has the words of the text a small message gets, in the same order.
func TestPageTextHasTheSameWords(t *testing.T) {
	for _, page := range []string{
		"plain", "<p>one<p>two<br>three", "a <b>b</b> c", "<table><tr><td>a</td><td>b</td></tr></table>",
		`<a href="mailto:x@example.com">x@example.com</a> and <a href="mailto:x@example.com">write</a>`,
		`<a href="https://example.com"><img alt="Shop" src="x"></a>`, `<a href="https://example.com">open`,
		"<style>x</style>after<script>y</script> end", "<!-- no -->yes &lt;tag&gt; &#228;", "<div>x</div>\n\n<div>y</div>",
	} {
		want, err := html2text.FromString(page)
		if err != nil {
			t.Fatal(err)
		}
		words := func(s string) string { return strings.Join(strings.Fields(strings.ReplaceAll(s, "*", "")), " ") }
		if got := pageText(page); words(got) != words(want) {
			t.Errorf("%s:\n got %q\nwant %q", page, got, want)
		}
	}
}

func TestHeadersHaveALimit(t *testing.T) {
	filling := strings.Repeat("a line of text\r\n", largeContent/16+1)
	many := strings.Repeat("a: b\r\n", maxPartHeaders/6+1)
	half := strings.Repeat("a: b\r\n", maxPartHeaders/12+1)
	text := "Content-Type: text/plain\r\n"
	for name, c := range map[string]struct {
		raw    []byte
		refuse bool
	}{
		"ordinary":                {multipartMail(text+"\r\n"+filling, text+"\r\nend"), false},
		"root":                    {[]byte("From: a@example.com\r\n" + strings.Repeat("a: b\r\n", MaxHeader/6+1) + "\r\nend"), true},
		"one part":                {multipartMail(text+"\r\n"+filling, text+many+"\r\nend"), true},
		"two parts":               {multipartMail(text+half+"\r\n"+filling, text+half+"\r\nend"), true},
		"half":                    {multipartMail(text+half+"\r\n"+filling, text+"\r\nend"), false},
		"inner multipart":         {multipartMail(text+"\r\n"+filling, "Content-Type: multipart/mixed; boundary=YY\r\n\r\n--YY\r\n"+text+many+"\r\nend\r\n--YY--"), true},
		"text with hyphens":       {multipartMail(text + "\r\n-- a note\r\n" + many + filling), false},
		"lines without a colon":   {multipartMail(text+"\r\n"+filling, text+strings.Repeat("a\n", maxPartHeaders/2+1)+"\r\nend"), true},
		"part without an ending":  {[]byte(strings.TrimSuffix(string(multipartMail(text+"\r\n"+filling, text+many)), "\r\n--XX--\r\n")), true},
		"delimiter inside a line": {multipartMail(text + "\r\n" + filling + "\r\nx--XX\r\n" + text + many + "\r\nend"), true},
	} {
		for kind, parse := range map[string]func([]byte) (ParsedContent, error){"arriving": ParseRawContent, "stored": ParseStoredContent, "shown": ParseLargeStoredContent} {
			_, err := parse(c.raw)
			if errors.Is(err, ErrMalformedMIME) != c.refuse || err != nil && !c.refuse {
				t.Errorf("%s, %s: %v", name, kind, err)
			}
		}
	}
}

func TestPGPEncryptedReadsTheRoot(t *testing.T) {
	armor := "-----BEGIN PGP MESSAGE-----\r\n\r\nwcBMA\r\n-----END PGP MESSAGE-----\r\n"
	parts := "--XX\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--XX\r\nContent-Type: application/octet-stream\r\n\r\n" + armor + "--XX--\r\n"
	sealed := []byte("From: a@example.com\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=XX\r\n\r\n" + parts)
	for name, raw := range map[string][]byte{
		"sealed": sealed, "no payload": bytes.Replace(sealed, []byte("BEGIN PGP"), []byte("BEGIN XXX"), 1),
		"armour in a text": []byte("From: a@example.com\r\n\r\n" + armor), "a sealed part": multipartMail(string(sealed)),
		"no header": []byte("nothing"), "empty": nil, "plain": multipartMail("\r\nhi"),
	} {
		p, err := ParseRawContent(raw)
		if want := err == nil && p.Content.PGPEncrypted; PGPEncrypted(raw) != want || want != (name == "sealed") {
			t.Errorf("%s: %v, a whole parse says %v", name, PGPEncrypted(raw), want)
		}
	}
}
