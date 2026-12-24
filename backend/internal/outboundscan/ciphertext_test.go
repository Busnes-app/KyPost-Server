package outboundscan

import (
	"os"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// What each of our apps writes passes; anything readable added to it doesn't.
func TestOnlyCiphertext(t *testing.T) {
	file, err := os.ReadFile("../../../testdata/pgp-mime-web.eml")
	if err != nil {
		t.Fatal(err)
	}
	web := string(file)
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(file)
	if err != nil {
		t.Fatal(err)
	}
	const preamble = encryptedPreamble + "\r\n"
	const boundary = "--kypost-pgp-boundary-070707070707070707070707"
	const begin = "-----BEGIN PGP MESSAGE-----\n" // OpenPGP.js armor keeps bare line feeds
	change := func(old, replacement string) string {
		t.Helper()
		if !strings.Contains(web, old) {
			t.Fatalf("no %q in the message", old)
		}
		return strings.Replace(web, old, replacement, 1)
	}
	header := func(line string) string { return change("MIME-Version: 1.0\r\n", line+"\r\nMIME-Version: 1.0\r\n") }
	// Written by the apps' own code: Android with Bouncy Castle, Apple with GopenPGP, Linux
	// with its PgpMimeWriter around Apple's ciphertext.
	app := func(name string) string {
		t.Helper()
		b, err := os.ReadFile("../../../testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	android, apple, linux := app("pgp-mime-android.eml"), app("pgp-mime-apple.eml"), app("pgp-mime-linux.eml")
	separator := func(with string) string { return strings.ReplaceAll(web, boundary[2:], with) }
	if !strings.Contains(android, "\nVersion: BCPG v") {
		t.Error("the Android sample isn't Bouncy Castle's")
	}
	for name, raw := range map[string]string{
		"web":                  web,
		"Android":              android,
		"Apple":                apple,
		"Linux":                linux,
		"Linux writes no line": change(preamble, ""),
		"threaded, with Cc":    header("Cc: c@outside.test\r\nIn-Reply-To: <1@x.test>\r\nReferences: <0@x.test>\r\n <1@x.test>"),
		"Android's library":    change(begin, begin+"Version: BCPG v1.78.1\r\n"),
	} {
		if !OnlyCiphertext([]byte(raw)) {
			t.Errorf("%s: refused", name)
		}
	}
	for name, raw := range map[string]string{
		"a key":                      header("Autocrypt: addr=me@local.test; keydata=eA=="),
		"another's key":              header("Autocrypt-Gossip: addr=me@local.test; keydata=eA=="),
		"another's key, folded":      header("Autocrypt-Gossip: addr=me@local.test;\r\n keydata=eA==;\r\n\teA=="),
		"another's key, twice":       header("Autocrypt-Gossip: addr=a@x.test; keydata=eA==\r\nautocrypt-gossip: addr=b@x.test; keydata=eA=="),
		"a key above all":            "aUTOCRYPT-gOSSIP: addr=me@local.test; keydata=eA==\r\n" + web,
		"an unknown header":          header("X-Anything: text"),
		"a comment":                  header("Comments: text"),
		"a reply address":            header("Reply-To: me@local.test"),
		"a second subject":           header("Subject: text"),
		"a header without a name":    header(": text"),
		"a part header without one":  change("Content-Type: application/pgp-encrypted\r\n", "Content-Type: application/pgp-encrypted\r\n: text\r\n"),
		"a lone carriage return":     header("Cc: c@outside.test\rX-Anything: text"),
		"another type parameter":     change("; boundary=", "; x=text; boundary="),
		"text before the parts":      change(preamble, "text\r\n"+preamble),
		"text after the line":        change(preamble, preamble+"text\r\n"),
		"text between the parts":     change("Version: 1\r\n", "Version: 1\r\ntext\r\n"),
		"a part before":              change(preamble, preamble+boundary+"\r\nContent-Type: text/plain\r\n\r\ntext\r\n"),
		"a part between":             change("Version: 1\r\n\r\n", "Version: 1\r\n\r\n"+boundary+"\r\nContent-Type: text/plain\r\n\r\ntext\r\n"),
		"a part after":               change(boundary+"--", boundary+"\r\nContent-Type: text/plain\r\n\r\ntext\r\n"+boundary+"--"),
		"a second ciphertext":        change(boundary+"--", boundary+"\r\nContent-Type: application/octet-stream\r\n\r\n"+armored+"\r\n"+boundary+"--"),
		"text after the parts":       web + "text\r\n",
		"parts the other way round":  change("Content-Type: application/pgp-encrypted\r\n", "Content-Type: application/octet-stream\r\n"),
		"text in a part's header":    change("Content-Description: OpenPGP encrypted message", "Content-Description: text"),
		"an extra part header":       change("Content-Type: application/pgp-encrypted\r\n", "Content-Type: application/pgp-encrypted\r\nX-Anything: text\r\n"),
		"another file name":          change(`filename="encrypted.asc"`, `filename="text.asc"`),
		"text around the ciphertext": change(begin, "text\r\n"+begin),
		"a comment in the armor":     change(begin, begin+"Comment: text\r\n"),
		"text after the checksum":    change("-----END PGP MESSAGE-----", "=AAAA\ntext to read\n-----END PGP MESSAGE-----"),
		"a word after the checksum":  change("-----END PGP MESSAGE-----", "=AAAA\nconfidential\n-----END PGP MESSAGE-----"),
		"text in the armor's data":   change("-----END PGP MESSAGE-----", "text to read\n-----END PGP MESSAGE-----"),
		"text far after the line":    change("Version: 1\r\n", "Version: 1"+strings.Repeat(" ", 80)+"\r\ntext\r\n"),
		"text as the version":        change(begin, begin+"Version: text\r\n"),
		"text as the separator":      separator("text"),
		"text in the separator":      separator("kypost-pgp-boundary-text07070707070707070707"),
		"text behind the separator":  separator(boundary[2:] + "text"),
		"text before the separator":  separator("text" + boundary[2:]),
		"text in Linux's separator":  strings.ReplaceAll(linux, "=_kypost_", "=_text_"),
		"a signed message":           change("multipart/encrypted; protocol=\"application/pgp-encrypted\"", "multipart/signed; protocol=\"application/pgp-signature\""),
		"plain mail":                 "From: me@local.test\r\nTo: you@outside.test\r\n\r\ntext\r\n",
	} {
		if OnlyCiphertext([]byte(raw)) {
			t.Errorf("%s: accepted", name)
		}
	}
	// A kept copy may name the blind recipients, once, and nothing more.
	bcc := header("Bcc: b@outside.test")
	if OnlyCiphertext([]byte(bcc)) || !OnlyCiphertext([]byte(bcc), "Bcc") || OnlyCiphertext([]byte(header("Bcc: b@outside.test\r\nBcc: text")), "Bcc") ||
		OnlyCiphertext([]byte(header("Autocrypt: addr=me@local.test; keydata=eA==")), "Bcc") {
		t.Error("Bcc on a kept copy")
	}
}
