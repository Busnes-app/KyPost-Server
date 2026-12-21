package outboundscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

const (
	cleanVerdict = `{"score":0,"action":"no action","is_skipped":false,"symbols":{}}`
	gtube        = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
	eicar        = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
)

// fixture answers like Rspamd: GTUBE in the body scores as spam.
func fixture(t *testing.T, answer string) (config.OutboundScanConfig, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	httpd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(gtube)) {
			_, _ = io.WriteString(w, `{"score":1000,"action":"reject","is_skipped":true,"symbols":{"GTUBE":{},"private name":{}}}`)
			return
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(httpd.Close)
	return config.OutboundScanConfig{Enabled: true, Rspamd: httpd.URL + "/checkv2", RejectScore: 15, Timeout: time.Second}, calls
}

func plain(body string) []byte {
	return []byte("From: b@local.test\r\nTo: a@outside.test\r\n\r\n" + body + "\r\n")
}

func withFile(name, typ, content string) []byte {
	return []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x\r\nContent-Type: " + typ + "\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\n\r\n" + content + "\r\n--x--\r\n")
}

func one(to string, raw []byte) []mailbox.OutboundDelivery {
	return []mailbox.OutboundDelivery{{Recipients: []string{to}, Raw: raw}}
}

func TestContentVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name, answer, body string
		want               error
	}{
		{"clean", cleanVerdict, "hello", nil},
		{"gtube", cleanVerdict, gtube, ErrSpam},
		{"skipped", `{"score":0,"action":"no action","is_skipped":true}`, "hello", ErrPending},
		{"missing score", `{"action":"no action","is_skipped":false}`, "hello", ErrPending},
		{"engine error", `{"score":0,"action":"no action","is_skipped":false,"error":"x"}`, "hello", ErrPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := fixture(t, tc.answer)
			rules, err := Check(context.Background(), c, one("a@outside.test", plain(tc.body)), []string{"local.test"}, false)
			if err != tc.want {
				t.Fatalf("verdict %q: %v, want %v", rules, err, tc.want)
			}
			if tc.want == ErrSpam && rules != "GTUBE" {
				t.Fatalf("unsafe rules %q", rules)
			}
		})
	}
}

func TestOutsideFilesRefusedByContent(t *testing.T) {
	c, calls := fixture(t, cleanVerdict)
	for _, raw := range [][]byte{
		withFile("eicar.com", "application/octet-stream", eicar),
		withFile("report.pdf", "application/pdf", "MZ\x90\x00 an exe renamed pdf"),
		withFile("notes.txt", "text/plain", "an innocent text file"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: image/png\r\n\r\nPNG\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: multipart/mixed; boundary=y\r\n\r\n--y\r\nContent-Type: text/plain; name=\"a.zip\"\r\n\r\nPK\r\n--y--\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: message/rfc822\r\n\r\nFrom: x@y.test\r\n\r\nforwarded\r\n"),
		// An untyped digest part is message/rfc822 (RFC 2046 5.1.5), which can carry its own files.
		[]byte("From: b@local.test\r\nContent-Type: multipart/digest; boundary=d\r\n\r\n--d\r\n\r\nFrom: x@y.test\r\nContent-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\nContent-Type: application/octet-stream\r\n\r\nMZ\r\n--z--\r\n--d--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: multipart/digest; boundary=d\r\n\r\n--d\r\n\r\nhi\r\n--d--\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/parallel; boundary=d\r\n\r\n--d\r\n\r\nhi\r\n--d--\r\n"),
	} {
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrFiles {
			t.Fatalf("outside file: %v\n%s", err, raw)
		}
	}
	// An unparsable or repeated disposition can't smuggle a file past the rule.
	for _, raw := range [][]byte{
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"a.exe\"; ;=\r\n\r\nMZ\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\nContent-Disposition: inline\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n\r\nMZ\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\nContent-Type: application/octet-stream\r\n\r\nMZ\r\n--x--\r\n"),
	} {
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrFiles && err != ErrMetadata {
			t.Fatalf("smuggled file: %v\n%s", err, raw)
		}
	}
	// Signature and control parts can't carry a payload: wrong parent, or over the byte budget.
	big := strings.Repeat("A", 2<<20)
	for _, raw := range [][]byte{
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\n" + big + "\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a\r\nContent-Type: text/calendar\r\n\r\n" + big + "\r\n--a--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--x--\r\n"),
	} {
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrFiles && err != ErrMetadata {
			t.Fatalf("control-part payload: %v\n%.200s", err, raw)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refused file reached the scanner")
	}
	// Krotri-to-Krotri attachments are unaffected outside warm-up; warm-up refuses them too.
	raw := withFile("notes.txt", "text/plain", "x")
	if verdict, err := Check(context.Background(), c, one("a@local.test", raw), []string{"local.test"}, false); err != nil || verdict != "internal" {
		t.Fatalf("internal attachment: %s %v", verdict, err)
	}
	if _, err := Check(context.Background(), c, one("a@local.test", raw), []string{"local.test"}, true); err != ErrWarmupFiles {
		t.Fatalf("warm-up internal attachment: %v", err)
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, true); err != ErrWarmupFiles {
		t.Fatalf("warm-up outside attachment: %v", err)
	}
	// A body with a calendar alternative and signature data is not a file.
	signed := []byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\n--a--\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--s--\r\n")
	if _, err := Check(context.Background(), c, one("a@outside.test", signed), []string{"local.test"}, true); err != nil {
		t.Fatalf("body-only message refused: %v", err)
	}
}

func TestSignedPlainMessageAllowedDuringWarmupAndOutside(t *testing.T) {
	c, calls := fixture(t, cleanVerdict)
	identity, err := pgpmailtest.GenerateIdentity("Scanner test", "b@local.test")
	if err != nil {
		t.Fatal(err)
	}
	signedPGP, err := pgpmailtest.SignMIME(plain("hello signed world"), identity)
	if err != nil {
		t.Fatal(err)
	}
	// Warm-up local send (internal) and outside send must both allow RFC 3156
	// signed plain mail carrying name="signature.asc" and attachment disposition.
	if verdict, err := Check(context.Background(), c, one("a@local.test", signedPGP), []string{"local.test"}, true); err != nil || verdict != "internal" {
		t.Fatalf("warmup internal signed plain: verdict=%q err=%v", verdict, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("internal signed plain hit scanner %d times", calls.Load())
	}
	if verdict, err := Check(context.Background(), c, one("a@outside.test", signedPGP), []string{"local.test"}, true); err != nil || verdict != "clean" {
		t.Fatalf("warmup outside signed plain: verdict=%q err=%v", verdict, err)
	}
	if verdict, err := Check(context.Background(), c, one("a@outside.test", signedPGP), []string{"local.test"}, false); err != nil || verdict != "clean" {
		t.Fatalf("post-warmup outside signed plain: verdict=%q err=%v", verdict, err)
	}
	// S/MIME detached signature with standard smime.p7s name/disposition is also allowed.
	smime := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\nsig\r\n--s--\r\n")
	if _, err := Check(context.Background(), c, one("a@local.test", smime), []string{"local.test"}, true); err != nil {
		t.Fatalf("warmup S/MIME signed plain: %v", err)
	}
	// Signed spam to outside recipient is still caught by Rspamd.
	signedGTUBE, err := pgpmailtest.SignMIME(plain(gtube), identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", signedGTUBE), []string{"local.test"}, true); err != ErrSpam {
		t.Fatalf("signed GTUBE: %v, want ErrSpam", err)
	}
	// Signed message carrying an actual attachment is still refused.
	signedWithFile, err := pgpmailtest.SignMIME(withFile("report.pdf", "application/pdf", "%PDF"), identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), c, one("a@local.test", signedWithFile), []string{"local.test"}, true); err != ErrWarmupFiles {
		t.Fatalf("warmup signed with attachment: %v, want ErrWarmupFiles", err)
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", signedWithFile), []string{"local.test"}, false); err != ErrFiles {
		t.Fatalf("outside signed with attachment: %v, want ErrFiles", err)
	}
	// Disguised filenames, wrong parent, unknown disposition, or oversized
	// signatures are still refused.
	big := strings.Repeat("A", maxSignatureBytes+1)
	for _, raw := range [][]byte{
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"invoice.exe\"\r\nContent-Disposition: attachment; filename=\"invoice.exe\"\r\n\r\nMZ\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"../signature.asc\"\r\n\r\nsig\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\".asc\"\r\n\r\nsig\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: form-data; filename=\"signature.asc\"\r\n\r\nsig\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\nsig\r\n--x--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + big + "\r\n--s--\r\n"),
		[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"payload.asc\"\r\n\r\nsig\r\n--s--\r\n"),
	} {
		if _, err := Check(context.Background(), c, one("a@local.test", raw), []string{"local.test"}, true); err != ErrWarmupFiles {
			t.Fatalf("disguised signature warmup: %v, want ErrWarmupFiles\n%.200s", err, raw)
		}
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrFiles {
			t.Fatalf("disguised signature outside: %v, want ErrFiles\n%.200s", err, raw)
		}
	}
}

func TestWholeMessagePolicy(t *testing.T) {
	identity, err := pgpmailtest.GenerateIdentity("Scanner test", "a@outside.test")
	if err != nil {
		t.Fatal(err)
	}
	raw := plain("hello")
	cipher, err := pgpmail.EncryptMIME(raw, []string{identity.ArmoredPublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !encrypted(cipher) || encrypted(append(append([]byte{}, cipher...), []byte("plaintext epilogue")...)) || encrypted([]byte(strings.Replace(string(cipher), "\r\n\r\n", "\r\n\r\nplaintext preamble\r\n", 1))) {
		t.Fatal("ciphertext exemption admitted visible plaintext or refused valid OpenPGP")
	}
	for _, tc := range []struct {
		name             string
		n                int
		plaintext, local bool
		want             string
		calls            int
	}{
		{"four encrypted", 4, false, false, "encrypted_small", 1},
		{"five encrypted", 5, false, false, "encrypted_metadata", 1},
		{"mixed", 4, true, false, "clean", 2},
		{"internal", 5, true, true, "internal", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, calls := fixture(t, cleanVerdict)
			domain := "outside.test"
			if tc.local {
				domain = "local.test"
			}
			var deliveries []mailbox.OutboundDelivery
			for i := range tc.n {
				body := cipher
				if tc.plaintext && i == 0 {
					body = raw
				}
				deliveries = append(deliveries, mailbox.OutboundDelivery{Recipients: []string{fmt.Sprintf("r%d@%s", i, domain)}, Raw: body})
			}
			verdict, err := Check(context.Background(), c, deliveries, []string{"local.test"}, false)
			if err != nil || verdict != tc.want || int(calls.Load()) != tc.calls {
				t.Fatalf("verdict=%s error=%v calls=%d", verdict, err, calls.Load())
			}
		})
	}
}

func TestOpaqueOutsideMailCapped(t *testing.T) {
	identity, err := pgpmailtest.GenerateIdentity("Scanner test", "a@outside.test")
	if err != nil {
		t.Fatal(err)
	}
	big, err := pgpmail.EncryptMIME(plain(strings.Repeat("y", MaxOpaqueBytes)), []string{identity.ArmoredPublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, calls := fixture(t, cleanVerdict)
	if _, err := Check(context.Background(), c, one("a@outside.test", big), []string{"local.test"}, false); err != ErrOpaqueSize {
		t.Fatalf("opaque outside over 1 MB: %v", err)
	}
	if verdict, err := Check(context.Background(), c, one("a@local.test", big), []string{"local.test"}, false); err != nil || verdict != "internal" {
		t.Fatalf("opaque internal: %s %v", verdict, err)
	}
	if _, err := Check(context.Background(), c, one("a@local.test", big), []string{"local.test"}, true); err != ErrOpaqueSize {
		t.Fatalf("opaque internal during warm-up: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("opaque mail reached the scanner")
	}
}

func TestMetadataAndScannerRefusal(t *testing.T) {
	c, _ := fixture(t, cleanVerdict)
	var many []mailbox.OutboundDelivery
	for i := range 101 {
		many = append(many, mailbox.OutboundDelivery{Recipients: []string{fmt.Sprintf("r%d@outside.test", i)}, Raw: plain("x")})
	}
	if _, err := Check(context.Background(), c, many, nil, false); err != ErrMetadata {
		t.Fatalf("recipient bound: %v", err)
	}
	c.Rspamd = "http://127.0.0.1:1/checkv2"
	if _, err := Check(context.Background(), c, one("a@outside.test", plain("x")), nil, false); err != ErrPending {
		t.Fatalf("down: %v", err)
	}
	if _, err := privateDial(context.Background(), "tcp", "192.0.2.1:1234"); err != ErrPending {
		t.Fatal("public scanner allowed")
	}
}

func FuzzScannerPolicy(f *testing.F) {
	f.Add("From: a@local.test\r\nContent-Type: text/plain\r\n\r\nhello")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		_ = encrypted([]byte(raw))
		_ = bodyOnly([]byte(raw))
	})
}

// Rspamd's own reject is spam even when its score is under KYPOST_OUTBOUND_REJECT_SCORE.
func TestRspamdRejectActionIsSpam(t *testing.T) {
	c, _ := fixture(t, `{"score":3,"action":"reject","is_skipped":false,"symbols":{"FORCED":{}}}`)
	raw := []byte("From: b@local.test\r\nContent-Type: text/plain\r\n\r\nhello\r\n")
	if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrSpam {
		t.Fatalf("low-score reject: %v", err)
	}
}

// Encrypted mail skips content scanning, so its visible Subject must be a placeholder.
func TestEncryptedOuterSubjectIsPlaceholder(t *testing.T) {
	identity, err := pgpmailtest.GenerateIdentity("Scanner test", "a@outside.test")
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := pgpmail.EncryptMIME(plain("hello"), []string{identity.ArmoredPublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, calls := fixture(t, cleanVerdict)
	if verdict, err := Check(context.Background(), c, one("a@outside.test", cipher), []string{"local.test"}, false); err != nil || verdict != "encrypted_small" {
		t.Fatalf("placeholder subject: %s %v", verdict, err)
	}
	header, body, _ := strings.Cut(string(cipher), "\r\n\r\n")
	var lines []string
	for _, line := range strings.Split(header, "\r\n") {
		if !strings.HasPrefix(strings.ToLower(line), "subject:") {
			lines = append(lines, line)
		}
	}
	spammy := []byte(strings.Join(append(lines, "Subject: "+gtube), "\r\n") + "\r\n\r\n" + body)
	if !encrypted(spammy) {
		t.Fatal("test message should still pass the ciphertext test")
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", spammy), []string{"local.test"}, false); err != ErrMetadata {
		t.Fatalf("visible subject on encrypted mail: %v", err)
	}
	// Only the visible headers are scanned, never the ciphertext; a spammy display name is spam.
	if calls.Load() != 1 {
		t.Fatalf("scanner calls: %d", calls.Load())
	}
	var named []string
	for _, line := range strings.Split(header, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "from:") {
			line = "From: \"" + gtube + "\" <b@local.test>"
		}
		named = append(named, line)
	}
	phish := []byte(strings.Join(named, "\r\n") + "\r\n\r\n" + body)
	if _, err := Check(context.Background(), c, one("a@outside.test", phish), []string{"local.test"}, false); err != ErrSpam {
		t.Fatalf("spam display name on encrypted mail: %v", err)
	}
}

// A calendar part can't carry a file: inline binary ATTACH is refused, any ATTACH in warm-up.
func TestCalendarAttachRefused(t *testing.T) {
	c, calls := fixture(t, cleanVerdict)
	cal := func(attach, cte string) []byte {
		body := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\n" + attach + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
		header := "Content-Type: text/calendar; method=REQUEST\r\n"
		if cte == "base64" {
			enc := base64.StdEncoding.EncodeToString([]byte(body))
			body, header = enc[:40]+"\r\n"+enc[40:]+"\r\n", header+"Content-Transfer-Encoding: base64\r\n"
		}
		return []byte("From: b@local.test\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a\r\n" + header + "\r\n" + body + "--a--\r\n")
	}
	binary := "ATTACH;ENCODING=BASE64;VALUE=BINARY;FMTTYPE=application/x-msdownload:\r\n TVqQAAMAAAAEAAAA"
	quoted := `ATTACH;X-A="a:b";VALUE=BINARY;ENCODING=BASE64:TVqQAAMAAAAEAAAA`
	link := "ATTACH;FMTTYPE=application/pdf:https://drive.example/s/abc"
	for _, raw := range [][]byte{cal(binary, ""), cal(binary, "base64"), cal("ATTACH:TVqQAAMAAAAEAAAA", ""), cal(quoted, ""), cal(link, ""), cal("attach:data:,x", "base64")} {
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err != ErrFiles {
			t.Fatalf("calendar ATTACH outside: %v\n%s", err, raw)
		}
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", cal(link, "")), []string{"local.test"}, true); err != ErrWarmupFiles {
		t.Fatalf("calendar link in warm-up: %v", err)
	}
	// Local recipients aren't checked for files outside warm-up.
	if _, err := Check(context.Background(), c, one("a@local.test", cal(link, "")), []string{"local.test"}, false); err != nil {
		t.Fatalf("calendar link to local: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("scanner calls: %d", calls.Load())
	}
}

// An encoding the scanner can't read could hide a file (here base64 "ATTACH:x"), so it refuses it.
func TestUnknownTransferEncodingRefused(t *testing.T) {
	c, _ := fixture(t, cleanVerdict)
	for _, cte := range []string{"x-uuencode", "base64 x", "Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: 7bit"} {
		header := "Content-Transfer-Encoding: " + cte
		if strings.HasPrefix(cte, "Content-") {
			header = cte
		}
		raw := []byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: text/calendar\r\n" + header + "\r\n\r\nQVRUQUNIOng=\r\n--a--\r\n")
		if _, err := Check(context.Background(), c, one("a@outside.test", raw), []string{"local.test"}, false); err == nil {
			t.Fatalf("encoding %q admitted", cte)
		}
	}
	plain := []byte("From: b@local.test\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: Quoted-Printable\r\n\r\nhi=20\r\n")
	if _, err := Check(context.Background(), c, one("a@outside.test", plain), []string{"local.test"}, false); err != nil {
		t.Fatalf("quoted-printable body: %v", err)
	}
}
