package outboundscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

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
	// A body with a calendar alternative and valid detached signature is not a file.
	identity, err := pgpmailtest.GenerateIdentity("Calendar sig test", "b@local.test")
	if err != nil {
		t.Fatal(err)
	}
	calBody := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\n--a--\r\n")
	signed, err := pgpmailtest.SignMIME(calBody, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), c, one("a@outside.test", signed), []string{"local.test"}, true); err != nil {
		t.Fatalf("body-only message refused: %v", err)
	}
}

// Real OpenSSL 4.1.1 cms -sign detached DER fixture (classified as files under no-files policy).
const opensslCMSSignDER = "MIIC6QYJKoZIhvcNAQcCoIIC2jCCAtYCAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBoIIBZjCCAWIwggEIoAMCAQICFDeM/LSV5HvAGXmU72DpzMnSdp1xMAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDAeFw0yNjEyMjEwMjA5MjFaFw0yNjEyMjIwMjA5MjFaMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNg3LTM9+6kSlEBQCJlNKwI8dpyydakdjC62rgbxGoXF1ERu5XKsYWZo1PbxTmY6Yxj016Av5GMZE83T8TF8fpujMjAwMB0GA1UdDgQWBBSthzwylbG4ZkVkTd1SFWyUgnSEvDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCID0YXnSTUTwtiHDhgeX7BhiHSGQnVI/23iQCi0wPA3O0AiEA+Dg8H/sZzGD5KBtbgDiN3AOA7sBZcbL1wzkVDy/5HmUxggFJMIIBRQIBATAvMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdAIUN4z8tJXke8AZeZTvYOnMydJ2nXEwCwYJYIZIAWUDBAIBoIGtMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIyMTAyMDkyMVowLwYJKoZIhvcNAQkEMSIEICnG5ORDrVlT2UESBdIaoff5Xik+IiqI2FCxrOD14eoCMEIGCSqGSIb3DQEJDzE1MDMwCwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcNAwcwCgYIKoZIzj0EAwIERjBEAiAdS58rx1+bGEm7dTz0dJJiGzWSH2x4Zx+QRLmd3LFsswIgSrnyvFRhEHwf64N0F1lb679DITxJ5adRSI0eDlj/Ivw="

func extractSignatureBody(t *testing.T, signedMIME []byte) string {
	t.Helper()
	idx := bytes.Index(signedMIME, []byte("-----BEGIN PGP SIGNATURE-----"))
	end := bytes.Index(signedMIME, []byte("-----END PGP SIGNATURE-----"))
	if idx < 0 || end < idx {
		t.Fatalf("missing PGP signature block in fixture")
	}
	return string(signedMIME[idx : end+len("-----END PGP SIGNATURE-----")])
}

type nopWriteCloser struct{ *bytes.Buffer }

func (nopWriteCloser) Close() error { return nil }

func armorPGPBlock(t *testing.T, blockType string, payload []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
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
	armoredSig := extractSignatureBody(t, signedPGP)
	block, err := armor.Decode(strings.NewReader(armoredSig))
	if err != nil {
		t.Fatal(err)
	}
	binarySig, err := io.ReadAll(block.Body)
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

	// Binary OpenPGP detached signature (base64-encoded tag-2 packet) is allowed.
	binarySigned := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"openpgp-digital-signature.sig\"\r\nContent-Disposition: attachment; filename=\"openpgp-digital-signature.sig\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(binarySig) + "\r\n--s--\r\n")
	if _, err := Check(context.Background(), c, one("a@local.test", binarySigned), []string{"local.test"}, true); err != nil {
		t.Fatalf("warmup binary PGP signed plain: %v", err)
	}

	// Nested multipart/signed (each strictly two parts with valid detached signatures) is allowed.
	nestedSigned, err := pgpmailtest.SignMIME(signedPGP, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), c, one("a@local.test", nestedSigned), []string{"local.test"}, true); err != nil {
		t.Fatalf("warmup nested signed plain: %v", err)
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

	// Build OpenPGP literal-data packet wrapped in PGP SIGNATURE armor.
	var litBuf bytes.Buffer
	litWriter, err := packet.SerializeLiteral(nopWriteCloser{&litBuf}, true, "secret.bin", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = litWriter.Write([]byte("arbitrary file bytes"))
	_ = litWriter.Close()
	armoredLiteral := armorPGPBlock(t, "PGP SIGNATURE", litBuf.Bytes())
	armoredSigPlusLiteral := armorPGPBlock(t, "PGP SIGNATURE", append(append([]byte{}, binarySig...), litBuf.Bytes()...))

	// Armor with unconsumed content inserted before the closing delimiter must fail.
	armoredUnconsumed := strings.Replace(armoredSig, "\n-----END PGP SIGNATURE-----", "\nextra-unconsumed-content\n-----END PGP SIGNATURE-----", 1)
	armoredBlankAndExtra := strings.Replace(armoredSig, "\n-----END PGP SIGNATURE-----", "\n\nextra-after-blank\n-----END PGP SIGNATURE-----", 1)

	// Structural and content-validation refusals: non-signature bytes, bad part
	// ordering/count, mismatched protocol, duplicate signature parts, unconsumed
	// armor bytes, CMS/PKCS#7 parts, bad filenames/dispositions, and oversize signatures.
	big := strings.Repeat("A", maxSignatureBytes+1)
	refuseCases := []struct {
		name string
		raw  []byte
	}{
		{
			"file bytes labeled as pgp-signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\nMZ\x90\x00not-a-signature\r\n--s--\r\n"),
		},
		{
			"cms pkcs7-signature classified as files",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhello world\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + opensslCMSSignDER + "\r\n--s--\r\n"),
		},
		{
			"file bytes labeled as pkcs7-signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte("not-a-cms-signature")) + "\r\n--s--\r\n"),
		},
		{
			"signature part first",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s--\r\n"),
		},
		{
			"one-part multipart/signed",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s--\r\n"),
		},
		{
			"three-part multipart/signed",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s\r\nContent-Type: text/plain\r\n\r\nextra\r\n--s--\r\n"),
		},
		{
			"two signature parts",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"mismatched protocol pgp vs pkcs7",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + opensslCMSSignDER + "\r\n--s--\r\n"),
		},
		{
			"mismatched protocol pkcs7 vs pgp",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"missing protocol parameter",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"armored literal data packet",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredLiteral + "\r\n--s--\r\n"),
		},
		{
			"armored signature followed by literal data packet",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + armoredSigPlusLiteral + "\r\n--s--\r\n"),
		},
		{
			"armored signature with leading junk",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\nsmuggled-prefix\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"armored signature with unconsumed trailing content before END",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + armoredUnconsumed + "\r\n--s--\r\n"),
		},
		{
			"armored signature with blank line and unconsumed content before END",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + armoredBlankAndExtra + "\r\n--s--\r\n"),
		},
		{
			"armored signature with oversized comment header",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + strings.Replace(armoredSig, "-----BEGIN PGP SIGNATURE-----\n", "-----BEGIN PGP SIGNATURE-----\nComment: "+strings.Repeat("x", maxArmorHeaderBytes+1)+"\n", 1) + "\r\n--s--\r\n"),
		},
		{
			"disguised exe filename on valid signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"invoice.exe\"\r\nContent-Disposition: attachment; filename=\"invoice.exe\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"path traversal filename on valid signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"../signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"dot-only extension filename",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\".asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"unknown disposition on valid signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: form-data; filename=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--s--\r\n"),
		},
		{
			"valid signature outside multipart/signed",
			[]byte("From: b@local.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + armoredSig + "\r\n--x--\r\n"),
		},
		{
			"oversized signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + big + "\r\n--s--\r\n"),
		},
	}
	for _, tc := range refuseCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Check(context.Background(), c, one("a@local.test", tc.raw), []string{"local.test"}, true); err != ErrWarmupFiles {
				t.Fatalf("warmup: got %v, want ErrWarmupFiles", err)
			}
			if _, err := Check(context.Background(), c, one("a@outside.test", tc.raw), []string{"local.test"}, false); err != ErrFiles {
				t.Fatalf("outside: got %v, want ErrFiles", err)
			}
		})
	}
}

func TestRejectUnsupportedPacketAfterDetachedSignature(t *testing.T) {
	c, _ := fixture(t, cleanVerdict)
	identity, err := pgpmailtest.GenerateIdentity("Packet test", "b@local.test")
	if err != nil {
		t.Fatal(err)
	}
	signedPGP, err := pgpmailtest.SignMIME(plain("hello"), identity)
	if err != nil {
		t.Fatal(err)
	}
	block, err := armor.Decode(strings.NewReader(extractSignatureBody(t, signedPGP)))
	if err != nil {
		t.Fatal(err)
	}
	binarySig, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatal(err)
	}

	// Unsupported/private OpenPGP packet (new-format tag 61 = 0xc0|61 = 0xfd, length 12).
	unsupportedPkt := append([]byte{0xfd, 12}, []byte("hidden-bytes")...)
	// New-format tag 2 with partial body length (0xc2, 0xe0 = 1 byte partial, 0x00 = 0 end).
	partialLenPkt := []byte{0xc2, 0xe0, 0x04, 0x00}
	// Old-format tag 2 with indeterminate length (0x80 | (2<<2) | 3 = 0x8b).
	indeterminatePkt := append([]byte{0x8b}, binarySig[2:]...)

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"armored sig plus unsupported tag-61 packet", append(append([]byte{}, binarySig...), unsupportedPkt...)},
		{"binary sig plus unsupported tag-61 packet", append(append([]byte{}, binarySig...), unsupportedPkt...)},
		{"sig plus partial-length tag-2 packet", append(append([]byte{}, binarySig...), partialLenPkt...)},
		{"indeterminate-length old-format tag-2 packet", indeterminatePkt},
		{"sig plus trailing byte", append(append([]byte{}, binarySig...), 0x00)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sigPart string
			if strings.HasPrefix(tc.name, "binary") {
				sigPart = "Content-Type: application/pgp-signature; name=\"signature.sig\"\r\nContent-Disposition: attachment; filename=\"signature.sig\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(tc.raw)
			} else {
				sigPart = "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + armorPGPBlock(t, "PGP SIGNATURE", tc.raw)
			}
			msg := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhello\r\n--s\r\n" + sigPart + "\r\n--s--\r\n")
			if _, err := Check(context.Background(), c, one("a@local.test", msg), []string{"local.test"}, true); err != ErrWarmupFiles {
				t.Fatalf("warmup: got %v, want ErrWarmupFiles", err)
			}
			if _, err := Check(context.Background(), c, one("a@outside.test", msg), []string{"local.test"}, false); err != ErrFiles {
				t.Fatalf("outside: got %v, want ErrFiles", err)
			}
		})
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
	if encrypted(cipher) == nil || encrypted(append(append([]byte{}, cipher...), []byte("plaintext epilogue")...)) != nil || encrypted([]byte(strings.Replace(string(cipher), "\r\n\r\n", "\r\n\r\nplaintext preamble\r\n", 1))) != nil {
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

// The bytes our apps hand over, with the line they write before the first boundary.
// The web file is built by the web app's own code (frontend/src/lib/pgpMimeFixture.test.ts).
func TestAppsEncryptedMailIsRecognised(t *testing.T) {
	web, err := os.ReadFile("../../../testdata/pgp-mime-web.eml")
	if err != nil {
		t.Fatal(err)
	}
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(web)
	if err != nil {
		t.Fatal(err)
	}
	// Android's PgpMimeWriter.kt and Apple's PgpMimeWriter.swift, line by line.
	native := strings.Join([]string{
		"From: me@local.test", "To: you@outside.test", "Subject: ...", "Date: Tue, 22 Dec 2026 00:00:00 GMT", "MIME-Version: 1.0",
		`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="kypost-pgp-boundary-0a1b"`, "",
		"This is an OpenPGP/MIME encrypted message (RFC 3156).",
		"--kypost-pgp-boundary-0a1b", "Content-Type: application/pgp-encrypted", "Content-Description: PGP/MIME version identification", "", "Version: 1", "",
		"--kypost-pgp-boundary-0a1b", `Content-Type: application/octet-stream; name="encrypted.asc"`, "Content-Description: OpenPGP encrypted message",
		`Content-Disposition: inline; filename="encrypted.asc"`, "", armored, "", "--kypost-pgp-boundary-0a1b--", "",
	}, "\r\n")
	// Rspamd must get every visible header, so also where the line endings are mixed.
	lf := strings.ReplaceAll(native, "\r\n", "\n")
	head, _, _ := strings.Cut(lf, "\n\n")
	for name, tc := range map[string]struct{ raw, headers string }{
		"web":               {string(web), ""},
		"android and apple": {native, ""},
		"no line":           {strings.Replace(native, encryptedPreamble+"\r\n", "", 1), ""},
		"bare line feeds":   {lf, head + "\n\n"},
		"bare, then not":    {strings.Replace(lf, head+"\n\n", head+"\n\r\n", 1), head + "\n\r\n"},
		"not, then bare":    {strings.Replace(native, "\r\n\r\n", "\r\n\n", 1), strings.ReplaceAll(head, "\n", "\r\n") + "\r\n\n"},
		"mixed headers":     {strings.Replace(native, "To: you@outside.test\r\n", "To: you@outside.test\n", 1), ""},
	} {
		t.Run(name, func(t *testing.T) {
			want := tc.headers
			if want == "" {
				before, _, _ := strings.Cut(tc.raw, "\r\n\r\n")
				want = before + "\r\n\r\n"
			}
			var scanned []string
			httpd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				scanned = append(scanned, string(body))
				_, _ = io.WriteString(w, cleanVerdict)
			}))
			defer httpd.Close()
			c, _ := fixture(t, cleanVerdict)
			c.Rspamd = httpd.URL + "/checkv2"
			if verdict, err := Check(context.Background(), c, one("you@local.test", []byte(tc.raw)), []string{"local.test"}, true); err != nil || verdict != "internal" {
				t.Errorf("new account to a member: %s %v", verdict, err)
			}
			if verdict, err := Check(context.Background(), c, one("you@outside.test", []byte(tc.raw)), []string{"local.test"}, false); err != nil || verdict != "encrypted_small" {
				t.Errorf("paid account to outside: %s %v", verdict, err)
			}
			if len(scanned) != 1 || scanned[0] != want {
				t.Errorf("scanned %q, want %q", scanned, want)
			}
		})
	}

	// Only a stored copy is held to a control part with nothing but its version.
	for control, want := range map[string]bool{
		"Version: 1": true, "version: 1\r\n\r\n \t": true,
		"Version: 1\r\nprivate draft text": false, "private: draft text\r\nVersion: 1": false, "Version: 1\r\nVersion: 1": false,
	} {
		raw := []byte(strings.Replace(native, "\r\n\r\nVersion: 1", "\r\n\r\n"+control, 1))
		if EndToEndEncrypted(raw) != want {
			t.Errorf("control part %q: encrypted %v", control, !want)
		}
		c, _ := fixture(t, cleanVerdict)
		if verdict, err := Check(context.Background(), c, one("you@outside.test", raw), []string{"local.test"}, false); err != nil || verdict != "encrypted_small" {
			t.Errorf("outgoing with control part %q: %s %v", control, verdict, err)
		}
	}
	hidden := "Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte("Version: 1\r\nprivate draft text"))
	if EndToEndEncrypted([]byte(strings.Replace(native, "\r\n\r\nVersion: 1", "\r\n"+hidden, 1))) {
		t.Error("text hidden in base64 passed")
	}

	// Anything readable around the parts, also where a MIME reader would skip it.
	const boundary = "kypost-pgp-boundary-0a1b"
	const first, last = "--" + boundary + "\r\nContent-Type: application/pgp-encrypted", "--" + boundary + "--"
	line := encryptedPreamble + "\r\n"
	for name, change := range map[string][2]string{
		"one more word":                {line, strings.TrimSpace(line) + " hello\r\n"},
		"a word before":                {line, "hello " + line},
		"the line twice":               {line, line + line},
		"text after the line":          {line, line + "hello\r\n"},
		"other text":                   {line, "hello\r\n"},
		"another case":                 {line, strings.ToUpper(line)},
		"no line break":                {line, strings.TrimSpace(line)},
		"a blank line after it":        {line, line + "\r\n"},
		"text on the boundary line":    {first, "--" + boundary + " hello" + strings.TrimPrefix(first, "--"+boundary)},
		"an indented boundary":         {first, " " + first},
		"a boundary with a form feed":  {first, "--" + boundary + "\f" + strings.TrimPrefix(first, "--"+boundary)},
		"a carriage return before it":  {first, "\r" + first},
		"text after an indented one":   {first, " --" + boundary + "\r\nhello\r\n" + first},
		"text after a form feed":       {first, "--" + boundary + "\f\r\nhello\r\n" + first},
		"text after a carriage return": {first, "\r--" + boundary + "\r\nhello\r\n" + first},
		"text after the end":           {last, last + "\r\nhello"},
		"text on the closing line":     {last, last + " hello"},
		"text between two end lines":   {last, last + "\r\nhello\r\n" + last},
		"the line again after the end": {last, last + "\r\n" + line},
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(strings.Replace(native, change[0], change[1], 1))
			// onlyParts alone too: the part reader refuses some of these as well, and the
			// check must not lean on that.
			_, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
			if string(raw) == native || encrypted(raw) != nil || onlyParts(body, boundary) {
				t.Fatal("passed as encrypted")
			}
			c, calls := fixture(t, cleanVerdict)
			if _, err := Check(context.Background(), c, one("you@outside.test", raw), []string{"local.test"}, false); err != ErrFiles || calls.Load() != 0 {
				t.Fatalf("to outside: %v, %d scans", err, calls.Load())
			}
			if _, err := Check(context.Background(), c, one("you@local.test", raw), []string{"local.test"}, true); err != ErrWarmupFiles {
				t.Fatalf("new account: %v", err)
			}
		})
	}

	// A file beside the line is still a file.
	file := []byte(strings.Replace(string(withFile("a.pdf", "application/pdf", "x")), "\r\n\r\n", "\r\n\r\n"+line, 1))
	c, _ := fixture(t, cleanVerdict)
	if _, err := Check(context.Background(), c, one("you@outside.test", file), []string{"local.test"}, false); err != ErrFiles {
		t.Fatalf("file to outside: %v", err)
	}
	if _, err := Check(context.Background(), c, one("you@local.test", file), []string{"local.test"}, true); err != ErrWarmupFiles {
		t.Fatalf("file from a new account: %v", err)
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

// The apps of both flavours may send through either flavour of the server, and nothing
// but their exact placeholder may.
func TestPlaceholderSubjectOfEitherFlavour(t *testing.T) {
	const ky, krotri = "[Encrypted] Email Sent by KyPost", "[Encrypted] Email sent by Krotri Mail"
	for subject, want := range map[string]bool{
		ky: true, krotri: true, "...": true, "": true, "=?utf-8?q?=5BEncrypted=5D_Email_sent_by_Krotri_Mail?=": true,
		krotri + " hello": false, "hello " + krotri: false, "[Encrypted] Email sent by": false,
		"[Encrypted] Email sent by hello": false, strings.ToUpper(krotri): false, krotri + ky: false,
	} {
		if got := placeholderSubject([]byte("Subject: " + subject + "\r\n\r\nx")); got != want {
			t.Errorf("%q: %v", subject, got)
		}
	}
	if placeholderSubject([]byte("Subject: " + ky + "\r\nSubject: " + krotri + "\r\n\r\nx")) {
		t.Error("two subjects passed")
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
	if encrypted(spammy) == nil {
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
// What HasCalendar doesn't see must be what Check refuses to outside, or can't read.
func TestHasCalendar(t *testing.T) {
	const ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nEND:VCALENDAR\r\n"
	multi := func(kind, head, part string) string {
		return "Content-Type: multipart/" + kind + "; boundary=" + kind + "\r\n\r\n--" + kind + "\r\nContent-Type: text/plain\r\n\r\ntext/calendar\r\n--" + kind + "\r\n" + head + part + "\r\n--" + kind + "--\r\n"
	}
	inner := multi("alternative", "Content-Type: Text/Calendar; method=REQUEST\r\n\r\n", ics)
	signed := "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=s\r\n\r\n--s\r\n" + inner + "\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nx\r\n--s--\r\n"
	for name, c := range map[string]struct {
		mail string
		want bool
	}{
		"plain":            {"\r\n" + ics, false},
		"alone":            {"Content-Type: text/calendar\r\n\r\n" + ics, true},
		"alternative":      {inner, true},
		"nested":           {multi("mixed", inner, ""), true},
		"signed":           {signed, true},
		"base64":           {multi("mixed", "Content-Type: text/calendar\r\nContent-Transfer-Encoding: base64\r\n\r\n", base64.StdEncoding.EncodeToString([]byte(ics))), true},
		"named only":       {multi("mixed", "Content-Type: text/html\r\n\r\n", "<p>text/calendar</p>"), false},
		"not a mail":       {"nothing", false},
		"a file, refused":  {multi("mixed", "Content-Type: text/calendar; name=a.ics\r\n\r\n", ics), false},
		"another, refused": {multi("mixed", "Content-Type: application/ics\r\n\r\n", ics), false},
	} {
		raw := []byte("From: a@example.test\r\n" + c.mail)
		if got := HasCalendar(raw); got != c.want {
			t.Error(name, got)
		}
		if strings.HasSuffix(name, "refused") && bodyOnly(raw) == nil {
			t.Error(name, "isn't refused")
		}
	}
}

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

// A pasted picture is a data: address in the text: a file like any other, for outside recipients
// and in the first week, however the part is written.
func TestFilesInsideTheTextAreFiles(t *testing.T) {
	c := config.OutboundScanConfig{Enabled: true, Rspamd: "http://127.0.0.1:1/checkv2", RejectScore: 15, Timeout: time.Second}
	page := func(headers, body string) []byte {
		return []byte("From: b@local.test\r\nTo: a@local.test\r\nMIME-Version: 1.0\r\n" + headers + "\r\n" + body)
	}
	const html = "Content-Type: text/html; charset=utf-8\r\n"
	picture := `<p>hi</p><img src="data:image/png;base64,AAAA">`
	for name, raw := range map[string][]byte{
		"picture":           page(html, picture),
		"base64":            page(html+"Content-Transfer-Encoding: base64\r\n", base64.StdEncoding.EncodeToString([]byte(picture))),
		"quoted-printable":  page(html+"Content-Transfer-Encoding: quoted-printable\r\n", `<img src=3D"da=`+"\r\n"+`ta:image/png;base64,AAAA">`),
		"entities":          page(html, `<img src="&#100;ata:image/png,x">`),
		"case and spaces":   page(html, `<IMG SRC=" DA`+"\t"+`TA:image/png,x">`),
		"a link":            page(html, `<a href="data:application/pdf;base64,AAAA">x</a>`),
		"style":             page(html, `<p style="background:url('data:image/png,x')">x</p>`),
		"style sheet":       page(html, `<style>p{background:url(data:image/png,x)}</style>`),
		"srcset":            page(html, `<img srcset="https://x.test/a.png, data:image/png,x 2x">`),
		"wide characters":   page("Content-Type: text/html; charset=utf-16\r\n", "x"),
		"in an alternative": page("Content-Type: multipart/alternative; boundary=x\r\n", "--x\r\n\r\nhi\r\n--x\r\n"+html+"\r\n"+picture+"\r\n--x--\r\n"),
	} {
		_, warm := Check(t.Context(), c, one("a@local.test", raw), []string{"local.test"}, true)
		_, out := Check(t.Context(), c, one("a@outside.test", raw), []string{"local.test"}, false)
		if warm != ErrWarmupFiles || out != ErrFiles {
			t.Errorf("%s: %v and %v", name, warm, out)
		}
		if _, err := Check(t.Context(), c, one("a@local.test", raw), []string{"local.test"}, false); err != nil {
			t.Errorf("%s between members later: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"words":        `<p>data: see below</p><!-- data:image/png -->`,
		"a title":      `<img alt="data: sales" title="Data: 2026" src="https://x.test/a.png">`,
		"in a query":   `<a href="https://x.test/?u=data:1">x</a>`,
		"plain images": `<img src="https://x.test/a.png"><img src="cid:1">`,
	} {
		if _, err := Check(t.Context(), c, one("a@local.test", page(html, body)), []string{"local.test"}, true); err != nil || HTMLFile(body) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The web app counts files in the text before it encrypts, without this scanner: both must give
// the same answer (frontend/src/app/compose.ts, filesInText).
func TestFilesInTheTextAsTheWebAppCountsThem(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/files-in-text.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Files, None map[string]string }
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Files) == 0 || len(cases.None) == 0 {
		t.Fatal(len(cases.Files), len(cases.None), err)
	}
	for name, text := range cases.Files {
		if !HTMLFile(text) {
			t.Errorf("not found: %s", name)
		}
	}
	for name, text := range cases.None {
		if HTMLFile(text) {
			t.Errorf("taken for a file: %s", name)
		}
	}
}
