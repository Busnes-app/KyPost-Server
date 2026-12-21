package outboundscan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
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

type testCMSContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type testCMSEncapContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type testCMSSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo testCMSEncapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

type testCMSSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// Real OpenSSL 4.1.1 cms -sign fixtures (P-256 self-signed test cert for b@local.test):
// - opensslCMSSignDER: `openssl cms -sign -outform DER` (detached definite-length DER, passes)
// - opensslCMSSignStreamSMIME: `openssl cms -sign -stream -outform SMIME` smime.p7s part (detached DER, passes)
// - opensslCMSSignStreamBER: `openssl cms -sign -stream -outform DER` (BER indefinite-length, refused)
const (
	opensslCMSSignDER         = "MIIC6QYJKoZIhvcNAQcCoIIC2jCCAtYCAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBoIIBZjCCAWIwggEIoAMCAQICFDeM/LSV5HvAGXmU72DpzMnSdp1xMAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDAeFw0yNjEyMjEwMjA5MjFaFw0yNjEyMjIwMjA5MjFaMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNg3LTM9+6kSlEBQCJlNKwI8dpyydakdjC62rgbxGoXF1ERu5XKsYWZo1PbxTmY6Yxj016Av5GMZE83T8TF8fpujMjAwMB0GA1UdDgQWBBSthzwylbG4ZkVkTd1SFWyUgnSEvDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCID0YXnSTUTwtiHDhgeX7BhiHSGQnVI/23iQCi0wPA3O0AiEA+Dg8H/sZzGD5KBtbgDiN3AOA7sBZcbL1wzkVDy/5HmUxggFJMIIBRQIBATAvMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdAIUN4z8tJXke8AZeZTvYOnMydJ2nXEwCwYJYIZIAWUDBAIBoIGtMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIyMTAyMDkyMVowLwYJKoZIhvcNAQkEMSIEICnG5ORDrVlT2UESBdIaoff5Xik+IiqI2FCxrOD14eoCMEIGCSqGSIb3DQEJDzE1MDMwCwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcNAwcwCgYIKoZIzj0EAwIERjBEAiAdS58rx1+bGEm7dTz0dJJiGzWSH2x4Zx+QRLmd3LFsswIgSrnyvFRhEHwf64N0F1lb679DITxJ5adRSI0eDlj/Ivw="
	opensslCMSSignStreamSMIME = "MIIC6wYJKoZIhvcNAQcCoIIC3DCCAtgCAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBoIIBZjCCAWIwggEIoAMCAQICFEAnbCPtYqrptFTyDPhxrlKgpHt8MAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDAeFw0yNjEyMjEwMjA5MjlaFw0yNjEyMjIwMjA5MjlaMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCvwoqgQUMW6AKtcuDdzBC5udZGoH/ZrQVs1icKHkeBzoBWpnVttEMO5fP19m8D8jDNNXUyAlHjs+/m61Q7fVFOjMjAwMB0GA1UdDgQWBBRaWvsHbx8R9ebJ405msmcEzd4IdjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQD7sS+QEbRMsqXtLCjJAtfAF/zyenUE6fReEd6RGDKiGAIgI/9Hp5IYK3Rj7g+orzHJUhDUUrq5VttNj0qJA5vLNncxggFLMIIBRwIBATAvMBcxFTATBgNVBAMMDGJAbG9jYWwudGVzdAIUQCdsI+1iqum0VPIM+HGuUqCke3wwCwYJYIZIAWUDBAIBoIGtMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIyMTAyMDkyOVowLwYJKoZIhvcNAQkEMSIEICnG5ORDrVlT2UESBdIaoff5Xik+IiqI2FCxrOD14eoCMEIGCSqGSIb3DQEJDzE1MDMwCwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcNAwcwCgYIKoZIzj0EAwIESDBGAiEAykkq00F+8/lZ0PZ/etNxfXfBkxtJgnoi13azFKTFH6cCIQCbhYtPTjBkZPCGX+tuXp3bTCZ9KbvU4bPmHMLkKVHNdw=="
	opensslCMSSignStreamBER   = "MIAGCSqGSIb3DQEHAqCAMIACAQExDTALBglghkgBZQMEAgEwgAYJKoZIhvcNAQcBoIAkgAQpQ29udGVudC1UeXBlOiB0ZXh0L3BsYWluDQoNCmhlbGxvIHdvcmxkDQoAAAAAAACgggFmMIIBYjCCAQigAwIBAgIUN4z8tJXke8AZeZTvYOnMydJ2nXEwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMYkBsb2NhbC50ZXN0MB4XDTI2MTIyMTAyMDkyMVoXDTI2MTIyMjAyMDkyMVowFzEVMBMGA1UEAwwMYkBsb2NhbC50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2DctMz37qRKUQFAImU0rAjx2nLJ1qR2MLrauBvEahcXURG7lcqxhZmjU9vFOZjpjGPTXoC/kYxkTzdPxMXx+m6MyMDAwHQYDVR0OBBYEFK2HPDKVsbhmRWRN3VIVbJSCdIS8MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgPRhedJNRPC2IcOGB5fsGGIdIZCdUj/beJAKLTA8Dc7QCIQD4ODwf+xnMYPkoG1uAOI3cA4DuwFlxsvXDORUPL/keZTGCAUowggFGAgEBMC8wFzEVMBMGA1UEAwwMYkBsb2NhbC50ZXN0AhQ3jPy0leR7wBl5lO9g6czJ0nadcTALBglghkgBZQMEAgGgga0wGAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjIxMDIwOTIxWjAvBgkqhkiG9w0BCQQxIgQgKcbk5EOtWVPZQRIF0hqh9/leKT4iKojYULGs4PXh6gIwQgYJKoZIhvcNAQkPMTUwMzALBglghkgBZQMEASowCwYJYIZIAWUDBAEWMAsGCWCGSAFlAwQBAjAKBggqhkiG9w0DBzAKBggqhkjOPQQDAgRHMEUCIQC+rQQMrClGpgaxfRxuLlam7fs9f4SGUaitfO8f6tqGUgIgWK3zfW9c0yuBjDkqaMpx3TSObkP9G2hO8CROLj3+QwEAAAAAAAA="
)

func makeTestCMSSignature(t *testing.T, withCert bool, embeddedContent []byte, signerCount int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "b@local.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sha256OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	ecdsaSHA256OID := asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	algDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: sha256OID})
	if err != nil {
		t.Fatal(err)
	}
	sidDER, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{
		Issuer: asn1.RawValue{FullBytes: func() []byte { b, _ := asn1.Marshal(tmpl.Subject.ToRDNSequence()); return b }()},
		Serial: tmpl.SerialNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	var signerSetBytes []byte
	for range signerCount {
		siDER, err := asn1.Marshal(testCMSSignerInfo{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: sidDER},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: sha256OID},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: ecdsaSHA256OID},
			Signature:          bytes.Repeat([]byte{0x42}, 64),
		})
		if err != nil {
			t.Fatal(err)
		}
		signerSetBytes = append(signerSetBytes, siDER...)
	}
	var encapContent asn1.RawValue
	if len(embeddedContent) > 0 {
		octets, err := asn1.Marshal(embeddedContent)
		if err != nil {
			t.Fatal(err)
		}
		encapContent = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: octets}
	}
	sd := testCMSSignedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: algDER},
		EncapContentInfo: testCMSEncapContentInfo{ContentType: oidCMSData, Content: encapContent},
		SignerInfos:      asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: signerSetBytes},
	}
	if withCert {
		sd.Certificates = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certDER}
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	ciDER, err := asn1.Marshal(testCMSContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ciDER
}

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

	// Real S/MIME detached CMS SignedData (with and without embedded certs) is allowed.
	for _, withCert := range []bool{true, false} {
		cmsDER := makeTestCMSSignature(t, withCert, nil, 1)
		smime := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsDER) + "\r\n--s--\r\n")
		if _, err := Check(context.Background(), c, one("a@local.test", smime), []string{"local.test"}, true); err != nil {
			t.Fatalf("warmup S/MIME signed plain (withCert=%v): %v", withCert, err)
		}
		if _, err := Check(context.Background(), c, one("a@outside.test", smime), []string{"local.test"}, false); err != nil {
			t.Fatalf("outside S/MIME signed plain (withCert=%v): %v", withCert, err)
		}
	}

	// Real OpenSSL cms -sign detached DER and -stream SMIME fixtures pass.
	for _, tc := range []struct {
		name string
		b64  string
	}{
		{"openssl cms -sign DER", opensslCMSSignDER},
		{"openssl cms -sign -stream SMIME", opensslCMSSignStreamSMIME},
	} {
		smime := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhello world\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + tc.b64 + "\r\n--s--\r\n")
		if _, err := Check(context.Background(), c, one("a@local.test", smime), []string{"local.test"}, true); err != nil {
			t.Fatalf("%s warmup: %v", tc.name, err)
		}
		if _, err := Check(context.Background(), c, one("a@outside.test", smime), []string{"local.test"}, false); err != nil {
			t.Fatalf("%s outside: %v", tc.name, err)
		}
	}

	// Non-x509 DER CertificateChoices entry (e.g. legacy CA or attribute cert
	// that Go's x509 parser rejects) still passes when bounded inside [0].
	{
		sha256OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
		ecdsaSHA256OID := asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
		algDER, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: sha256OID})
		sidDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: bytes.Repeat([]byte{0x11}, 20)})
		siDER, _ := asn1.Marshal(testCMSSignerInfo{
			Version:            3,
			SID:                asn1.RawValue{FullBytes: sidDER},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: sha256OID},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: ecdsaSHA256OID},
			Signature:          bytes.Repeat([]byte{0x42}, 64),
		})
		oddCertDER, _ := asn1.Marshal(struct{ Tag int }{Tag: -1}) // valid DER, not parseable by x509.ParseCertificate
		sdDER, _ := asn1.Marshal(testCMSSignedData{
			Version:          3,
			DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: algDER},
			EncapContentInfo: testCMSEncapContentInfo{ContentType: oidCMSData},
			Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: oddCertDER},
			SignerInfos:      asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: siDER},
		})
		ciDER, _ := asn1.Marshal(testCMSContentInfo{
			ContentType: oidCMSSignedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
		})
		smime := []byte("From: b@local.test\r\nTo: a@outside.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(ciDER) + "\r\n--s--\r\n")
		if _, err := Check(context.Background(), c, one("a@local.test", smime), []string{"local.test"}, true); err != nil {
			t.Fatalf("CMS with non-x509 DER cert entry: %v", err)
		}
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

	cmsValid := makeTestCMSSignature(t, true, nil, 1)
	cmsEmbedded := makeTestCMSSignature(t, true, []byte("smuggled file bytes"), 1)
	cmsNoSigners := makeTestCMSSignature(t, true, nil, 0)
	cmsTrailing := append(append([]byte{}, cmsValid...), []byte("trailing-file-bytes")...)
	cmsWrongOID, _ := asn1.Marshal(testCMSContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}, // id-envelopedData
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x04, 0x03, 'a', 'b', 'c'}},
	})

	// CMS sequences with extra unmatched inner elements (which Go's struct
	// asn1.Unmarshal would silently ignore) must be refused at every level.
	extraField, _ := asn1.Marshal([]byte("smuggled-inner-field"))
	var cmsValidCI testCMSContentInfo
	_, _ = asn1.Unmarshal(cmsValid, &cmsValidCI)
	var cmsValidSD testCMSSignedData
	_, _ = asn1.Unmarshal(cmsValidCI.Content.Bytes, &cmsValidSD)
	cmsExtraInContentInfo, _ := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
		Extra       []byte
	}{oidCMSSignedData, cmsValidCI.Content, []byte("extra-ci")})
	cmsExtraInSignedDataInner, _ := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo testCMSEncapContentInfo
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      asn1.RawValue
		Extra            []byte
	}{cmsValidSD.Version, cmsValidSD.DigestAlgorithms, cmsValidSD.EncapContentInfo, cmsValidSD.Certificates, cmsValidSD.SignerInfos, []byte("extra-sd")})
	cmsExtraInSignedData, _ := asn1.Marshal(testCMSContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cmsExtraInSignedDataInner},
	})
	var firstSI asn1.RawValue
	_, _ = asn1.Unmarshal(cmsValidSD.SignerInfos.Bytes, &firstSI)
	extraSIBytes, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(append([]byte{}, firstSI.Bytes...), extraField...)})
	cmsExtraInSignerInfoSD := cmsValidSD
	cmsExtraInSignerInfoSD.SignerInfos = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: extraSIBytes}
	cmsExtraInSignerInfoSDBytes, _ := asn1.Marshal(cmsExtraInSignerInfoSD)
	cmsExtraInSignerInfo, _ := asn1.Marshal(testCMSContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cmsExtraInSignerInfoSDBytes},
	})
	// Oversized certificates block (> maxCMSCertificatesBytes) must be refused.
	bigCertOctets, _ := asn1.Marshal(bytes.Repeat([]byte{0x33}, maxCMSCertificatesBytes+1))
	cmsOversizedCertsSD := cmsValidSD
	cmsOversizedCertsSD.Certificates = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bigCertOctets}
	cmsOversizedCertsSDBytes, _ := asn1.Marshal(cmsOversizedCertsSD)
	cmsOversizedCerts, _ := asn1.Marshal(testCMSContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cmsOversizedCertsSDBytes},
	})

	// Structural and content-validation refusals: non-signature bytes, bad part
	// ordering/count, mismatched protocol, duplicate signature parts, embedded
	// payloads, bad filenames/dispositions, and oversize signatures.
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
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsValid) + "\r\n--s--\r\n"),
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
			"armored signature with oversized comment header",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + strings.Replace(armoredSig, "-----BEGIN PGP SIGNATURE-----\n", "-----BEGIN PGP SIGNATURE-----\nComment: "+strings.Repeat("x", maxArmorHeaderBytes+1)+"\n", 1) + "\r\n--s--\r\n"),
		},
		{
			"cms with embedded eContent",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsEmbedded) + "\r\n--s--\r\n"),
		},
		{
			"cms with zero signerInfos",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsNoSigners) + "\r\n--s--\r\n"),
		},
		{
			"cms with trailing bytes",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsTrailing) + "\r\n--s--\r\n"),
		},
		{
			"cms wrong outer OID",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsWrongOID) + "\r\n--s--\r\n"),
		},
		{
			"cms extra field inside ContentInfo sequence",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsExtraInContentInfo) + "\r\n--s--\r\n"),
		},
		{
			"cms extra field inside SignedData sequence",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsExtraInSignedData) + "\r\n--s--\r\n"),
		},
		{
			"cms extra field inside SignerInfo sequence",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsExtraInSignerInfo) + "\r\n--s--\r\n"),
		},
		{
			"cms oversized certificates block",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsOversizedCerts) + "\r\n--s--\r\n"),
		},
		{
			"openssl cms -sign -stream BER indefinite length",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhello world\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + opensslCMSSignStreamBER + "\r\n--s--\r\n"),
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
		{
			"wrong extension on pkcs7-signature",
			[]byte("From: b@local.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pkcs7-signature\"\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nhi\r\n--s\r\nContent-Type: application/pkcs7-signature; name=\"payload.asc\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(cmsValid) + "\r\n--s--\r\n"),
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
