package mailbox

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
)

func codecJobs() map[string]OutboundJob {
	message := func(n int) []byte { return bytes.Repeat([]byte("Zeile <&> \" \\ \x00\xff\r\n"), n/17+1)[:n] }
	jobs := map[string]OutboundJob{"empty": {}, "small": outboxTestJob(), "sent empty": {Sent: []byte{}, Deliveries: []OutboundDelivery{{Raw: []byte{}}, {}}}}
	for name, n := range map[string]int{"inline": inlineContent, "lifted": inlineContent + 1, "large": 300<<10 + 1} {
		job := outboxTestJob()
		job.From = `"Raw":"` + strings.Repeat("x", 2*inlineContent) + `\" \\\u2028<&>` // looks like a message
		job.Sent = message(n)
		job.Deliveries = append(job.Deliveries,
			OutboundDelivery{Recipients: []string{`"Sent"@example.test`}, Raw: message(n + 1), Local: true},
			OutboundDelivery{Raw: nil},
			OutboundDelivery{Recipients: []string{}, Raw: message(n + 2)})
		jobs[name] = job
	}
	noSent := jobs["large"]
	noSent.Sent, noSent.Independent = nil, true
	jobs["no sent copy"] = noSent
	return jobs
}

func inPieces(sealed []byte, n int) func(func([]byte) error) error {
	return func(yield func([]byte) error) error {
		for len(sealed) > 0 {
			k := min(n, len(sealed))
			if err := yield(bytes.Clone(sealed[:k])); err != nil {
				return err
			}
			sealed = sealed[k:]
		}
		return nil
	}
}

// What is stored is what encoding/json and cryptutil make and read, byte for byte.
func TestOutboundCodecIsTheJSON(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	for name, job := range codecJobs() {
		t.Run(name, func(t *testing.T) {
			want, err := json.Marshal(job)
			must(t, err)
			parts, err := jobParts(job)
			must(t, err)
			var got []byte
			for _, p := range parts {
				got = append(got, p.json...)
				got = base64.StdEncoding.AppendEncode(got, p.content)
			}
			if !bytes.Equal(got, want) || parts.len() != len(want) {
				t.Fatal("not json.Marshal's bytes")
			}
			queued, err := json.Marshal(job.asQueued())
			must(t, err)
			digest, err := intentDigest(job)
			must(t, err)
			if sum := sha256.Sum256(queued); !bytes.Equal(digest, sum[:]) {
				t.Fatal("not the digest of its JSON")
			}

			sealed, err := sealJob(key, job)
			must(t, err)
			if n, err := OutboundSize(job); err != nil || n != int64(len(sealed)) {
				t.Fatalf("OutboundSize = %d, %v; sealed %d", n, err, len(sealed))
			}
			envelope, ok := cryptutil.ParseEnvelope(sealed)
			if !ok {
				t.Fatal("not an envelope")
			}
			if again, err := json.Marshal(envelope); err != nil || !bytes.Equal(again, sealed) {
				t.Fatal("not the envelope's JSON")
			}
			plain, err := cryptutil.Open(envelope, key)
			must(t, err)
			if !bytes.Equal(plain, want) {
				t.Fatal("sealed something else")
			}

			var decoded OutboundJob
			must(t, json.Unmarshal(want, &decoded))
			older, err := cryptutil.Seal(want, key)
			must(t, err)
			olderSealed, err := json.Marshal(older)
			must(t, err)
			sizes := []int{envelopeHead - 1, envelopeHead, envelopeHead + 1, 4095, 1 << 20}
			if len(sealed) < 64<<10 {
				sizes = append(sizes, 1, 2, 3, 5, 7)
			}
			for _, n := range sizes {
				for _, from := range [][]byte{sealed, olderSealed} {
					plain, err := OpenLargeJSON(key, int64(len(from)), inPieces(from, n))
					must(t, err)
					if !bytes.Equal(plain, want) {
						t.Fatalf("pieces of %d: opened something else", n)
					}
					back, err := parseJob(plain)
					must(t, err)
					if !reflect.DeepEqual(back, decoded) {
						t.Fatalf("pieces of %d: parsed something else", n)
					}
				}
			}
		})
	}
}

// A message of the job may be appended to without reaching the one after it.
func TestParsedMessagesDontOverlap(t *testing.T) {
	plain, err := json.Marshal(codecJobs()["large"])
	must(t, err)
	job, err := parseJob(plain)
	must(t, err)
	sent := bytes.Clone(job.Sent)
	for _, d := range job.Deliveries {
		_ = append(d.Raw, bytes.Repeat([]byte("!"), 1000)...)
	}
	if !bytes.Equal(job.Sent, sent) {
		t.Fatal("appending to one message changed another")
	}
}

func TestOutboundCodecRefusesDamage(t *testing.T) {
	key := make([]byte, 32)
	sealed, err := sealJob(key, codecJobs()["lifted"])
	must(t, err)
	open := func(sealed []byte, size int) error {
		_, err := OpenLargeJSON(key, int64(size), inPieces(sealed, 1000))
		return err
	}
	must(t, open(sealed, len(sealed)))
	for name, damage := range map[string]func([]byte) []byte{
		"start":      func(b []byte) []byte { b[2] = 'V'; return b },
		"nonce":      func(b []byte) []byte { b[len(envelopeStart)] ^= 1; return b },
		"middle":     func(b []byte) []byte { b[envelopeHead-3] = 'x'; return b },
		"text":       func(b []byte) []byte { b[5000] ^= 1; return b },
		"not base64": func(b []byte) []byte { b[5000] = '"'; return b },
		"end":        func(b []byte) []byte { b[len(b)-1] = ' '; return b },
		"longer":     func(b []byte) []byte { return append(b, ' ') },
		"shorter":    func(b []byte) []byte { return b[:len(b)-1] },
		"cut":        func(b []byte) []byte { return b[:len(b)-4] },
		"nothing":    func(b []byte) []byte { return nil },
	} {
		b := damage(bytes.Clone(sealed))
		if err := open(b, len(sealed)); err == nil {
			t.Errorf("%s: opened", name)
		}
		if err := open(b, len(b)); err == nil {
			t.Errorf("%s, by its own size: opened", name)
		}
	}
	key[0] = 1
	if err := open(sealed, len(sealed)); err == nil {
		t.Error("opened with another key")
	}
	for _, plain := range []string{"", "{", `{"Sent":"`, `{"Sent":"` + strings.Repeat("*", inlineContent+4) + `"}`, `{"Sent":"` + strings.Repeat("A", inlineContent+4), `{"From":"a\`} {
		if _, err := parseJob([]byte(plain)); err == nil {
			t.Errorf("parsed %.20q", plain)
		}
	}
}
