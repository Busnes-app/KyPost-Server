package sharedv2_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// The 42 signature verification tests for SLH-DSA-SHA2-192s that NIST publishes (ACVP-Server
// commit c719d09b, SLH-DSA-sigVer-FIPS205): 6 valid, 36 invalid.
//
//go:embed testdata/slhdsa_sha2_192s_sigver.json.gz
var slhdsaVectors []byte

type slhdsaVector struct {
	ID        int    `json:"tcId"`
	Interface string `json:"interface"`
	PreHash   string `json:"preHash"`
	HashAlg   string `json:"hashAlg"`
	PK        string `json:"pk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
	Want      bool   `json:"testPassed"`
	Reason    string `json:"reason"`
}

// message is M', what the internal verification takes (FIPS 205, algorithms 24 and 25).
func (v slhdsaVector) message(t *testing.T) []byte {
	m, ctx := unhex(t, v.Message), unhex(t, v.Context)
	if v.Interface == "internal" {
		return m
	}
	if v.PreHash == "pure" {
		return append(append([]byte{0, byte(len(ctx))}, ctx...), m...)
	}
	shake := func(h *sha3.SHAKE, n int) []byte {
		_, _ = h.Write(m)
		out := make([]byte, n)
		_, _ = h.Read(out)
		return out
	}
	digest := map[string]func() (byte, []byte){
		"SHA2-256":     func() (byte, []byte) { h := sha256.Sum256(m); return 1, h[:] },
		"SHA2-384":     func() (byte, []byte) { h := sha512.Sum384(m); return 2, h[:] },
		"SHA2-512":     func() (byte, []byte) { h := sha512.Sum512(m); return 3, h[:] },
		"SHA2-224":     func() (byte, []byte) { h := sha256.Sum224(m); return 4, h[:] },
		"SHA2-512/224": func() (byte, []byte) { h := sha512.Sum512_224(m); return 5, h[:] },
		"SHA2-512/256": func() (byte, []byte) { h := sha512.Sum512_256(m); return 6, h[:] },
		"SHA3-224":     func() (byte, []byte) { h := sha3.Sum224(m); return 7, h[:] },
		"SHA3-256":     func() (byte, []byte) { h := sha3.Sum256(m); return 8, h[:] },
		"SHA3-384":     func() (byte, []byte) { h := sha3.Sum384(m); return 9, h[:] },
		"SHA3-512":     func() (byte, []byte) { h := sha3.Sum512(m); return 10, h[:] },
		"SHAKE-128":    func() (byte, []byte) { return 11, shake(sha3.NewSHAKE128(), 32) },
		"SHAKE-256":    func() (byte, []byte) { return 12, shake(sha3.NewSHAKE256(), 64) },
	}[v.HashAlg]
	if digest == nil {
		t.Fatalf("vector %d: unknown hash %q", v.ID, v.HashAlg)
	}
	oid, sum := digest()
	out := append([]byte{1, byte(len(ctx))}, ctx...)
	return append(append(out, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, oid), sum...)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSLHDSAVerifyMatchesNIST runs the official vectors against the SQL verification.
func TestSLHDSAVerifyMatchesNIST(t *testing.T) {
	e := setup(t)
	zr, err := gzip.NewReader(bytes.NewReader(slhdsaVectors))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []slhdsaVector
	if err := json.NewDecoder(zr).Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	valid := 0
	for _, v := range vectors {
		var got bool
		if err := e.super.QueryRow(context.Background(), `SELECT kypost_rls.slhdsa_verify_internal($1,$2,$3)`, unhex(t, v.PK), v.message(t), unhex(t, v.Signature)).Scan(&got); err != nil {
			t.Fatal(v.ID, err)
		}
		if got != v.Want {
			t.Errorf("vector %d (%s, %s, %s, %q): %v, want %v", v.ID, v.Interface, v.PreHash, v.HashAlg, v.Reason, got, v.Want)
		}
		if got {
			valid++
		}
	}
	if len(vectors) != 42 || valid != 6 {
		t.Errorf("%d vectors, %d valid; want 42 and 6", len(vectors), valid)
	}
}
