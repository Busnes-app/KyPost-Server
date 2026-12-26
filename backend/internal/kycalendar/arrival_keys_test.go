package kycalendar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/hybridsig"
)

type arrivalExamples struct {
	Inbound struct {
		EventID  string   `json:"event_id"`
		InboxKey InboxKey `json:"inbox_key"`
		Body     struct {
			From, Method string
			Sealed       []byte
		}
	}
	Arrivals struct {
		Label      string
		SecretFile json.RawMessage `json:"secret_file"`
		SignsWith  []struct {
			At      int64
			Version uint64
		} `json:"signs_with"`
		Signed map[string]struct {
			Proof, Message string
			Signed         ArrivalSignature
		}
	}
}

func readArrivalExamples(t *testing.T) (ex arrivalExamples) {
	t.Helper()
	if err := json.Unmarshal(sealedV2File(t), &ex); err != nil {
		t.Fatal(err)
	}
	return ex
}

func exampleKeys(t *testing.T, ex arrivalExamples) *ArrivalKeys {
	t.Helper()
	k, err := ParseArrivalKeys(ex.Arrivals.SecretFile)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The oldest key that is valid at a second signs, and none outside their times.
func TestArrivalKeyOfTheSharedExamples(t *testing.T) {
	ex := readArrivalExamples(t)
	in := ex.Inbound.InboxKey
	for _, x := range ex.Arrivals.SignsWith {
		k := exampleKeys(t, ex)
		if k.Has(in.Cell, x.At) != (x.Version != 0) {
			t.Errorf("%d: a key is valid: %v", x.At, x.Version == 0)
		}
		s, err := k.Sign(in, "ev", "Anna@Example.com", Arrival{At: x.At})
		if x.Version == 0 {
			if !errors.Is(err, ErrNoArrivalKey) || s != nil {
				t.Errorf("%d: signed without a valid key: %v", x.At, err)
			}
			continue
		}
		if err != nil || s.KeyVersion != x.Version || s.ArrivedAt != x.At || s.Mailbox != "anna@example.com" {
			t.Errorf("%d: %+v %v", x.At, s, err)
		}
	}
	if len(ex.Arrivals.SignsWith) == 0 {
		t.Fatal("no rows")
	}
	if k := exampleKeys(t, ex); k.Has("eu-1", 1798280105) {
		t.Error("another cell's key")
	}
}

// The signed bytes are those of the examples, and a fresh signature verifies over them.
func TestArrivalSignatureFollowsTheSharedExamples(t *testing.T) {
	ex := readArrivalExamples(t)
	in, body := ex.Inbound.InboxKey, ex.Inbound.Body
	if ArrivalLabel != ex.Arrivals.Label {
		t.Fatal("another label")
	}
	public := map[uint64]*hybridsig.PublicKey{}
	for _, e := range exampleKeys(t, ex).cells[in.Cell] {
		public[e.version] = e.priv.Public()
	}
	fresh := 0
	for name, x := range ex.Arrivals.Signed {
		a := Arrival{From: body.From, Method: body.Method, Proof: x.Proof, KeyVersion: in.Version, KeyHash: in.Hash, Sealed: body.Sealed, At: x.Signed.ArrivedAt}
		want, err := hex.DecodeString(x.Message)
		if err != nil || !bytes.Equal(x.Signed.message(in, ex.Inbound.EventID, a), want) {
			t.Errorf("%s: another message (%v)", name, err)
		}
		k := exampleKeys(t, ex)
		if e := k.valid(in.Cell, a.At); e == nil || e.version != x.Signed.KeyVersion {
			continue // a row that KyPost doesn't make
		}
		s, err := k.Sign(in, ex.Inbound.EventID, x.Signed.Mailbox, a)
		if err != nil {
			t.Fatal(name, err)
		}
		if public[s.KeyVersion].Verify(ex.Arrivals.Label, want, s.Signature) != nil || len(s.Signature) != hybridsig.SignatureBytes {
			t.Errorf("%s: the fresh signature doesn't verify", name)
		}
		if name != "with another key" && public[s.KeyVersion].Verify(ex.Arrivals.Label, want, x.Signed.Signature) != nil {
			t.Errorf("%s: the example's signature doesn't verify", name)
		}
		fresh++
	}
	if fresh < 4 {
		t.Fatalf("%d rows signed", fresh)
	}
}

// A field is complete or absent: without a usable main address there is none.
func TestArrivalSignatureNeedsAMailbox(t *testing.T) {
	ex := readArrivalExamples(t)
	for _, mailbox := range []string{"", "anna", "a b@example.com"} {
		if s, err := exampleKeys(t, ex).Sign(ex.Inbound.InboxKey, "ev", mailbox, Arrival{At: 1798280105}); err == nil || s != nil {
			t.Errorf("signed for %q", mailbox)
		}
	}
}

func TestArrivalKeysAreForgottenWhenTheyEnd(t *testing.T) {
	ex := readArrivalExamples(t)
	k := exampleKeys(t, ex)
	cell := ex.Inbound.InboxKey.Cell
	for _, x := range []struct {
		at             int64
		ended, missing bool
		left           int
	}{{1796083199, false, true, 2}, {1827619199, false, false, 2}, {1827619200, true, false, 1}, {1859241600, true, true, 0}, {1798280105, true, true, 0}} {
		if ended, missing := k.Check(x.at); ended != x.ended || missing != x.missing || len(k.cells[cell]) != x.left {
			t.Errorf("%d: ended %v, missing %v, %d left", x.at, ended, missing, len(k.cells[cell]))
		}
	}
	var none *ArrivalKeys
	if ended, missing := none.Check(1798280105); ended || !missing || none.Has(cell, 1798280105) {
		t.Error("no file must count as no key")
	}
}

func TestArrivalKeysFile(t *testing.T) {
	ex := readArrivalExamples(t)
	good := string(ex.Arrivals.SecretFile)
	for name, change := range map[string][2]string{
		"format": {"kypost-arrival-keys/1", "kypost-sending-keys/1"}, "same version": {`"version": 2`, `"version": 1`}, "version 0": {`"version": 2`, `"version": 0`},
		"unknown field": {`"version": 2`, `"key": 1, "version": 2`}, "ends before it starts": {"1859241600", "1796083200"}, "no start": {"1796083200", "0"},
		"cell": {"us-east-2", "us east"}, "short seed": {"MTju3u6mLvNOdLVXJGSd3c6KaxE5U7CgP/WBGbzDV6Q=", "MTju"},
	} {
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(good)); err != nil {
			t.Fatal(err)
		}
		from, to := strings.ReplaceAll(change[0], ": ", ":"), change[1]
		if !strings.Contains(compact.String(), from) {
			t.Fatal(name, "changes nothing")
		}
		if _, err := ParseArrivalKeys([]byte(strings.Replace(compact.String(), from, to, 1))); err == nil {
			t.Error("accepted:", name)
		}
	}
	for _, raw := range []string{"", "{}", good + good, `{"format":"kypost-arrival-keys/1","cells":{}}`, `{"format":"kypost-arrival-keys/1","cells":{"a":[]}}`} {
		if _, err := ParseArrivalKeys([]byte(raw)); err == nil {
			t.Errorf("accepted %.60q", raw)
		}
	}

	t.Setenv(arrivalKeysEnv, "")
	if k, err := LoadArrivalKeys(); k != nil || err != nil || RefuseArrivalKeys() != nil {
		t.Fatal("unset", err)
	}
	path := filepath.Join(t.TempDir(), "keys.json")
	t.Setenv(arrivalKeysEnv, path)
	if _, err := LoadArrivalKeys(); err == nil {
		t.Fatal("a file that isn't there")
	}
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := LoadArrivalKeys(); err != nil || !k.Has("us-east-2", 1798280105) {
		t.Fatal(err)
	}
	if RefuseArrivalKeys() == nil {
		t.Fatal("another process took the keys")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(good, "arrival-keys", "x", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArrivalKeys(); err == nil || strings.Contains(err.Error(), "seed") {
		t.Fatal("a malformed file", err)
	}
}
