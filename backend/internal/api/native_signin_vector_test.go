package api

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// The iPhone app checks the same file, so neither side can change the signed bytes alone.
func TestIPhoneConfirmationProofVector(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("../../../testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var v struct {
		Key                string `json:"key"`
		DeviceID           string `json:"deviceId"`
		MaterialGeneration uint64 `json:"materialGeneration"`
		Fingerprint        string `json:"fingerprint"`
		Message            string `json:"message"`
		Proof              string `json:"proof"`
	}
	if err := json.Unmarshal(read("signin-keys-proof.json"), &v); err != nil {
		t.Fatal(err)
	}
	message := signInKeysMessage(v.DeviceID, v.MaterialGeneration, v.Fingerprint)
	if string(message) != v.Message {
		t.Fatalf("the server checks %q, the vector signs %q", message, v.Message)
	}
	key := string(read(v.Key + ".pub.asc"))
	if !pgpmail.SignedBy(key, message, []byte(v.Proof)) {
		t.Fatal("the vector's proof is refused")
	}
	if pgpmail.SignedBy(key, signInKeysMessage(v.DeviceID, v.MaterialGeneration+1, v.Fingerprint), []byte(v.Proof)) {
		t.Fatal("the proof counts for another generation")
	}
}
