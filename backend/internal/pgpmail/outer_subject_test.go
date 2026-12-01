package pgpmail_test

import (
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

// New mail carries brand.json's outer subject; mail sent before the rename
// carries the old one. Both must still yield the protected subject.
func TestOuterSubjectNewAndLegacy(t *testing.T) {
	const legacy = "[Encrypted] Email Sent by KyPost"
	const newSubject = "[Encrypted] Email sent by Zentri.me Mail"
	if pgpmail.OuterPlaceholderSubject != newSubject {
		t.Fatalf("OuterPlaceholderSubject = %q, want %q", pgpmail.OuterPlaceholderSubject, newSubject)
	}
	alice, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := pgpmailtest.GenerateIdentity("Bob", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	plain := mailmsg.Message{From: "alice@example.com", To: []string{"bob@example.com"}, Subject: "quarterly report", Body: "hi", Mode: "plain"}.Build()
	encrypted, err := pgpmail.EncryptMIME(plain, []string{bob.ArmoredPublicKey}, alice)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encrypted), "Subject: "+newSubject+"\r\n") || strings.Contains(string(encrypted), legacy) {
		t.Fatal("new mail must carry only the new outer subject")
	}
	for _, outer := range []string{newSubject, legacy} {
		raw := []byte(strings.Replace(string(encrypted), "Subject: "+newSubject, "Subject: "+outer, 1))
		armored, ok := extractOctetStreamPart(t, raw)
		if !ok {
			t.Fatalf("%q: no encrypted part", outer)
		}
		result, err := pgpmailtest.DecryptMIME(armored, bob, []string{alice.ArmoredPublicKey})
		if err != nil {
			t.Fatalf("%q: %v", outer, err)
		}
		if got, ok := pgpmailtest.ExtractProtectedSubject(result.Content); !ok || got != "quarterly report" {
			t.Fatalf("%q: protected subject = (%q, %v)", outer, got, ok)
		}
	}
}
