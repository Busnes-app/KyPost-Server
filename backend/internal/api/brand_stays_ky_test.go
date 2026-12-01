package api

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
)

// The Zentri.me rename changes display names only. These identifiers stay Ky:
// renaming them orphans backups, clients or mail (ky-ui brand spec §6).
func TestBrandRenameKeepsKyIdentifiers(t *testing.T) {
	for got, want := range map[string]string{
		backup.AppName: "KyPost",           // KyRecovery capsule identity
		mailboxHeader:  "X-KyPost-Mailbox", // wire header the clients send
	} {
		if got != want {
			t.Errorf("identifier changed: got %q, want %q", got, want)
		}
	}
	if mfaTOTPIssuer != brand.Name() {
		t.Errorf("new TOTP enrolments: issuer %q, want %q", mfaTOTPIssuer, brand.Name())
	}
}

// The reader shows the protected subject when there is one, whatever outer
// placeholder (pre- or post-rename) the message carries.
func TestInboxSubjectOldAndNewPlaceholder(t *testing.T) {
	for _, outer := range []string{"[Encrypted] Email Sent by KyPost", brand.EncryptedMailSubject()} {
		if got := inboxSubject(outer, "quarterly report"); got != "quarterly report" {
			t.Errorf("%q: got %q", outer, got)
		}
		if got := inboxSubject(outer, ""); got != outer {
			t.Errorf("%q without protected subject: got %q", outer, got)
		}
	}
}
