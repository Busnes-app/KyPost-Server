package api

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
)

// The Krotri rename changes display names only. These identifiers stay Ky:
// renaming them orphans backups, clients or mail (ky-ui brand spec §6).
func TestBrandRenameKeepsKyIdentifiers(t *testing.T) {
	if backup.AppName != "KyPost" {
		t.Errorf("backup capsule app name = %q, want KyPost", backup.AppName)
	}
	if mailboxHeader != "X-KyPost-Mailbox" {
		t.Errorf("mailbox header = %q, want X-KyPost-Mailbox", mailboxHeader)
	}
	if mfaTOTPIssuer != "KyPost" {
		t.Errorf("TOTP issuer = %q, want KyPost", mfaTOTPIssuer)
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
