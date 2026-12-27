package backup

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// A recovery run holds everybody's names and addresses, and ends with a restore.
func TestCollectSkipsARecoveryRun(t *testing.T) {
	for _, name := range []string{"native-recovery-run.json", "native-recovery-progress.json", "native-recovery-part-1.json", "native-recovery-part-10.json"} {
		if !skip(name) {
			t.Error("backup collects", name)
		}
	}
}

// A restored idle mark could hide restored Sent obligations; never collect one.
func TestCollectSkipsOutboundIdleMark(t *testing.T) {
	for _, name := range []string{mailbox.OutboundIdleFile, mailbox.OutboundIdleFile + ".tmp", mailbox.OutboundIdleFile + ".lock"} {
		if !skip(name) {
			t.Error("backup collects", name)
		}
	}
}

// The credential of the DNS zone stays on the server: whoever opens a capsule must not get it.
func TestCollectSkipsTheDNSCredential(t *testing.T) {
	if !skip(tenancy.DKIMCredentialsFile) || skip(tenancy.DomainKeyFile) {
		t.Error("a capsule takes the DNS credential or loses the key of the DKIM keys")
	}
}
