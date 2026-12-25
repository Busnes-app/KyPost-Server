package backup

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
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
