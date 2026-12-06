package processor

import (
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/password"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The drive reserve (5 GiB or more) would make mailbox writes in these tests
// depend on the host's free space; tests that check it set their own disk.
// Every user store derives and hashes its admin credential; no test here is
// about the work factor, so both PBKDF2 and Argon2id are lowered.
func TestMain(m *testing.M) {
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 1 << 50, 1 << 50, nil }
	restoreParams := users.SetHashParamsForTest(password.Params{Memory: 8 * 1024, Time: 1, Threads: 1})
	restore := users.SetLoginIterationsForTest(1000)
	prevRetry := classifyRetryInterval
	classifyRetryInterval = time.Millisecond
	// As the api and daemon run: admissions share held mailbox handles.
	mailbox.HoldAdmissionHandles(mailbox.MaxHeldAdmissions())
	code := m.Run()
	classifyRetryInterval = prevRetry
	restore()
	restoreParams()
	os.Exit(code)
}
