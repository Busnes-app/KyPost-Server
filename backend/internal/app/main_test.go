package app

import (
	"os"
	"testing"

	"github.com/Busnes-app/ky-primitives/password"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The drive reserve (5 GiB or more) would make receiving tests depend on the
// host's free space; TestNativeReceivingQuotaAndDriveReserve sets its own disk.
// Every bootstrapped store derives and hashes its admin credential; no test
// here is about the work factor, so both PBKDF2 and Argon2id are lowered.
func TestMain(m *testing.M) {
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 1 << 50, 1 << 50, nil }
	restoreParams := users.SetHashParamsForTest(password.Params{Memory: 8 * 1024, Time: 1, Threads: 1})
	restore := users.SetLoginIterationsForTest(1000)
	code := m.Run()
	cleanupBuiltServer()
	restore()
	restoreParams()
	os.Exit(code)
}
