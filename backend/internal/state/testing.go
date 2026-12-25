package state

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// FenceSlotsForTest lets this process hold at most n fence sessions until the test ends.
func FenceSlotsForTest(t testing.TB, n int) {
	t.Helper()
	fencePools.Lock()
	old := fencePools.slots
	fencePools.slots = dbbackend.NewSlots(n)
	fencePools.Unlock()
	t.Cleanup(func() {
		fencePools.Lock()
		fencePools.slots = old
		fencePools.Unlock()
	})
}
