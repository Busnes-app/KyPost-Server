package state

import (
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// FenceSlotsForTest lets this process hold at most n more fence sessions, and one more for a
// settings change, until the test ends. Sessions held before stay held, as another host's.
func FenceSlotsForTest(t testing.TB, n int) {
	t.Helper()
	if _, err := fenceSlots(false); err != nil { // sized now, not by a later test's smaller pool
		t.Fatal(err)
	}
	fencePools.Lock()
	old, oldSettings := fencePools.slots, fencePools.settings
	fencePools.slots, fencePools.settings = dbbackend.NewSlots(n), dbbackend.NewSlots(1)
	fencePools.Unlock()
	t.Cleanup(func() {
		fencePools.Lock()
		fencePools.slots, fencePools.settings = old, oldSettings
		fencePools.Unlock()
	})
}
