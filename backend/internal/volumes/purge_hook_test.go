package volumes

import (
	"slices"
	"testing"
)

func TestRegisterOwnerPurgeHook(t *testing.T) {
	var seen []string
	unregister := RegisterOwnerPurgeHook(func(owners []string) {
		seen = append(seen, owners...)
	})
	notifyOwnersPurged([]string{"u1", "u2"})
	if !slices.Equal(seen, []string{"u1", "u2"}) {
		t.Fatalf("got %v, want [u1 u2]", seen)
	}
	unregister()
	notifyOwnersPurged([]string{"u3"})
	if !slices.Equal(seen, []string{"u1", "u2"}) {
		t.Fatalf("hook fired after unregister: %v", seen)
	}
}
