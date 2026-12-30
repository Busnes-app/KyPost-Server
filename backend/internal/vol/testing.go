package vol

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
)

// FenceRootForTest fences every Lock under root with fence until the test ends, while
// documents there stay files: existing file-backed suites then run every cross-store lock
// through real fences (MH4).
func FenceRootForTest(t testing.TB, root string, fence FenceFunc) {
	t.Helper()
	if !testing.Testing() {
		panic("vol: test hook called outside a test binary")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	m := &mount{root: abs, fence: fence}
	mounts.Lock()
	mounts.entries = append(mounts.entries, m)
	mounts.Unlock()
	t.Cleanup(func() {
		mounts.Lock()
		defer mounts.Unlock()
		for i, entry := range mounts.entries {
			if entry == m {
				mounts.entries = append(mounts.entries[:i], mounts.entries[i+1:]...)
				return
			}
		}
	})
}

// WatchFencesForTest tells saw when a hold under any mount of now begins and when it has
// ended, until the test ends. Mount first, and lock nothing while it is set or taken away.
func WatchFencesForTest(t testing.TB, saw func(name string, held bool)) {
	t.Helper()
	if !testing.Testing() {
		panic("vol: test hook called outside a test binary")
	}
	mounts.Lock()
	defer mounts.Unlock()
	for _, m := range mounts.entries {
		fence := m.fence
		if fence == nil {
			continue
		}
		m.fence = func(ctx context.Context, name string, shared bool) (context.Context, func(), error) {
			ctx, release, err := fence(ctx, name, shared)
			if err != nil {
				return ctx, release, err
			}
			saw(name, true)
			return ctx, sync.OnceFunc(func() { release(); saw(name, false) }), nil
		}
		t.Cleanup(func() {
			mounts.Lock()
			defer mounts.Unlock()
			m.fence = fence
		})
	}
}
