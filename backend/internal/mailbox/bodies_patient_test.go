package mailbox

import (
	"bytes"
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Only the opening of one message asks a silent bucket a third time, and only for a body that
// takes no memory or turn while it waits. Afterwards its access is asked for again.
func TestPatientReadAsksSilentBucketOnceMore(t *testing.T) {
	b := watchedBodies(t)
	b.watchFree()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, Limits{MessageBytes: 8 << 20, PayloadBytes: 32 << 20, Records: 100})
	small, err := s.Append(t.Context(), "Archive", bytes.NewReader(sealTestRaw(400)), false)
	must(t, err)
	large, err := s.Append(t.Context(), "Archive", bytes.NewReader(append(sealTestRaw(1), bytes.Repeat([]byte("a long line of text\r\n"), 60_000)...)), false)
	must(t, err)
	client, err := NewClient(s, "tester@example.com")
	must(t, err)

	var gets atomic.Int32
	b.mu.Lock()
	b.dead, b.onGet = true, func() { gets.Add(1) }
	b.mu.Unlock()
	wait := openWait
	openWait = time.Nanosecond
	t.Cleanup(func() { openWait = wait })
	read := func(id int64, mark func(context.Context) context.Context) (int32, bool) {
		t.Helper()
		ctx, done := Opening(t.Context())
		defer done()
		gets.Store(0)
		if _, err := s.Raw(mark(ctx), "Archive", id); !StorageSilent(err) {
			t.Errorf("message %d of a silent bucket: %v", id, err)
		}
		return gets.Load(), WaitedToOpen(ctx) // what Client asks for access again by
	}
	plain := func(ctx context.Context) context.Context { return ctx }

	two, waited := read(small, plain)
	if two == 0 || waited {
		t.Fatalf("plain read: %d requests, waited %v", two, waited)
	}
	if n, waited := read(small, Patient); n != two/2*3 || !waited {
		t.Errorf("patient read: %d requests, want %d; waited %v", n, two/2*3, waited)
	}
	openWait = wait // the large ones need memory, which is free
	if n, _ := read(large, Patient); n != two {
		t.Errorf("patient read of a large body: %d requests, want %d", n, two)
	}

	got, err := client.GetMessageBodies(Patient(t.Context()), "Archive", []int{int(small)})
	must(t, err)
	if c := got[int(small)]; !c.Unavailable || !c.Silent || c.Lost {
		t.Errorf("content of a silent bucket: %+v", c)
	}

	// Answers are no silence: a refused body, and one that is not there.
	b.mu.Lock()
	b.dead, b.denied = false, map[string]bool{}
	for path := range b.objects {
		b.denied[path] = true
	}
	b.mu.Unlock()
	for _, gone := range []bool{false, true} {
		if gone {
			b.mu.Lock()
			b.denied, b.objects = nil, map[string][]byte{}
			b.mu.Unlock()
		}
		gets.Store(0)
		got, err := client.GetMessageBodies(Patient(t.Context()), "Archive", []int{int(small)})
		must(t, err)
		if c := got[int(small)]; !c.Unavailable || c.Silent || gets.Load() == 0 {
			t.Errorf("gone %v: %+v after %d requests", gone, c, gets.Load())
		}
	}
}
