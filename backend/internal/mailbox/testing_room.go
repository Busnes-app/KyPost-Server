package mailbox

import (
	"context"
	"testing"
	"time"
)

// SendBusyForTest takes the memory for large messages but for free bytes, and has sends wait for it only
// briefly, until the returned func is called.
func SendBusyForTest(free ...int64) (restore func()) {
	if !testing.Testing() {
		panic("SendBusyForTest outside a test")
	}
	left := int64(0)
	for _, n := range free {
		left += n
	}
	wait := sendWait
	sendWait = 50 * time.Millisecond
	_ = hugeBytes.Acquire(context.Background(), hugeBytesMax-left)
	_ = openBytes.Acquire(context.Background(), openBytesMax-left)
	return func() {
		openBytes.Release(openBytesMax - left)
		hugeBytes.Release(hugeBytesMax - left)
		sendWait = wait
	}
}
