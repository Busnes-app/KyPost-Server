package mailbox

import (
	"context"
	"testing"
	"time"
)

// SendBusyForTest takes all the memory for large messages, and has sends wait for it only
// briefly, until the returned func is called.
func SendBusyForTest() (restore func()) {
	if !testing.Testing() {
		panic("SendBusyForTest outside a test")
	}
	wait := sendWait
	sendWait = 50 * time.Millisecond
	_ = hugeBytes.Acquire(context.Background(), hugeBytesMax)
	_ = openBytes.Acquire(context.Background(), openBytesMax)
	return func() {
		openBytes.Release(openBytesMax)
		hugeBytes.Release(hugeBytesMax)
		sendWait = wait
	}
}
