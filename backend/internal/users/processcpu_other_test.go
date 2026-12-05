//go:build !unix

package users

import (
	"testing"
	"time"
)

// processCPU skips the caller: CPU time needs getrusage.
func processCPU(t *testing.T) time.Duration {
	t.Skip("process CPU time needs getrusage")
	return 0
}
