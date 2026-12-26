package app

import (
	"errors"
	"strconv"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// A server whose database refuses the time limits ends at start and says so, and leaves the
// switch as it was.
func TestRunEndsWhenTheLimitsAreRefused(t *testing.T) {
	dbbackend.NoLimitsForTest(t)
	for _, name := range []string{"CONFIG_DIR", "STATE_DIR", "SECRET_DIR", "LOG_DIR"} {
		t.Setenv(name, t.TempDir())
	}
	t.Setenv("WEB_PORT", strconv.Itoa(freeTCPPort(t)))
	if err := Run([]string{"--mode", "server"}); !errors.Is(err, pgdialect.ErrLimits) {
		t.Fatalf("ended with: %v", err)
	}
	if pgdialect.LimitSessions.Load() {
		t.Error("the switch is still on")
	}
}
