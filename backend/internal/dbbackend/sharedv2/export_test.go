package sharedv2

import (
	"testing"
	"time"
)

// SystemTablesForTest is system_areas.txt's tables and privileges.
var SystemTablesForTest = systemTables

var (
	RoleSettingsForTest  = roleSettings
	ScramVerifierForTest = scramVerifier
)

// SessionsForTest makes the checks for other sessions wait only for wait and look at this
// database alone, until the test ends or calls cluster: other test packages work in the same
// cluster.
func SessionsForTest(t testing.TB, wait time.Duration) (cluster func()) {
	sql, was := sessionsSQL, sessionWait
	t.Cleanup(func() { sessionsSQL, sessionWait = sql, was })
	sessionsSQL, sessionWait = sql+" AND datname = current_database()", wait
	return func() { sessionsSQL = sql }
}
