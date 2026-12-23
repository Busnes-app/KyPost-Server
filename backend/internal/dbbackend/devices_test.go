package dbbackend

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// Anybody can ask for a device ID that never was. With 50,000 accounts that are not listed,
// the answer reads the ends of two indexes, whether those accounts are waited for or not.
func TestUnknownPhoneReadsNoAccounts(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("CONFIG_DIR", t.TempDir())
	FreshDatabaseForTest(t)
	ctx := t.Context()
	cat, err := root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	run := func(statement string) {
		t.Helper()
		if _, err := cat.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	usersDir := filepath.Join(config.StateDir(), "users")
	users, err := directoryPrefix(usersDir)
	if err != nil {
		t.Fatal(err)
	}
	run(`INSERT INTO kypost_catalog.stores (path, schema, kind, ddl) SELECT '` + users + `u' || n || '/state.db', 'x' || n, 'state', '' FROM generate_series(1, 50000) n`)
	type node struct {
		Type  string `json:"Node Type"`
		Index string `json:"Index Name"`
		Rel   string `json:"Relation Name"`
		Hit   int    `json:"Shared Hit Blocks"`
		Read  int    `json:"Shared Read Blocks"`
		Plans []node
	}
	expect := func(step string, unfinished bool, most int) {
		t.Helper()
		if user, waits, err := DeviceAccount(ctx, usersDir, "never"); user != "" || waits != unfinished || err != nil {
			t.Fatalf("%s: %q %v %v", step, user, waits, err)
		}
		var text string
		if err := cat.QueryRowContext(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+deviceAccountSQL, users, "never", users, afterDirectory(users)).Scan(&text); err != nil {
			t.Fatal(err)
		}
		var plan []struct{ Plan node }
		if err := json.Unmarshal([]byte(text), &plan); err != nil {
			t.Fatal(err)
		}
		var walk func(node)
		walk = func(n node) {
			if strings.Contains(n.Type, "Seq Scan") && n.Rel != "devices_failing" {
				t.Errorf("%s: %s on %s", step, n.Type, n.Rel)
			}
			for _, p := range n.Plans {
				walk(p)
			}
		}
		walk(plan[0].Plan)
		if read := plan[0].Plan.Hit + plan[0].Plan.Read; read > most {
			t.Errorf("%s: %d pages, at most %d", step, read, most)
		} else {
			t.Logf("%s: %d pages", step, read)
		}
	}
	expect("50,000 waited for", true, 20)
	run(`INSERT INTO kypost_catalog.devices_failing SELECT schema, now() - interval '61 minutes' FROM kypost_catalog.stores WHERE kind = 'state'`)
	if err := giveUp(ctx, cat); err != nil {
		t.Fatal(err)
	}
	expect("50,000 given up", false, 1000) // the pages of the index alone, until autovacuum
	raw, err := sql.Open("pgx", current().url)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `VACUUM kypost_catalog.stores`); err != nil {
		t.Fatal(err)
	}
	expect("50,000 given up, vacuumed", false, 20)
	run(`UPDATE kypost_catalog.stores SET devices_given_up = false WHERE schema = 'x31234'`)
	expect("one of them held by somebody, with its note", false, 20)
	run(`DELETE FROM kypost_catalog.devices_failing WHERE schema = 'x31234'`)
	expect("one of them waited for", true, 20)
}
