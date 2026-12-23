package dbbackend

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// Anybody can ask for a device ID that never was. With 50,000 accounts that are not listed,
// the answer reads the ends of two indexes, whether those accounts are waited for or not and
// whatever the planner knows of them.
func TestUnknownPhoneReadsNoAccounts(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("CONFIG_DIR", t.TempDir())
	raw, err := sql.Open("pgx", FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx := t.Context()
	if _, err := root(ctx); err != nil {
		t.Fatal(err)
	}
	run := func(statement string) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	usersDir := filepath.Join(config.StateDir(), "users")
	users, err := directoryPrefix(usersDir)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(step string, unfinished bool, most int) {
		t.Helper()
		if user, waits, err := DeviceAccount(ctx, usersDir, "never"); user != "" || waits != unfinished || err != nil {
			t.Fatalf("%s: %q %v %v", step, user, waits, err)
		}
		cat, err := root(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var text string
		if err := cat.QueryRowContext(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+deviceAccountSQL, users, "never", users).Scan(&text); err != nil {
			t.Fatal(err)
		}
		var plan []struct {
			Plan struct {
				Hit  int `json:"Shared Hit Blocks"`
				Read int `json:"Shared Read Blocks"`
			}
		}
		if err := json.Unmarshal([]byte(text), &plan); err != nil {
			t.Fatal(err)
		}
		read := plan[0].Plan.Hit + plan[0].Plan.Read
		if t.Logf("%s: %d pages", step, read); read > most {
			t.Errorf("%s: more than %d pages\n%s", step, most, text)
		}
	}
	// The test counts pages, so it says itself when the table is cleaned and its statistics are
	// new. Work on stores in the background would keep old entries from being skipped.
	run(`ALTER TABLE kypost_catalog.devices_unlisted SET (autovacuum_enabled = false)`)
	run(`ALTER TABLE kypost_catalog.stores SET (autovacuum_enabled = false)`)
	run(`INSERT INTO kypost_catalog.stores (path, schema, kind, ddl) SELECT '` + users + `u' || n || '/state.db', 'x' || n, 'state', '' FROM generate_series(1, 50000) n`)
	expect("waited for", true, 10)
	run(`ANALYZE kypost_catalog.devices_unlisted`)
	expect("waited for, new statistics", true, 10)
	run(`UPDATE kypost_catalog.devices_unlisted SET until = now() - interval '1 minute'`)
	expect("given up", false, 1000) // the old entries of the index, until autovacuum; more while an older transaction is open
	run(`ANALYZE kypost_catalog.devices_unlisted`)
	expect("given up, new statistics", false, 1000)
	run(`VACUUM kypost_catalog.devices_unlisted`)
	expect("given up, vacuumed", false, 10)
	run(`UPDATE kypost_catalog.devices_unlisted SET until = 'infinity' WHERE schema = 'x31234'`)
	expect("one of them waited for", true, 10)
	run(`DELETE FROM kypost_catalog.devices_unlisted`)
	run(`VACUUM ANALYZE kypost_catalog.devices_unlisted`)
	expect("all listed", false, 10)
}

// A server starts while another one pairs a phone: a pairing holds devices and then reads
// stores, so the start, which holds stores, must not wait for devices. In a database from
// before the list, the start enters every account that waits to be listed.
func TestCatalogStartsBesideAPairing(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("CONFIG_DIR", t.TempDir())
	raw, err := sql.Open("pgx", FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx := t.Context()
	if _, err := root(ctx); err != nil {
		t.Fatal(err)
	}
	pairing, err := raw.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pairing.Rollback() }()
	if _, err := pairing.Exec(`LOCK TABLE kypost_catalog.devices, kypost_catalog.devices_unlisted IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `SET lock_timeout = '2s'; `+catalogDDL); err != nil {
		t.Fatal("a start waits for a pairing:", err)
	}
	_ = pairing.Rollback()

	if _, err := raw.ExecContext(ctx, `DROP TABLE kypost_catalog.devices, kypost_catalog.devices_unlisted; DROP TRIGGER stores_unlisted ON kypost_catalog.stores;
INSERT INTO kypost_catalog.stores (path, schema, kind, ddl) VALUES ('state/users/a/state.db', 'a', 'state', ''), ('state/users/b/state.db', 'b', 'pending:state', ''),
 ('state/users/a/mail.db', 'c', 'mail', ''), ('state/state.db', 'd', 'state', '');
`+catalogDDL); err != nil {
		t.Fatal(err)
	}
	var waiting string
	if err := raw.QueryRowContext(ctx, `SELECT string_agg(users || ' ' || schema || ' ' || until, ', ' ORDER BY schema) FROM kypost_catalog.devices_unlisted`).Scan(&waiting); err != nil {
		t.Fatal(err)
	}
	if want := "state/users/ a infinity, state/users/ b infinity"; waiting != want {
		t.Fatalf("waiting to be listed: %q, want %q", waiting, want)
	}
}
