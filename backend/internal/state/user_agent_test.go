package state

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A move from SQLite to PostgreSQL, or a restore, brings rows of an older version in after the
// schema's own update has run: they are emptied before the copy is committed.
func TestImportedUserAgentsAreEmptied(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	dbbackend.FreshDatabaseForTest(t)
	file := filepath.Join(t.TempDir(), "state.db")
	if err := createSQLite(file); err != nil {
		t.Fatal(err)
	}
	src, err := dbbackend.OpenSQLiteFile(file, "")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	fillUserAgents(t, src)
	tx, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	counts, err := dbbackend.ImportSQLite(t.Context(), tx, "state/users/a/state.db", Kind, src)
	if err != nil || counts["native_devices"] != 1 || counts["notifications"] != 1 {
		t.Fatal(counts, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	db, err := dbbackend.Open(filepath.Join(config.StateDir(), "users", "a", "state.db"), dbbackend.Options{Kind: Kind, DDL: pgSchema})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	noUserAgents(t, db)
}

func fillUserAgents(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO native_devices(device_id, device_name, user_agent, seq) VALUES('d', 'Pixel 9', 'Mozilla/5.0', 1)`,
		`INSERT INTO notifications(endpoint, user_agent, seq) VALUES('https://push.example/a', 'Mozilla/5.0', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func noUserAgents(t *testing.T, db *sql.DB) {
	t.Helper()
	var name, phone, browser string
	if err := db.QueryRow(`SELECT device_name, user_agent, (SELECT user_agent FROM notifications) FROM native_devices`).Scan(&name, &phone, &browser); err != nil || name != "Pixel 9" || phone+browser != "" {
		t.Fatalf("%q %q %q %v", name, phone, browser, err)
	}
}

// Older versions kept the raw User-Agent of phones and browsers. The update empties it and
// leaves the rest of the row.
func TestStoredUserAgentsAreEmptied(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	dir := filepath.Join(config.StateDir(), "users", "a")
	if dbbackend.Postgres() {
		dbbackend.FreshDatabaseForTest(t)
		// The schema as the version before this one made it.
		old, err := dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: Kind, Create: true, DDL: strings.Replace(pgSchema, purgeUserAgents+pgNoUserAgents, "", 1)})
		if err != nil {
			t.Fatal(err)
		}
		fillUserAgents(t, old)
		defer old.Close() // a server of that version is still running
	} else {
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		fillUserAgents(t, s.db)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	noUserAgents(t, s.db)
	if !dbbackend.Postgres() {
		return
	}
	for _, q := range []string{`DELETE FROM native_devices`, `DELETE FROM notifications`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fillUserAgents(t, s.db) // what that server writes meanwhile
	noUserAgents(t, s.db)
	for _, q := range []string{`UPDATE native_devices SET user_agent = 'Mozilla/5.0'`, `UPDATE notifications SET user_agent = 'Mozilla/5.0'`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	noUserAgents(t, s.db)
}
