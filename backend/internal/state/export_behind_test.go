package state

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// After an update the backup comes to stores that no server of the new version has opened yet,
// such as an inactive person's. They lack what the update adds, and are exported all the same.
func TestExportOfAStoreNotOpenedSinceTheUpdate(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("STATE_DIR", t.TempDir())
	dbbackend.FreshDatabaseForTest(t)
	path := filepath.Join(config.StateDir(), "users", "a", "state.db")
	const column = "ALTER TABLE calendar_sealed_sends ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0;\n"
	i, end := strings.Index(pgSchema, "CREATE TABLE IF NOT EXISTS ooo_senders"), 0
	if i < 0 || !strings.Contains(pgSchema, column) {
		t.Fatal("the schema has no such column or table")
	}
	end = i + strings.Index(pgSchema[i:], ");\n") + 3
	earlier := strings.Replace(pgSchema[:i]+pgSchema[end:], column, "", 1) // a column and a table less
	old, err := dbbackend.Open(path, dbbackend.Options{Kind: Kind, Create: true, DDL: earlier})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO calendar_sealed_sends(message_id,user_id,mailbox,job,expires_at) VALUES('m','u','','j',7)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	export := func() {
		t.Helper()
		file := filepath.Join(t.TempDir(), "copy.db")
		if err := dbbackend.ExportSQLite(t.Context(), path, file); err != nil {
			t.Fatal(err)
		}
		db, err := dbbackend.OpenSQLiteFile(file, "")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var job string
		var expires, generation, senders int64
		if err := db.QueryRow(`SELECT job, expires_at, generation, (SELECT count(*) FROM ooo_senders) FROM calendar_sealed_sends`).Scan(&job, &expires, &generation, &senders); err != nil || job != "j" || expires != 7 || generation != 0 || senders != 0 {
			t.Fatal(job, expires, generation, senders, err)
		}
	}
	export()
	// Once it was opened, both sides must be the same again: a column missing then is a fault.
	s, err := New(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	export()
	if _, err := s.db.Exec(`ALTER TABLE calendar_sealed_sends DROP COLUMN generation`); err != nil {
		t.Fatal(err)
	}
	if err := dbbackend.ExportSQLite(t.Context(), path, filepath.Join(t.TempDir(), "copy.db")); err == nil {
		t.Fatal("a store of this version that lacks a column was exported")
	}
}
