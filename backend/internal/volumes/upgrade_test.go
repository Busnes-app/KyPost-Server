package volumes_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// An accounts table from before the added columns gets them, and the partial index
// that needs one of them, on open; its rows stay and owe no clean-up.
func TestOpenAddsAccountColumnsToAnOlderDatabase(t *testing.T) {
	if dbbackend.OnPostgresTest() {
		t.Skip("SQLite only: PostgreSQL adds columns through its own DDL")
	}
	dir := t.TempDir()
	old, err := sql.Open("sqlite", filepath.Join(dir, volumes.File))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE accounts (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, issuer TEXT, subject TEXT, revision INTEGER NOT NULL, record BLOB NOT NULL, UNIQUE(issuer,subject))`,
		`INSERT INTO accounts(id,username,revision,record) VALUES('a','a',1,'{}')`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 { // opening again changes nothing
		db, err := volumes.Open(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		var generation, owed, indexes int
		if err := db.QueryRow(`SELECT credential_generation,credential_cleanup_owed,(SELECT count(*) FROM sqlite_master WHERE type='index' AND name='accounts_credential_cleanup') FROM accounts WHERE id='a'`).Scan(&generation, &owed, &indexes); err != nil {
			t.Fatal(err)
		}
		if generation != 0 || owed != 0 || indexes != 1 {
			t.Fatalf("generation %d, owed %d, indexes %d", generation, owed, indexes)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
