package state_test

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// docCommand is the SQL an operator copies from docs/E2E_PGP.md, by its first comment.
func docCommand(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../docs/E2E_PGP.md")
	must(t, err)
	_, after, found := strings.Cut(string(b), "```sql\n-- "+name+"\n")
	command, _, closed := strings.Cut(after, "```")
	if !found || !closed {
		t.Fatalf("docs/E2E_PGP.md has no command %q", name)
	}
	return command
}

// The check and the repair in docs/E2E_PGP.md, as written there, on a database of each layout.
func TestNativeSignInCommands(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Run("one schema per account", func(t *testing.T) {
		db, err := sql.Open("pgx", dbbackend.FreshDatabaseForTest(t))
		must(t, err)
		defer db.Close()
		marked, older := t.TempDir(), t.TempDir()
		for _, dir := range []string{marked, older} {
			s, err := state.New(dir)
			must(t, err)
			must(t, s.AddNativeSignInDevice(signInRow("h")))
			must(t, s.Close())
		}
		expect := func(with, without int) {
			t.Helper()
			var a, b int
			must(t, db.QueryRow(docCommand(t, "check, one schema per account")).Scan(&a, &b))
			if a != with || b != without {
				t.Fatalf("with_column, without_column = %d, %d, want %d, %d", a, b, with, without)
			}
		}
		expect(2, 0)
		// An account that only an older server has opened.
		schema := func(dir string) (name string) {
			t.Helper()
			must(t, db.QueryRow(`SELECT schema FROM kypost_catalog.stores WHERE path LIKE '%' || $1 || '%'`, dir).Scan(&name))
			return name
		}
		_, err = db.Exec(`ALTER TABLE "` + schema(older) + `".native_devices DROP COLUMN native_signin`)
		must(t, err)
		expect(1, 1)

		// What psql's \gexec does: run each value the query returns.
		query, ok := strings.CutSuffix(strings.TrimSpace(docCommand(t, "repair, one schema per account")), `\gexec`)
		if !ok {
			t.Fatal("the repair does not run what it writes")
		}
		rows, err := db.Query(query)
		must(t, err)
		var updates []string
		for rows.Next() {
			var update string
			must(t, rows.Scan(&update))
			updates = append(updates, update)
		}
		must(t, rows.Err())
		if len(updates) != 1 {
			t.Fatal(updates)
		}
		for _, update := range updates {
			_, err := db.Exec(update)
			must(t, err)
		}
		s, err := state.New(marked)
		must(t, err)
		defer s.Close()
		expectSignIn(t, s, state.NativeSignInNone)
	})
	t.Run("shared tables", func(t *testing.T) {
		e := sharedv2test.Setup(t)
		s := openScope(t, e, "orgA", "marked")
		must(t, s.AddNativeSignInDevice(signInRow("h")))
		var n int
		must(t, e.Super.QueryRow(t.Context(), docCommand(t, "check, shared tables")).Scan(&n))
		if n != 1 {
			t.Fatalf("the check found the column %d times", n)
		}
		_, err := e.Super.Exec(t.Context(), docCommand(t, "repair, shared tables"))
		must(t, err)
		expectSignIn(t, s, state.NativeSignInNone)
	})
}
