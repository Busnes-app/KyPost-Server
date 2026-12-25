package dbbackend

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every store of the kind is read in its own schema, across transactions, and one that can't
// be read is named without hiding the rest.
func TestEachStoreReadsEveryStoreOfItsKind(t *testing.T) {
	RequirePostgres(t)
	FreshDatabaseForTest(t)
	dir := t.TempDir()
	open := func(kind string, i int) {
		t.Helper()
		db, err := Open(filepath.Join(dir, fmt.Sprintf("%s-%02d.db", kind, i)), Options{Kind: kind, DDL: `CREATE TABLE IF NOT EXISTS mark (n BIGINT NOT NULL)`, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`INSERT INTO mark(n) VALUES(?)`, i); err != nil {
			t.Fatal(err)
		}
		if i == 7 {
			if _, err := db.Exec(`ALTER TABLE mark RENAME COLUMN n TO m`); err != nil {
				t.Fatal(err)
			}
		}
		if i == 3 {
			if _, err := db.Exec(`DROP SCHEMA ` + QuoteIdent(schemaOf(t, db)) + ` CASCADE`); err != nil {
				t.Fatal(err)
			}
		}
	}
	// What a store without its schema would read instead.
	cat, err := root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Exec(`CREATE TABLE public.mark (n BIGINT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Exec(`INSERT INTO public.mark(n) VALUES(1000)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = cat.Exec(`DROP TABLE public.mark`) })
	const stores = 60 // more than one transaction reads
	want := []int{}
	for i := range stores {
		open("each", i)
		if i != 7 && i != 3 {
			want = append(want, i)
		}
	}
	open("other", 99)
	got := []int{}
	refused := errors.New("not this one")
	err = EachStore(t.Context(), "each", func(_ Store, tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT n FROM mark WHERE n >= ?`, 0).Scan(&n); err != nil {
			return err
		}
		got = append(got, n)
		if n == 55 {
			return refused
		}
		return nil
	})
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("read %v, want %v", got, want)
	}
	var unread *UnreadStores
	if !errors.Is(err, refused) || !errors.As(err, &unread) || len(unread.Paths) != 3 || !strings.HasSuffix(unread.Paths[0], "each-03.db") || !strings.HasSuffix(unread.Paths[1], "each-07.db") || !strings.HasSuffix(unread.Paths[2], "each-55.db") || !strings.Contains(err.Error(), "each-55.db") {
		t.Errorf("the error is %v", err)
	}
}

// EachStore waits for no writer of the catalog and holds none up, gives up after 20 failures
// and says so, and its connections count what they touched, so the pool closes them.
func TestEachStoreOnlyReads(t *testing.T) {
	maxSchemasPerConnForTest.Store(3)
	t.Cleanup(func() { maxSchemasPerConnForTest.Store(0) })
	t.Setenv(EnvMaxSchemasPerConn, "3")
	SharedPoolForTest(t, 4, true) // two transactions at a time
	dir := t.TempDir()
	const stores = 25
	for i := range stores {
		db, err := Open(filepath.Join(dir, fmt.Sprintf("reads-%02d.db", i)), Options{Kind: "reads", DDL: `CREATE TABLE IF NOT EXISTS mark (n BIGINT NOT NULL)`, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
	}
	writer, err := Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	perBackend := map[int]int{}
	if err := EachStore(t.Context(), "reads", func(_ Store, tx *sql.Tx) error {
		var pid int
		var ro string
		if err := tx.QueryRow(`SELECT pg_backend_pid(), current_setting('transaction_read_only') FROM (SELECT count(*) FROM mark) m`).Scan(&pid, &ro); err != nil {
			return err
		}
		if perBackend[pid]++; ro != "on" {
			t.Error("the transaction can write")
		}
		return nil
	}); err != nil {
		t.Error("beside a writer:", err)
	}
	_ = writer.Rollback()
	read := 0
	for pid, n := range perBackend {
		if read += n; n > 5 { // up to 2 from before, then 3 in one transaction
			t.Errorf("backend %d read %d stores", pid, n)
		}
	}
	if read != stores {
		t.Errorf("read %d of %d", read, stores)
	}
	tried := 0
	err = EachStore(t.Context(), "reads", func(Store, *sql.Tx) error { tried++; return errors.New("broken") })
	var unread *UnreadStores
	if !errors.As(err, &unread) || len(unread.Paths) != 20 || !unread.Stopped || tried != 20 {
		t.Errorf("tried %d: %v", tried, err)
	}
	// Stores without their schema count too, also when one transaction finds them all.
	maxSchemasPerConnForTest.Store(50)
	t.Setenv(EnvMaxSchemasPerConn, "50")
	all, err := Stores(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cat, err := root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.Kind == "reads" {
			if _, err := cat.Exec(`DROP SCHEMA ` + QuoteIdent(s.Schema) + ` CASCADE`); err != nil {
				t.Fatal(err)
			}
		}
	}
	unread = nil
	if err := EachStore(t.Context(), "reads", func(Store, *sql.Tx) error { return nil }); !errors.As(err, &unread) || len(unread.Paths) != 20 || !unread.Stopped {
		t.Error("without their schemas:", err)
	}
}

func schemaOf(t *testing.T, db *sql.DB) (name string) {
	t.Helper()
	if err := db.QueryRow(`SELECT current_schema()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}
