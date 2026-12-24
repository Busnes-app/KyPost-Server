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
			if _, err := db.Exec(`DROP TABLE mark`); err != nil {
				t.Fatal(err)
			}
		}
	}
	const stores = 60 // more than one transaction reads
	want := []int{}
	for i := range stores {
		open("each", i)
		if i != 7 {
			want = append(want, i)
		}
	}
	open("other", 99)
	got := []int{}
	refused := errors.New("not this one")
	err := EachStore(t.Context(), "each", func(_ Store, tx *sql.Tx) error {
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
	if !errors.Is(err, refused) || !errors.As(err, &unread) || len(unread.Paths) != 2 || !strings.HasSuffix(unread.Paths[0], "each-07.db") || !strings.HasSuffix(unread.Paths[1], "each-55.db") || !strings.Contains(err.Error(), "each-55.db") {
		t.Errorf("the error is %v", err)
	}
}
