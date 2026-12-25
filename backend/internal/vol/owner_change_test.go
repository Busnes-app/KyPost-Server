package vol_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// TestANewDocumentNeverGetsTheFormerOwner: a writer that asked who owns the mailbox, and then
// waited while the mailbox passed on, writes nothing. Its next try has the new owner. While the
// documents are only behind the ledger, the new owner writes, and the rest follows.
func TestANewDocumentNeverGetsTheFormerOwner(t *testing.T) {
	dbbackend.RequirePostgres(t)
	dir := t.TempDir()
	db, err := volumes.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	accounts, err := volumes.OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	for _, id := range []string{"former", "new", "third"} {
		if _, err := accounts.Exec(`INSERT INTO accounts(id,username,record) VALUES(?,?,?)`, id, id, []byte(`{"id":"`+id+`","username":"`+id+`","orgId":"org"}`)); err != nil {
			t.Fatal(err)
		}
	}
	owner, asked := "former", func() {}
	table, err := vol.NewTable(db, "state", vol.TableOptions{MasterKey: make([]byte, 32),
		Org: func(context.Context, string) (string, error) { return "org", nil },
		Owner: func(context.Context, string, []byte) (string, error) {
			answer := owner
			asked()
			return answer, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	release, err := vol.Mount(dir, table)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := table.Write(ctx, "mailboxes/box/native-mailbox.json", []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	asked = func() {
		asked = func() {}
		owner = "new"
		if err := vol.OpenDocument(dir+"/mailboxes/box").ChangeOwner(ctx, "new", false); err != nil {
			t.Fatal(err)
		}
	}
	const cache = "mailboxes/box/mailcache.json"
	if _, err := table.Write(ctx, cache, []byte("{}"), 0); !errors.Is(err, vol.ErrStale) {
		t.Fatal("a writer that waited through the hand-over:", err)
	}
	if _, err := table.Write(ctx, cache, []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	owner = "third" // the ledger names the next owner; the documents have not followed yet
	if _, err := table.Write(ctx, "mailboxes/box/rules.json", []byte("{}"), 0); err != nil {
		t.Fatal("the new owner can't write before the documents follow:", err)
	}
	if err := vol.OpenDocument(dir+"/mailboxes/box").ChangeOwner(ctx, "third", false); err != nil {
		t.Fatal(err)
	}
	var former int
	if err := db.QueryRow(`SELECT count(*) FROM documents WHERE owner <> 'third'`).Scan(&former); err != nil || former != 0 {
		t.Fatal("documents of the former owner:", former, err)
	}
}
