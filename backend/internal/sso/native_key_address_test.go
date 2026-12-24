//go:build linux

package sso

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

type countingConn struct {
	authorityConn
	reads *int
}

func (c countingConn) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	*c.reads++
	return c.authorityConn.QueryContext(ctx, q, args...)
}

// The ledger states an address in two statements, whatever it finds, by NativeAddressFor's
// order.
func TestNativeKeyAddress(t *testing.T) {
	ctx := context.Background()
	f := newAddressFixture(t, "one", "two")
	extra, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "sales@example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"moved@example.test", "released@example.test"} {
		if _, err := f.life.AddNativeAlias(ctx, f.root, f.ids["one"], address); err != nil {
			t.Fatal(err)
		}
		if _, err := f.life.ReleaseNativeAlias(ctx, f.root, address); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.life.ReassignNativeAddress(ctx, f.root, "moved@example.test", f.ids["two"]); err != nil {
		t.Fatal(err)
	}
	one, two := f.ids["one"], f.ids["two"]
	for address, want := range map[string]KeyAddress{
		"one@example.test":          {State: KeyAddressHeld, Address: "one@example.test", Mailbox: one, User: one},
		"one+tag@example.test":      {State: KeyAddressHeld, Address: "one@example.test", Tagged: true, Mailbox: one, User: one},
		"sales@example.test":        {State: KeyAddressHeld, Address: "sales@example.test", Mailbox: extra.ID, User: one},
		"moved@example.test":        {State: KeyAddressHeld, Address: "moved@example.test", Mailbox: two, User: two},
		"released@example.test":     {State: KeyAddressOff, Address: "released@example.test"},
		"released+tag@example.test": {State: KeyAddressOff, Address: "released@example.test", Tagged: true},
		"nobody@example.test":       {},
		"nobody+tag@example.test":   {},
		"nonsense":                  {},
	} {
		if got, err := f.life.NativeKeyAddress(ctx, address); err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", address, got, err, want)
		}
		reads := 0
		if err := f.life.v3(ctx, false, func(tx *sqliteTx) error {
			tx.c = countingConn{tx.c, &reads}
			_, err := tx.keyAddress(address)
			return err
		}); err != nil || reads != 2 {
			t.Errorf("%s: %d statements, %v", address, reads, err)
		}
	}
	nativeDesired(t, f.life, "one", "one@example.test", 3, false)
	if got, err := f.life.NativeKeyAddress(ctx, "one@example.test"); err != nil || got.State != KeyAddressOff {
		t.Errorf("a deactivated account: %+v %v", got, err)
	}
	if got, err := NewLifecycleStore(t.TempDir()).NativeKeyAddress(ctx, "one@example.test"); err != nil || got != (KeyAddress{}) {
		t.Errorf("a fresh install: %+v %v", got, err)
	}
}

// A state the constraints exclude, such as after damage, is an error.
func TestNativeKeyAddressUnknownState(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "writes a row the schema refuses through a SQLite temporary table")
	f := newAddressFixture(t, "one")
	if err := f.life.v3(context.Background(), false, func(tx *sqliteTx) error {
		if _, err := tx.c.ExecContext(context.Background(), "CREATE TEMP TABLE addresses AS SELECT address, mailbox, kind, 'paused' AS state, generation FROM main.addresses"); err != nil {
			return err
		}
		x, err := tx.keyAddress("one@example.test")
		if err == nil {
			t.Errorf("%+v", x)
		}
		_, err = tx.c.ExecContext(context.Background(), "DROP TABLE temp.addresses")
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
