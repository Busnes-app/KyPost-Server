package dbbackend

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestStoreStampsTrackMutationsAndExcludePendingOrRemoved(t *testing.T) {
	RequirePostgres(t)
	FreshDatabaseForTest(t)

	ctx := context.Background()
	const ddl = `CREATE TABLE IF NOT EXISTS items (id BIGINT PRIMARY KEY, val TEXT NOT NULL);
CREATE OR REPLACE TRIGGER items_stamp AFTER INSERT OR UPDATE OR DELETE ON items FOR EACH STATEMENT EXECUTE FUNCTION kypost_catalog.touch_store();`

	rootDir := t.TempDir()
	t.Setenv("STATE_DIR", rootDir)
	pathA := filepath.Join(rootDir, "users", "a", "mailbox", "mailbox.db")
	pathB := filepath.Join(rootDir, "users", "b", "mailbox", "mailbox.db")
	dbA, err := Open(pathA, Options{Kind: "mailbox", DDL: ddl, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer dbA.Close()
	dbB, err := Open(pathB, Options{Kind: "mailbox", DDL: ddl, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer dbB.Close()

	schemaA, stampA, err := StoreStamp(ctx, pathA, "mailbox")
	if err != nil {
		t.Fatal(err)
	}
	schemaB, stampB, err := StoreStamp(ctx, pathB, "mailbox")
	if err != nil {
		t.Fatal(err)
	}
	if stampA != 0 || stampB != 0 {
		t.Fatalf("initial stamps: a=%d b=%d, want 0, 0", stampA, stampB)
	}

	// Only a write to store A bumps A's stamp; B stays unchanged.
	if _, err := dbA.ExecContext(ctx, `INSERT INTO items VALUES(1, 'hello')`); err != nil {
		t.Fatal(err)
	}
	stamps, err := StoreStamps(ctx, "mailbox")
	if err != nil {
		t.Fatal(err)
	}
	if stamps[schemaA] != 1 || stamps[schemaB] != 0 {
		t.Fatalf("after insert into A: stamps=%v, want a=1 b=0", stamps)
	}

	// Read-only SELECT does not bump stamp; UPDATE does.
	var n int
	if err := dbA.QueryRowContext(ctx, `SELECT count(*) FROM items`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("select count: n=%d err=%v", n, err)
	}
	_, stampA2, err := StoreStamp(ctx, pathA, "mailbox")
	if err != nil || stampA2 != 1 {
		t.Fatalf("after read: stamp=%d err=%v, want 1", stampA2, err)
	}
	if _, err := dbA.ExecContext(ctx, `UPDATE items SET val='world' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	_, stampA3, err := StoreStamp(ctx, pathA, "mailbox")
	if err != nil || stampA3 != 2 {
		t.Fatalf("after update: stamp=%d err=%v, want 2", stampA3, err)
	}

	// Removing store B drops it from both StoreStamp and StoreStamps.
	if err := Remove(t.Context(), filepath.Join(rootDir, "users", "b")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := StoreStamp(ctx, pathB, "mailbox"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed store stamp err=%v, want ErrNotFound", err)
	}
	stamps, err = StoreStamps(ctx, "mailbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stamps[schemaB]; ok {
		t.Fatalf("removed store %s still present in StoreStamps", schemaB)
	}
	if stamps[schemaA] != 2 {
		t.Fatalf("store A stamp=%d, want 2", stamps[schemaA])
	}
}
