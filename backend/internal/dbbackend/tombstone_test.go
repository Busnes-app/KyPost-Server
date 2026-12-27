package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

var tombstoneTestOptions = Options{Kind: "state", DDL: `CREATE TABLE IF NOT EXISTS retained(id BIGINT PRIMARY KEY, body TEXT NOT NULL)`, Create: true}

func TestDirectoryTombstoneBlocksAllCreationPaths(t *testing.T) {
	FreshDatabaseForTest(t)
	ctx := context.Background()
	root := t.TempDir()
	gone := filepath.Join(root, "gone")
	path := filepath.Join(gone, "state.db")
	db, err := Open(path, tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sibling, err := Open(filepath.Join(root, "gone-sibling", "state.db"), tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Close()
	if _, err = sibling.Exec(`INSERT INTO retained VALUES(1,'sibling')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = TombstoneDir(ctx, gone); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{path, filepath.Join(gone, "never-published", "mailbox.db")} {
		for _, options := range []Options{tombstoneTestOptions, {Kind: "state", ReadOnly: true}, {Create: true}} {
			opened, err := Open(target, options)
			if err == nil {
				opened.Close()
				t.Fatal("purged open succeeded", options)
			}
			if !errors.Is(err, ErrPurged) || !errors.Is(err, ErrNotFound) {
				t.Fatal("wrong refusal", err)
			}
		}
	}
	if held, err := DirectoryTombstoned(ctx, gone); err != nil || !held {
		t.Fatal("marker missing", held, err)
	}
	if err = Remove(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if held, err := DirectoryTombstoned(ctx, gone); err != nil || !held {
		t.Fatal("ordinary removal erased marker", held, err)
	}
	if exists, err := Exists(path); err != nil || exists {
		t.Fatal("purged store exists", exists, err)
	}
	var body string
	if err = sibling.QueryRow(`SELECT body FROM retained WHERE id=1`).Scan(&body); err != nil || body != "sibling" {
		t.Fatal("sibling prefix was purged", body, err)
	}
	stores, err := Stores(ctx)
	if err != nil || len(stores) != 1 {
		t.Fatal("markers listed as stores", stores, err)
	}
	counts, err := RowCounts(ctx)
	if err != nil || len(counts) != 1 {
		t.Fatal("markers counted as live schemas", counts, err)
	}
	tx, err := Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	schema, rel, err := SchemaName(filepath.Join(gone, "another.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = CreateSchemaTx(ctx, tx, schema, rel, "state", tombstoneTestOptions.DDL); !errors.Is(err, ErrPurged) {
		t.Fatal("direct schema create bypassed tombstone", err)
	}
}

func TestDirectoryTombstoneRefusesPendingPublication(t *testing.T) {
	FreshDatabaseForTest(t)
	ctx := context.Background()
	root := t.TempDir()
	from := filepath.Join(root, "staged", "state.db")
	gone := filepath.Join(root, "purged")
	target := filepath.Join(gone, "state.db")
	db, err := Open(from, tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`INSERT INTO retained VALUES(1,'unpublished')`); err != nil {
		t.Fatal(err)
	}
	if err = TombstoneDir(ctx, gone); err != nil {
		t.Fatal(err)
	}
	callback := false
	if err = Stage(ctx, map[string]string{from: target}, nil, func() error { callback = true; return nil }); !errors.Is(err, ErrPurged) || callback {
		t.Fatal("publication crossed tombstone", callback, err)
	}
	if err = Settle(ctx, target); !errors.Is(err, ErrPurged) {
		t.Fatal("settle accepted tombstone", err)
	}
	if err = Unstage(ctx, nil, target); err != nil {
		t.Fatal(err)
	}
	if exists, err := Exists(from); err != nil || !exists {
		t.Fatal("refused publication changed source", exists, err)
	}
	var body string
	if err = db.QueryRow(`SELECT body FROM retained WHERE id=1`).Scan(&body); err != nil || body != "unpublished" {
		t.Fatal("refused publication changed bytes", body, err)
	}
	if held, err := DirectoryTombstoned(ctx, gone); err != nil || !held {
		t.Fatal("cleanup erased tombstone", held, err)
	}
}

func TestDirectoryTombstoneRollsBackDropsAndRetries(t *testing.T) {
	FreshDatabaseForTest(t)
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "state.db"), tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`INSERT INTO retained VALUES(1,'kept')`); err != nil {
		t.Fatal(err)
	}
	before, err := RowCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cat.Exec(`CREATE FUNCTION fail_purge_marker() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected marker failure'; END $$;
 CREATE TRIGGER fail_purge_marker BEFORE INSERT ON kypost_catalog.stores FOR EACH ROW WHEN (NEW.kind='purged') EXECUTE FUNCTION fail_purge_marker()`); err != nil {
		t.Fatal(err)
	}
	if err = TombstoneDir(ctx, dir); err == nil {
		t.Fatal("failed marker insert committed schema drops")
	}
	if after, err := RowCounts(ctx); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("failed purge changed schemas/rows", after, err)
	}
	if held, err := DirectoryTombstoned(ctx, dir); err != nil || held {
		t.Fatal("failed purge left marker", held, err)
	}
	var body string
	if err = db.QueryRow(`SELECT body FROM retained WHERE id=1`).Scan(&body); err != nil || body != "kept" {
		t.Fatal("failed purge lost data", body, err)
	}
	if _, err = cat.Exec(`DROP TRIGGER fail_purge_marker ON kypost_catalog.stores; DROP FUNCTION fail_purge_marker()`); err != nil {
		t.Fatal(err)
	}
	if err = TombstoneDir(ctx, dir); err != nil {
		t.Fatal("retry", err)
	}
	if held, err := DirectoryTombstoned(ctx, dir); err != nil || !held {
		t.Fatal("retry marker missing", held, err)
	}
}

// The order of writers and a purge, and a purge cancelled while it waits, at each isolation level.
// Whether its queued writer gets a connection that wrote before is chance;
// TestQueuedWriterOnAUsedConnectionIsRefused covers both kinds every time.
func TestDirectoryTombstoneOrdersWritersAndCancellation(t *testing.T) {
	for _, level := range []sql.IsolationLevel{sql.LevelDefault, sql.LevelRepeatableRead, sql.LevelSerializable} {
		t.Run(level.String(), func(t *testing.T) { testTombstoneWriterOrder(t, level) })
	}
}

func testTombstoneWriterOrder(t *testing.T, isolation sql.IsolationLevel) {
	FreshDatabaseForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	db, err := Open(path, tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	probe, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: isolation})
	if err != nil {
		t.Fatal(err)
	}
	var actual string
	if err = probe.QueryRow(`SHOW transaction_isolation`).Scan(&actual); err != nil {
		t.Fatal(err)
	}
	want := map[sql.IsolationLevel]string{sql.LevelDefault: "read committed", sql.LevelRepeatableRead: "repeatable read", sql.LevelSerializable: "serializable"}[isolation]
	if actual != want {
		t.Fatalf("writer isolation downgraded: got %q want %q", actual, want)
	}
	if err = probe.Rollback(); err != nil {
		t.Fatal(err)
	}
	observer, err := sql.Open("pgx", current().url)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	schema, _, err := SchemaName(path)
	if err != nil {
		t.Fatal(err)
	}
	writerKey, _ := pgdialect.LockKeys(schema + ",public")
	waitFor := func(n int) {
		t.Helper()
		for {
			var waiting int
			err := observer.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid::bigint=$1 AND objid::bigint=$2 AND objsubid=1`, int64(uint64(writerKey)>>32), int64(uint64(writerKey)&0xffffffff)).Scan(&waiting)
			if err != nil {
				t.Fatal(err)
			}
			if waiting >= n {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("writer wait not observed", ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	first, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback()
	if _, err = first.Exec(`INSERT INTO retained VALUES(1,'before purge')`); err != nil {
		t.Fatal(err)
	}
	aborted, abort := context.WithCancel(ctx)
	cancelled := make(chan error, 1)
	go func() { cancelled <- TombstoneDir(aborted, dir) }()
	waitFor(1)
	abort()
	if err = <-cancelled; !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled purge", err)
	}
	if err = first.Commit(); err != nil {
		t.Fatal("cancelled purge changed writer", err)
	}
	if held, err := DirectoryTombstoned(ctx, dir); err != nil || held {
		t.Fatal("cancelled purge left marker", held, err)
	}
	second, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Rollback()
	if _, err = second.Exec(`INSERT INTO retained VALUES(2,'ordered before purge')`); err != nil {
		t.Fatal(err)
	}
	purged := make(chan error, 1)
	go func() { purged <- TombstoneDir(ctx, dir) }()
	waitFor(1)
	stale := make(chan error, 1)
	go func() {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: isolation})
		if err == nil {
			_, err = tx.ExecContext(ctx, `CREATE TABLE must_not_reappear(id BIGINT PRIMARY KEY)`)
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
		}
		stale <- err
	}()
	waitFor(2)
	if err = second.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-purged; err != nil {
		t.Fatal("ordered purge", err)
	}
	if err = <-stale; !errors.Is(err, pgdialect.ErrSchemaGone) {
		t.Fatal("queued stale writer was not refused", err)
	}
	if held, err := DirectoryTombstoned(ctx, dir); err != nil || !held {
		t.Fatal("ordered purge marker missing", held, err)
	}
}

// A writer that waited while its schema was dropped is refused, also on a connection that wrote
// there before and so has everything about the schema cached.
func TestQueuedWriterOnAUsedConnectionIsRefused(t *testing.T) {
	for name, scoped := range map[string]bool{"whole store": false, "scoped": true} {
		for _, used := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, used=%v", name, used), func(t *testing.T) {
				FreshDatabaseForTest(t)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				dir := t.TempDir()
				path := filepath.Join(dir, "state.db")
				db, err := Open(path, tombstoneTestOptions)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				schema, _, err := SchemaName(path)
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := pgxpool.ParseConfig(current().url)
				if err != nil {
					t.Fatal(err)
				}
				cfg.MaxConns = 2 // one transaction slot, one connection at a time
				pool, err := pgxpool.NewWithConfig(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				writer := sql.OpenDB(pgdialect.NewConnector(pool, false, schema))
				defer writer.Close()
				wctx := ctx
				if scoped {
					wctx = pgdialect.ScopedWrite(ctx, pgdialect.UserStateWrite.Key("u"))
				}
				if used {
					if _, err := writer.ExecContext(wctx, `INSERT INTO retained VALUES(1,'before')`); err != nil {
						t.Fatal(err)
					}
				}
				holder, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Rollback()
				key, _ := pgdialect.LockKeys(schema + ",public")
				waitFor := func(n int) {
					t.Helper()
					for waiting := 0; waiting < n; time.Sleep(time.Millisecond) {
						if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid::bigint=$1 AND objid::bigint=$2 AND objsubid=1`, int64(uint64(key)>>32), int64(uint64(key)&0xffffffff)).Scan(&waiting); err != nil {
							t.Fatal(err)
						}
					}
				}
				purged, wrote := make(chan error, 1), make(chan error, 1)
				go func() { purged <- TombstoneDir(ctx, dir) }()
				waitFor(1)
				go func() {
					_, err := writer.ExecContext(wctx, `CREATE TABLE must_not_reappear(id BIGINT PRIMARY KEY)`)
					wrote <- err
				}()
				waitFor(2)
				if err := holder.Commit(); err != nil {
					t.Fatal(err)
				}
				if err := <-purged; err != nil {
					t.Fatal(err)
				}
				if err := <-wrote; !errors.Is(err, pgdialect.ErrSchemaGone) {
					t.Fatalf("the queued writer was not refused: %v", err)
				}
			})
		}
	}
}

// Even a connection whose check was missed cannot create a table outside its store.
func TestNoTableOutsideAStoresSchema(t *testing.T) {
	FreshDatabaseForTest(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path, tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	schema, _, err := SchemaName(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DROP SCHEMA ` + QuoteIdent(schema) + ` CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`CREATE TABLE must_not_reappear(id BIGINT PRIMARY KEY)`); err == nil {
		t.Fatal("a table was created outside the store's schema")
	}
}

func TestOrdinaryRemovalStillAllowsRecreation(t *testing.T) {
	FreshDatabaseForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	db, err := Open(path, tombstoneTestOptions)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err = Remove(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	if held, err := DirectoryTombstoned(context.Background(), dir); err != nil || held {
		t.Fatal("ordinary removal created marker", held, err)
	}
	db, err = Open(path, tombstoneTestOptions)
	if err != nil {
		t.Fatal("ordinary recreation refused", err)
	}
	db.Close()
}

// Dropping pending databases is all or nothing: a guard that refuses, or a settled database
// among them, loses nothing it should not.
func TestPendingDatabasesGoOnlyWithTheGuardsConsent(t *testing.T) {
	FreshDatabaseForTest(t)
	ctx, root := t.Context(), t.TempDir()
	create := func(name string) string {
		t.Helper()
		path := filepath.Join(root, name, "state.db")
		db, err := Open(path, tombstoneTestOptions)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		return path
	}
	nothing := func() error { return nil }
	a, b, settled := filepath.Join(root, "a", "state.db"), filepath.Join(root, "b", "state.db"), create("settled")
	if err := Stage(ctx, map[string]string{create("s1"): a, create("s2"): b}, nil, nothing); err != nil {
		t.Fatal(err)
	}
	there := func(want int, paths ...string) {
		t.Helper()
		n := 0
		for _, p := range paths {
			found, err := Exists(p)
			if err != nil {
				t.Fatal(err)
			}
			if found {
				n++
			}
		}
		if n != want {
			t.Fatalf("%d of %v exist, want %d", n, paths, want)
		}
	}
	refused := errors.New("claimed")
	refuse := func(context.Context, *sql.Tx) error { return refused }
	if err := Unstage(ctx, refuse, a, b, settled); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	again := create("s3")
	if err := Stage(ctx, map[string]string{again: a}, refuse, nothing); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	there(4, a, b, settled, again)
	if err := Stage(ctx, map[string]string{again: a}, nil, nothing); err != nil {
		t.Fatal(err)
	}
	if err := Unstage(ctx, nil, a, b, settled); err != nil {
		t.Fatal(err)
	}
	there(0, a, b)
	there(1, settled)
	if err := Unstage(ctx, refuse, a, settled); err != nil {
		t.Fatal("nothing to drop, nothing to ask", err)
	}
}

// Deleting a directory locks the catalog rows, in path order, before any schema. That is the
// order of Stage and Unstage, so two that meet wait for each other and never deadlock.
func TestDirectoryRemovalLocksRowsBeforeSchemas(t *testing.T) {
	for name, remove := range map[string]func(context.Context, string) error{"remove": Remove, "tombstone": TombstoneDir} {
		t.Run(name, func(t *testing.T) {
			FreshDatabaseForTest(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			dir := t.TempDir()
			var schemas []string
			rels := map[string]string{}
			// The later path first, so the table's own order isn't the order of the paths.
			for _, name := range []string{"b", "a"} {
				path := filepath.Join(dir, name, "state.db")
				db, err := Open(path, tombstoneTestOptions)
				if err != nil {
					t.Fatal(err)
				}
				_ = db.Close()
				schema, rel, err := SchemaName(path)
				if err != nil {
					t.Fatal(err)
				}
				schemas, rels[name] = append(schemas, schema), rel
			}
			// A plain connection: a transaction on the catalog's pool would queue before the rows.
			raw, err := sql.Open("pgx", current().url)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			var pid int
			if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM kypost_catalog.stores WHERE path=$1 FOR UPDATE`, rels["b"]).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			removed := make(chan error, 1)
			go func() { removed <- remove(ctx, dir) }()
			for waiting := 0; waiting == 0; time.Sleep(time.Millisecond) {
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting); err != nil {
					t.Fatal("the removal never waited for the row", err)
				}
			}
			var free int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM kypost_catalog.stores WHERE path=$1 FOR UPDATE SKIP LOCKED) r`, rels["a"]).Scan(&free); err != nil || free != 0 {
				t.Fatal("the row of the earlier path is not locked first", free, err)
			}
			if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout='2s'`); err != nil {
				t.Fatal(err)
			}
			for _, schema := range schemas {
				if _, err := tx.ExecContext(ctx, `DROP SCHEMA `+QuoteIdent(schema)+` CASCADE`); err != nil {
					t.Fatal("the removal holds a schema before it has the rows", err)
				}
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-removed; err != nil {
				t.Fatal(err)
			}
			for name := range rels {
				if found, err := Exists(filepath.Join(dir, name, "state.db")); err != nil || found {
					t.Fatal("still there", name, err)
				}
			}
		})
	}
}
