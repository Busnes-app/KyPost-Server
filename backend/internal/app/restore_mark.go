package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

const (
	restoreMarkEvery = time.Minute
	// restoreMarkAge is how old the mark gets, which with restoreMarkEvery bounds what a restore
	// can go back unnoticed: about five minutes. Each raise is one more object and the delete
	// marker of the one before, kept as long as the bucket's rule says (35 days: about 24,000,
	// and at one a minute 100,000). Every look lists past them.
	restoreMarkAge = 4 * time.Minute
	// restoreMarkLock is held from raising the database's mark until the bucket has it.
	restoreMarkLock = "restore-mark"
)

// restoredError ends every hosted process on a database that was restored and not fenced:
// ended sessions work in it and mail that was already sent is queued again.
type restoredError struct{ database, bucket int64 }

func (e restoredError) Error() string {
	at := func(mark int64) string { return time.Unix(mark, 0).UTC().Format(time.RFC3339) }
	hint := ""
	back := "its last mark is from " + at(e.database) + ", " + (time.Duration(e.bucket-e.database) * time.Second).String() + " before the bucket's"
	if e.database == 0 {
		back = "it has no mark, and the bucket has one"
		hint = " (a new database is refused too if its very first start was interrupted or its bucket prefix was used before: docs/OPERATIONS.md, \"The start check for a restored database\")"
	}
	return "this database was restored from a backup and is not safe to use: " + back + "; stop every KyPost process and run: kypost-server " + fenceRestoredCommand + hint
}

// restoreGuard compares the database's restore mark with the bucket's (state.RestoreMark).
// The bucket is always read before the mark it is compared with: a mark that is in it was
// committed before, so a database that lost nothing is never below it, however many processes
// raise it.
type restoreGuard struct {
	objects *vol.Object
	// seen is the highest mark this process knows to be committed in the database.
	seen atomic.Int64
	// server names the database server's run and the database that were compared with the
	// bucket. A restore, a failover or a database made again changes it.
	server atomic.Pointer[string]
	// empty is the same name of the last database that a connection found without a store.
	// Stores without a mark that appear in it later, in the same run, are new ones, whatever
	// old marks the bucket has. After a restore it is another run.
	empty atomic.Pointer[string]
	// turn is held while one connection asks the bucket for all that wait.
	turn     chan struct{}
	failed   error
	failedAt time.Time
	// refused is closed once with the refusal that ends the process.
	once    sync.Once
	refused chan struct{}
	refusal restoredError
}

func newRestoreGuard(objects *vol.Object) *restoreGuard {
	return &restoreGuard{objects: objects, turn: make(chan struct{}, 1), refused: make(chan struct{})}
}

// refuse ends the process if err says that its database was restored.
func (g *restoreGuard) refuse(err error) error {
	if restored := (restoredError{}); errors.As(err, &restored) {
		g.once.Do(func() { g.refusal = restored; close(g.refused) })
	}
	return err
}

// outcome is err, or the refusal that caused it.
func (g *restoreGuard) outcome(err error) error {
	if g != nil {
		select {
		case <-g.refused:
			return g.refusal
		default:
		}
	}
	return err
}

// compare reads the bucket and then, with read, the database's name and mark, and refuses a
// database below the bucket. One without a name has no mark: it is older than every mark, so
// any mark in the bucket refuses it.
func (g *restoreGuard) compare(ctx context.Context, id string, read func(context.Context) (string, int64, error)) (mark, bucket int64, err error) {
	for {
		marked := false
		if id == "" {
			marked, err = g.objects.AnyRestoreMark(ctx)
		} else {
			bucket, err = g.objects.RestoreMark(ctx, id)
		}
		if err != nil {
			return 0, 0, err
		}
		now, mark, err := read(ctx)
		switch {
		case err != nil:
			return 0, 0, err
		case now != id: // another process has just made the first mark
			id = now
		case marked || mark < bucket:
			return 0, 0, g.refuse(restoredError{mark, bucket})
		default:
			return mark, bucket, nil
		}
	}
}

// checkRestored refuses a hosted server process on a restored database, before it opens a
// store, and has every connection checked from here on, until dbbackend.CheckConnections(nil).
// It returns nil without object storage or PostgreSQL. A bucket that does not answer is an
// error too: the process ends and is started again.
func checkRestored(ctx context.Context) (guard *restoreGuard, err error) {
	if mode, _, err := config.Tenancy(); err != nil || mode != config.TenancyMulti || !dbbackend.Postgres() {
		return nil, err
	}
	cells, err := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil {
		return nil, err
	}
	objects, err := openObjects(cells)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	g := newRestoreGuard(objects)
	dbbackend.CheckConnections(g.checkConnection)
	defer func() {
		if err != nil {
			dbbackend.CheckConnections(nil)
			guard, err = nil, g.outcome(err)
		}
	}()
	stores, err := dbbackend.Stores(ctx)
	if err != nil {
		return nil, err
	}
	statePath := filepath.Join(config.StateDir(), "state.db")
	stateStored := slices.ContainsFunc(stores, func(s dbbackend.Store) bool { return !s.Pending() && s.LivePath() == statePath })
	fresh := len(stores) == 0
	if stateStored {
		db, err := dbbackend.Open(statePath, dbbackend.Options{ReadOnly: true})
		if err != nil {
			return nil, err
		}
		defer func() { _ = db.Close() }()
		if err := db.QueryRowContext(ctx, `SELECT `+onlyProvisioned("meta")).Scan(&fresh); err != nil {
			return nil, err
		}
		if fresh { // or a used one, restored to before its first start: then the bucket has a mark
			if _, _, err := g.compare(ctx, "", state.OnlyProvisioned(db).RestoreMark); err != nil {
				return nil, err
			}
		}
	}
	if fresh { // a new database: nothing in it can be from before
		st, err := state.New(config.StateDir())
		if err != nil {
			return nil, err
		}
		defer st.Close()
		return g, g.mark(ctx, st, false)
	}
	read := func(context.Context) (string, int64, error) { return "", 0, nil }
	if stateStored {
		st, err := state.OpenReadOnly(config.StateDir())
		if err != nil {
			return nil, err
		}
		defer st.Close()
		read = st.RestoreMark
	}
	id, _, err := read(ctx)
	if err != nil {
		return nil, err
	}
	mark, _, err := g.compare(ctx, id, read)
	if err != nil {
		return nil, err
	}
	g.seen.Store(mark)
	return g, nil
}

// restoreSeen reports whether the marks show that st's database was restored and is not fenced
// yet: what a start is refused for.
func (g *restoreGuard) restoreSeen(ctx context.Context, st *state.Store) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id, _, err := st.RestoreMark(ctx)
	if err == nil {
		_, _, err = g.compare(ctx, id, st.RestoreMark)
	}
	if errors.As(err, new(restoredError)) {
		return true, nil
	}
	return false, err
}

// accept makes st's fenced database the current one, whatever the bucket's mark says.
func (g *restoreGuard) accept(ctx context.Context, st *state.Store) error {
	return g.mark(ctx, st, true)
}

// mark gives st's database a mark that starts are accepted with: a fenced one always gets a
// new mark, and a new one its first, unless another first start was faster; then the two are
// compared as at any start. It waits for tick's lock and holds it until the bucket has the
// mark. A database restored since it was seen empty cannot pass for a new one here: the
// restore ended every connection, and checkConnection refuses the next.
func (g *restoreGuard) mark(ctx context.Context, st *state.Store, fenced bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		won, err := st.WithLock(ctx, restoreMarkLock, func(ctx context.Context) error {
			id, mark, err := st.RestoreMark(ctx)
			if err != nil {
				return err
			}
			var bucket int64
			if id != "" {
				if bucket, err = g.objects.RestoreMark(ctx, id); err != nil {
					return err
				}
			}
			switch {
			case fenced || id == "":
				if mark, err = st.AcceptRestoreMark(ctx, bucket); err == nil {
					id, _, err = st.RestoreMark(ctx)
				}
				if err != nil {
					return err
				}
			case mark < bucket:
				return g.refuse(restoredError{mark, bucket})
			}
			g.seen.Store(mark)
			return g.objects.SetRestoreMark(ctx, id, mark)
		})
		if won || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for another process to write the restore mark: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// tick compares the marks and raises them when they are due. Every process compares; one at
// a time raises and writes. A write that arrives late lowers nothing: the highest mark counts.
// Who does not get the lock leaves both to its holder and looks again at its next tick.
func (g *restoreGuard) tick(ctx context.Context, st *state.Store, age time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id, _, err := st.RestoreMark(ctx)
	if err != nil {
		return err
	}
	var due bool
	mark, bucket, err := g.compare(ctx, id, func(ctx context.Context) (string, int64, error) {
		var mark int64
		var err error
		id, mark, due, err = st.RestoreMarkDue(ctx, age)
		return id, mark, err
	})
	if err != nil {
		return err // not raised either: that could lift a restored database over the bucket
	}
	g.seen.Store(mark) // only tick runs beside checkConnection, so it never goes down
	if !due && mark == bucket {
		return nil
	}
	_, err = st.WithLock(ctx, restoreMarkLock, func(ctx context.Context) error {
		raised, err := st.RaiseRestoreMark(ctx, mark, age)
		if err == nil && id == "" {
			id, _, err = st.RestoreMark(ctx) // the first mark has just named it
		}
		switch {
		case err != nil:
			return err
		case raised < mark:
			return g.refuse(restoredError{raised, mark})
		}
		g.seen.Store(raised)
		return g.objects.SetRestoreMark(ctx, id, raised)
	})
	return err
}

// onlyProvisioned is SQL that tells whether meta, the state store's, holds nothing but what
// provisioning shared_v2 writes: no server has started on the database yet.
func onlyProvisioned(meta string) string {
	return `COALESCE((SELECT string_agg(key,',') FROM ` + meta + `)='storage_layout',false)`
}

// readConnection is the database's name in the bucket and its mark as c sees them, which
// server run and database c is connected to, and whether that database is new: it has no
// store at all, or shared_v2's state store as provisioning left it, which the first start
// writes before anything else. The second may also be an old copy: checkRestored asks the bucket
// before it accepts one, and a process that has seen a mark refuses it.
func readConnection(ctx context.Context, c *pgx.Conn) (id string, mark int64, server string, fresh bool, err error) {
	schema, _, err := dbbackend.SchemaName(filepath.Join(config.StateDir(), "state.db"))
	if err != nil {
		return "", 0, "", false, err
	}
	const run = `(SELECT oid::text FROM pg_database WHERE datname=current_database())||' '||pg_postmaster_start_time()::text`
	missing := func(err error) bool {
		var pg *pgconn.PgError
		return errors.As(err, &pg) && pg.Code == "42P01"
	}
	// One round trip: a statement prepared here would cost every new connection a second one.
	meta := dbbackend.QuoteIdent(schema) + ".meta"
	err = c.QueryRow(ctx, `SELECT COALESCE((SELECT value FROM `+meta+` WHERE key=$1),''), COALESCE((SELECT value::bigint FROM `+meta+` WHERE key=$2),0),
 `+onlyProvisioned(meta)+`, `+run,
		pgx.QueryExecModeExec, state.MetaRestoreID, state.MetaRestoreMark).Scan(&id, &mark, &fresh, &server)
	if !missing(err) {
		return id, mark, server, fresh, err
	}
	var stores bool
	err = c.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM kypost_catalog.stores WHERE kind<>'purged'), `+run, pgx.QueryExecModeExec).Scan(&stores, &server)
	if missing(err) { // not even a catalog
		err = c.QueryRow(ctx, `SELECT `+run, pgx.QueryExecModeExec).Scan(&server)
	}
	return "", 0, server, !stores, err
}

// checkConnection refuses a new connection to a restored database, before anything uses it.
// PostgreSQL ends every connection to be restored, so none can miss it. The mark alone does
// not tell: another process may have raised it since this one last looked. So the first
// connection to another run of the server, or to another database, asks the bucket, and all
// that open meanwhile wait for its answer. Without an answer they fail, and one of them asks
// again two seconds later. Every other connection costs one statement and no request.
func (g *restoreGuard) checkConnection(ctx context.Context, c *pgx.Conn) error {
	seen := g.seen.Load() // before the query: what was seen by now was committed by now
	id, mark, server, fresh, err := readConnection(ctx, c)
	if err != nil {
		return err
	}
	if mark < seen {
		return g.refuse(restoredError{mark, seen})
	}
	is := func(run *atomic.Pointer[string]) bool { s := run.Load(); return s != nil && *s == server }
	known := func() bool { return is(&g.server) }
	if fresh {
		g.empty.Store(&server)
	}
	if fresh || known() || id == "" && is(&g.empty) {
		return nil
	}
	select {
	case g.turn <- struct{}{}:
		defer func() { <-g.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if known() {
		return nil
	}
	if g.failed != nil && time.Since(g.failedAt) < 2*time.Second {
		return g.failed
	}
	asking, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, err = g.compare(asking, id, func(ctx context.Context) (string, int64, error) {
		id, mark, _, _, err := readConnection(ctx, c)
		return id, mark, err
	})
	if ctx.Err() == nil { // a caller that gave up says nothing about the bucket
		g.failed, g.failedAt = err, time.Now()
	}
	if err == nil {
		g.server.Store(&server)
	}
	return err
}

// watch compares the marks once more, before the caller serves anything, and then every
// minute for as long as the process runs (never without a state store). A refusal, by it or by
// a new connection, ends the returned context; ended makes it the run's error.
//
// ponytail: a dump loaded into the running database keeps the connections, so the next tick
// finds it; a hosted cell is restored with pgBackRest, which cannot do that.
func (g *restoreGuard) watch(ctx context.Context, st *state.Store) (watched context.Context, ended func(error) error) {
	if g == nil {
		return ctx, func(err error) error { return err }
	}
	ctx, stop := context.WithCancel(ctx)
	go func() {
		select {
		case <-g.refused:
			slog.Error("stopping: " + g.refusal.Error())
			stop()
		case <-ctx.Done():
		}
	}()
	var first error
	look := func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(restoreMarkEvery):
			}
			if err := g.tick(ctx, st, restoreMarkAge); err != nil && ctx.Err() == nil && g.outcome(nil) == nil {
				slog.Error("the restore mark was not checked or not raised; trying again in a minute", "error", err.Error())
			}
		}
	}
	if st != nil {
		if first = g.tick(ctx, st, restoreMarkAge); first != nil {
			if ctx.Err() != nil && errors.Is(first, context.Canceled) {
				first = nil // told to stop during the look: nothing is served, and a refusal still counts
			}
			stop()
		} else {
			go look()
		}
	}
	return ctx, func(err error) error {
		stop()
		if first != nil {
			err = first
		}
		return g.outcome(err)
	}
}

// guardCommand is checkRestored and watch for a command that works in its own process, beside
// the servers or without one: it is asked before the first store opens, the command works under
// the returned context and passes its result through ended.
//
// ponytail: it raises no mark. The servers do, and a command ends within two minutes.
func guardCommand(ctx context.Context) (guarded context.Context, ended func(error) error, err error) {
	g, err := checkRestored(ctx)
	if err != nil || g == nil {
		return ctx, func(err error) error { return err }, err
	}
	guarded, watched := g.watch(ctx, nil)
	return guarded, func(err error) error {
		dbbackend.CheckConnections(nil)
		return watched(err)
	}, nil
}

// openObjects is the bucket without any organisation's key.
func openObjects(cells []string) (*vol.Object, error) {
	c, err := config.ObjectStorage()
	if err != nil {
		return nil, err
	}
	app, err := config.ObjectPrefix()
	if err != nil {
		return nil, err
	}
	return vol.NewObject(c, app, cells, nil)
}
