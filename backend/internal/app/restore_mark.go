package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// restoreMarkWait bounds each half of a look: the bucket's mark, and the rest. Tests shorten it.
var restoreMarkWait = 30 * time.Second

const (
	restoreMarkEvery = time.Minute
	// restoreMarkAge is how old the mark gets, which with restoreMarkEvery bounds what a restore
	// can go back unnoticed: about five minutes. Each raise is one more version of one object,
	// kept 35 days in a hosted bucket: about 12,000 of them, and at one a minute 50,000.
	restoreMarkAge = 4 * time.Minute
)

// restoredError ends every hosted process on a database that was restored and not fenced:
// ended sessions work in it and mail that was already sent is queued again.
type restoredError struct{ database, bucket int64 }

func (e restoredError) Error() string {
	at := func(mark int64) string { return time.Unix(mark, 0).UTC().Format(time.RFC3339) }
	hint := ""
	back := "its last mark is from " + at(e.database) + ", " + (time.Duration(e.bucket-e.database) * time.Second).String() + " before the bucket's"
	switch {
	case e.bucket == 0:
		return "this database may have been restored from a backup: the bucket has a restore mark, but not of a cell in KY_CELLS; serve one of the earlier cells too, or, if it was restored, stop every KyPost process and run: kypost-server " + fenceRestoredCommand
	case e.database == 0:
		back = "it has no mark, and the bucket's is from " + at(e.bucket)
		hint = " (a new database whose very first start was interrupted is refused too: docs/OPERATIONS.md, \"The start check for a restored database\")"
	}
	return "this database was restored from a backup and is not safe to use: " + back + "; stop every KyPost process and run: kypost-server " + fenceRestoredCommand + hint
}

// restoreGuard compares the database's restore mark with the bucket's (state.RestoreMark).
// The bucket is always read first: a mark that is in it was committed before, so a database
// that lost nothing is never below it, however many processes raise it.
type restoreGuard struct {
	objects *vol.Object
	// seen is the highest mark this process knows to be committed in the database.
	seen atomic.Int64
}

// checkRestored refuses a hosted server process on a restored database, before it opens a
// store. It returns nil without object storage or PostgreSQL. A bucket that does not answer
// is an error too: the process ends and is started again.
func checkRestored(ctx context.Context) (*restoreGuard, error) {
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
	g := &restoreGuard{objects: objects}
	bucket, err := objects.RestoreMark(ctx)
	if err != nil {
		return nil, err
	}
	if bucket == 0 {
		// Only a bucket without any mark says nothing. Beside another cell's, these cells are
		// new to an old database, or the database is new.
		if other, err := objects.OtherRestoreMark(ctx); err != nil || !other {
			return g, err // no mark anywhere yet: watch creates it
		}
	}
	stores, err := dbbackend.Stores(ctx)
	if err != nil {
		return nil, err
	}
	if len(stores) == 0 { // a new database: nothing in it can be from before
		st, err := state.New(config.StateDir())
		if err != nil {
			return nil, err
		}
		defer st.Close()
		return g, g.accept(ctx, st)
	}
	var mark int64
	if slices.ContainsFunc(stores, func(s dbbackend.Store) bool {
		return !s.Pending() && s.LivePath() == filepath.Join(config.StateDir(), "state.db")
	}) {
		st, err := state.OpenReadOnly(config.StateDir())
		if err != nil {
			return nil, err
		}
		defer st.Close()
		if mark, err = st.RestoreMark(ctx); err != nil {
			return nil, err
		}
	}
	if mark < bucket || bucket == 0 {
		return nil, restoredError{mark, bucket}
	}
	g.seen.Store(mark)
	return g, nil
}

// accept makes st's database the current one. It needs no lock: the fence command is alone,
// and in a new database the marks of two first starts are seconds apart.
func (g *restoreGuard) accept(ctx context.Context, st *state.Store) error {
	bucket, err := g.objects.RestoreMark(ctx)
	if err != nil {
		return err
	}
	mark, err := st.AcceptRestoreMark(ctx, bucket)
	if err != nil {
		return err
	}
	g.seen.Store(mark)
	return g.objects.SetRestoreMark(ctx, mark)
}

// tick compares the marks and raises them when they are due. Every process compares; one at
// a time raises and writes, or an older mark that reaches the bucket late would lower it.
// Who does not get the lock leaves both to its holder and looks again at its next tick.
//
// The database's own mark is compared and seen also when the bucket fails or does not answer:
// other processes may still raise it, and a process cut off from the bucket for long would
// otherwise take a database restored to after its last look for a current one.
func (g *restoreGuard) tick(ctx context.Context, st *state.Store, age time.Duration) error {
	asking, cancel := context.WithTimeout(ctx, restoreMarkWait)
	defer cancel()
	bucket, unread := g.objects.RestoreMark(asking) // 0 with an error
	ctx, cancel = context.WithTimeout(ctx, restoreMarkWait)
	defer cancel()
	known := max(bucket, g.seen.Load()) // before the query: both are committed by now
	mark, due, err := st.RestoreMarkDue(ctx, age)
	switch {
	case err != nil:
		return errors.Join(unread, err)
	case mark < known:
		return restoredError{mark, known}
	}
	g.seen.Store(mark) // only tick runs beside checkConnection, so it never goes down
	if unread != nil {
		return unread // not raised: that could lift a restored database over the bucket
	}
	if !due && mark == bucket {
		return nil
	}
	_, err = st.WithLock(ctx, "restore-mark", func(ctx context.Context) error {
		raised, err := st.RaiseRestoreMark(ctx, mark, age)
		switch {
		case err != nil:
			return err
		case raised < mark:
			return restoredError{raised, mark}
		}
		g.seen.Store(raised)
		return g.objects.SetRestoreMark(ctx, raised)
	})
	return err
}

// checkConnection refuses a new connection to a database below the last mark this process
// saw in it. It asks no bucket: another process may have raised the mark since the last tick,
// which is within what restoreMarkAge lets go unnoticed until the next one.
func (g *restoreGuard) checkConnection(ctx context.Context, c *pgx.Conn) error {
	seen := g.seen.Load() // before the query: what was seen by now was committed by now
	if seen == 0 {
		return nil
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(config.StateDir(), "state.db"))
	if err != nil {
		return err
	}
	var mark int64
	err = c.QueryRow(ctx, `SELECT value::bigint FROM `+dbbackend.QuoteIdent(schema)+`.meta WHERE key=$1`, state.MetaRestoreMark).Scan(&mark)
	var pg *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pg) && pg.Code == "42P01" {
		mark, err = 0, nil // no mark, or no such store
	}
	if err == nil && mark < seen {
		return restoredError{mark, seen}
	}
	return err
}

// watch ticks now and every minute for as long as the process runs (never without a state
// store), and checks every database connection it opens in between. PostgreSQL has to end all of them to be restored, so from
// the first statement on, whoever sends it (a role's work, a request, an import), nothing acts
// on a restored database. That ends the returned context; ended makes it the run's error.
//
// ponytail: a dump loaded into the running database keeps the connections, so the next tick
// finds it; a hosted cell is restored with pgBackRest, which cannot do that.
func (g *restoreGuard) watch(ctx context.Context, st *state.Store) (watched context.Context, ended func(error) error) {
	if g == nil {
		return ctx, func(err error) error { return err }
	}
	ctx, stop := context.WithCancelCause(ctx)
	stopped := func(err error) bool {
		var restored restoredError
		if !errors.As(err, &restored) {
			return false
		}
		if ctx.Err() == nil {
			slog.Error("stopping: " + restored.Error())
		}
		stop(restored)
		return true
	}
	dbbackend.CheckConnections(func(ctx context.Context, c *pgx.Conn) error {
		err := g.checkConnection(ctx, c)
		stopped(err)
		return err
	})
	look := func() {
		for {
			err := g.tick(ctx, st, restoreMarkAge)
			if stopped(err) {
				return
			}
			if err != nil && ctx.Err() == nil {
				slog.Error("the restore mark was not checked or not raised; trying again in a minute", "error", err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(restoreMarkEvery):
			}
		}
	}
	if st != nil {
		go look()
	}
	return ctx, func(err error) error {
		var restored restoredError
		if errors.As(context.Cause(ctx), &restored) {
			err = restored
		}
		stop(nil)
		return err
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
