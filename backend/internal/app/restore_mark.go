package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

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
	back := "its last mark is from " + at(e.database) + ", " + (time.Duration(e.bucket-e.database) * time.Second).String() + " before the bucket's"
	if e.database == 0 {
		back = "it has no mark, and the bucket's is from " + at(e.bucket)
	}
	return "this database was restored from a backup and is not safe to use: " + back + "; stop every KyPost process and run: kypost-server " + fenceRestoredCommand
}

// restoreGuard compares the database's restore mark with the bucket's (state.RestoreMark).
// The bucket is always read first: a mark that is in it was committed before, so a database
// that lost nothing is never below it, however many processes raise it.
type restoreGuard struct{ objects *vol.Object }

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
	g := &restoreGuard{objects}
	bucket, err := objects.RestoreMark(ctx)
	if err != nil || bucket == 0 {
		return g, err // no mark anywhere yet: watch creates it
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
	if mark < bucket {
		return nil, restoredError{mark, bucket}
	}
	return g, nil
}

// accept makes st's database the current one.
func (g *restoreGuard) accept(ctx context.Context, st *state.Store) error {
	bucket, err := g.objects.RestoreMark(ctx)
	if err != nil {
		return err
	}
	mark, err := st.AcceptRestoreMark(ctx, bucket)
	if err != nil {
		return err
	}
	return g.objects.SetRestoreMark(ctx, mark)
}

// tick compares the marks and raises them when they are due.
func (g *restoreGuard) tick(ctx context.Context, st *state.Store, age time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	bucket, err := g.objects.RestoreMark(ctx)
	if err != nil {
		return err // not raised either: that could lift a restored database over the bucket
	}
	mark, err := st.RaiseRestoreMark(ctx, bucket, age)
	switch {
	case err != nil:
		return err
	case mark < bucket:
		return restoredError{mark, bucket}
	case mark > bucket:
		return g.objects.SetRestoreMark(ctx, mark)
	}
	return nil
}

// watch ticks now and every minute for as long as the process runs. A database that is
// restored underneath it ends the returned context; ended turns that into the run's error.
func (g *restoreGuard) watch(ctx context.Context, st *state.Store) (watched context.Context, ended func(error) error) {
	if g == nil {
		return ctx, func(err error) error { return err }
	}
	ctx, stop := context.WithCancelCause(ctx)
	go func() {
		for {
			err := g.tick(ctx, st, restoreMarkAge)
			var restored restoredError
			if errors.As(err, &restored) {
				slog.Error("stopping: " + restored.Error())
				stop(restored)
				return
			}
			if err != nil && ctx.Err() == nil {
				slog.Error("the restore mark was not checked; trying again in a minute", "error", err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(restoreMarkEvery):
			}
		}
	}()
	return ctx, func(err error) error {
		var restored restoredError
		if errors.As(context.Cause(ctx), &restored) {
			err = restored
		}
		stop(nil)
		return err
	}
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
