package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

// fakeBucketEnv points this process and its children at a bucket in memory. A child finds
// the certificate through SSL_CERT_FILE, which Go ignores on macOS.
func fakeBucketEnv(t *testing.T) (env map[string]string, stop func()) {
	t.Helper()
	srv := objecttest.FakeServer(t, true)
	cert := filepath.Join(t.TempDir(), "bucket.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	transport := http.DefaultTransport.(*http.Transport)
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(func() { http.DefaultTransport = transport })
	env = map[string]string{"KYPOST_S3_ENDPOINT": srv.URL, "KYPOST_S3_BUCKET": "b", "KYPOST_S3_ACCESS_KEY": "none", "KYPOST_S3_SECRET_KEY": "none", "SSL_CERT_FILE": cert}
	for key, value := range env {
		t.Setenv(key, value)
	}
	t.Cleanup(func() { dbbackend.CheckConnections(nil) }) // checkRestored's
	return env, srv.Close
}

// A hosted server process must not start, or go on, on a database that lost commits, and
// must never take a current one for that.
func TestRestoredDatabaseRefusesAStart(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fresh := dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	for key, value := range map[string]string{"CONFIG_DIR": filepath.Join(root, "config"), "STATE_DIR": filepath.Join(root, "state"), "SECRET_DIR": filepath.Join(root, "secret"), "LOG_DIR": filepath.Join(root, "log"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": "00000000-0000-0000-0000-000000000001", "KY_CELLS": "uat-1", "KYPOST_NATIVE_MAIL": "true"} {
		t.Setenv(key, value)
	}
	_, stopBucket := fakeBucketEnv(t)
	ctx := t.Context()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// refused checks every way into and through a process.
	refused := func(what string, g *restoreGuard, st *state.Store) {
		t.Helper()
		var restored restoredError
		if _, err := checkRestored(ctx); !errors.As(err, &restored) {
			t.Fatalf("%s: start: %v", what, err)
		}
		for _, args := range [][]string{{"--mode", "server"}, {"--mode", "daemon"}, {"receiving", "serve", "--tls", "10.0.0.1:1"},
			{"body-size-histogram", "-corpus", "synthetic", "-mail-rate", "1", "-read-rate", "1"}} {
			if args[0] == "--mode" && !taggedBuild {
				continue // this build has no hosted mode
			}
			if err := Run(args); !errors.As(err, &restored) {
				t.Fatalf("%s: %q: %v", what, args, err)
			}
		}
		if msg := restored.Error(); !strings.Contains(msg, "kypost-server fence-restored-database") || strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "/mark") {
			t.Fatalf("%s: message: %s", what, msg)
		}
		_, before, err := st.RestoreMark(ctx)
		ck(err)
		watched, ended := newRestoreGuard(g.objects).watch(ctx, st)
		select {
		case <-watched.Done():
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: a running process went on", what)
		}
		if err := ended(nil); !errors.As(err, &restored) {
			t.Fatalf("%s: a running process ended with: %v", what, err)
		}
		if _, after, err := st.RestoreMark(ctx); err != nil || after != before {
			t.Fatalf("%s: the mark went from %d to %d: %v", what, before, after, err)
		}
	}

	// An existing cell without a mark starts once and creates it.
	st, err := state.New(config.StateDir())
	ck(err)
	defer st.Close()
	g, err := checkRestored(ctx)
	ck(err)
	ck(g.tick(ctx, st, restoreMarkAge))
	id, first, err := st.RestoreMark(ctx)
	ck(err)
	if bucket, err := g.objects.RestoreMark(ctx, id); err != nil || first == 0 || bucket != first {
		t.Fatalf("the first marks: %d and %d: %v", first, bucket, err)
	}
	ck(g.tick(ctx, st, restoreMarkAge))
	if _, again, err := st.RestoreMark(ctx); err != nil || again != first {
		t.Fatalf("raised before it was due: %d, %d: %v", first, again, err)
	}
	// Many replicas that start and raise at once never refuse each other.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if err := g.tick(ctx, st, -time.Hour); err != nil {
					t.Error("a replica beside others:", err)
				}
				if _, err := checkRestored(ctx); err != nil {
					t.Error("a start beside others:", err)
				}
			}
		})
	}
	wg.Wait()
	db, err := sql.Open("pgx", fresh)
	ck(err)
	defer db.Close()

	// A write that hangs while other replicas go on never lowers the bucket's mark: a restore
	// to one second before the last mark is refused.
	at, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	transport := http.DefaultTransport.(*http.Transport)
	hanging := transport.Clone()
	hanging.Proxy = func(r *http.Request) (*url.URL, error) { // only to see each request before it is sent
		if r.Method == http.MethodPut {
			once.Do(func() { close(at); <-release })
		}
		return nil, nil
	}
	http.DefaultTransport = hanging
	late, err := checkRestored(ctx)
	ck(err)
	http.DefaultTransport = transport
	wg.Go(func() {
		if err := late.tick(ctx, st, -time.Hour); err != nil {
			t.Error("the late replica:", err)
		}
	})
	<-at
	ck(g.tick(ctx, st, -time.Hour))
	close(release)
	wg.Wait()
	_, err = db.Exec(`UPDATE kypost_state.meta SET value=(value::bigint-1)::text WHERE key='restore_mark'`)
	ck(err)
	refused("a mark between two raises", g, st)
	ck(g.accept(ctx, st))

	// A backup from ten minutes ago; then one from before there was a mark.
	_, err = st.AcceptRestoreMark(ctx, first+1000)
	ck(err)
	ck(g.tick(ctx, st, -time.Hour))
	_, err = db.Exec(`UPDATE kypost_state.meta SET value=(value::bigint-600)::text WHERE key='restore_mark'`)
	ck(err)
	refused("an older mark", g, st)
	ck(g.accept(ctx, st))
	_, err = checkRestored(ctx)
	ck(err)
	ck(g.tick(ctx, st, restoreMarkAge))
	_, err = db.Exec(`DELETE FROM kypost_state.meta WHERE key='restore_mark'`)
	ck(err)
	refused("stores without a mark", g, st)

	ck(g.accept(ctx, st))

	// The mark is the database's, whatever cells are served: a database from between two
	// marks is refused also when the cell that had the later one is not served any more.
	ck(g.tick(ctx, st, -time.Hour))
	t.Setenv("KY_CELLS", "b-new-1")
	other, err := checkRestored(ctx)
	ck(err)
	ck(other.tick(ctx, st, -time.Hour))
	t.Setenv("KY_CELLS", "uat-1")
	_, err = db.Exec(`UPDATE kypost_state.meta SET value=(value::bigint-1)::text WHERE key='restore_mark'`)
	ck(err)
	if _, err := checkRestored(ctx); !errors.As(err, new(restoredError)) {
		t.Fatal("a cell that was served before the last mark:", err)
	}
	ck(g.accept(ctx, st))
	dbbackend.CheckConnections(nil)

	// Only a database without any store is a new one.
	next := dbbackend.FreshDatabaseForTest(t)
	orgs, err := tenancy.Open(config.StateDir(), true)
	ck(err)
	ck(orgs.Close())
	if _, err := checkRestored(ctx); !errors.As(err, new(restoredError)) {
		t.Fatalf("a database with one store and no state store, %s: %v", next, err)
	}
	t.Setenv("KYPOST_DATABASE_MIN_CONNS", "0") // so a first start opens connections after its first store
	dbbackend.FreshDatabaseForTest(t)
	dbbackend.ResetPoolsForTest()
	for range 2 {
		if _, err := checkRestored(ctx); err != nil {
			t.Fatal("a new database:", err)
		}
	}

	// An empty database beside this bucket, restored to a backup without a mark before a first
	// start has given it one: the first start does not take the old data for its own.
	dbbackend.CheckConnections(nil)
	db, err = sql.Open("pgx", dbbackend.FreshDatabaseForTest(t))
	ck(err)
	old, err := state.New(config.StateDir())
	ck(err)
	ck(old.SetSetting("x", "from the backup"))
	ck(old.Close())
	restore := dbbackend.BackupForTest(t)
	_, err = db.Exec(`DROP SCHEMA kypost_state, kypost_catalog CASCADE`)
	ck(errors.Join(err, db.Close()))
	dbbackend.Inspecting(false) // drops the catalog's handle, so that it is created again
	late = newRestoreGuard(g.objects)
	dbbackend.CheckConnections(late.checkConnection)
	if stores, err := dbbackend.Stores(ctx); err != nil || len(stores) != 0 {
		t.Fatal("the database is not empty:", stores, err)
	}
	restore()
	if st, err := state.New(config.StateDir()); err == nil {
		err = late.mark(ctx, st, false)
		_ = st.Close()
		t.Error("a first start opened a restored database; its first mark:", err)
	}
	if err := late.outcome(nil); !errors.As(err, new(restoredError)) {
		t.Error("the first start goes on:", err)
	}

	// Two first starts at once: the first one's write hangs while the second one starts and
	// serves. The bucket never ends up below the database, which would accept a restore.
	dbbackend.CheckConnections(nil)
	dbbackend.FreshDatabaseForTest(t)
	st, err = state.New(config.StateDir())
	ck(err)
	defer st.Close()
	at, release = make(chan struct{}), make(chan struct{})
	once = sync.Once{}
	http.DefaultTransport = hanging
	slow, err := openObjects([]string{"uat-1"})
	ck(err)
	http.DefaultTransport = transport
	wg.Go(func() {
		if err := newRestoreGuard(slow).mark(ctx, st, false); err != nil {
			t.Error("the slow first start:", err)
		}
	})
	<-at
	second := make(chan struct{})
	wg.Go(func() {
		defer close(second)
		late := newRestoreGuard(g.objects)
		if err := errors.Join(late.mark(ctx, st, false), late.tick(ctx, st, -time.Hour)); err != nil {
			t.Error("the second first start:", err)
		}
	})
	select {
	case <-second:
		t.Error("the second first start did not wait for the first one's mark to reach the bucket")
	case <-time.After(time.Second):
	}
	close(release)
	wg.Wait()
	id, last, err := st.RestoreMark(ctx)
	ck(err)
	if bucket, err := g.objects.RestoreMark(ctx, id); err != nil || bucket != last {
		t.Fatalf("after two first starts the bucket has %d and the database %d: %v", bucket, last, err)
	}
	// One that finds the database restored since the other's mark refuses it.
	ck(g.objects.SetRestoreMark(ctx, id, last+1))
	if err := newRestoreGuard(g.objects).mark(ctx, st, false); !errors.As(err, new(restoredError)) {
		t.Fatal("a first start took a database below the bucket:", err)
	}
	ck(newRestoreGuard(g.objects).accept(ctx, st))

	// No answer from the bucket: a start fails and says why, a running process goes on, and
	// the database's mark stays, which could otherwise overtake the bucket's.
	st, err = state.New(config.StateDir())
	ck(err)
	defer st.Close()
	_, before, err := st.RestoreMark(ctx)
	ck(err)
	stopBucket()
	if _, err := checkRestored(ctx); err == nil || errors.As(err, new(restoredError)) {
		t.Fatal("a start without the bucket:", err)
	}
	quick, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := g.tick(quick, st, -time.Hour); err == nil || errors.As(err, new(restoredError)) {
		t.Fatal("a check without the bucket:", err)
	}
	if _, after, err := st.RestoreMark(ctx); err != nil || after != before {
		t.Fatalf("raised without the bucket: %d, %d: %v", before, after, err)
	}
}

// A database that is restored underneath a running process, right after its last look at the
// mark, gets nothing done: not by a role, which is elected again on it, and not by a request
// or an import, which has none. The next look would be a minute away.
func TestNothingActsOnADatabaseRestoredUnderneath(t *testing.T) {
	dbbackend.RequirePostgres(t)
	dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	for key, value := range map[string]string{"CONFIG_DIR": filepath.Join(root, "config"), "STATE_DIR": filepath.Join(root, "state"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": "00000000-0000-0000-0000-000000000001", "KY_CELLS": "uat-1", "KYPOST_NATIVE_MAIL": "true"} {
		t.Setenv(key, value)
	}
	fakeBucketEnv(t)
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := state.New(config.StateDir())
	ck(err)
	defer st.Close()
	const queued = "test-queued-mail"
	ck(st.SetSetting(queued, "yes"))
	restore := dbbackend.BackupForTest(t)
	ck(st.SetSetting(queued, "sent")) // sent after the backup, so the restored database queues it again
	g, err := checkRestored(t.Context())
	ck(err)
	ck(g.tick(t.Context(), st, 0))

	began := time.Now()
	ctx, ended := g.watch(t.Context(), st)
	var sentAgain, reads, owned atomic.Int64
	send := func(ctx context.Context) {
		for ctx.Err() == nil {
			if v, err := st.Setting(queued); err == nil {
				reads.Add(1)
				if v == "yes" {
					sentAgain.Add(1)
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { send(ctx) })
	wg.Go(func() {
		worker.Run(ctx, st, worker.RoleMailRuntime, worker.Options{Retry: 20 * time.Millisecond}, []worker.Job{{Name: "send", Run: func(ctx context.Context) {
			owned.Add(1)
			send(ctx)
		}}})
	})
	for owned.Load() == 0 || reads.Load() < 10 {
		if time.Since(began) > 20*time.Second {
			t.Fatal("the process never worked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	restore()
	select {
	case <-ctx.Done():
	case <-time.After(restoreMarkEvery - time.Since(began) - 5*time.Second):
		t.Error("the process went on until the next look at the mark")
	}
	if err := ended(nil); !errors.As(err, new(restoredError)) {
		t.Errorf("the process ended with: %v", err)
	}
	wg.Wait()
	if n := sentAgain.Load(); n != 0 || owned.Load() != 1 {
		t.Errorf("queued mail was sent %d times from the restored database, and the role was won %d times", n, owned.Load())
	}
}

// bucketCalls counts the requests to the bucket and lets them fail while down is set.
func bucketCalls(t *testing.T) (calls *atomic.Int64, down *atomic.Bool) {
	calls, down = new(atomic.Int64), new(atomic.Bool)
	transport := http.DefaultTransport.(*http.Transport)
	counting := transport.Clone()
	counting.Proxy = func(*http.Request) (*url.URL, error) { // only to see each request before it is sent
		calls.Add(1)
		if down.Load() {
			return nil, errors.New("the bucket does not answer")
		}
		return nil, nil
	}
	http.DefaultTransport = counting
	t.Cleanup(func() { http.DefaultTransport = transport })
	return calls, down
}

// A restore ends every connection, so the first new one finds it, whatever this process knew:
// another replica may have raised the mark since, and the process may not serve yet.
func TestNewConnectionsFindARestore(t *testing.T) {
	dbbackend.RequirePostgres(t)
	dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	for key, value := range map[string]string{"CONFIG_DIR": filepath.Join(root, "config"), "STATE_DIR": filepath.Join(root, "state"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": "00000000-0000-0000-0000-000000000001", "KY_CELLS": "uat-1", "KYPOST_NATIVE_MAIL": "true"} {
		t.Setenv(key, value)
	}
	fakeBucketEnv(t)
	calls, down := bucketCalls(t)
	ctx := t.Context()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := state.New(config.StateDir())
	ck(err)
	defer st.Close()
	ck(st.SetSetting("x", "y"))
	// use opens many new connections at once.
	use := func() (failed error) {
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Go(func() { _, errs[i] = st.Setting("x") })
		}
		wg.Wait()
		for _, err := range errs {
			if (err == nil) != (errs[0] == nil) {
				t.Fatal("some connections worked and some did not:", errs)
			}
		}
		return errs[0]
	}

	g, err := checkRestored(ctx)
	ck(err)
	ck(g.tick(ctx, st, restoreMarkAge))
	// The same database: new connections ask nothing.
	dbbackend.ResetPoolsForTest()
	ck(use())
	before := calls.Load()
	dbbackend.ResetPoolsForTest()
	ck(use())
	if n := calls.Load() - before; n != 0 {
		t.Errorf("new connections to the same database asked the bucket %d times", n)
	}
	// Another run of it that lost nothing: one question for all of them.
	restore := dbbackend.BackupForTest(t)
	before = calls.Load() // before the restore: the pool opens connections by itself
	restore()
	ck(use())
	if n := calls.Load() - before; n != 1 {
		t.Errorf("new connections to a database made again asked the bucket %d times, want once", n)
	}
	// No answer: they fail together, nothing is taken for restored, and an answer later is enough.
	down.Store(true)
	restore()
	if err := use(); err == nil || g.outcome(nil) != nil {
		t.Fatalf("without the bucket: %v, %v", err, g.outcome(nil))
	}
	down.Store(false)
	// One at a time: just then some may still get the failure and others the answer.
	for began := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if _, err := st.Setting("x"); err == nil {
			break
		}
		if time.Since(began) > 20*time.Second {
			t.Fatal("the connections did not come back with the bucket")
		}
	}
	ck(use())
	// Another replica raises the mark, which this one has not seen; then the restore.
	seen := g.seen.Load()
	ck(newRestoreGuard(g.objects).tick(ctx, st, -time.Hour))
	restore()
	if err := use(); err == nil || g.seen.Load() != seen {
		t.Fatal("a mark that only another replica saw did not refuse the restored database:", err)
	}
	if err := g.outcome(nil); !errors.As(err, new(restoredError)) {
		t.Fatal("the process goes on:", err)
	}

	// The same between the check at the start and serving.
	dbbackend.CheckConnections(nil)
	ck(newRestoreGuard(g.objects).accept(ctx, st))
	starting, err := checkRestored(ctx)
	ck(err)
	restore()
	if err := use(); err == nil {
		t.Fatal("a store opened on a database that was restored during the start")
	}
	if _, ended := starting.watch(ctx, st); !errors.As(ended(nil), new(restoredError)) {
		t.Fatal("the start went on")
	}
	// A stop during the last look is no failure, but it hides no refusal.
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, ended := starting.watch(stopped, st); !errors.As(ended(nil), new(restoredError)) {
		t.Fatal("a stop hid the refusal")
	}
	if watched, ended := newRestoreGuard(g.objects).watch(stopped, st); watched.Err() == nil || ended(nil) != nil {
		t.Fatal("a stop during the last look:", ended(nil))
	}
	// And without a connection that ended: the last look comes before anything is served.
	dbbackend.CheckConnections(nil)
	ck(newRestoreGuard(g.objects).accept(ctx, st))
	starting, err = checkRestored(ctx)
	ck(err)
	_, err = st.AcceptRestoreMark(ctx, 0)
	ck(err)
	id, mark, err := st.RestoreMark(ctx)
	ck(err)
	ck(g.objects.SetRestoreMark(ctx, id, mark+1))
	watched, ended := starting.watch(ctx, st)
	if watched.Err() == nil || !errors.As(ended(nil), new(restoredError)) {
		t.Fatal("it served before the last look at the mark")
	}
}

// A start whose database is restored after the first look opens no store and still says what
// to do: the refusal, not the store's own error.
func TestAStartSaysThatItsDatabaseWasRestored(t *testing.T) {
	if !taggedBuild {
		t.Skip("this build has no hosted mode")
	}
	dbbackend.RequirePostgres(t)
	dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	// The start reads this file between its first look at the marks and its first store. As a
	// pipe it holds the start there until the restore is done.
	pipe := filepath.Join(root, "keys")
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ck(syscall.Mkfifo(pipe, 0o600))
	for key, value := range map[string]string{"CONFIG_DIR": filepath.Join(root, "config"), "STATE_DIR": filepath.Join(root, "state"), "SECRET_DIR": filepath.Join(root, "secret"), "LOG_DIR": filepath.Join(root, "log"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": "00000000-0000-0000-0000-000000000001", "KY_CELLS": "uat-1", "KYPOST_NATIVE_MAIL": "true", "KYPOST_CALENDAR_SENDING_KEYS_FILE": pipe} {
		t.Setenv(key, value)
	}
	fakeBucketEnv(t)
	ctx := t.Context()
	st, err := state.New(config.StateDir())
	ck(err)
	defer st.Close()
	g, err := checkRestored(ctx)
	ck(err)
	ck(g.tick(ctx, st, restoreMarkAge))
	restore := dbbackend.BackupForTest(t)
	ck(g.tick(ctx, st, -time.Hour))

	ended := make(chan error, 1)
	go func() { ended <- Run([]string{"--mode", "server"}) }()
	opened := make(chan *os.File, 1)
	go func() {
		if f, err := os.OpenFile(pipe, os.O_WRONLY, 0); err == nil {
			opened <- f
		}
	}()
	var f *os.File
	select {
	case f = <-opened:
	case err := <-ended:
		t.Fatal("the start ended before its first store:", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the start never read its keys")
	}
	restore()
	dbbackend.Inspecting(false) // drops the catalog's handle, so the first store fails with an error of its own
	_, err = fmt.Fprintf(f, `{"format":"kypost-sending-keys/1","cells":{"us-east-2":[{"version":1,"seed":%q,"not_after":4102444800}]}}`, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	ck(errors.Join(err, f.Close()))
	select {
	case err := <-ended:
		if !errors.As(err, new(restoredError)) {
			t.Fatal("the start ended with:", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the start went on")
	}
}
