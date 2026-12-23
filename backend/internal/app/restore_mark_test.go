package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
		for _, args := range [][]string{{"--mode", "server"}, {"--mode", "daemon"}, {"receiving", "serve", "--tls", "10.0.0.1:1"}} {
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
		before, err := st.RestoreMark(ctx)
		ck(err)
		watched, ended := g.watch(ctx, st)
		select {
		case <-watched.Done():
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: a running process went on", what)
		}
		if err := ended(nil); !errors.As(err, &restored) {
			t.Fatalf("%s: a running process ended with: %v", what, err)
		}
		dbbackend.CheckConnections(nil)
		if after, err := st.RestoreMark(ctx); err != nil || after != before {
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
	first, err := st.RestoreMark(ctx)
	ck(err)
	if bucket, err := g.objects.RestoreMark(ctx); err != nil || first == 0 || bucket != first {
		t.Fatalf("the first marks: %d and %d: %v", first, bucket, err)
	}
	ck(g.tick(ctx, st, restoreMarkAge))
	if again, err := st.RestoreMark(ctx); err != nil || again != first {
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

	// A replica cut off from the bucket, by an error or by no answer, still follows the
	// database's own mark while others raise it, and stops when that goes down. It raises
	// nothing, and a database it cannot read either changes nothing.
	wait := restoreMarkWait
	defer func() { restoreMarkWait = wait }()
	for _, silent := range []bool{false, true} {
		cut := transport.Clone()
		cut.Proxy = func(r *http.Request) (*url.URL, error) {
			if silent {
				<-r.Context().Done()
			}
			return nil, errors.New("cut off")
		}
		http.DefaultTransport = cut
		objects, err := openObjects([]string{"uat-1"})
		http.DefaultTransport = transport
		ck(err)
		alone := &restoreGuard{objects: objects}
		before, err := st.RestoreMark(ctx)
		ck(err)
		alone.seen.Store(before)
		ck(g.tick(ctx, st, -time.Hour)) // another replica raises it
		raised, err := st.RestoreMark(ctx)
		ck(err)
		if silent {
			restoreMarkWait = time.Second
		}
		gone, cancel := context.WithCancel(ctx)
		cancel()
		if err := alone.tick(gone, st, -time.Hour); err == nil || errors.As(err, new(restoredError)) || alone.seen.Load() != before {
			t.Fatalf("neither mark read: seen %d of %d: %v", alone.seen.Load(), before, err)
		}
		if err := alone.tick(ctx, st, -time.Hour); err == nil || errors.As(err, new(restoredError)) || alone.seen.Load() != raised {
			t.Fatalf("cut off: seen %d, want %d: %v", alone.seen.Load(), raised, err)
		}
		if after, err := st.RestoreMark(ctx); err != nil || after != raised {
			t.Fatalf("raised without the bucket: %d, want %d: %v", after, raised, err)
		}
		_, err = db.Exec(`UPDATE kypost_state.meta SET value=(value::bigint-1)::text WHERE key='restore_mark'`)
		ck(err)
		var restored restoredError
		if err := alone.tick(ctx, st, -time.Hour); !errors.As(err, &restored) || alone.seen.Load() != raised {
			t.Fatalf("cut off, on a restored database: seen %d: %v", alone.seen.Load(), err)
		}
		restoreMarkWait = wait
		ck(g.accept(ctx, st))
	}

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

	// Serving one more cell, first by name, changes nothing: a current database starts, an
	// older one is refused. Neither does replacing all of them make it a new one.
	ck(g.tick(ctx, st, -time.Hour))
	t.Setenv("KY_CELLS", "a-new-1,uat-1")
	more, err := checkRestored(ctx)
	ck(err)
	_, err = db.Exec(`UPDATE kypost_state.meta SET value=(value::bigint-600)::text WHERE key='restore_mark'`)
	ck(err)
	if _, err := checkRestored(ctx); !errors.As(err, new(restoredError)) { // not refused(): a release has no relay code for these cells
		t.Fatal("an older mark and a new first cell:", err)
	}
	ck(more.accept(ctx, st)) // now both cells have the mark
	t.Setenv("KY_CELLS", "a-new-1")
	_, err = checkRestored(ctx)
	ck(err)
	t.Setenv("KY_CELLS", "b-new-1")
	if _, err := checkRestored(ctx); !errors.As(err, new(restoredError)) || !strings.Contains(err.Error(), "KY_CELLS") {
		t.Fatal("only cells without a mark beside another's:", err)
	}
	t.Setenv("KY_CELLS", "uat-1")

	// Only a database without any store is a new one.
	next := dbbackend.FreshDatabaseForTest(t)
	orgs, err := tenancy.Open(config.StateDir(), true)
	ck(err)
	ck(orgs.Close())
	if _, err := checkRestored(ctx); !errors.As(err, new(restoredError)) {
		t.Fatalf("a database with one store and no state store, %s: %v", next, err)
	}
	dbbackend.FreshDatabaseForTest(t)
	for range 2 {
		if _, err := checkRestored(ctx); err != nil {
			t.Fatal("a new database:", err)
		}
	}

	// No answer from the bucket: a start fails and says why, a running process goes on, and
	// the database's mark stays, which could otherwise overtake the bucket's.
	st, err = state.New(config.StateDir())
	ck(err)
	defer st.Close()
	before, err := st.RestoreMark(ctx)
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
	if after, err := st.RestoreMark(ctx); err != nil || after != before {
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
	t.Cleanup(func() { dbbackend.CheckConnections(nil) })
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
