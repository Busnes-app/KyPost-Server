package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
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

	// A backup from ten minutes ago; then one from before there was a mark.
	_, err = st.AcceptRestoreMark(ctx, first+1000)
	ck(err)
	ck(g.tick(ctx, st, -time.Hour))
	db, err := sql.Open("pgx", fresh)
	ck(err)
	defer db.Close()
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
