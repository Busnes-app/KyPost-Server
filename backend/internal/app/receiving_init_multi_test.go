//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

// Run 6a P3: on a multi replica `receiving init` creates the PostgreSQL-held buffer,
// may run again (also after a crash halfway), and a replica with an empty local state
// directory then starts, receives and imports. Before init, startup refuses and names it.
func TestReceivingInitMultiOnPostgres(t *testing.T) {
	t.Setenv(dbbackend.EnvPoolSize, "7")
	dbbackend.FreshDatabaseForTest(t)
	ctx := context.Background()
	root := t.TempDir()
	configDir, stateDir, secretDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "private")
	for _, dir := range []string{configDir, stateDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{"CONFIG_DIR": configDir, "STATE_DIR": stateDir, "SECRET_DIR": secretDir,
		"KYPOST_NATIVE_MAIL": "true", "KYPOST_NATIVE_RECEIVING": "true", "KYPOST_TENANCY": config.TenancyMulti,
		"KY_CELLS": "test-1", "KYPOST_STAFF_ORG_ID": tlsStaffOrg, "KYPOST_RECEIVING_REMOTE": ""} {
		t.Setenv(k, v)
	}
	fakeBucketEnv(t) // every command that works itself asks it
	testOrgKeys(t)
	provisionTableKeys(t, secretDir)
	st, err := state.New(stateDir)
	if err == nil {
		err = tenancy.Check(ctx, st, stateDir, config.TenancyMulti, tlsStaffOrg, func() (bool, error) { return true, nil })
		_ = st.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	stub := newNativeDomains
	newNativeDomains = func(dir string) *sso.NativeDomainStore {
		s := stub(dir)
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			d, err := s.Read()
			return []string{d.RecordValue()}, err
		})
		return s
	}
	t.Cleanup(func() { newNativeDomains = stub })

	tdb, err := tenancy.Open(stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tdb.Close() })
	org := suitedir.Org{ID: receivingOrgA, Status: suitedir.OrgActive, Revision: orgRevision.Add(1), Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "test-1"}
	if err := tenancy.ApplyOrg(ctx, tdb, org, time.Now()); err != nil {
		t.Fatal(err)
	}
	grantPool(t, tdb, receivingOrgA, 1<<40, time.Hour)

	// A mailbox provisioned in table mode, as the API does.
	const issuer = "https://identity.example.test"
	settings := sso.SSOSettings{Enabled: true, IssuerURL: issuer, ClientID: "kypost", ClientSecret: "receiving-suite-secret-32-bytes!!"}
	previous := sso.SetTransport(ssotest.SuiteEmailDomains(t, issuer, settings.ClientID, settings.ClientSecret, "example.test"))
	t.Cleanup(func() { sso.SetTransport(previous) })
	release, err := startDocuments(ctx, configDir, stateDir, secretDir, config.TenancyMulti)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := users.OpenExisting(ctx, configDir)
	if err == nil {
		err = sso.NewStore(configDir).Save(settings)
	}
	domains := newNativeDomains(configDir)
	if err == nil {
		_, err = domains.Configure(ctx, "example.test", issuer)
	}
	life := sso.NewLifecycleStore(configDir)
	raw := []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"one","externalId":"one","userName":"one","active":true,` +
		`"emails":[{"value":"one@signin.test","type":"work","primary":true},{"value":"one@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"1\""}}`)
	var resource sso.DirectoryUser
	if err == nil {
		err = json.Unmarshal(raw, &resource)
	}
	ev := syncauth.Event{ID: "create-one", Type: "user.created", At: time.Now()}
	if err == nil {
		_, err = life.ApplyDirectoryUser(issuer, ev, resource, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil })
	}
	var one users.User
	if err == nil {
		one, err = life.AllocateNativeAccount(ctx, stateDir, issuer, "one", domains, accounts, mailbox.Limits{MessageBytes: 5 << 20, PayloadBytes: 32 << 20, Records: 10000}, receivingOrgA)
	}
	release()
	if err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindSubject(ctx, tdb, issuer, one.SSOSub, receivingOrgA); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindUser(ctx, tdb, one.ID, receivingOrgA); err != nil {
		t.Fatal(err)
	}

	// Bodies go to an in-memory bucket: the first placement in a process is the one used.
	_, unplace, err := useObjectBodies(objecttest.Fake(t, true), tlsStaffOrg, []string{"test-1"}, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unplace)

	dir := filepath.Join(stateDir, "receiving")
	// replica opens the runtime as serve and the daemon do, in table mode.
	replica := func() (*receivingRuntime, func(), error) {
		t.Helper()
		release, err := startDocuments(ctx, configDir, stateDir, secretDir, config.TenancyMulti)
		if err != nil {
			t.Fatal(err)
		}
		r, err := openReceivingRuntime(ctx, false)
		if err != nil {
			release()
			return nil, nil, err
		}
		return r, func() { _ = r.close(); release() }, nil
	}
	if _, _, err := replica(); !errors.Is(err, errReceivingUninitialised) || !strings.Contains(err.Error(), "receiving init") {
		t.Fatal("startup before init:", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused start created the local directory", err)
	}

	if err := runReceivingCommand([]string{"init"}, nil); err != nil {
		t.Fatal("init:", err)
	}
	// Init again, then again after a crash between the schema and its limits row.
	if err := runReceivingCommand([]string{"init"}, nil); err != nil {
		t.Fatal("second init:", err)
	}
	db, err := dbbackend.Open(filepath.Join(dir, "ingress.db"), dbbackend.Options{Kind: ingress.Kind})
	if err == nil {
		_, err = db.Exec(`DELETE FROM limits`)
		_ = db.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := replica(); !errors.Is(err, errReceivingUninitialised) {
		t.Fatal("startup after a crash halfway:", err)
	}
	if err := runReceivingCommand([]string{"init"}, nil); err != nil {
		t.Fatal("init after a crash halfway:", err)
	}

	// A fresh replica: its local state directory is empty.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	r, stop, err := replica()
	if err != nil {
		t.Fatal("replica startup after init:", err)
	}
	if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("local receiving directory not owner-only", info, err)
	}
	if err := r.bind(ctx, "p3-message", tlsSender, "one@example.test"); err != nil {
		t.Fatal("bind:", err)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: one@example.test\r\nSubject: p3\r\n\r\nbody\r\n", tlsSender)
	if err := r.accept(ctx, "p3-message", tlsSender, strings.NewReader(msg)); err != nil {
		t.Fatal("accept:", err)
	}
	if got := stateOf(t, r, receivingGateway, "p3-message"); got != "pending" {
		t.Fatal("buffered state", got)
	}
	batch, err := r.holding.PendingMailboxes(ctx)
	if err != nil || len(batch) != 1 || batch[0].Org != receivingOrgA {
		t.Fatalf("pending mailbox org: %v %v", batch, err)
	}
	if _, err := r.importMailbox(ctx, "p3-worker", batch[0], testLogger(t)); err != nil {
		t.Fatal("leased import:", err)
	}
	if got := inbox(t, r, one); !slices.Equal(got, []string{"p3"}) {
		t.Fatal("inbox after import", got)
	}

	stop()
	nothingIsStoredInADatabaseRestoredUnderACommand(t, msg)
	receivingStartsKeepToTheRestoreMark(t)

	// The owner-only check stays.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := replica(); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Fatal("a group-readable receiving directory was accepted:", err)
	}
}

// nothingIsStoredInADatabaseRestoredUnderACommand accepts a message without a server and has
// the database replaced by its backup after the command's first look at the marks, right before
// it stores. The backup knows the binding, so only the guard refuses the message.
func nothingIsStoredInADatabaseRestoredUnderACommand(t *testing.T, msg string) {
	t.Setenv("LOG_DIR", t.TempDir())
	st, err := state.New(config.StateDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	g, err := checkRestored(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The commands find a hosted cell's accounts only where its documents are mounted.
	release, err := startDocuments(t.Context(), config.ConfigDir(), config.StateDir(), config.SecretDir(), config.TenancyMulti)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	stays, replaced := "stays", "restored-underneath"
	for _, id := range []string{stays, replaced} {
		if err := runReceivingCommand([]string{"bind", id, tlsSender, "one@example.test"}, nil); err != nil {
			t.Fatal(id, "bind:", err)
		}
	}
	restore := dbbackend.BackupForTest(t)
	if err := g.tick(t.Context(), st, -time.Hour); err != nil {
		t.Fatal("raising the mark:", err)
	}
	accept := func(id string, underneath func()) (string, error) {
		t.Helper()
		// accept proves the domain right before it stores the message.
		stub, asked := newNativeDomains, false
		defer func() { newNativeDomains = stub }()
		newNativeDomains = func(dir string) *sso.NativeDomainStore {
			s := stub(dir)
			s.SetLookupForTest(func(context.Context, string) ([]string, error) {
				d, err := s.Read()
				if !asked {
					asked = true
					underneath()
				}
				return []string{d.RecordValue()}, err
			})
			return s
		}
		err := runReceivingCommand([]string{"accept", id, tlsSender}, strings.NewReader(msg))
		if !asked {
			t.Fatal("accept did not prove the domain")
		}
		holding, errOpen := ingress.OpenExisting(filepath.Join(config.StateDir(), "receiving"), receivingLimits)
		if errOpen != nil {
			t.Fatal(errOpen)
		}
		defer holding.Close()
		d, errRead := holding.GetMetadata(t.Context(), receivingGateway, id)
		if errRead != nil {
			t.Fatal(errRead)
		}
		return d.State, err
	}
	if got, err := accept(stays, func() {}); err != nil || got != "pending" {
		t.Fatalf("accept on the same database: %q, %v", got, err)
	}
	if got, err := accept(replaced, restore); !errors.As(err, new(restoredError)) || got != "staged" {
		t.Fatalf("accept on a database restored underneath: %q, %v", got, err)
	}
	if err := g.accept(t.Context(), st); err != nil { // as the fence does
		t.Fatal(err)
	}
}

// receivingStartsKeepToTheRestoreMark starts both forms of the receiving server while a
// fence-restored-database is at work: neither listens before it ends. On a restored database
// neither starts, and the command the SMTP engine runs without a server refuses too.
func receivingStartsKeepToTheRestoreMark(t *testing.T) {
	t.Cleanup(func() { dbbackend.CheckConnections(nil) })
	st, err := state.New(config.StateDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const address = "127.0.0.1:32526"
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func(old string) { receivingHealthAddress = old }(receivingHealthAddress)
	receivingHealthAddress = free.Addr().String()
	_ = free.Close()
	health := func(path string) int {
		resp, err := http.Get("http://" + receivingHealthAddress + path)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	forms := map[string]struct{ args, dial []string }{
		"socket": {nil, []string{"unix", receivingSocket()}},
		"tls":    {[]string{"--tls", address}, []string{"tcp", address}},
	}
	for name, f := range forms {
		listens := func() bool {
			c, err := net.DialTimeout(f.dial[0], f.dial[1], time.Second)
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		}
		ended := make(chan error, 1)
		if won, err := st.WithLock(t.Context(), "role:"+worker.RoleRestore, func(context.Context) error {
			go func() { ended <- runReceivingServe(f.args) }()
			for range 20 {
				select {
				case err := <-ended:
					return fmt.Errorf("ended: %w", err)
				case <-time.After(100 * time.Millisecond):
				}
				if listens() {
					return errors.New("listens during the run")
				}
			}
			if live, ready := health("/livez"), health("/readyz"); name == "tls" && (live != 200 || ready != 503) {
				return fmt.Errorf("waiting for a restore: /livez %d, /readyz %d", live, ready)
			}
			return nil
		}); err != nil || !won {
			t.Fatal(name, won, err)
		}
		for wait := time.Now(); !listens(); time.Sleep(50 * time.Millisecond) {
			select {
			case err := <-ended:
				t.Fatal(name, "after the run:", err)
			default:
			}
			if time.Since(wait) > 20*time.Second {
				t.Fatal(name, "does not listen after the run")
			}
		}
		for wait := time.Now(); name == "tls" && health("/readyz") != 200; time.Sleep(50 * time.Millisecond) {
			if time.Since(wait) > 10*time.Second {
				t.Fatal("listens, but never says it is ready")
			}
		}
		// It listens, so it handles the signal.
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := <-ended; err != nil {
			t.Fatal(name, "end:", err)
		}
		dbbackend.CheckConnections(nil)
	}

	g, err := checkRestored(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	id, mark, err := st.RestoreMark(t.Context())
	if err != nil || mark == 0 {
		t.Fatal("the servers left no mark:", mark, err)
	}
	if err := g.objects.SetRestoreMark(t.Context(), id, mark+600); err != nil {
		t.Fatal(err)
	}
	for name, f := range forms {
		if err := runReceivingServe(f.args); !errors.As(err, new(restoredError)) {
			t.Error(name, "on a restored database:", err)
		}
	}
	pin := strings.Repeat("ab", 32)
	for name, command := range map[string]func() error{
		"init": func() error { return runReceivingCommand([]string{"init"}, nil) },
		"bind": func() error {
			return runReceivingCommand([]string{"bind", "restored", tlsSender, "one@example.test"}, nil)
		},
		"accept": func() error {
			return runReceivingCommand([]string{"accept", "restored", tlsSender}, strings.NewReader(""))
		},
		"discard": func() error {
			return runReceivingQuarantine([]string{"discard", receivingGateway, "x", "--confirm", "x"}, io.Discard)
		},
		"block": func() error {
			return runReceivingBlocks([]string{"add", "domain", "example.org", "--confirm", "example.org"}, io.Discard)
		},
		"gateway":  func() error { return runReceivingGateway([]string{"add", "mx-test-1", pin}, io.Discard) },
		"pickup":   func() error { return runCloudflareReceiving([]string{"route", "one@example.test"}, io.Discard) },
		"settings": func() error { return runAcceptReplicaConfig(nil, io.Discard) },
		"migrate":  func() error { return runMigrateNative(nil) },
	} {
		if err := command(); !errors.As(err, new(restoredError)) {
			t.Error("the command", name, "on a restored database:", err)
		}
	}
	if err := g.accept(t.Context(), st); err != nil {
		t.Fatal(err)
	}
}
