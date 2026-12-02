//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	setObjectStorageEnv(t)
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

	// The owner-only check stays.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := replica(); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Fatal("a group-readable receiving directory was accepted:", err)
	}
}
