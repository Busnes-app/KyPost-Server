package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/ky-primitives/recoverykey"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

func TestRestoreCLIUsesCustodianSharesAndRefusesOverwrite(t *testing.T) {
	dbbackend.IsolateForTest(t)
	key, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := recoverykey.Split(key, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	raw, manifest, err := recoveryclient.Seal(recoveryclient.Payload{ServiceName: backup.AppName, AppVersion: "test", Files: []recoveryclient.File{{Path: "config/test.json", Data: []byte(`{"synthetic":true}`), Mode: 0600}}}, recoveryclient.RecoveryKey{Public: key.Public(), Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.kycap")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "restore")
	input := shares[0].String() + "\n" + shares[2].String() + "\n"
	var out bytes.Buffer
	if err := runBackupCommand("restore", []string{path, target}, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(target, "config/test.json"))
	if err != nil || string(got) != `{"synthetic":true}` {
		t.Fatalf("restored payload: %s %v", got, err)
	}
	if err := sso.RequireNativeRestoreReleased(filepath.Join(target, "state")); err != nil {
		t.Fatal("ordinary legacy restore retained a native hold", err)
	}
	if !strings.Contains(out.String(), manifest.CapsuleID) || strings.Contains(out.String(), shares[0].String()) {
		t.Fatal("restore output missing identity or leaked shares")
	}
	if err := runBackupCommand("restore", []string{path, target}, strings.NewReader(input), &out); err == nil {
		t.Fatal("restore overwrote occupied destination")
	}
	if err := runBackupCommand("restore", []string{path, filepath.Join(t.TempDir(), "short")}, strings.NewReader(shares[0].String()), &out); err == nil {
		t.Fatal("one custodian restored a two-share capsule")
	}
}

func TestRestoreCLIFailurePreservesNativeDataWithoutSuccess(t *testing.T) {
	dbbackend.IsolateForTest(t)
	key, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := recoverykey.Split(key, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	users := []byte(`{"users":[{"id":"one","ssoSub":"one","nativeMailboxIssuer":"https://identity.example","nativeMailboxSource":"native:claimed"}]}`)
	raw, _, err := recoveryclient.Seal(recoveryclient.Payload{ServiceName: backup.AppName, AppVersion: "test", Files: []recoveryclient.File{{Path: "config/users.json", Data: users, Mode: 0600}}}, recoveryclient.RecoveryKey{Public: key.Public(), Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	path, target := filepath.Join(t.TempDir(), "partial.kycap"), filepath.Join(t.TempDir(), "restore")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runRestore([]string{path, target}, strings.NewReader(shares[0].String()+"\n"+shares[1].String()+"\n"), &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("partial native restore reported success: output=%q err=%v", out.String(), err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed restore published destination", err)
	}
	stages, err := filepath.Glob(filepath.Join(filepath.Dir(target), ".kypost-restore-*"))
	if err != nil || len(stages) != 1 {
		t.Fatal("missing private failed staging", err)
	}
	staging := filepath.Join(stages[0], "data")
	got, err := os.ReadFile(filepath.Join(staging, "config/users.json"))
	if err != nil || !bytes.Equal(got, users) {
		t.Fatal("failed restore erased staging data", err)
	}
	if !errors.Is(sso.RequireNativeRestoreReleased(filepath.Join(staging, "state")), sso.ErrNativeRestoreHold) {
		t.Fatal("failed restore did not leave hold")
	}
}

// A capsule naming a bulk snapshot never restores without its repository.
func TestRestoreCLIRefusesBulkWithoutRepository(t *testing.T) {
	dbbackend.IsolateForTest(t)
	t.Setenv("KYPOST_BULK_BACKUP_REPOSITORY", "")
	key, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := recoverykey.Split(key, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"version":1,"snapshot":"` + strings.Repeat("a", 64) + `","root":"/mail","files":[{"path":"state/receiving/ingress.db","sha256":"` + strings.Repeat("b", 64) + `","size":1}]}`)
	raw, _, err := recoveryclient.Seal(recoveryclient.Payload{ServiceName: backup.AppName, AppVersion: "test", Files: []recoveryclient.File{{Path: "state/mail-bulk.json", Data: manifest, Mode: 0600}}}, recoveryclient.RecoveryKey{Public: key.Public(), Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	path, target := filepath.Join(t.TempDir(), "bulk.kycap"), filepath.Join(t.TempDir(), "restore")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runRestore([]string{path, target}, strings.NewReader(shares[0].String()+"\n"+shares[1].String()+"\n"), &out)
	if err == nil || !strings.Contains(err.Error(), "KYPOST_BULK_BACKUP_REPOSITORY") || out.Len() != 0 {
		t.Fatalf("bulk capsule restored without its repository: output=%q err=%v", out.String(), err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused restore published destination", err)
	}
}

type unreadable struct{ read bool }

func (u *unreadable) Read([]byte) (int, error) { u.read = true; return 0, io.EOF }

// The capsule's clear recipe lets a bulk restore without its repository fail
// before custodians type any share.
func TestRestoreCLIRefusesBulkBeforeShares(t *testing.T) {
	dbbackend.IsolateForTest(t)
	t.Setenv("KYPOST_BULK_BACKUP_REPOSITORY", "")
	key, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := recoveryclient.Seal(recoveryclient.Payload{ServiceName: backup.AppName, AppVersion: "test", Files: []recoveryclient.File{{Path: "config/x", Data: []byte("x"), Mode: 0600}}, VerificationRecipe: map[string]any{"bulk": "restic-mail-snapshot"}}, recoveryclient.RecoveryKey{Public: key.Public(), Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bulk.kycap")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	stdin := &unreadable{}
	err = runRestore([]string{path, filepath.Join(t.TempDir(), "restore")}, stdin, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "before entering shares") || stdin.read {
		t.Fatal("bulk restore read shares without a repository", err)
	}
}

// TestRestoreCLIFencesTheOrgCache: runRestore empties a multi-tenant capsule's org cache and
// forgets its finished purges, so no org is served before a poll after the restore and
// every deleted org is purged again; a live purge and the other tables are kept.
func TestRestoreCLIFencesTheOrgCache(t *testing.T) {
	dbbackend.IsolateForTest(t)
	dbbackend.SetURLForTest(t, "")
	src := t.TempDir()
	db, err := tenancy.Open(src, true)
	if err != nil {
		t.Fatal(err)
	}
	const org = "1a2b3c4d-0000-4000-8000-00000000000a"
	for _, q := range []string{
		`INSERT INTO orgs(id, status, revision, enabled, quotas_json, polled_at) VALUES('` + org + `', 'active', 1, 1, '{}', 1)`,
		`INSERT INTO org_purges(org_id, subject, step, started_at, done_at) VALUES('` + org + `', 'erased-sub', 5, 1, 2)`,
		`INSERT INTO org_purges(org_id, subject, step, started_at) VALUES('` + org + `', 'live-sub', 2, 1)`,
		`INSERT INTO subject_orgs(issuer, subject, org_id) VALUES('https://identity.example', 'kept', '` + org + `')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	raw, err := os.ReadFile(filepath.Join(src, tenancy.File))
	if err != nil {
		t.Fatal(err)
	}
	key, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := recoverykey.Split(key, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	root, err := state.New(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.RecordTenancy(config.TenancyMulti, org); err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	rootSnapshot, err := os.ReadFile(filepath.Join(src, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	root, err = state.New(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.SpendExternalCell(context.Background(), "after-backup", 500, 500, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	sealed, _, err := recoveryclient.Seal(recoveryclient.Payload{ServiceName: backup.AppName, AppVersion: "test", Files: []recoveryclient.File{{Path: "state/" + tenancy.File, Data: raw, Mode: 0600}, {Path: "state/state.db", Data: rootSnapshot, Mode: 0600}}}, recoveryclient.RecoveryKey{Public: key.Public(), Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	path, target := filepath.Join(t.TempDir(), "multi.kycap"), filepath.Join(t.TempDir(), "restore")
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runRestore([]string{path, target}, strings.NewReader(shares[0].String()+"\n"+shares[1].String()+"\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	restoredRoot, err := state.New(filepath.Join(target, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer restoredRoot.Close()
	if _, err := restoredRoot.SpendExternalCell(context.Background(), "after-restore", 1, 1000, 0, time.Now()); !errors.Is(err, state.ErrExternalCellBudget) {
		t.Fatalf("restored older counters permitted outside sending, even after raising the cap: %v", err)
	}
	if usage, err := restoredRoot.ExternalCellUsage(context.Background(), 1000, 0, time.Now()); err != nil || usage.Available {
		t.Fatal("restore fence was not visible in budget status", usage, err)
	}
	restored, err := sql.Open("sqlite", "file:"+filepath.Join(target, "state", tenancy.File)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for query, want := range map[string]int{
		`SELECT count(*) FROM orgs`:                                    0,
		`SELECT count(*) FROM org_purges WHERE subject = 'erased-sub'`: 0,
		`SELECT count(*) FROM org_purges WHERE subject = 'live-sub'`:   1,
		`SELECT count(*) FROM subject_orgs WHERE subject = 'kept'`:     1,
	} {
		var n int
		if err := restored.QueryRow(query).Scan(&n); err != nil || n != want {
			t.Errorf("%s = %d (%v), want %d", query, n, err, want)
		}
	}
}

// A multi-tenant server runs no scheduled capsules, whatever schedule is stored.
func TestMultiTenantStartsNoBackupLoop(t *testing.T) {
	done, err := startBackupLoop(t.Context(), runDeps{tenancy: new(sql.DB)}, new(sync.WaitGroup))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("the schedule loop runs")
	}
}
