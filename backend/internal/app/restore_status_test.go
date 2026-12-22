package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

func TestRestoreStatusCLI(t *testing.T) {
	stateDir, secretDir, configDir := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("SECRET_DIR", secretDir)
	t.Setenv("PAIRING_SECRET", "")
	t.Setenv("PAIRING_SECRET_FILE", "")
	status := func() sso.NativeRestoreReleaseStatus {
		t.Helper()
		var out bytes.Buffer
		if err := runBackupCommand("restore", []string{"status"}, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		var st sso.NativeRestoreReleaseStatus
		if err := json.Unmarshal(out.Bytes(), &st); err != nil {
			t.Fatal(err, out.String())
		}
		return st
	}
	// Like the API, missing account authority is an error, not zero accounts.
	if err := runBackupCommand("restore", []string{"status"}, strings.NewReader(""), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "account authority is unreadable") {
		t.Fatal("missing users.json accepted", err)
	}
	if err := fsutil.PersistJSONFile(filepath.Join(configDir, "users.json"), map[string]any{"version": 1, "users": []any{}}); err != nil {
		t.Fatal(err)
	}
	if st := status(); st.Held || len(st.Preconditions) != 0 {
		t.Fatalf("not held: %+v", st)
	}
	if err := fsutil.PersistJSONFile(filepath.Join(stateDir, sso.NativeRestoreHoldFile), map[string]any{"version": 1, "epoch": "12345678-1234-4123-8123-123456789abc"}); err != nil {
		t.Fatal(err)
	}
	st := status()
	if !st.Held || st.Epoch != "12345678-1234-4123-8123-123456789abc" || len(st.Preconditions) != 9 || st.Preconditions[2].ID != "P3" || st.Preconditions[2].OK || !strings.Contains(strings.Join(st.Preconditions[2].Reasons, "\n"), "restore again with this version") {
		t.Fatalf("held: %+v", st)
	}
	// Read-only: the pairing key is read, never generated.
	if entries, _ := os.ReadDir(secretDir); len(entries) != 0 {
		t.Fatalf("status wrote secrets: %v", entries)
	}
}

// In table mode the hold and the accounts are rows and users.json must be absent.
func TestRestoreStatusCLIReadsTables(t *testing.T) {
	for _, mode := range []string{"single", "multi"} {
		t.Run(mode, func(t *testing.T) {
			dbbackend.FreshDatabaseForTest(t)
			root := t.TempDir()
			configDir, stateDir, secretDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "private")
			for _, dir := range []string{configDir, stateDir, secretDir} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			staff, cells, org := "", "", ""
			if mode == "multi" {
				staff, cells = "00000000-0000-0000-0000-000000000001", "test-1"
				org = staff
			}
			for key, value := range map[string]string{"CONFIG_DIR": configDir, "STATE_DIR": stateDir, "SECRET_DIR": secretDir, "PAIRING_SECRET": "", "PAIRING_SECRET_FILE": "",
				"KYPOST_TENANCY": mode, "KYPOST_STAFF_ORG_ID": staff, "KY_CELLS": cells} {
				t.Setenv(key, value)
			}
			st, err := state.New(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if mode == "single" {
				if err := st.SetSetting("volume_stores", "postgres"); err != nil {
					t.Fatal(err)
				}
			}
			db, err := volumes.Open(stateDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			provisionTableKeys(t, secretDir)
			releaseAccounts, err := users.MountAccounts(configDir, stateDir)
			if err != nil {
				t.Fatal(err)
			}
			accounts, err := users.OpenExisting(context.Background(), configDir)
			if err == nil {
				_, err = accounts.CreateSSOUser("retained-admin", users.RoleAdmin, "", "", org)
			}
			releaseAccounts()
			if err != nil {
				t.Fatal(err)
			}
			status := func() (st sso.NativeRestoreReleaseStatus) {
				t.Helper()
				var out bytes.Buffer
				if err := runBackupCommand("restore", []string{"status"}, strings.NewReader(""), &out); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(out.Bytes(), &st); err != nil {
					t.Fatal(err, out.String())
				}
				return st
			}
			if st := status(); st.Held {
				t.Fatalf("not held: %+v", st)
			}
			release, err := startDocuments(context.Background(), configDir, stateDir, secretDir, mode)
			if err != nil {
				t.Fatal(err)
			}
			const epoch = "12345678-1234-4123-8123-123456789abc"
			err = vol.OpenDocument(filepath.Join(stateDir, sso.NativeRestoreHoldFile)).Write([]byte(`{"version":1,"epoch":"` + epoch + `"}`))
			release()
			if err != nil {
				t.Fatal(err)
			}
			if st := status(); !st.Held || st.Epoch != epoch {
				t.Fatalf("held: %+v", st)
			}
			if users.TableMode(configDir) {
				t.Fatal("status kept its mounts")
			}
			// Setup works on files only: here it would not see this hold.
			if err := runSetupStatus(nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "PostgreSQL") {
				t.Fatal("setup-status read files on a table-mode install", err)
			}
			if err := runApplySetup([]string{"--file", "-"}, strings.NewReader(`{"version":1}`), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "PostgreSQL") {
				t.Fatal("apply-setup ran on a table-mode install", err)
			}
		})
	}
}
