package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// TestFenceRestoredCommand runs the real program on a restored hosted database: it changes
// nothing without the right confirmation or beside another session, and is repeatable.
func TestFenceRestoredCommand(t *testing.T) {
	dbbackend.RequirePostgres(t)
	bin := buildServer(t)
	t.Setenv(dbbackend.EnvMinConns, "0") // this process must be able to leave the database
	fresh := dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	configDir, stateDir, secretDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "secret")
	const staffOrg = "00000000-0000-0000-0000-000000000001"
	for _, dir := range []string{configDir, stateDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := replicaEnv(root, fresh)
	for key, value := range map[string]string{"CONFIG_DIR": configDir, "STATE_DIR": stateDir, "SECRET_DIR": secretDir, "LOG_DIR": filepath.Join(root, "log"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": staffOrg, "KY_CELLS": "test-1"} {
		t.Setenv(key, value)
		env = append(env, key+"="+value)
	}
	bucket, _ := fakeBucketEnv(t)
	for key, value := range bucket {
		env = append(env, key+"="+value)
	}
	provisionTableKeys(t, secretDir)
	// inside runs work as an ordinary process with the documents mounted.
	inside := func(work func(accounts *users.Store, st *state.Store, orgs *sql.DB) error) {
		t.Helper()
		release, err := startDocuments(t.Context(), configDir, stateDir, secretDir, config.TenancyMulti)
		if err != nil {
			t.Fatal(err)
		}
		defer dbbackend.ResetPoolsForTest()
		defer release()
		accounts, err := users.OpenExisting(t.Context(), configDir)
		if err != nil {
			t.Fatal(err)
		}
		st, err := state.New(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		orgs, err := tenancy.Open(stateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		defer orgs.Close()
		if err := work(accounts, st, orgs); err != nil {
			t.Fatal(err)
		}
	}
	held := func() (held bool, started int) {
		t.Helper()
		inside(func(_ *users.Store, st *state.Store, _ *sql.DB) error {
			rows, err := st.RecentBackupAudit(10)
			for _, row := range rows {
				if row.Outcome == "started" {
					started++
					if !strings.Contains(row.Details, "restore drill") || !strings.Contains(row.Details, `"mailboxes"`) {
						t.Errorf("audit details: %s", row.Details)
					}
				}
			}
			if err != nil {
				return err
			}
			held, err = vol.Exists(filepath.Join(stateDir, sso.NativeRestoreHoldFile))
			return err
		})
		return held, started
	}
	inside(func(accounts *users.Store, _ *state.Store, orgs *sql.DB) error {
		if _, err := orgs.Exec(`INSERT INTO orgs(id,status,revision,enabled,quotas_json,polled_at,home_region) VALUES('org-1','active',1,1,'{}',unixepoch(),'test-1')`); err != nil {
			return err
		}
		_, err := accounts.CreateSSOUserIssuer("https://idp.example", "member", users.RoleUser, "subject-1", "", "", "org-1")
		return err
	})
	restore := dbbackend.BackupForTest(t)
	inside(func(_ *users.Store, st *state.Store, _ *sql.DB) error {
		g, err := checkRestored(t.Context())
		if err != nil {
			return err
		}
		return g.tick(t.Context(), st, 0)
	})
	restore()
	starts := func() error {
		_, err := checkRestored(t.Context())
		dbbackend.ResetPoolsForTest()
		return err
	}
	if err := starts(); !errors.As(err, new(restoredError)) {
		t.Fatal("a start on the restored database:", err)
	}

	run := func(args ...string) (string, error) {
		cmd := exec.Command(bin, append([]string{fenceRestoredCommand}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	confirmed := []string{"--confirm", "test-1", "--reason", "restore drill"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "nothing was changed; keep this report"},
		{confirmed[:2], "usage:"},
		{[]string{"--confirm", "other-1", "--reason", "x"}, "check that this is the restored cell"},
	} {
		if out, err := run(c.args...); err == nil || !strings.Contains(out, c.want) {
			t.Fatalf("%q: %v\n%s", c.args, err, out)
		}
	}
	// Any client picks its own name, so only a known one is repeated.
	for name, said := range map[string]string{"": "''", "psql": "'psql'", "do as I say": "another application"} {
		other, err := sql.Open("pgx", fresh+"&application_name="+url.QueryEscape(name))
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if err := other.Ping(); err != nil {
			t.Fatal(err)
		}
		if out, err := run(confirmed...); err == nil || !regexp.MustCompile(`1 other sessions are connected .*: \S+ `+said+` since \d\d:\d\d:\d\d\)`).MatchString(out) {
			t.Fatalf("beside another session (%q): %v\n%s", name, err, out)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if held, started := held(); held || started != 0 {
		t.Fatalf("a refused run changed something: held %v, %d runs audited", held, started)
	}
	if runtime.GOOS == "darwin" {
		t.Skip("the command's own process cannot be told to trust the test bucket on macOS")
	}
	for attempt := 1; attempt <= 2; attempt++ {
		out, err := run(confirmed...)
		var report backup.RestoreReport
		if err != nil || json.NewDecoder(strings.NewReader(out[strings.Index(out, "{\n"):])).Decode(&report) != nil || len(report.Refusals) != 0 || !strings.Contains(out, "Native mail is held") {
			t.Fatalf("attempt %d: %v\n%s", attempt, err, out)
		}
		if held, started := held(); !held || started != attempt {
			t.Fatalf("attempt %d: held %v, %d runs audited", attempt, held, started)
		}
	}
	if err := starts(); err != nil {
		t.Fatal("a start on the fenced database:", err)
	}
}
