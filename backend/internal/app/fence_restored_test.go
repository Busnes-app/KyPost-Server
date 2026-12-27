package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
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
	calendarKey := func(work func(h *ingress.Store) error) error {
		h, err := ingress.Open(filepath.Join(stateDir, "receiving"), ingress.ReceivingLimits)
		if err != nil {
			return err
		}
		return errors.Join(work(h), h.Close())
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
		if err != nil {
			return err
		}
		// A shared mailbox: the report looks its organisation up in the address ledger, before
		// the command may change that ledger.
		active := true
		person := sso.DirectoryUser{Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, ID: "subject-1", ExternalID: "subject-1", UserName: "member", Active: &active}
		person.Meta.Version = `W/"1"`
		if _, err := sso.NewLifecycleStore(configDir).ApplyDirectoryUser("https://idp.example", syncauth.Event{ID: "e", Type: "user.created", At: time.Now()}, person, "digest", func() (bool, error) { return false, nil }); err != nil {
			return err
		}
		if err := tenancy.SetMailboxMembers(t.Context(), orgs, "mbx-empty", nil); err != nil {
			return err
		}
		if err := calendarKey(func(h *ingress.Store) error {
			if err := h.WantCalendarKey(t.Context(), "member", "org-1"); err != nil {
				return err
			}
			if _, err := h.ClaimCalendarKeys(t.Context(), time.Now(), 1); err != nil {
				return err
			}
			return h.SetCalendarKey(t.Context(), ingress.CalendarKey{Owner: "member", Cell: "c", Account: "a", Version: 1, Key: []byte("k"), Hash: "h"})
		}); err != nil {
			return err
		}
		return tenancy.SetMailboxMembers(t.Context(), orgs, "mbx-shared", []string{"member"})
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

	if runtime.GOOS == "darwin" {
		t.Skip("the command's own process cannot be told to trust the test bucket on macOS")
	}

	// An older version's stores: a run that may write brings them up to date.
	db, err := sql.Open("pgx", fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxIdleConns(0) // the command wants to be alone
	if _, err := db.Exec(`UPDATE kypost_catalog.stores SET ddl='older'`); err != nil {
		t.Fatal(err)
	}
	everything := func() string {
		t.Helper()
		// xmin is the transaction that wrote a row, so a replaced function or a row written
		// back unchanged shows too.
		var seen string
		if err := db.QueryRow(`SELECT string_agg(relid || ' ' || (xpath('/row/h/text()', query_to_xml(format(
 'SELECT count(*) || md5(COALESCE(string_agg(t.xmin::text || t::text, '','' ORDER BY t.ctid), '''')) AS h FROM %s t', relid), false, true, '')))[1]::text, E'\n' ORDER BY relid)
 FROM (SELECT c.oid::regclass::text AS relid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND left(n.nspname,7)='kypost_'
 UNION ALL SELECT unnest(ARRAY['pg_namespace','pg_attribute','pg_proc','pg_type','pg_constraint','pg_trigger','pg_extension','pg_index'])) r`).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		return seen
	}
	before := everything()
	unchanged := func(run string) {
		t.Helper()
		if after := everything(); after != before {
			t.Errorf("%s changed the database:\n%s\n\n%s", run, before, after)
		}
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
		unchanged(fmt.Sprintf("%q", c.args))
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
		unchanged("a run beside another session")
	}
	// Refused as late as possible: after the inspection, holding every lock.
	if _, err := db.Exec(`CREATE TABLE kypost_state.from_the_future (x INT)`); err != nil {
		t.Fatal(err)
	}
	before = everything()
	if out, err := run(confirmed...); err == nil || !strings.Contains(out, "unknown table kypost_state.from_the_future") {
		t.Fatalf("an unknown table: %v\n%s", err, out)
	}
	unchanged("a run that found an unknown table")
	if _, err := db.Exec(`DROP TABLE kypost_state.from_the_future`); err != nil {
		t.Fatal(err)
	}
	// A damaged address ledger is refused before the first change too.
	if _, err := db.Exec(`ALTER TABLE kypost_native_authority.directory ADD COLUMN damaged INT`); err != nil {
		t.Fatal(err)
	}
	before = everything()
	if out, err := run(confirmed...); err == nil || !strings.Contains(out, "nothing was changed: the address ledger cannot be used") {
		t.Fatalf("a damaged ledger: %v\n%s", err, out)
	}
	unchanged("a run on a damaged ledger")
	if _, err := db.Exec(`ALTER TABLE kypost_native_authority.directory DROP COLUMN damaged`); err != nil {
		t.Fatal(err)
	}
	if held, started := held(); held || started != 0 {
		t.Fatalf("a refused run changed something: held %v, %d runs audited", held, started)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if attempt == 2 { // nothing tells the fenced database from the live one
			before = everything()
			if out, err := run(confirmed...); err == nil || !strings.Contains(out, "--without-restore-mark") {
				t.Fatalf("a run on a database that is not behind the bucket: %v\n%s", err, out)
			}
			unchanged("a run without a restore mark")
			confirmed = append(confirmed, "--without-restore-mark")
		}
		out, err := run(confirmed...)
		var report backup.RestoreReport
		if err != nil || json.NewDecoder(strings.NewReader(out[strings.Index(out, "{\n"):])).Decode(&report) != nil || len(report.Refusals) != 0 || !strings.Contains(out, "Native mail is held") ||
			(len(report.SharedMailboxes) == 1) != (attempt == 1) {
			t.Fatalf("attempt %d: %v\n%s", attempt, err, out)
		}
		if held, started := held(); !held || started != attempt {
			t.Fatalf("attempt %d: held %v, %d runs audited", attempt, held, started)
		}
	}
	// A calendar key from before the restore is gone, and asked for again before anything is sealed.
	inside(func(*users.Store, *state.Store, *sql.DB) error {
		return calendarKey(func(h *ingress.Store) error {
			if k, err := h.CalendarKeyOf(t.Context(), "member"); err != nil || k.Hash != "" || len(k.Key) != 0 {
				return fmt.Errorf("calendar key after the restore: %+v %w", k, err)
			}
			if wanted, err := h.ClaimCalendarKeys(t.Context(), time.Now(), 1); err != nil || len(wanted) != 1 {
				return fmt.Errorf("asked for again: %v %w", wanted, err)
			}
			return nil
		})
	})
	if err := starts(); err != nil {
		t.Fatal("a start on the fenced database:", err)
	}
}

// A new database whose very first start died after its first store: the start is refused beside
// an older bucket's mark, the command has nothing to fence, and both name the way out.
func TestFenceRestoredCommandOnAnUnfinishedFirstStart(t *testing.T) {
	dbbackend.RequirePostgres(t)
	bin := buildServer(t)
	t.Setenv(dbbackend.EnvMinConns, "0")
	fresh := dbbackend.FreshDatabaseForTest(t)
	root := t.TempDir()
	env := replicaEnv(root, fresh)
	for key, value := range map[string]string{"CONFIG_DIR": filepath.Join(root, "config"), "STATE_DIR": filepath.Join(root, "state"), "SECRET_DIR": filepath.Join(root, "secret"), "LOG_DIR": filepath.Join(root, "log"),
		"KYPOST_TENANCY": config.TenancyMulti, "KYPOST_STAFF_ORG_ID": "00000000-0000-0000-0000-000000000001", "KY_CELLS": "test-1"} {
		t.Setenv(key, value)
		env = append(env, key+"="+value)
	}
	fakeBucketEnv(t)
	objects, err := openObjects([]string{"test-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := objects.SetRestoreMark(t.Context(), "an-older-database", 1000); err != nil {
		t.Fatal(err)
	}
	st, err := state.New(config.StateDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := checkRestored(t.Context()); !errors.As(err, new(restoredError)) || !strings.Contains(err.Error(), "OPERATIONS.md") {
		t.Fatal("a start:", err)
	}
	dbbackend.ResetPoolsForTest()
	cmd := exec.Command(bin, fenceRestoredCommand, "--confirm", "test-1", "--reason", "x")
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "create it again, empty") {
		t.Fatalf("the command: %v\n%s", err, out)
	}
	dbbackend.FreshDatabaseForTest(t) // as the text says
	if _, err := checkRestored(t.Context()); err != nil {
		t.Fatal("a start on the database created again:", err)
	}
}
