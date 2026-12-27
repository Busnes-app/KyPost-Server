package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

const fenceRestoredCommand = "fence-restored-database"

var errFenceNotConfirmed = errors.New("nothing was changed; keep this report, then repeat the command with --confirm <cell> --reason <text>")

// errRestoreNotSeen: the cell's name is the only other thing that would tell a restored
// database from the live one, and both have it. The log cuts long texts, so the flag must fit.
var errRestoreNotSeen = errors.New("nothing was changed: the restore marks show no restore, so this may be the live database, or one that is fenced already; only if you are sure it is the restored one, add --without-restore-mark")

// runFenceRestored makes a hosted database that PostgreSQL's own backup brought back safe to
// start (docs/NATIVE_RESTORE_RELEASE.md). It runs before dbbackend.Check opens the first
// connection, because its sessions have to be told from everybody else's.
func runFenceRestored(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(fenceRestoredCommand, flag.ContinueOnError)
	confirm := fs.String("confirm", "", "the restored cell, as KY_CELLS names it; without it the command only reports")
	reason := fs.String("reason", "", "why, for the audit log")
	operator := fs.String("database-url-file", "", "on the shared_v2 layout: file holding a superuser PostgreSQL URL for the restored database")
	unseen := fs.Bool("without-restore-mark", false, "fence a database although its restore mark does not show a restore")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*confirm == "") != (strings.TrimSpace(*reason) == "") {
		return errors.New("usage: kypost-server fence-restored-database [--database-url-file FILE] [--confirm <cell> --reason <text> [--without-restore-mark]]")
	}
	mode, staffOrg, err := config.Tenancy()
	if err != nil {
		return err
	}
	if mode != config.TenancyMulti || !dbbackend.Postgres() {
		return errors.New("fence-restored-database is for a hosted cell on PostgreSQL; a self-hosted server restores with: kypost-server restore")
	}
	cells, err := config.Cells(os.Getenv("KY_CELLS"))
	if err != nil {
		return err
	}
	if cell := strings.Join(cells, ","); *confirm != "" && *confirm != cell {
		return fmt.Errorf("--confirm names %q, but this deployment serves %q: check that this is the restored cell", *confirm, cell)
	}
	session, err := fsutil.NewUUIDv4()
	if err != nil {
		return err
	}
	session = fenceRestoredCommand + "-" + session
	if err := os.Setenv("PGAPPNAME", session); err != nil {
		return err
	}
	// PostgreSQL itself keeps the report, and a run that is refused, from changing anything:
	// the schemas are not brought up to date either before the run is confirmed and accepted.
	dbbackend.Inspecting(true)
	defer dbbackend.Inspecting(false)
	ctx := context.Background()
	if *operator != "" {
		url, err := os.ReadFile(*operator)
		if err != nil {
			return fmt.Errorf("reading --database-url-file: %w", err)
		}
		if err := dbbackend.RunAsOperator(ctx, strings.TrimSpace(string(url))); err != nil {
			return err
		}
	}
	if err := dbbackend.Check(ctx); err != nil {
		return err
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil {
		return err
	} else if shared && *operator == "" {
		return errors.New("on the shared_v2 layout this command needs --database-url-file with a superuser's URL, as shared-v2 provision does")
	}
	alone := func(ctx context.Context) error { return dbbackend.OnlySession(ctx, session) }
	if err := alone(ctx); err != nil {
		return err
	}
	stateDir, configDir := config.StateDir(), config.ConfigDir()
	for _, file := range []string{"state.db", volumes.File, tenancy.File} {
		if held, err := dbbackend.Exists(filepath.Join(stateDir, file)); err != nil {
			return err
		} else if !held {
			return fmt.Errorf("nothing was changed: this database has no %s and is not a complete KyPost install. If its very first start was interrupted, create it again, empty (docs/OPERATIONS.md, \"The start check for a restored database\")", file)
		}
	}
	restored := &backup.RestoredDatabase{ConfigDir: configDir, StateDir: stateDir, SecretDir: config.SecretDir()}
	objects, closeStores, err := openRestoredStores(ctx, restored, staffOrg, cells)
	if err != nil {
		return olderSchema(err)
	}
	defer func() { closeStores() }()
	marks, err := state.OpenReadOnly(stateDir)
	if err != nil {
		return err
	}
	defer marks.Close()
	// Before the first change: the lists in it are gone from the database afterwards.
	show := func(report *backup.RestoreReport) (err error) {
		if report.RestoreSeen, err = newRestoreGuard(objects).restoreSeen(ctx, marks); err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
		if len(report.Refusals) != 0 {
			return errors.New("nothing was changed: this version does not know everything in this database (refusals above); use the version that ran before the restore, or a newer one")
		}
		return nil
	}
	if *confirm == "" {
		report, err := restored.Inspect(ctx)
		if err == nil {
			err = show(report)
		}
		if err == nil {
			err = errFenceNotConfirmed
		}
		return olderSchema(err)
	}
	const action = "admin.fence_restored_database"
	var st *state.Store
	var svc *backup.Service
	defer func() {
		if st != nil {
			_ = st.Close()
		}
	}()
	restored.Accept = func(ctx context.Context) error { return newRestoreGuard(objects).accept(ctx, st) }
	err = restored.Run(ctx, marks, alone, func(report *backup.RestoreReport) error {
		if err := show(report); err != nil {
			return err
		}
		if !report.RestoreSeen && !*unseen {
			return errRestoreNotSeen
		}
		// Confirmed and accepted: from here on it writes, through handles opened again.
		closeStores()
		dbbackend.Inspecting(false)
		if err := dbbackend.Check(ctx); err != nil {
			return err
		}
		var err error
		if objects, closeStores, err = openRestoredStores(ctx, restored, staffOrg, cells); err != nil {
			return err
		}
		// The ledger's own handle for the changes, compared as the report's was.
		if _, err := restored.Life.NativeRestoreMailboxes(stateDir); err != nil {
			return err
		}
		if st, err = state.New(stateDir); err != nil {
			return err
		}
		s, err := newBackupService(st)
		if err != nil {
			return err
		}
		// The report is in the audit log too, so a crash after a fence cannot lose the lists.
		if err := s.Audit(action, "cli", *confirm, "started", map[string]any{"reason": recoveryclient.AuditSafe(*reason), "report": report}); err != nil {
			return err
		}
		svc = s
		return nil
	})
	if svc == nil {
		return olderSchema(err) // refused before the first change to data
	}
	details := map[string]any{}
	if err != nil {
		details["error"] = recoveryclient.AuditSafe(err.Error())
	}
	if auditErr := svc.Audit(action, "cli", *confirm, outcomeWord(err == nil), details); auditErr != nil {
		err = errors.Join(err, fmt.Errorf("completion audit failed: %w", auditErr))
	}
	if err != nil {
		return fmt.Errorf("the restored database is not finished; keep every KyPost process stopped and repeat the command: %w", err)
	}
	_, err = fmt.Fprintf(stdout, "Fenced at %s. Native mail is held until a staff administrator releases it.\n", time.Now().UTC().Format(time.RFC3339))
	return err
}

// openRestoredStores mounts the documents, accounts and object bodies that r needs. After an
// error nothing is left open, and closeStores does nothing.
func openRestoredStores(ctx context.Context, r *backup.RestoredDatabase, staffOrg string, cells []string) (objects *vol.Object, closeStores func(), err error) {
	var opened []func()
	closeStores = func() {
		for _, c := range slices.Backward(opened) {
			c()
		}
		opened = nil
	}
	defer func() {
		if err != nil {
			closeStores()
		}
	}()
	releaseDocuments, err := startDocuments(ctx, r.ConfigDir, r.StateDir, r.SecretDir, config.TenancyMulti)
	if err != nil {
		return nil, closeStores, err
	}
	opened = append(opened, releaseDocuments)
	client, err := config.ObjectStorage()
	if err != nil {
		return nil, closeStores, err
	}
	objects, unplace, err := useObjectBodies(client, staffOrg, cells, r.StateDir)
	if err != nil {
		return nil, closeStores, err
	}
	opened = append(opened, unplace)
	accounts, err := users.OpenExisting(ctx, r.ConfigDir)
	if err != nil {
		return nil, closeStores, err
	}
	accounts.StaffOrg = staffOrg
	orgs, err := tenancy.Open(r.StateDir, false)
	if err != nil {
		return nil, closeStores, err
	}
	opened = append(opened, func() { _ = orgs.Close() })
	r.Users, r.Life = accounts, sso.NewLifecycleStore(r.ConfigDir)
	r.Life.Purged = func() (map[string]bool, error) { return tenancy.PurgedMailboxes(ctx, orgs) }
	return objects, closeStores, nil
}

// olderSchema explains a failed look at a database whose tables are older than this version:
// they are brought up to date only by a run that was accepted.
func olderSchema(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42703") {
		return fmt.Errorf("nothing was changed: this version cannot read the tables of an older one; use the version that ran before the restore: %w", err)
	}
	return err
}
