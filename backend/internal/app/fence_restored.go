package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

const fenceRestoredCommand = "fence-restored-database"

var errFenceNotConfirmed = errors.New("nothing was changed; keep this report, then repeat the command with --confirm <cell> --reason <text>")

// runFenceRestored makes a hosted database that PostgreSQL's own backup brought back safe to
// start (docs/NATIVE_RESTORE_RELEASE.md). It runs before dbbackend.Check opens the first
// connection, because its sessions have to be told from everybody else's.
func runFenceRestored(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(fenceRestoredCommand, flag.ContinueOnError)
	confirm := fs.String("confirm", "", "the restored cell, as KY_CELLS names it; without it the command only reports")
	reason := fs.String("reason", "", "why, for the audit log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*confirm == "") != (strings.TrimSpace(*reason) == "") {
		return errors.New("usage: kypost-server fence-restored-database [--confirm <cell> --reason <text>]")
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
	ctx := context.Background()
	if err := dbbackend.Check(ctx); err != nil {
		return err
	}
	alone := func(ctx context.Context) error { return dbbackend.OnlySession(ctx, session) }
	if err := alone(ctx); err != nil {
		return err
	}
	stateDir, configDir := config.StateDir(), config.ConfigDir()
	releaseDocuments, err := startDocuments(ctx, configDir, stateDir, config.SecretDir(), mode)
	if err != nil {
		return err
	}
	defer releaseDocuments()
	client, err := config.ObjectStorage()
	if err != nil {
		return err
	}
	_, unplace, err := useObjectBodies(client, staffOrg, cells, stateDir)
	if err != nil {
		return err
	}
	defer unplace()
	accounts, err := users.OpenExisting(ctx, configDir)
	if err != nil {
		return err
	}
	accounts.StaffOrg = staffOrg
	orgs, err := tenancy.Open(stateDir, false)
	if err != nil {
		return err
	}
	defer orgs.Close()
	life := sso.NewLifecycleStore(configDir)
	life.Purged = func(id string) (bool, error) { return tenancy.MailboxPurged(ctx, orgs, id) }
	restored := &backup.RestoredDatabase{ConfigDir: configDir, StateDir: stateDir, SecretDir: config.SecretDir(), Users: accounts, Life: life}
	report, err := restored.Inspect(ctx)
	if err != nil {
		return err
	}
	// Before the first change: the lists in it are gone from the database afterwards.
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if len(report.Refusals) != 0 {
		return errors.New("nothing was changed: this version does not know everything in this database (refusals above); use the version that ran before the restore, or a newer one")
	}
	if *confirm == "" {
		return errFenceNotConfirmed
	}
	st, err := state.New(stateDir)
	if err != nil {
		return err
	}
	defer st.Close()
	svc, err := newBackupService(st)
	if err != nil {
		return err
	}
	const action = "admin.fence_restored_database"
	// The report is in the audit log too, so a crash after a fence cannot lose the lists.
	if err := svc.Audit(action, "cli", *confirm, "started", map[string]any{"reason": recoveryclient.AuditSafe(*reason), "report": report}); err != nil {
		return err
	}
	err = withRoles(ctx, st, []string{worker.RoleDaemon, worker.RoleAPISweepers, worker.RoleMailRuntime}, func(ctx context.Context) error {
		return restored.Fence(ctx, alone)
	})
	details := map[string]any{}
	if err != nil {
		details["error"] = recoveryclient.AuditSafe(err.Error())
	}
	if auditErr := svc.Audit(action, "cli", *confirm, outcomeWord(err == nil), details); auditErr != nil {
		err = errors.Join(err, fmt.Errorf("completion audit failed: %w", auditErr))
	}
	if err != nil {
		return fmt.Errorf("the restored database is not finished and stays held; keep every KyPost process stopped and repeat the command: %w", err)
	}
	_, err = fmt.Fprintf(stdout, "Fenced at %s. Native mail is held until a staff administrator releases it.\n", time.Now().UTC().Format(time.RFC3339))
	return err
}

// withRoles runs work as the holder of every role, so no daemon can start working beside it.
func withRoles(ctx context.Context, st *state.Store, roles []string, work func(context.Context) error) error {
	if len(roles) == 0 {
		return work(ctx)
	}
	won, err := st.WithLock(ctx, "role:"+roles[0], func(ctx context.Context) error { return withRoles(ctx, st, roles[1:], work) })
	if err == nil && !won {
		err = fmt.Errorf("another process holds the %s role; stop every KyPost process first", roles[0])
	}
	return err
}
