package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/replica"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/worker"
)

// startReplica runs the PostgreSQL replica checks for this process and registers it as a
// live instance until release: one volume set, one host, no Maddy receiver, one shared
// configuration and a persisted proof-of-work key. Nothing listens or works before it
// returns. On SQLite it does nothing; the server-instance lock is taken in Run.
func startReplica(ctx context.Context, d runDeps, role string) (id string, release func(), err error) {
	if !dbbackend.Postgres() {
		return "", func() {}, nil
	}
	table := users.TableMode(d.configDir)
	if table {
		if err := assertVolumeFree(d.configDir, d.stateDir, tenancy.Targets); err != nil {
			return "", nil, err
		}
	}
	boot, err := replica.ReadBootID()
	if err != nil {
		return "", nil, err
	}
	id, release, err = replica.Start(ctx, replica.Process{
		Store: d.store, Role: role, BootID: boot, Getenv: os.Getenv,
		Roots: []string{d.configDir, config.SecretDir(), d.stateDir}, Table: table,
	})
	if err != nil {
		return "", nil, err
	}
	// Registered above, so from here fence-restored-database sees this process's session;
	// while it runs, no other one gets past this line.
	if err = awaitRestoreRun(ctx, d.store); err != nil {
		release()
		return "", nil, err
	}
	totp := config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")
	if _, err = cryptutil.LoadOrCreateKey(totp); err == nil {
		var keys map[string]string
		if table {
			keys = replicaSignerFiles(config.SecretDir(), dbbackend.SharedLayoutSeen())
		}
		err = replica.CheckConfig(ctx, d.store, totp, keys)
	}
	if err == nil {
		err = api.CheckSharedPoWKey()
	}
	if err == nil {
		// A replica whose recovery.pub went missing rewrites it from the sealed record; a
		// mismatch is reported here and refuses every run until it is resolved.
		if svc, serr := newBackupService(d.store); serr == nil {
			if serr := svc.SyncRecoveryKey(); serr != nil {
				d.logger.Error("recovery key check failed; backups are refused until it is resolved", "error", serr.Error())
			}
		}
	}
	if err != nil {
		release()
		return "", nil, err
	}
	return id, release, nil
}

// awaitRestoreRun returns once no fence-restored-database is at work: a server process goes
// through it before it listens or works.
func awaitRestoreRun(ctx context.Context, st *state.Store) error {
	return st.Serialized(ctx, "role:"+worker.RoleRestore, func(context.Context) error { return nil })
}

// assertVolumeFree is MH7's start check in table mode: the config and state roots resolve to
// the documents table, and no store is still written to this host's disk (tenancy.Targets).
func assertVolumeFree(configDir, stateDir string, targets map[string]tenancy.Target) error {
	for _, root := range []string{configDir, stateDir} {
		if !vol.OpenDocument(filepath.Join(root, "config.yaml")).IsTable() {
			return fmt.Errorf("%w: %s is not on the documents table", tenancy.ErrHostFiles, root)
		}
	}
	return tenancy.AssertVolumeFree(targets)
}

// electionRetry is how long a process that lost an election waits for the next; tests shorten it.
var electionRetry = 5 * time.Second

// electionOptions are the role elections' timings: on PostgreSQL a new owner waits longer
// than the lock's probe bound before its first job; a flock cannot be lost.
func electionOptions() worker.Options {
	if dbbackend.Postgres() {
		return worker.Options{Retry: electionRetry, Grace: state.RoleProbeBound() + time.Second}
	}
	return worker.Options{Retry: electionRetry}
}

// elect runs work as role's owner for as long as this process holds the role, on its own
// goroutine; wait returns once the election has ended after ctx.
func elect(ctx context.Context, d runDeps, role string, work func(context.Context)) (wait func()) {
	var wg sync.WaitGroup
	wg.Go(func() {
		worker.Run(ctx, d.store, role, electionOptions(), []worker.Job{{Name: role, Run: work}})
	})
	return wg.Wait
}

// electMailRuntime elects the mail-runtime role only with native mail on: off, the role has
// no work, and an owner that returns at once would drop and re-elect the role every retry.
func electMailRuntime(ctx context.Context, d runDeps) (wait func()) {
	if !d.nativeMail {
		return func() {}
	}
	return elect(ctx, d, worker.RoleMailRuntime, func(owned context.Context) { runMailRuntime(owned, d) })
}

// runMailRuntime is the mail-runtime role: native outbox recovery and DKIM rotation. Request
// path sends and held-send recovery stay where they are; the outbox claim fences them.
func runMailRuntime(owned context.Context, d runDeps) {
	outbound := startNativeOutbound(owned, d)
	dkim := startDKIMRotation(owned, d)
	<-outbound
	<-dkim
}

// coordinationCleanupInterval is how often the elected api sweeper deletes expired shared
// rows: every 10 minutes keeps a spray of keys from piling up.
const coordinationCleanupInterval = 10 * time.Minute

// cleanCoordination deletes expired shared windows, challenges, replay IDs, sessions and
// one-time authority. SQLite runs it too: the receiving probe budget writes security_windows
// on either backend, and its stored sources must go within probeRetention.
func cleanCoordination(ctx context.Context, st *state.Store, report func(error)) {
	t := time.NewTicker(coordinationCleanupInterval)
	defer t.Stop()
	for {
		if err := st.CleanExpiredCoordination(ctx); err != nil && ctx.Err() == nil {
			report(err)
		}
		more, err := expireSharedRecords(ctx)
		if err != nil && ctx.Err() == nil {
			report(err)
		}
		next := t.C
		if more {
			next = time.After(time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-next:
		}
	}
}

// expireSharedRecords is the retention of the shared layout's records of who did what: sorting
// decisions, the administrators' and the sender blocks' audit for 24 hours, forwarding's for 30
// days. Each sweep runs even if another fails or has a backlog; more says that one isn't done.
// A row outlives its time by one interval at most, unless its sweep fails or has a backlog.
func expireSharedRecords(ctx context.Context) (more bool, err error) {
	if shared, err := dbbackend.ServesShared(ctx); err != nil || !shared {
		return false, err
	}
	for _, sweep := range []func(context.Context) (int64, bool, error){
		func(ctx context.Context) (int64, bool, error) { return state.ExpireSharedDecisions(ctx, time.Now()) },
		state.ExpireSharedBackupAudit, ingress.ExpireOrgBlockAuditShared, ingress.ExpireForwardAuditShared,
	} {
		_, left, e := sweep(ctx)
		more, err = more || left, errors.Join(err, e)
	}
	return more, err
}

// holdSQLiteInstance takes the shared server-instance lock beside the global state.db, so
// migrate-to-postgres refuses while this process runs. Only the empty STATE_DIR is created
// first; the lock is taken before anything is written in it.
func holdSQLiteInstance(stateDir string) (release func(), err error) {
	if dbbackend.Postgres() {
		return func() {}, nil
	}
	if _, err := os.Stat(stateDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, err
		}
	}
	release, err = state.HoldInstance(stateDir, false)
	if err != nil {
		return nil, fmt.Errorf("server-instance lock: %w", err)
	}
	return release, nil
}

// runAcceptReplicaConfig records this process's shared settings as the deployment's after a
// deliberate change: PostgreSQL only, with no replica running, and only under the same
// totp-secret.key. It prints and audits the names of the settings that changed, never a
// value.
func runAcceptReplicaConfig(args []string, stdout io.Writer) (result error) {
	if len(args) > 0 {
		_, err := fmt.Fprintln(stdout, "usage: kypost-server accept-replica-config\n\nRecords this container's shared settings as the deployment's after you changed one on purpose.\nStop every replica first (docker compose stop kypost-server), then run it once with the new settings.\nIt prints the names of the settings that changed, never their values.")
		if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
			return err
		}
		return errors.New("accept-replica-config takes no arguments")
	}
	if !dbbackend.Postgres() {
		return errors.New("accept-replica-config is for PostgreSQL replicas; a SQLite install has no shared configuration record")
	}
	if err := dbbackend.Check(context.Background()); err != nil {
		return err
	}
	mode, _, err := config.Tenancy()
	if err != nil {
		return err
	}
	if mode == config.TenancyMulti {
		if native, err := config.NativeMailEnabled(); err != nil {
			return err
		} else if !native {
			return errors.New("KYPOST_TENANCY=multi requires KYPOST_NATIVE_MAIL=true")
		}
	}
	ctx, ended, err := guardCommand(context.Background())
	if err != nil {
		return err
	}
	defer func() { result = ended(result) }()
	st, err := state.New(config.StateDir())
	if err != nil {
		return err
	}
	defer st.Close()
	live, err := st.LiveInstances(ctx)
	if err != nil {
		return err
	}
	if len(live) > 0 {
		return fmt.Errorf("%d replica process(es) are running; stop every replica first (docker compose stop kypost-server), then run this again", len(live))
	}
	table, err := documentTableMode(ctx, config.StateDir(), mode)
	if err != nil {
		return err
	}
	var keys map[string]string
	if table {
		keys = replicaSignerFiles(config.SecretDir(), dbbackend.SharedLayoutSeen())
	}
	if _, err := tenancy.LoadFeedbackSigner(config.SecretDir()); err != nil {
		return err
	}
	if _, err := tenancy.LoadDomainKey(config.SecretDir()); err != nil {
		return err
	}
	if _, err := tenancy.LoadDKIMPublisher(config.SecretDir()); err != nil {
		return err
	}
	changed, err := replica.Accept(ctx, st, config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key"), keys)
	if err != nil {
		return err
	}
	slog.Info("replica configuration accepted", "action", "admin.replica_config_accepted", "detail", strings.Join(changed, ","))
	if len(changed) == 0 {
		_, err = fmt.Fprintln(stdout, "Recorded this container's shared settings; none differed from the record.")
		return err
	}
	_, err = fmt.Fprintf(stdout, "Recorded this container's shared settings. Changed: %s\n", strings.Join(changed, ", "))
	if err == nil && slices.ContainsFunc(changed, func(name string) bool {
		return name == "KYPOST_S3_ENDPOINT" || name == "KYPOST_S3_BUCKET" || name == "KYPOST_S3_PREFIX"
	}) {
		_, err = fmt.Fprintln(stdout, "Object storage changed: before you start KyPost, check that the copy is complete; missing messages count as lost after about an hour. A lost message opens again when its object is back.")
	}
	return err
}

// checkpointSQLite folds every non-empty SQLite write-ahead log under roots back into its
// database at a clean stop. The stores keep their handles open until exit, so without it a
// stopped install leaves -wal files, which migrate-to-postgres rightly refuses. Run after the
// work has stopped, under the instance lock. ponytail: walks the roots once per stop.
func checkpointSQLite(logger *logging.Logger, roots ...string) {
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".db-wal") {
				return nil
			}
			if info, err := d.Info(); err != nil || info.Size() == 0 {
				return nil
			}
			db, err := dbbackend.OpenSQLiteFile(strings.TrimSuffix(p, "-wal"), "_pragma=busy_timeout(5000)")
			if err == nil {
				_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
				err = errors.Join(err, db.Close())
			}
			if err != nil {
				logger.Warn("a SQLite write-ahead log was left at stop", "path", p, "error", err.Error())
			}
			return nil
		})
	}
}

// replicaSignerFiles are the key files every replica must hold byte for byte.
// rls-scope.key signs shared_v2 capabilities. On the shared layout it is
// always fingerprinted, so a replica without it fails the check by name (a
// fingerprint ignores a key only one side has). On today's layout it exists
// only once shared-v2 provision has loaded it, so it joins when present.
// Callers pass dbbackend.SharedLayoutSeen(): the layout the database records
// turns the requirement on.
func replicaSignerFiles(secretDir string, shared bool) map[string]string {
	keys := provisionedKeys(secretDir)
	if strings.TrimSpace(os.Getenv(tenancy.FeedbackDKIMSelectorEnv)) != "" {
		keys[tenancy.FeedbackDKIMKeyFile] = filepath.Join(secretDir, tenancy.FeedbackDKIMKeyFile)
	}
	if on, err := config.CustomDomainsEnabled(); err == nil && on {
		keys[tenancy.DomainKeyFile] = filepath.Join(secretDir, tenancy.DomainKeyFile)
	}
	p := filepath.Join(secretDir, dbbackend.ScopeKeyFile)
	if _, err := os.Stat(p); err == nil || shared {
		keys[dbbackend.ScopeKeyFile] = p
	}
	// Optional, but the same wherever it is: with another one KyPost doesn't know its own hashes.
	hash := strings.TrimSpace(os.Getenv("KYPOST_CALENDAR_HASH_KEY_FILE"))
	if hash == "" {
		hash = filepath.Join(secretDir, kycalendar.TagsKeyFile)
	}
	if _, err := os.Stat(hash); err == nil {
		keys[kycalendar.TagsKeyFile] = hash
	}
	return keys
}
