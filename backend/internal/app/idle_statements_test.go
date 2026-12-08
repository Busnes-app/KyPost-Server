//go:build linux

package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Idle transaction budget (PostgreSQL, pg_stat_database) for 5 orgs of 60 members with
// nobody using anything: startup, the first storage report and ten quiet seconds. Main
// spent 5,942 (the report read the whole authority ledger once per member); the fix about
// 1,460, mostly startup and one photo-directory read per member. The budget sits between.
const idleBudget = 2500

// An idle multi-tenant cell must not spend database work per member: one storage report
// reads the ledger once, and with nothing to do the sweepers and the daemon stay quiet.
func TestIdleCellStatementBudget(t *testing.T) {
	dbbackend.RequirePostgres(t)
	fresh := dbbackend.FreshDatabaseForTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := t.TempDir()
	cfgDir, stateDir, secretDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "secret")
	for key, dir := range map[string]string{"CONFIG_DIR": cfgDir, "STATE_DIR": stateDir, "SECRET_DIR": secretDir, "LOG_DIR": filepath.Join(root, "log")} {
		t.Setenv(key, dir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	provisionTableKeys(t, secretDir)
	release, err := startDocuments(ctx, cfgDir, stateDir, secretDir, config.TenancyMulti)
	ck(err)
	defer release()
	cfg := config.Default()
	ck(config.Save(filepath.Join(cfgDir, "config.yaml"), cfg))
	u, err := users.OpenExisting(ctx, cfgDir)
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	defer st.Close()
	td, err := tenancy.Open(stateDir, true)
	ck(err)
	defer td.Close()
	_, err = td.ExecContext(ctx, `INSERT INTO orgs(id,status,revision,enabled,quotas_json,polled_at,home_region) SELECT 'org-' || i::text,'active',i,1,'{}',unixepoch(),'test-1' FROM generate_series(1,5) i`)
	ck(err)
	_, err = td.ExecContext(ctx, `INSERT INTO user_orgs(user_id,org_id) SELECT 'user-' || i::text || '-' || j::text,'org-' || i::text FROM generate_series(1,5) i, generate_series(1,60) j`)
	ck(err)

	var batches atomic.Int64
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/suite/orgs":
			_, _ = io.WriteString(w, `{"orgs":[]}`)
		case "/api/suite/storage":
			var body struct{ Reports []tenancy.StorageReport }
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]tenancy.StorageResult, 0, len(body.Reports))
			for _, x := range body.Reports {
				results = append(results, tenancy.StorageResult{OrgID: x.OrgID, Result: "ok", Seq: x.Seq, CeilingBytes: 1 << 30, TTLSeconds: 900, PoolBytes: 1 << 40})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			batches.Add(1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	ck(sso.NewStoreWithState(cfgDir, stateDir).Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "disposable"}))
	logger, err := logging.NewWithOutput(io.Discard)
	ck(err)
	d := runDeps{nativeMail: true, cfg: cfg, configDir: cfgDir, stateDir: stateDir, logger: logger, store: st, users: u, health: health.NewService(), tenancy: td, staffOrg: "staff", cells: []string{"test-1"}}
	id, stop, err := startReplica(ctx, d, "api")
	ck(err)
	defer stop()
	srv := newAPIServer(d, nil)
	srv.SetReplicaInstance(id, st.InstanceLive)

	stats, err := sql.Open("pgx", fresh)
	ck(err)
	defer stats.Close()
	// Transactions committed or rolled back in this test's database so far.
	xacts := func() (n int64) {
		time.Sleep(1500 * time.Millisecond) // the statistics flush within a second
		ck(stats.QueryRow(`SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()`).Scan(&n))
		return n
	}

	// Every loop a cell runs, from their start to ten seconds after the first storage report.
	before := xacts()
	var backups sync.WaitGroup
	wait := startBackgroundSweepers(ctx, srv, d)
	waitMail := electMailRuntime(ctx, d)
	daemon := make(chan struct{})
	go func() { defer close(daemon); _ = runDaemonRole(ctx, d, &backups) }()
	defer func() { cancel(); wait(); waitMail(); <-daemon }()
	deadline := time.Now().Add(30 * time.Second)
	for batches.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if batches.Load() < 1 {
		t.Fatal("the poller never reported")
	}
	time.Sleep(10 * time.Second)
	if got := xacts() - before; got > idleBudget {
		t.Fatalf("an idle cell of 300 members used %d transactions in its first report and ten quiet seconds; budget %d", got, idleBudget)
	} else {
		t.Logf("idle cell transactions: %d (budget %d)", got, idleBudget)
	}
}
