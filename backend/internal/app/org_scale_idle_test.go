//go:build linux

package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

// Measurement harness for the idle database work of a multi-tenant cell with many orgs. It
// seeds real native accounts (directory event, mailbox, org binding), starts the api-sweepers
// loops and counts what the database sees in a quiet window after the first storage report.
// Defaults are small; KT_ORGS, KT_MEMBERS and KT_WINDOW (seconds) size a real run, and
// pg_stat_statements, when the server preloads it, adds statement counts. The PR's table used
// 1,100 orgs of one and 600 of two, over 60 s. It asserts only that the loops run and report;
// each saving has its own test beside the code that makes it.
func TestOrgScaleIdleMeasure(t *testing.T) {
	dbbackend.RequirePostgres(t)
	idleRun(t, envInt("KT_ORGS", 5), envInt("KT_MEMBERS", 1), envInt("KT_WINDOW", 5))
}

func idleRun(t *testing.T, n, per, window int) int64 {
	t.Helper()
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
	var batches, lastBatch, firstPoll atomic.Int64
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/suite/email-domains":
			_, _ = io.WriteString(w, `{"domains":["example.test"]}`)
		case "/api/suite/orgs":
			firstPoll.CompareAndSwap(0, time.Now().UnixNano())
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
			if int(batches.Load()) == (n+tenancy.MaxStorageReports-1)/tenancy.MaxStorageReports {
				lastBatch.Store(time.Now().UnixNano())
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	issuer := idp.URL
	settings := sso.SSOSettings{Enabled: true, IssuerURL: issuer, ClientID: "kypost", ClientSecret: "receiving-suite-secret-32-bytes!!"}
	stub := newNativeDomains
	newNativeDomains = func(dir string) *sso.NativeDomainStore {
		s := stub(dir)
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			d, err := s.Read()
			return []string{d.RecordValue()}, err
		})
		return s
	}
	defer func() { newNativeDomains = stub }()
	ck(sso.NewStore(cfgDir).Save(settings))
	domains := newNativeDomains(cfgDir)
	_, err = domains.Configure(ctx, "example.test", issuer)
	ck(err)
	life := sso.NewLifecycleStore(cfgDir)
	for i := 1; i <= n; i++ {
		org := fmt.Sprintf("1a2b3c4d-0000-4000-8000-%012x", i)
		ck(tenancy.ApplyOrg(ctx, td, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: int64(i), Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "test-1"}, time.Now()))
		for j := 1; j <= per; j++ {
			sub := fmt.Sprintf("u-%d-%d", i, j)
			raw := []byte(fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":true,"emails":[{"value":"%s@signin.test","type":"work","primary":true},{"value":"%s@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"1\""}}`, sub, sub, sub, sub, sub))
			var res sso.DirectoryUser
			ck(json.Unmarshal(raw, &res))
			ev := syncauth.Event{ID: "c-" + sub, Type: "user.created", At: time.Now()}
			_, err = life.ApplyDirectoryUser(issuer, ev, res, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil })
			ck(err)
			u, err := life.AllocateNativeAccount(ctx, stateDir, issuer, sub, domains, u, mailbox.Limits{MessageBytes: 5 << 20, PayloadBytes: 32 << 20, Records: 10000}, org)
			ck(err)
			ck(tenancy.BindSubject(ctx, td, issuer, u.SSOSub, org))
			ck(tenancy.BindUser(ctx, td, u.ID, org))
		}
	}
	t.Logf("seeded %d orgs x %d", n, per)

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

	// The api-sweepers loops, from their start to `window` seconds after the first storage report:
	// each runs its first full pass, so a per-org cost shows as calls per org.
	_, _ = stats.Exec(`CREATE EXTENSION IF NOT EXISTS pg_stat_statements`)
	_, _ = stats.Exec(`SELECT pg_stat_statements_reset()`)
	before := xacts()
	wait := startBackgroundSweepers(ctx, srv, d)
	defer func() { cancel(); wait() }()
	deadline := time.Now().Add(60 * time.Second)
	for int(batches.Load()) < (n+tenancy.MaxStorageReports-1)/tenancy.MaxStorageReports && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if batches.Load() < 1 {
		t.Fatal("the poller never reported")
	}
	time.Sleep(time.Duration(window) * time.Second)
	got := xacts() - before
	var calls int64
	_ = stats.QueryRow(`SELECT coalesce(sum(calls),0) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&calls)
	t.Logf("RESULT orgs=%d members=%d window=%ds transactions=%d (%.2f per org) statements=%d", n, per, window, got, float64(got)/float64(n), calls)
	rows, _ := stats.Query(`SELECT calls, left(regexp_replace(query,'\s+',' ','g'),150) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) ORDER BY calls DESC LIMIT 12`)
	for rows != nil && rows.Next() {
		var c int64
		var q string
		_ = rows.Scan(&c, &q)
		t.Logf("%7d %s", c, q)
	}
	// Sign-in takes the directory fence shared. While the loops keep running, how long does that wait?
	var waits []time.Duration
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
		at := time.Now()
		if _, release, err := vol.Lock(ctx, filepath.Join(cfgDir, "sso-lifecycle.json"), vol.FenceSSOLifecycle, vol.Shared); err == nil {
			release()
			waits = append(waits, time.Since(at))
		}
	}
	slices.Sort(waits)
	at := time.Now()
	_, _ = life.NativeDirectoryRepairSubjects(ctx, issuer, u)
	t.Logf("FENCE shared_wait_p50=%s p99=%s max=%s repair_discovery=%s first_report_pass=%s", waits[len(waits)/2], waits[len(waits)*99/100], waits[len(waits)-1], time.Since(at), time.Duration(lastBatch.Load()-firstPoll.Load()))
	return got
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}
