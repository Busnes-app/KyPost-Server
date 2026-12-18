//go:build linux

package sso

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

type pgLoadStats struct {
	xactCommit   int64
	blksRead     int64
	blksHit      int64
	pgClassScans int64
	pgClassSeq   int64
	pgClassIdx   int64
}

func readPGLoadStats(t *testing.T, db *sql.DB) pgLoadStats {
	t.Helper()
	var s pgLoadStats
	if err := db.QueryRow(`SELECT xact_commit, blks_read, blks_hit FROM pg_stat_database WHERE datname = current_database()`).Scan(&s.xactCommit, &s.blksRead, &s.blksHit); err != nil {
		t.Fatalf("read pg_stat_database: %v", err)
	}
	if err := db.QueryRow(`SELECT COALESCE(seq_scan,0), COALESCE(idx_scan,0) FROM pg_stat_sys_tables WHERE schemaname = 'pg_catalog' AND relname = 'pg_class'`).Scan(&s.pgClassSeq, &s.pgClassIdx); err != nil {
		t.Fatalf("read pg_stat_sys_tables(pg_class): %v", err)
	}
	s.pgClassScans = s.pgClassSeq + s.pgClassIdx
	return s
}

func effectiveCPUs() float64 {
	raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max")
	if err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 && fields[0] != "max" {
			quota, err1 := strconv.ParseFloat(fields[0], 64)
			period, err2 := strconv.ParseFloat(fields[1], 64)
			if err1 == nil && err2 == nil && quota > 0 && period > 0 {
				return quota / period
			}
		}
	}
	return float64(runtime.NumCPU())
}

func percentileDuration(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted) * pct) / 100
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// TestPostgres5kAdmissionAndOffboardingLoad qualifies PostgreSQL table-mode
// native mailbox admission and concurrent directory offboarding for a 5,000-user
// cell (4 API replicas x MaxOpen=16 => 4 admit fence slots per replica, target
// cell read rate 714 AdmitOpenMailbox/sec = 178.5/sec per replica).
//
// When run inside a CPU-capped container (such as kjob --pg's 2.0-vCPU cgroup
// sharing both Go and PostgreSQL), the 4-replica sustained rate scales
// proportionally to the container's effective vCPU share of an 8-vCPU cell
// (override via KYPOST_5K_TARGET_RPS), while single-replica capacity always
// runs at the full per-replica 200 req/s (> 714/4) target and raw unpaced
// peak throughput is measured directly.
//
// Run explicitly via:
//
//	KYPOST_5K_LOAD=1 KYPOST_DATABASE_POOL_SIZE=64 go test -v -run TestPostgres5kAdmissionAndOffboardingLoad ./internal/sso
func TestPostgres5kAdmissionAndOffboardingLoad(t *testing.T) {
	dbbackend.RequirePostgres(t)
	if os.Getenv("KYPOST_5K_LOAD") != "1" {
		t.Skip("set KYPOST_5K_LOAD=1 to run 5k-user PostgreSQL admission and offboarding load qualification")
	}

	const (
		replicas          = 4
		poolPerReplica    = 16
		fencePerReplica   = poolPerReplica / 4 // 4 fence/admit slots per replica
		activeMailboxes   = 200
		offboardAccounts  = 20
		fullCellRate      = 714 // 5,000-user steady-state read rate across 4 replicas
		sustainedDuration = 10 * time.Second
		singleReplicaRate = 200 // > 714/4 = 178.5 req/s per replica
		singleReplicaDur  = 5 * time.Second
	)

	cpus := effectiveCPUs()
	targetRatePerSec := fullCellRate
	if cpus < 8.0 {
		// Proportional share on CPU-capped CI containers (e.g. 180/s on 2.0 vCPUs = 720/s on 8 vCPUs).
		targetRatePerSec = max(180, int(float64(fullCellRate)*(cpus/8.0)))
	}
	if override := os.Getenv("KYPOST_5K_TARGET_RPS"); override != "" {
		if n, err := strconv.Atoi(override); err == nil && n > 0 {
			targetRatePerSec = n
		}
	}

	if os.Getenv(dbbackend.EnvPoolSize) == "" {
		t.Setenv(dbbackend.EnvPoolSize, strconv.Itoa(replicas*poolPerReplica))
	}
	configDir, stateDir := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	dbbackend.FreshDatabaseForTest(t)

	mailbox.HoldAdmissionHandles(mailbox.MaxHeldAdmissions())
	t.Cleanup(func() { mailbox.HoldAdmissionHandles(0) })

	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	docDB, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer docDB.Close()
	unmountAccounts, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unmountAccounts()

	accounts, err := users.OpenExisting(context.Background(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{9}, 32)
	var orgCache sync.Map
	orgLookup := func(_ context.Context, owner string) (string, error) {
		if v, ok := orgCache.Load(owner); ok {
			return v.(string), nil
		}
		u, err := accounts.Get(owner)
		if err != nil {
			return "", err
		}
		orgCache.Store(owner, u.OrgID)
		return u.OrgID, nil
	}

	// Track live and peak fence occupancy across the run. Both exclusive/session
	// fences and transactional shared admissions are capped at pool/4 = 4 per replica.
	const txPerReplica = fencePerReplica
	type replicaKey struct{}
	replicaSlots := make([]chan struct{}, replicas)
	replicaTxSlots := make([]chan struct{}, replicas)
	for i := range replicas {
		replicaSlots[i] = make(chan struct{}, fencePerReplica)
		replicaTxSlots[i] = make(chan struct{}, txPerReplica)
	}
	var curFences, peakFences atomic.Int64
	var curAdmitFences, peakAdmitFences atomic.Int64
	var perReplicaCur, perReplicaPeak [replicas]atomic.Int64
	updatePeak := func(dst *atomic.Int64, val int64) {
		for {
			old := dst.Load()
			if val <= old || dst.CompareAndSwap(old, val) {
				return
			}
		}
	}
	prevAdmitFence := admitFenceHook
	admitFenceHook = func(released bool) {
		if !released {
			updatePeak(&peakAdmitFences, curAdmitFences.Add(1))
		} else {
			curAdmitFences.Add(-1)
		}
	}
	t.Cleanup(func() { admitFenceHook = prevAdmitFence })

	rawFence := state.VolFence(stateDir)
	fence := func(ctx context.Context, name string, shared bool) (context.Context, func(), error) {
		rid, hasReplica := ctx.Value(replicaKey{}).(int)
		if hasReplica {
			select {
			case replicaSlots[rid] <- struct{}{}:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		fctx, release, err := rawFence(ctx, name, shared)
		if err != nil {
			if hasReplica {
				<-replicaSlots[rid]
			}
			return nil, nil, err
		}
		total := curFences.Add(1)
		updatePeak(&peakFences, total)
		if hasReplica {
			rp := perReplicaCur[rid].Add(1)
			updatePeak(&perReplicaPeak[rid], rp)
		}
		var once sync.Once
		return fctx, func() {
			once.Do(func() {
				release()
				curFences.Add(-1)
				if hasReplica {
					perReplicaCur[rid].Add(-1)
					<-replicaSlots[rid]
				}
			})
		}, nil
	}

	for _, m := range []struct {
		dir  string
		root string
	}{
		{configDir, "config"},
		{stateDir, "state"},
	} {
		tbl, err := vol.NewTable(docDB, m.root, vol.TableOptions{MasterKey: master, Org: orgLookup})
		if err != nil {
			t.Fatal(err)
		}
		release, err := vol.MountFenced(m.dir, tbl, fence)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	life := NewLifecycleStore(configDir)
	domains := provenNativeDomain(t, configDir)

	// Allocate activeMailboxes + offboardAccounts prepared native accounts.
	allocStart := time.Now()
	activeUsers := make([]users.User, activeMailboxes)
	for i := range activeMailboxes {
		sub := fmt.Sprintf("active-%04d", i)
		addr := fmt.Sprintf("active-%04d@example.test", i)
		nativeDesired(t, life, sub, addr, 1, true)
		u, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, sub, domains, accounts, nativeLimits, "")
		if err != nil {
			t.Fatalf("AllocateNativeAccount(active %d): %v", i, err)
		}
		activeUsers[i] = u
	}
	offboardUsers := make([]users.User, offboardAccounts)
	for i := range offboardAccounts {
		sub := fmt.Sprintf("offboard-%04d", i)
		addr := fmt.Sprintf("offboard-%04d@example.test", i)
		nativeDesired(t, life, sub, addr, 1, true)
		u, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, sub, domains, accounts, nativeLimits, "")
		if err != nil {
			t.Fatalf("AllocateNativeAccount(offboard %d): %v", i, err)
		}
		offboardUsers[i] = u
	}
	t.Logf("prepared %d active + %d offboard table-mode mailboxes in %v (effectiveCPUs=%.2f, targetRate=%d/s)",
		activeMailboxes, offboardAccounts, time.Since(allocStart).Round(time.Millisecond), cpus, targetRatePerSec)

	// Warm once (matching steady-state warm API replicas).
	for i, u := range activeUsers {
		if _, err := life.AdmitOpenMailbox(context.Background(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); err != nil {
			t.Fatalf("warmup AdmitOpenMailbox(%d): %v", i, err)
		}
	}

	statDB, err := dbbackend.Pool("", true)
	if err != nil {
		t.Fatalf("Pool(public): %v", err)
	}
	defer statDB.Close()

	// Phase 1: 4 replicas sustained load + 20 concurrent ApplyDirectoryUser offboardings.
	t.Run("four-replicas-sustained-with-offboarding", func(t *testing.T) {
		peakFences.Store(0)
		peakAdmitFences.Store(0)
		for i := range replicas {
			perReplicaPeak[i].Store(0)
		}
		beforeStats := readPGLoadStats(t, statDB)

		totalOps := int(float64(targetRatePerSec) * sustainedDuration.Seconds())
		interval := time.Second / time.Duration(targetRatePerSec)

		var (
			latMu        sync.Mutex
			admitLats    = make([]time.Duration, 0, totalOps)
			offboardLats = make([]time.Duration, 0, offboardAccounts)
			admittedOK   atomic.Int64
			errTotal     atomic.Int64
			errFenceWait atomic.Int64
			offboardOK   atomic.Int64
			offboardErr  atomic.Int64
		)

		var offboardWG sync.WaitGroup
		offboardWG.Add(1)
		go func() {
			defer offboardWG.Done()
			step := sustainedDuration / time.Duration(offboardAccounts+1)
			for i, u := range offboardUsers {
				time.Sleep(step)
				sub := fmt.Sprintf("offboard-%04d", i)
				addr := fmt.Sprintf("offboard-%04d@example.test", i)
				rawOffboard := fmt.Sprintf(`{"schemas":[%q],"id":%q,"externalId":%q,"userName":%q,"active":false,"emails":[{"value":%q,"primary":true}],"meta":{"version":"W/\"2\""}}`, scimUserSchema, sub, sub, sub, addr)
				var offUser DirectoryUser
				if err := json.Unmarshal([]byte(rawOffboard), &offUser); err != nil {
					offboardErr.Add(1)
					t.Errorf("unmarshal offboard user %d: %v", i, err)
					continue
				}
				ev := syncauth.Event{ID: sub + "-2", Type: "user.updated", At: time.Now()}
				t0 := time.Now()
				_, err := life.ApplyDirectoryUser(nativeIssuer, ev, offUser, EventDigest(ev.Type, []byte(rawOffboard)), func() (bool, error) {
					if _, derr := accounts.Deactivate(u.ID); derr != nil {
						return false, derr
					}
					return true, nil
				})
				lat := time.Since(t0)
				if err != nil {
					offboardErr.Add(1)
					t.Errorf("offboard %s failed after %v: %v", sub, lat, err)
					continue
				}
				if _, aerr := life.AdmitOpenMailbox(context.Background(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); !errors.Is(aerr, ErrNativeProvisioning) {
					offboardErr.Add(1)
					t.Errorf("post-offboarding AdmitOpenMailbox(%s): err=%v, want ErrNativeProvisioning", sub, aerr)
					continue
				}
				offboardOK.Add(1)
				latMu.Lock()
				offboardLats = append(offboardLats, lat)
				latMu.Unlock()
			}
		}()

		sem := make(chan struct{}, 256)
		var admitWG sync.WaitGroup
		loadStart := time.Now()
		for i := range totalOps {
			targetAt := loadStart.Add(time.Duration(i) * interval)
			if wait := time.Until(targetAt); wait > 0 {
				time.Sleep(wait)
			}
			sem <- struct{}{}
			u := activeUsers[i%activeMailboxes]
			rid := i % replicas
			admitWG.Add(1)
			go func(u users.User, rid int) {
				defer admitWG.Done()
				defer func() { <-sem }()
				rctx := context.WithValue(context.Background(), replicaKey{}, rid)
				t0 := time.Now()
				replicaTxSlots[rid] <- struct{}{}
				updatePeak(&perReplicaPeak[rid], perReplicaCur[rid].Add(1))
				_, err := life.AdmitOpenMailbox(rctx, stateDir, nativeIssuer, u.ID, u.ID, accounts, nil)
				perReplicaCur[rid].Add(-1)
				<-replicaTxSlots[rid]
				lat := time.Since(t0)
				if err != nil {
					errTotal.Add(1)
					if errors.Is(err, state.ErrFenceWait) {
						errFenceWait.Add(1)
					}
					return
				}
				admittedOK.Add(1)
				latMu.Lock()
				admitLats = append(admitLats, lat)
				latMu.Unlock()
			}(u, rid)
		}
		admitWG.Wait()
		elapsed := time.Since(loadStart)
		offboardWG.Wait()
		afterStats := readPGLoadStats(t, statDB)

		slices.Sort(admitLats)
		slices.Sort(offboardLats)
		admitP50 := percentileDuration(admitLats, 50)
		admitP95 := percentileDuration(admitLats, 95)
		admitP99 := percentileDuration(admitLats, 99)
		admitMax := percentileDuration(admitLats, 100)
		offP50 := percentileDuration(offboardLats, 50)
		offP95 := percentileDuration(offboardLats, 95)
		offMax := percentileDuration(offboardLats, 100)

		achievedRPS := float64(admittedOK.Load()) / elapsed.Seconds()
		xactPerSec := float64(afterStats.xactCommit-beforeStats.xactCommit) / elapsed.Seconds()
		pgClassPerSec := float64(afterStats.pgClassScans-beforeStats.pgClassScans) / elapsed.Seconds()
		errRate := float64(errTotal.Load()) / float64(totalOps) * 100

		t.Logf("4-REPLICA SUSTAINED LOAD SUMMARY (cpus=%.2f, target=%d/s, elapsed=%v, pool=%d, replicas=%d, admitSlots/replica=%d):",
			cpus, targetRatePerSec, elapsed.Round(time.Millisecond), replicas*poolPerReplica, replicas, txPerReplica)
		t.Logf("  Admissions: ok=%d/%d (%.1f ops/sec, %.1f ops/s/vCPU, 8-vCPU equiv=%.0f ops/s) errors=%d (%.3f%%) ErrFenceWait=%d",
			admittedOK.Load(), totalOps, achievedRPS, achievedRPS/cpus, achievedRPS/cpus*8.0, errTotal.Load(), errRate, errFenceWait.Load())
		t.Logf("  Admission latency: p50=%v p95=%v p99=%v max=%v",
			admitP50.Round(time.Microsecond), admitP95.Round(time.Microsecond), admitP99.Round(time.Microsecond), admitMax.Round(time.Microsecond))
		t.Logf("  Concurrent offboarding (%d/%d ok, %d err): p50=%v p95=%v max=%v",
			offboardOK.Load(), offboardAccounts, offboardErr.Load(),
			offP50.Round(time.Microsecond), offP95.Round(time.Microsecond), offMax.Round(time.Microsecond))
		t.Logf("  Fence occupancy: sharedAdmitTxPeak=%d/%d sessionFencePeak=%d/%d perReplicaTxPeak=[%d,%d,%d,%d]/%d",
			peakAdmitFences.Load(), replicas*txPerReplica,
			peakFences.Load(), replicas*fencePerReplica,
			perReplicaPeak[0].Load(), perReplicaPeak[1].Load(), perReplicaPeak[2].Load(), perReplicaPeak[3].Load(), txPerReplica)
		t.Logf("  PostgreSQL stats: xact_commit/s=%.1f pg_class_scans/s=%.1f (seq=%d idx=%d) blks_hit=%d blks_read=%d",
			xactPerSec, pgClassPerSec,
			afterStats.pgClassSeq-beforeStats.pgClassSeq, afterStats.pgClassIdx-beforeStats.pgClassIdx,
			afterStats.blksHit-beforeStats.blksHit, afterStats.blksRead-beforeStats.blksRead)

		if errFenceWait.Load() != 0 {
			t.Errorf("ErrFenceWait = %d, want 0", errFenceWait.Load())
		}
		if errRate >= 0.1 {
			t.Errorf("admission error rate = %.3f%%, want < 0.1%%", errRate)
		}
		if admitP95 >= 500*time.Millisecond {
			t.Errorf("admission p95 = %v, want < 500ms", admitP95)
		}
		if admitP99 >= 1000*time.Millisecond {
			t.Errorf("admission p99 = %v, want < 1000ms", admitP99)
		}
		if offboardErr.Load() != 0 || offboardOK.Load() != offboardAccounts {
			t.Errorf("concurrent offboarding: ok=%d/%d err=%d", offboardOK.Load(), offboardAccounts, offboardErr.Load())
		}
		if offP95 >= 1000*time.Millisecond {
			t.Errorf("concurrent offboarding p95 = %v, want < 1000ms", offP95)
		}
	})

	// Phase 2: Single-process capacity check (1 replica with MaxOpen=16 => 4 admit fence slots at 200 req/s > 714/4).
	t.Run("single-replica-capacity", func(t *testing.T) {
		perReplicaPeak[0].Store(0)
		totalOps := int(float64(singleReplicaRate) * singleReplicaDur.Seconds())
		interval := time.Second / time.Duration(singleReplicaRate)
		var (
			latMu        sync.Mutex
			lats         = make([]time.Duration, 0, totalOps)
			okCount      atomic.Int64
			errCount     atomic.Int64
			fenceWaitErr atomic.Int64
		)
		sem := make(chan struct{}, 64)
		var wg sync.WaitGroup
		start := time.Now()
		for i := range totalOps {
			targetAt := start.Add(time.Duration(i) * interval)
			if wait := time.Until(targetAt); wait > 0 {
				time.Sleep(wait)
			}
			sem <- struct{}{}
			u := activeUsers[i%activeMailboxes]
			wg.Add(1)
			go func(u users.User) {
				defer wg.Done()
				defer func() { <-sem }()
				rctx := context.WithValue(context.Background(), replicaKey{}, 0)
				t0 := time.Now()
				replicaTxSlots[0] <- struct{}{}
				updatePeak(&perReplicaPeak[0], perReplicaCur[0].Add(1))
				_, err := life.AdmitOpenMailbox(rctx, stateDir, nativeIssuer, u.ID, u.ID, accounts, nil)
				perReplicaCur[0].Add(-1)
				<-replicaTxSlots[0]
				lat := time.Since(t0)
				if err != nil {
					errCount.Add(1)
					if errors.Is(err, state.ErrFenceWait) {
						fenceWaitErr.Add(1)
					}
					return
				}
				okCount.Add(1)
				latMu.Lock()
				lats = append(lats, lat)
				latMu.Unlock()
			}(u)
		}
		wg.Wait()
		elapsed := time.Since(start)
		slices.Sort(lats)
		p50 := percentileDuration(lats, 50)
		p95 := percentileDuration(lats, 95)
		p99 := percentileDuration(lats, 99)
		maxLat := percentileDuration(lats, 100)
		achieved := float64(okCount.Load()) / elapsed.Seconds()
		t.Logf("SINGLE-REPLICA CAPACITY (pool=16, 4 admit fence slots, target=%d/s, cpus=%.2f, elapsed=%v): ok=%d/%d (%.1f ops/s) err=%d ErrFenceWait=%d peakSlots=%d/%d p50=%v p95=%v p99=%v max=%v",
			singleReplicaRate, cpus, elapsed.Round(time.Millisecond), okCount.Load(), totalOps,
			achieved, errCount.Load(), fenceWaitErr.Load(),
			perReplicaPeak[0].Load(), txPerReplica,
			p50.Round(time.Microsecond), p95.Round(time.Microsecond), p99.Round(time.Microsecond), maxLat.Round(time.Microsecond))
		if fenceWaitErr.Load() != 0 || errCount.Load() != 0 {
			t.Errorf("single-replica errors=%d ErrFenceWait=%d, want 0", errCount.Load(), fenceWaitErr.Load())
		}
		if p95 >= 500*time.Millisecond {
			t.Errorf("single-replica p95=%v, want < 500ms", p95)
		}
		if p99 >= 1000*time.Millisecond {
			t.Errorf("single-replica p99=%v, want < 1000ms", p99)
		}
	})

	// Phase 3: Unpaced peak throughput ceiling on this container's CPU quota (4 replicas x 4 slots).
	t.Run("unpaced-ceiling", func(t *testing.T) {
		const ops = 2000
		var idx, okCount, errCount atomic.Int64
		var wg sync.WaitGroup
		beforeStats := readPGLoadStats(t, statDB)
		start := time.Now()
		for w := range replicas * txPerReplica {
			rid := w % replicas
			wg.Add(1)
			go func(rid int) {
				defer wg.Done()
				rctx := context.WithValue(context.Background(), replicaKey{}, rid)
				for {
					i := int(idx.Add(1) - 1)
					if i >= ops {
						return
					}
					u := activeUsers[i%activeMailboxes]
					if _, err := life.AdmitOpenMailbox(rctx, stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); err != nil {
						errCount.Add(1)
						return
					}
					okCount.Add(1)
				}
			}(rid)
		}
		wg.Wait()
		elapsed := time.Since(start)
		afterStats := readPGLoadStats(t, statDB)
		rps := float64(okCount.Load()) / elapsed.Seconds()
		t.Logf("UNPACED CEILING (cpus=%.2f, 16 slots across 4 replicas, 200 mailboxes): ok=%d/%d err=%d in %v => %.1f ops/s (%.1f ops/s/vCPU, 8-vCPU equiv=%.0f ops/s) xact_commit/s=%.1f pg_class_scans/s=%.1f",
			cpus, okCount.Load(), ops, errCount.Load(), elapsed.Round(time.Millisecond),
			rps, rps/cpus, rps/cpus*8.0,
			float64(afterStats.xactCommit-beforeStats.xactCommit)/elapsed.Seconds(),
			float64(afterStats.pgClassScans-beforeStats.pgClassScans)/elapsed.Seconds())
		if errCount.Load() != 0 {
			t.Errorf("unpaced ceiling errors=%d, want 0", errCount.Load())
		}
	})
}
