# PostgreSQL 5,000-User Admission & Offboarding Load Qualification

Reproducible PostgreSQL table-mode load qualification for `sso.AdmitOpenMailbox`
under concurrent `sso.ApplyDirectoryUser` offboarding at the 5,000-user Krotri
cell read rate (**714 admissions/sec** across 4 API replicas, **178.5/sec** per
replica).

## Test Harness & Environment

- **Test source:** `backend/internal/sso/native_admission_load_test.go` (`TestPostgres5kAdmissionAndOffboardingLoad`)
- **Serialization proof:** `backend/internal/sso/native_allocate_table_test.go` (`TestTableAdmitSerializesWithOffboarding`, `TestTableAllocateNativeAccountWritesNothingToHostDisk`)
- **Qualified commit:** `15fa55bdd1cd2a6cd4d3c40dc07dd0a001d2a48e`
- **Host:** `k81` via `kjob --pg` (exit `0`)
- **Compute cap:** container cgroup `cpu.max = 200000 100000` (**2.00 vCPUs** shared between Go test process and PostgreSQL)
- **Dataset:** 200 active prepared table-mode mailboxes + 20 accounts offboarded concurrently during sustained admission load
- **Pool & fence sizing:**
  - 4-replica test: `KYPOST_DATABASE_POOL_SIZE=64` (4 replicas × `MaxOpen=16`, `pgAdmitSlots = PoolSize/4 = 4` per replica = 16 concurrent admit slots total; `txSlots = PoolSize/2` retains headroom for exclusive writers)
  - Single-replica test: `MaxOpen=16` (`4` admit slots) driven at `200 req/s` (`> 714/4 = 178.5 req/s`) for `5s`
  - 4-replica sustained rate: scaled proportionally to the 2.00-vCPU container's 1/4 share of an 8-vCPU cell (`180 req/s` for `10s` = `720 req/s` 8-vCPU cell equivalent; overridable via `KYPOST_5K_TARGET_RPS`)

## Reproducible Commands

Via `kjob --pg` (ephemeral PostgreSQL on K80/K81/K83):

```bash
kjob --pg . '
  cd backend &&
  export KYPOST_TEST_DATABASE_URL="$KY_TEST_POSTGRES_DSN" &&
  export KYPOST_5K_LOAD=1 KYPOST_DATABASE_POOL_SIZE=64 &&
  PUSH_RELAY_URL="" APNS_RELAY_URL="" go test -v -count=1 -timeout 10m     -run "^(TestTableAllocateNativeAccountWritesNothingToHostDisk|TestTableAdmitSerializesWithOffboarding|TestPostgres5kAdmissionAndOffboardingLoad)$"     ./internal/sso
'
```

Direct against any provisioned PostgreSQL test database:

```bash
cd backend
KYPOST_TEST_DATABASE_URL="postgres://..." KYPOST_5K_LOAD=1 KYPOST_DATABASE_POOL_SIZE=64 PUSH_RELAY_URL="" APNS_RELAY_URL="" go test -v -count=1 -timeout 10m   -run "^(TestTableAllocateNativeAccountWritesNothingToHostDisk|TestTableAdmitSerializesWithOffboarding|TestPostgres5kAdmissionAndOffboardingLoad)$"   ./internal/sso
```

## Baseline vs. Final Results (2.00 vCPUs Shared Go + PostgreSQL)

### 4-Replica Sustained Admission + Concurrent Offboarding (`10s`)

The baseline architecture held global `fence:sso-lifecycle` exclusive during
directory mutations and ran step-by-step admission (~28.3 PostgreSQL
transactions per admit). The final architecture narrows `ApplyDirectoryUser` to
`(sso-lifecycle SH, sso-directory-read EX, sso-subject:<sha256(issuer\0subject)> EX)`
and collapses primary-mailbox `AdmitOpenMailbox` into one `READ COMMITTED READ ONLY`
transaction via `dbbackend.WithCleanReadOnlyPGX` holding transaction-scoped
`pg_advisory_xact_lock_shared` on `(sso-lifecycle, sso-subject)`.

| Metric | Baseline (global fence, `k83`) | Final (per-subject single-tx, `k81`) | SLO / Target |
| --- | --- | --- | --- |
| Achieved admission throughput | `161.4 ops/s` | `180.1 ops/s` (`1800/1800`) | `>= 180 ops/s` on 2 vCPUs |
| Per-vCPU / 8-vCPU cell equiv | `80.7 ops/s/vCPU` (`646 ops/s`) | `90.0 ops/s/vCPU` (`720 ops/s`) | `>= 714 ops/s` (8 vCPUs) |
| Error / drop rate | — | `0` (`0.000%`) | `< 0.1%` |
| `ErrFenceWait` count | — | `0` | `0` |
| Admission latency p50 | `1,520 ms` | `3.558 ms` | — |
| Admission latency p95 | `2,190 ms` | `7.553 ms` | `< 500 ms` |
| Admission latency p99 | `2,310 ms` | `11.892 ms` | `< 1,000 ms` |
| Admission latency max | — | `31.138 ms` | — |
| Concurrent offboarding (`20/20`) | — | `p50=45.649 ms`, `p95=78.635 ms`, `max=78.635 ms`, `0` err | Post-offboard admission refused |
| Fence occupancy peak | — | `perReplicaTxPeak=[2,2,1,2]/4`, `sessionFencePeak=3/16`, `sharedAdmitTxPeak=1/16` | Bounded `<= 4/replica` |
| PostgreSQL `xact_commit/s` | `4,565.8 /s` (`28.3` tx/admit) | `232.8 /s` | Minimized |
| `pg_class` scans/s | — | `4,855.0 /s` (`seq=2`, `idx=48,532`) | Live schema verification |
| Shared buffer blocks | — | `blks_hit=392,663`, `blks_read=86` | `> 99.97%` hit ratio |

### Single-Replica Capacity & Unpaced Ceiling (`k81`, 2.00 vCPUs)

| Subtest | Config | Achieved Throughput | Errors / `ErrFenceWait` | Latency (p50 / p95 / p99 / max) | Notes |
| --- | --- | --- | --- | --- | --- |
| `single-replica-capacity` | `pool=16`, `4` admit slots, target `200/s` (`> 714/4`), `5s` | `200.1 ops/s` (`1000/1000`) | `0` / `0` | `3.162 ms` / `6.136 ms` / `10.508 ms` / `36.718 ms` | `peakSlots=4/4` |
| `unpaced-ceiling` | 4 replicas, `16` admit slots, 200 mailboxes, `2000` ops | `202.5 ops/s` (`101.2 ops/s/vCPU`, **8-vCPU equiv `810 ops/s`**) | `0` / `0` | Completed in `9.877s` | `xact_commit/s=25.8`, `pg_class_scans/s=5,495.4` |

### Companion Correctness Runs (`k81`, Same Invocation)

- `TestTableAllocateNativeAccountWritesNothingToHostDisk` (including `minimum-pool-admission-and-marker-errors`): **PASS** (`2.10s`)
- `TestTableAdmitSerializesWithOffboarding`: **PASS** (`1.70s`; exact `["admit-fence-released", "offboard-applied"]` order and post-offboarding `ErrNativeProvisioning`)
