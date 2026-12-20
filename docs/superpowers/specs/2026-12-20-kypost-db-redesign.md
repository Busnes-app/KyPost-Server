# KyPost Database Redesign (Shared Tables, Pre-Launch)

- **Date:** 2026-12-20
- **Status:** Design spec for Daybreak Blue council and owner approval (no code, schema, or deployment changes in this PR)
- **Pinned baseline:** `Busnes-app/KyPost-Server` `origin/main` (`9622a0c9`, including `#931`); `Busnes-app/ky-kubernetes` `origin/master` (`a4a40d2d`, including `#140`)
- **Primary evidence:** `~/.local/state/load-tests/2026-12-19-uat-max/REPORT.md` (Run 21u), `Busnes-app/KyPost-Server#931` (1,000-schema PG18 benchmark), `Busnes-app/ky-kubernetes#140`, `docs/agents/product-decisions.md`, `KROTRI_LOGGING_PRIVACY_PLAN.md`

---

## Executive Summary

The hosted UAT stress test (Run 21u, 20 Dec 2026) exposed a structural scaling defect in KyPost's PostgreSQL layout: storing each user and extra mailbox in its own pair of PostgreSQL schemas (`kypost_f_<hash>` for `mailbox.db` and `state.db`) causes unbounded per-backend `RelCache`/`CatCache` growth (~204 KiB per touched schema, never freed by `DISCARD ALL`), which OOM-killed the CX33 Patroni leader at 300 active users. Merged stopgaps (`KyPost-Server#931` + `ky-kubernetes#140`) bound backend memory in the short term by aggressively killing and re-forking pooled connections, but leave linear `O(N)` catalog growth, millions of Linux directory entries in `PGDATA/base/<dboid>/`, zero prepared-statement reuse, `O(N)` daemon sweeps, and DDL lock contention during provisioning.

**Recommendation:** Before Krotri launch, consolidate the `2N` dynamic `kypost_f_*` schemas into **two fixed shared schemas** — **`kypost_mail`** (21 logical tables; 16-way `HASH(mailbox_id)` partitioning on `messages`, `message_bodies`, and `changes`) and **`kypost_user_state`** (13 logical tables, dropping 31 unused root-table clones; weekly `RANGE(at_unix)` partitioning on `decisions` and 16-way `HASH(scope_id)` partitioning on `processed`) — while keeping the 7 fixed `O(1)` install-wide schemas unchanged.

Tenant isolation is enforced **by construction** across four layers: (1) composite `(org_id, mailbox_id)` / `(org_id, scope_id)` keys with composite FKs and write-once immutability triggers; (2) role-separated PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` where the runtime role `kypost` (`NOSUPERUSER NOBYPASSRLS`) has a pure-conjunctive policy (no `OR`, no `system` GUC bypass) and only 8 narrow `SECURITY DEFINER` system functions owned by `kypost_owner`; (3) a typed Go `ScopedTx` wrapper pipelining `SET LOCAL` + query in zero extra RTTs; and (4) automated negative proof and `EXPLAIN` partition-pruning CI gates.

In parallel, this redesign fixes seven hot-path efficacy bottlenecks found in the current code: splitting cold `raw` bodies out of `messages` for HOT flag updates, eliminating up to 1,000 N+1 S3/SQL reads per `/api/inbox/conversations` call via org-keyed HMAC threading tokens, skipping PGP bodies before S3 fetch in `SearchMessages`, dropping full-table JSONB scans in `ListLabels`, replacing `PrepareAccount` DDL storms with 3 `INSERT`s (< 2 ms), collapsing auth/admission queries into single prepared batches, and eliminating `O(N)` idle background sweeps (cutting idle DB calls from 1,028/s to < 10/s). Total DB objects become **constant at ~1,000 `pg_class` entries (~950 physical files)** from 1k to 100k mailboxes per cell, per-backend RSS plateaus at **~8–14 MiB**, and UAT's 1,001 test orgs migrate in a **~1–2 minute** resumable, SHA-256-verified maintenance window.

A cross-suite survey confirms **KyPost is the only hosted app using per-user schemas**; all six sibling hosted apps already use single shared schemas keyed by `org_id`/`tenant_id` (their separate Run 21u follow-ups are cataloged in Section 8).

---

## 1. Problem Statement, Evidence, and Current Schema Map

### 1.1 Run 21u OOM Failure and Stopgap Limits

During UAT Run 21u (`~/.local/state/load-tests/2026-12-19-uat-max/REPORT.md`), the Patroni leader `heuc1-db-fsn1-1` (Hetzner CX33, 4 vCPU, 7.7 GiB RAM, live `shared_buffers = 2.5 GB` vs `2 GB` in `postgresql-sizing.conf`, `work_mem = 16 MB × hash_mem_multiplier = 2`, `max_connections = 300`, no swap) hit kernel OOM at 03:11:08Z under 300 concurrent active users:

- **Kernel OOM victim:** a `kypost@kypost` PostgreSQL backend holding **320 MiB private RSS** (+1.4 GiB shared buffers). Across 118 backends, PostgreSQL private RSS totaled ~5.0 GiB.
- **Post-failover idle footprint:** 15 minutes after failover to `heuc1-db-nbg1-1`, with no active load, KyPost's 37 session-mode backends still held **1.16 GiB private RSS** (largest 109 MiB and climbing); KyIdentity's 18 held 475 MiB (~26 MiB/backend); all other apps totaled < 100 MiB.
- **Root cause:** PostgreSQL allocates per-backend `RelCache` and `CatCache` entries in `CacheMemoryContext` for every distinct relation/schema a backend touches and never releases them until backend exit (`DISCARD ALL` frees ~0.2%). On UAT (~1,000 test users), KyPost created ~1,007 schemas (`2N` per-user schemas + 7 fixed schemas).
- **Controlled PG18 reproduction (`KyPost-Server#931`):** Against 1,000 dynamic schemas (500 mailbox + 500 state) over 16 pooled connections running 4,000 concurrent requests:
  - Single long-lived backend `RssAnon` grew from **2.98 MiB → 203.57 MiB** (~204 KiB/schema; 250–320 MiB under full table/write mix).
  - Unbounded 16-connection pool reached **1,083.4 MiB** total (climbing toward 3.2+ GiB), p95 **27.4 ms**, p99 **103.4 ms**, elapsed 5.232 s.
  - With stopgap `#931` (`KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN=64`, `KYPOST_DATABASE_MAX_CONN_LIFETIME=5m`, `MaxConnIdleTime=1m`) + `ky-kubernetes#140` (PgBouncer `server_lifetime=300`, `server_idle_timeout=60`, `kypost` per-DB `server_lifetime=1`): 16-connection pool bounded flat at **155.3 MiB** (max 13.2 MiB, cap 17.4 MiB), p95 **24.1 ms**, p99 **37.6 ms**.

**Additional Run 21u KyPost failures tied to the same architecture:**
1. **Directory-sync provisioning cliff:** 216 of 1,001 `lt21u` test accounts stalled > 5 s and parked in `uncertain` during concurrent burst provisioning because `PrepareAccount` executes full DDL for 2 schemas (65 tables, 113 indexes, 11 triggers, 309 catalog files) under `pg_catalog` lock contention.
2. **Idle background churn:** KyPost generated **1,028 DB calls/s while completely idle** across 1,000 users due to per-schema probing (`HasPendingOutboundMany`, `StoreStamps`, `ReadUsageMany`, device/subscriber rescans).

**Why the `#931`/`#140` stopgap is not viable post-launch:**
- **Connection fork storm:** `server_lifetime = 1` on PgBouncer forces PostgreSQL to fork and tear down backends continuously under sustained traffic, destroying OS page-cache/plan locality and preventing prepared statement reuse.
- **Unbounded catalog & filesystem growth:** At 10,000 mailboxes per cell, `2N` schemas produce **3.09 million files inside a single Linux directory** (`PGDATA/base/<dboid>/`) and ~18 million `pg_attribute` rows (~3.5–5 GiB `pg_catalog`). At 100,000 mailboxes, 30.9 million files exhaust ext4 inodes/HTree performance, bloat `pg_catalog` past 35 GiB, and break `pgBackRest`, `pg_upgrade`, and autovacuum.
- **Schema migrations scale linearly:** Any `ALTER TABLE` or index addition must iterate `2N` schemas (`ensurePGSchemaPatch`), turning a 10 ms migration into hours of lock/catalog churn.

### 1.2 Exact Current Schema Map (`origin/main` `9622a0c9`)

Verified directly from `backend/internal/tenancy/inventory_test.go`, `dbbackend/dbbackend.go`, `state/pg_schema.go`, `mailbox/pg_schema.go`, `ingress/pg_schema.go`, `sso/authority_postgres.go`, `tenancy/tenancy.go`, `volumes/store.go`, and `receipt/keys.go`.

#### A. Fixed `O(1)` Schemas (7 Active in Hosted Mode — Keep Untouched)

| Schema | Logical Store | Tables | Key Contents & Notes |
|---|---|---:|---|
| `kypost_catalog` | Catalog | 1 | `stores(path, schema, kind, ddl, stamp)` + `touch_store()` trigger fn. Tracks fixed schemas only after redesign. |
| `kypost_state` | `state/state.db` | 43 | Install-wide root state: `sessions`, `session_revocations`, `auth_challenges`, `scheduled_sends`, `send_ledger`, `external_cell_send_ledger`, `ses_*` (6 tables), `direct_deliveries`, `spam_report_*` / `junk_sender*` / `krotri_*` / `peer_complaint_pins` / `actor_daily_report_meters` (8 tables), `agent_tokens`, `calendar_sealed_sends`, `security_windows`, `spent_challenges`, `replay_ids`, `import_jobs`, `replica_instances`, `sso_native_flows`, `revoked_native_devices`, `backup_audit`, `meta`. |
| `kypost_ingress` | `state/receiving/ingress.db` | 25 | `routes`, `bindings`, `deliveries`, `delivery_orgs`, `sealed`, `archived`, `limits`, `copy_receipts`, `copy_junk`, `mail_blocks*` (3), `org_block_*` (3), `forward_*` (10). |
| `kypost_native_authority` | `config/native-authority.db` | 15 | `directory`, `directory_primary_emails`, `accounts`, `mailboxes`, `addresses`, `address_history`, `routes_pending`, `directory_events`, `logouts`, `sign_ons`, `release_floors`, `recovery_floors`, `recovery_barriers`, `lifecycle_records`, `meta` (11 triggers). |
| `kypost_tenancy` | `state/tenancy.db` | 20 | `orgs`, `foreign_orgs`, `user_orgs`, `subject_orgs`, `receiving_gateways`, `sender_blocks`, `sender_evidence`, `send_domains`, `org_purges`, `org_purge_members`, `address_tombstones`, `restore_reads`, `purged_mailboxes`, `import_leases`, `retired_bindings`, `mailbox_members`, `org_storage`, `masked_creations`, `mailbox_report_grants`, `shared_junk_moves` (4 triggers). |
| `kypost_volumes` | `state/volumes.db` | 3 | Already shared across tenants: `accounts` (dedicated `SERIALIZABLE` `RowWrites` pool), `documents` (org-key AEAD sealed, `VolOwner` scoped), `doc_keys` (org data key wrapped under `documents.key`). |
| `kypost_receipt` | `receipt/keys.go` | 3 | `receipt_verify_keys`, `receipt_target`, `receipt_signers`. Owned by dedicated receipt-signer credential; runtime `kypost` role verified `SELECT`-only on `receipt_verify_keys`. |
| *`kypost_cloudflare`* | *`state/cloudflare.db`* | *5* | *Unused in hosted Maddy mode; self-hosted Cloudflare Email Routing only.* |

#### B. Dynamic `2N` Schemas (`kypost_f_<32-hex-sha256>` — Replaced by This Redesign)

Every hosted user creates two `kypost_f_*` schemas (and every extra/shared mailbox creates two more):

1. **Per-user / per-extra-mailbox `state.db`** (`state/users/<userID>/state.db` or `state/mailboxes/<mailboxID>/state.db`):
   - Runs the entire `state/pg_schema.go`, creating **43 base tables**, **~81 indexes** (43 PK/unique + 38 explicit), **~43 TOAST tables + 43 TOAST indexes**, and **3 sequences** = **~213 `pg_class` entries and ~213 files in `PGDATA/base/<dboid>/`**.
   - **Code audit finding:** Across all non-test callers of `userStore()` and `mailboxStore()` (`backend/internal/api/`, `backend/internal/processor/`, `backend/internal/sso/`), **only 12 of the 43 tables are ever used per user or mailbox**:
     `meta`, `processed`, `decisions`, `notifications`, `native_devices`, `pull_notifications`, `deferrals`, `sorter_predictions`, `sorter_corrections`, `snoozes`, `ooo_messages`, `ooo_senders`.
   - The other **31 tables** (`sessions`, `ses_*`, `spam_report_*`, `scheduled_sends`, `send_ledger`, `backup_audit`, `agent_tokens`, `replica_instances`, etc.) are **always-empty clones** of root-only `kypost_state` tables — multiplying wasted `pg_class`/`pg_attribute` bloat by 3.6× per user.

2. **Per-mailbox `mailbox.db`** (`state/users/<userID>/mailbox/mailbox.db` or `state/mailboxes/<mailboxID>/mailbox.db`):
   - Runs `mailbox/pg_schema.go` + `outbox_feedback.go` + `junk.go`, creating **22 base tables** (`identity`, `namespace`, `reference_generation`, `usage`, `folders`, `labels`, `messages`, `incoming_replacements`, `shared_reads`, `imported`, `import_verdicts`, `receipts`, `changes`, `outbox`, `outbox_independent`, `outbox_deliveries`, `outbox_feedback`, `bodies`, `body_tombstones`, `body_orphans`, `message_junk_links`, `message_junk_fences`), **32 indexes** (22 PK + 3 UNIQUE + 7 explicit), **~20 TOAST tables + 20 TOAST indexes**, **2 sequences**, **9 PL/pgSQL trigger functions**, and **11 triggers** (9 usage row triggers + 2 `kypost_catalog.touch_store()` statement triggers) = **~96 `pg_class` entries / files**.

**Per single-mailbox user total:** **2 schemas, 65 base tables, 113 indexes, ~126 TOAST relations, 5 sequences, 9 functions, 11 triggers = ~309 `pg_class` rows / disk files and ~1,800 `pg_attribute` rows.**

#### C. Current Runtime Mechanics (What Changes vs. What Stays)

- **Connection scoping today (`dbbackend/shared.go`, `pgdialect/driver.go`):** One `pgxpool` per process (`KYPOST_DATABASE_POOL_SIZE` default 16, `MinConns` 4). Every borrow sets `search_path` to the target `kypost_f_*` schema and checks `current_schema()`; release runs `lightResetSQL` or `resetSQL` and closes the connection after `MaxSchemasPerConn=64`.
- **Write serialization today (`pgdialect/writes.go`):** Root tables use per-entity `WriteScope` advisory xact locks (`SendOrg`, `SessionUser`, `VolOwner`, etc.); per-user schemas take a schema-wide `pg_advisory_xact_lock(LockKeys(schema))`.
- **Object storage today (`mailbox/bodies.go`):** In multi mode, bodies `>= ObjectThreshold` (`128 KiB`) are encrypted with the org data key and stored in S3 under `<cell>/<org>/<mailbox>/<object>`; smaller bodies sit inline in `messages.raw BYTEA`, and `messages.raw IS NOT NULL` is overloaded as the live-vs-tombstone marker.
- **Self-hosted single-tenant mode:** Uses SQLite files under `STATE_DIR` (or single-tenant PostgreSQL) with `ObjectThreshold` disabled (all bodies inline). Public images never enable multi-tenant mode.

---

## 2. Target Shared-Table Architecture & Alternatives Analysis

### 2.1 Design Principles

1. **Constant `O(1)` catalog size:** Total schemas, tables, indexes, functions, and `PGDATA/base/<dboid>/` files are completely independent of user, mailbox, or org count.
2. **Minimal blast radius on fixed schemas:** Keep all 7 fixed schemas (`kypost_catalog`, `kypost_state`, `kypost_ingress`, `kypost_native_authority`, `kypost_tenancy`, `kypost_volumes`, `kypost_receipt`) structurally intact; replace only the `2N` dynamic schemas with two fixed schemas: **`kypost_mail`** and **`kypost_user_state`**.
3. **Zero cross-tenant sequence oracles & zero ID renumbering:** Replace global/per-schema `IDENTITY` sequences on `messages`, `changes`, `decisions`, and `sorter_corrections` with per-mailbox/per-scope monotonic counters on the parent row (`mailboxes`, `scopes`). This hides global mail volume across tenants, keeps `messages.id` within `int32` / existing `n1:<gen>:<id>` wire formats, and preserves 100% of existing message IDs and sync revisions across migration.
4. **Hot/cold column split:** Keep `messages` skinny (~300 B/row, `fillfactor=85`) for fast folder listings and pure HOT updates on `seen`/`starred` flips; isolate inline `raw BYTEA` bodies in `kypost_mail.message_bodies`.
5. **Respect PostgreSQL 18 partitioning uniqueness rules:** Only partition a table on a key that is a subset of every `PRIMARY KEY` / `UNIQUE` constraint (e.g., `HASH(mailbox_id)` on `messages`/`message_bodies`/`changes`; `RANGE(at_unix)` on append-only `decisions`; `HASH(scope_id)` — **not** `RANGE(seen_at)` — on deduplicating `processed`).

### 2.2 Target Schema 1: `kypost_mail` (21 Logical Tables)

All tenant tables carry `(org_id TEXT NOT NULL, mailbox_id TEXT NOT NULL)` as leading key columns. For a user's primary mailbox, `mailbox_id == user.ID`; for an extra/shared mailbox, `mailbox_id == native_mailbox.ID` (both are globally unique in `kypost_native_authority.mailboxes`).

```sql
CREATE SCHEMA kypost_mail;

-- 1. Parent mailbox row: absorbs identity, namespace, reference_generation, usage,
--    per-mailbox monotonic counters, lifecycle status, and quiet-skip stamp.
--    fillfactor=50 keeps counter/usage/stamp updates 100% HOT (unindexed columns).
CREATE TABLE kypost_mail.mailboxes (
    org_id               TEXT   NOT NULL,
    mailbox_id           TEXT   NOT NULL,
    issuer               TEXT   NOT NULL,
    subject              TEXT   NOT NULL,
    status               TEXT   NOT NULL DEFAULT 'pending'
                                CHECK (status IN ('pending', 'active', 'purged')),
    purged_at            BIGINT NOT NULL DEFAULT 0,
    message_bytes_limit  BIGINT NOT NULL,
    payload_bytes_limit  BIGINT NOT NULL,
    records_limit        BIGINT NOT NULL,
    namespace_token      TEXT   NOT NULL,
    ref_gen_token        TEXT   NOT NULL,
    -- Hot mutable accounting/counter columns (explicitly UNINDEXED for HOT updates):
    records              BIGINT NOT NULL DEFAULT 0,
    payload_bytes        BIGINT NOT NULL DEFAULT 0,
    next_message_id      BIGINT NOT NULL DEFAULT 1,
    next_change_rev      BIGINT NOT NULL DEFAULT 1,
    stamp                BIGINT NOT NULL DEFAULT 1,
    created_at           BIGINT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id),
    UNIQUE (mailbox_id)  -- enforces single-org ownership at the DB level
) WITH (fillfactor = 50);

-- Fast O(1) org quota rollup (sys_org_usage_totals) and active lookup:
CREATE INDEX mailboxes_org_active
    ON kypost_mail.mailboxes (org_id) INCLUDE (records, payload_bytes)
    WHERE status = 'active';

-- 2. Poller quiet-skip wake queue: replaces O(N) kypost_catalog.StoreStamps scans.
--    Upsert ON CONFLICT (org_id, mailbox_id) DO UPDATE SET dirty_seq = nextval('kypost_mail.mailbox_dirty_seq')
--    on non-flag message or import_verdict change; poller queries WHERE dirty_seq > $last_seen in O(changed).
CREATE SEQUENCE kypost_mail.mailbox_dirty_seq;
CREATE TABLE kypost_mail.mailbox_dirty (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    dirty_seq   BIGINT NOT NULL DEFAULT nextval('kypost_mail.mailbox_dirty_seq'),
    PRIMARY KEY (org_id, mailbox_id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE CASCADE
);
CREATE INDEX mailbox_dirty_seq ON kypost_mail.mailbox_dirty (dirty_seq);

-- 3–4. Folders and Labels (per-mailbox; ListLabels queries labels directly).
CREATE TABLE kypost_mail.folders (
    org_id      TEXT NOT NULL,
    mailbox_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE CASCADE
);

CREATE TABLE kypost_mail.labels (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    name        CITEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE CASCADE
);

-- 5. Skinny messages table: 16-way HASH(mailbox_id).
--    body_state: 0 = expunged tombstone, 1 = inline in message_bodies, 2 = S3 in bodies.
--    No raw BYTEA here; fillfactor=85 gives pure HOT updates on seen/starred/labels flips.
CREATE TABLE kypost_mail.messages (
    org_id       TEXT     NOT NULL,
    mailbox_id   TEXT     NOT NULL,
    id           BIGINT   NOT NULL, -- allocated from mailboxes.next_message_id
    folder       TEXT     NOT NULL,
    body_state   SMALLINT NOT NULL CHECK (body_state IN (0, 1, 2)),
    size_bytes   BIGINT   NOT NULL DEFAULT 0, -- exact raw RFC822 byte length
    is_pgp       BOOLEAN  NOT NULL DEFAULT FALSE,
    digest       TEXT     NOT NULL,
    sender       TEXT     NOT NULL,
    subject      TEXT     NOT NULL,
    sent_to      TEXT     NOT NULL,
    cc           TEXT     NOT NULL,
    bcc          TEXT     NOT NULL,
    at_utc       TEXT     NOT NULL,
    seen         BOOLEAN  NOT NULL DEFAULT FALSE,
    starred      BOOLEAN  NOT NULL DEFAULT FALSE,
    draft        BOOLEAN  NOT NULL DEFAULT FALSE,
    labels       TEXT     NOT NULL DEFAULT '[]',
    copy_id      TEXT     NOT NULL DEFAULT '',
    -- Org-keyed 16-byte HMAC-SHA256 threading tokens (Sections 3.1 #4 and 4.2; zero plaintext):
    thread_own   BYTEA,
    thread_refs  BYTEA[],
    PRIMARY KEY (org_id, mailbox_id, id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, mailbox_id, folder) REFERENCES kypost_mail.folders (org_id, mailbox_id, name)
) PARTITION BY HASH (mailbox_id);

-- 16 fixed child partitions (messages_p00 .. messages_p15), each WITH (fillfactor = 85,
-- autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02):
-- CREATE TABLE kypost_mail.messages_p00 PARTITION OF kypost_mail.messages
--   FOR VALUES WITH (MODULUS 16, REMAINDER 0) WITH (fillfactor = 85); ...

CREATE INDEX messages_folder_live
    ON kypost_mail.messages (org_id, mailbox_id, folder, id DESC)
    WHERE body_state > 0;
CREATE INDEX messages_folder_digest
    ON kypost_mail.messages (org_id, mailbox_id, folder, digest)
    WHERE body_state > 0;

-- 6. Cold inline bodies (< ObjectThreshold): 16-way HASH(mailbox_id), LZ4 TOAST.
--    Write-once per message (deleted on expunge or S3 promotion).
CREATE TABLE kypost_mail.message_bodies (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    message_id  BIGINT NOT NULL,
    raw         BYTEA  NOT NULL, -- ALTER COLUMN raw SET COMPRESSION lz4
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id)
        REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE CASCADE
) PARTITION BY HASH (mailbox_id);
-- 16 fixed child partitions message_bodies_p00 .. message_bodies_p15.

-- 7. Sync change log: 16-way HASH(mailbox_id).
CREATE TABLE kypost_mail.changes (
    org_id      TEXT    NOT NULL,
    mailbox_id  TEXT    NOT NULL,
    revision    BIGINT  NOT NULL, -- allocated from mailboxes.next_change_rev
    message_id  BIGINT  NOT NULL,
    folder      TEXT    NOT NULL,
    removed     BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (org_id, mailbox_id, revision),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE CASCADE
) PARTITION BY HASH (mailbox_id);
CREATE INDEX changes_message_rev
    ON kypost_mail.changes (org_id, mailbox_id, message_id, revision);
-- 16 fixed child partitions changes_p00 .. changes_p15.
```

**Remaining 14 unpartitioned tables in `kypost_mail`** (all keyed with leading `(org_id, mailbox_id)` and composite FKs to `mailboxes` / `messages` — PostgreSQL 18 supports FKs referencing the partitioned `messages(org_id, mailbox_id, id)` primary key; note `body_tombstones` and `body_orphans` **intentionally omit** a FK to `mailboxes` so pending S3 deletion tombstones survive mailbox erasure until `SweepBodies` confirms S3 object removal):

| # | Table | Primary Key | Key Constraints & Hot Indexes |
|---:|---|---|---|
| 8 | `incoming_replacements` | `(org_id, mailbox_id, source_id)` | `UNIQUE(org_id, mailbox_id, marker)`, `UNIQUE(org_id, mailbox_id, replacement_id)`, FKs to `messages`. |
| 9 | `shared_reads` | `(org_id, mailbox_id, member, message_id)` | Index `(org_id, mailbox_id, message_id)`, FK `ON DELETE CASCADE` to `messages`. |
| 10 | `imported` | `(org_id, mailbox_id, message_id)` | FK to `messages`. |
| 11 | `import_verdicts` | `(org_id, mailbox_id, message_id)` | `label`, `detail`; FK to `messages`. |
| 12 | `receipts` | `(org_id, mailbox_id, gateway, delivery)` | Index `(org_id, mailbox_id, message_id)`, FK to `messages`. |
| 13 | `outbox` | `(org_id, mailbox_id, id)` | `ciphertext BYTEA`, `sent_bytes`, `sent_reserved`, `sent_id`, `created_at`; partial index `(org_id, mailbox_id) WHERE sent_reserved = 1` for pending Sent-save recovery. |
| 14 | `outbox_independent` | `(org_id, mailbox_id, job)` | FK to `outbox(org_id, mailbox_id, id)`. |
| 15 | `outbox_deliveries` | `(org_id, mailbox_id, job, sequence)` | State CHECK unchanged; **partial index `(next_attempt, org_id, mailbox_id) WHERE state IN ('queued','retryable','submitting')`** enables `O(due)` cell-wide outbox dispatch! |
| 16 | `outbox_feedback` | `(org_id, mailbox_id, job, sequence)` | FK `ON DELETE CASCADE` to `outbox_deliveries`; small table scanned directly by `sys_pending_outbox_mailboxes` when non-empty. |
| 17 | `bodies` | `(org_id, mailbox_id, message_id)` | `object TEXT NOT NULL UNIQUE`, `size BIGINT`, `sha256 BYTEA`; FK to `messages`. |
| 18 | `body_tombstones` | `(org_id, mailbox_id, object)` | `UNIQUE(object)`, `at BIGINT NOT NULL`; **no FK to `mailboxes`** (must outlive erasure until S3 sweep completes); **index `(at)`** enables `O(expired)` cell-wide S3 cleanup. |
| 19 | `body_orphans` | `(org_id, mailbox_id, object)` | `UNIQUE(object)`, `seen_at BIGINT NOT NULL`; **no FK to `mailboxes`**; index `(seen_at)`. |
| 20 | `message_junk_links` | `(org_id, mailbox_id, message_id, intent_id, generation)` | `canceled BIGINT`. |
| 21 | `message_junk_fences` | `(org_id, mailbox_id, message_id, actor, nonce)` | `cancel_fence_generation BIGINT`. |

**Usage accounting triggers:** Instead of `9 × N` per-schema PL/pgSQL functions and `11 × N` triggers, `kypost_mail` defines **5 shared `TG_OP` PL/pgSQL trigger functions** (`trg_messages_usage`, `trg_message_bodies_usage`, `trg_bodies_usage`, `trg_outbox_usage`, `trg_outbox_delivery_usage`) updating `mailboxes.records` and `mailboxes.payload_bytes` by `(org_id, mailbox_id)`. Because `mailboxes` has `fillfactor = 50` and `records`/`payload_bytes` are unindexed, trigger updates stay 100% HOT inside the writer's transaction while guaranteeing quota accounting can never drift even on cascade or recovery deletes. `mailbox_dirty` is bumped explicitly inside non-flag message/verdict mutators (zero overhead on `seen`/`starred` flag flips).

### 2.3 Target Schema 2: `kypost_user_state` (13 Tables — 31 Empty Clones Removed)

Each scope is keyed by `(org_id TEXT NOT NULL, scope_id TEXT NOT NULL)`, where `scope_id == user.ID` (`scope_kind = 'user'`) for primary user state (devices, notifications, primary mail processing) and `scope_id == mailbox.ID` (`scope_kind = 'mailbox'`) for extra-mailbox mail processing (`processed`, `decisions`, `snoozes`, `checkpoint`).

```sql
CREATE SCHEMA kypost_user_state;

-- 1. Parent scope row: typed hot meta columns + per-scope monotonic counters.
CREATE TABLE kypost_user_state.scopes (
    org_id                TEXT   NOT NULL,
    scope_id              TEXT   NOT NULL,
    scope_kind            TEXT   NOT NULL CHECK (scope_kind IN ('user', 'mailbox')),
    status                TEXT   NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'active', 'purged')),
    purged_at             BIGINT NOT NULL DEFAULT 0,
    mail_source           TEXT   NOT NULL DEFAULT '',
    subscriber_id         TEXT,  -- NULL when unset; UNIQUE index below gives O(1) lookup
    native_delivery_mode  TEXT   NOT NULL DEFAULT '',
    push_auth_scope       TEXT   NOT NULL DEFAULT '',
    checkpoint            TEXT   NOT NULL DEFAULT '',
    -- Hot unindexed mutable counters (fillfactor=50 for HOT updates):
    pull_seq              BIGINT NOT NULL DEFAULT 0,
    next_decision_id      BIGINT NOT NULL DEFAULT 1,
    next_correction_rowid BIGINT NOT NULL DEFAULT 1,
    created_at            BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id),
    UNIQUE (scope_id)
) WITH (fillfactor = 50);

CREATE UNIQUE INDEX scopes_subscriber_id
    ON kypost_user_state.scopes (subscriber_id)
    WHERE subscriber_id IS NOT NULL AND subscriber_id <> '' AND status = 'active';

-- 2. Rare / extensible key-value metadata (preserves lossless migration for all remaining
--    meta keys such as sorter_generation, last_poll_tick, push_auth_swept_at, etc.):
CREATE TABLE kypost_user_state.scope_meta (
    org_id    TEXT NOT NULL,
    scope_id  TEXT NOT NULL,
    key       TEXT NOT NULL,
    value     TEXT NOT NULL,
    PRIMARY KEY (org_id, scope_id, key),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE CASCADE
);

-- 3. Decisions (30-day rolling retention per KROTRI_LOGGING_PRIVACY_PLAN.md Decision #3):
--    Weekly RANGE(at_unix) partitions => retention expiry is < 1 ms DROP TABLE with 0 bloat!
CREATE TABLE kypost_user_state.decisions (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    at_unix     BIGINT NOT NULL,
    id          BIGINT NOT NULL, -- allocated from scopes.next_decision_id
    message_id  TEXT   NOT NULL DEFAULT '',
    sender      TEXT   NOT NULL DEFAULT '',
    sent_to     TEXT   NOT NULL DEFAULT '',
    subject     TEXT   NOT NULL DEFAULT '',
    label       TEXT   NOT NULL DEFAULT '',
    status      TEXT   NOT NULL DEFAULT '',
    detail      TEXT   NOT NULL DEFAULT '',
    at_utc      TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, scope_id, at_unix, id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE CASCADE
) PARTITION BY RANGE (at_unix);
CREATE INDEX decisions_message
    ON kypost_user_state.decisions (org_id, scope_id, message_id);
-- Rolling weekly partitions: 5 active weeks + 4 pre-created future weeks + default safety partition (~10 partitions).

-- 4. Processed deduplication table: MUST NOT be RANGE(seen_at) partitioned because
--    PostgreSQL requires the partition key in any UNIQUE/PK constraint, which would
--    break cross-week (org_id, scope_id, message_id) deduplication!
--    Use 16-way HASH(scope_id) + chunked retention delete on (seen_at).
CREATE TABLE kypost_user_state.processed (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    message_id  TEXT   NOT NULL,
    seen_at     BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE CASCADE
) PARTITION BY HASH (scope_id);
CREATE INDEX processed_seen_at ON kypost_user_state.processed (seen_at);
-- 16 fixed partitions processed_p00 .. processed_p15.
```

**Remaining 9 unpartitioned tables in `kypost_user_state`** (all with leading `(org_id, scope_id)` PK and `FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes ON DELETE CASCADE`):

| # | Table | Primary Key | Key Indexes & Notes |
|---:|---|---|---|
| 5 | `notifications` | `(org_id, scope_id, endpoint)` | WebPush subscriptions. |
| 6 | `native_devices` | `(org_id, scope_id, device_id)` | **`UNIQUE (device_id)`** replaces in-memory `deviceIndex` / `os.ReadDir` rescans with O(1) lookup; index `(org_id, scope_id, push_token, platform)`. |
| 7 | `pull_notifications` | `(org_id, scope_id, seq)` | Short-lived pull queue; `seq` from `scopes.pull_seq`. |
| 8 | `deferrals` | `(org_id, scope_id, message_id)` | Index `(org_id, scope_id, first_at)`. |
| 9 | `sorter_predictions` | `(org_id, scope_id, message_id)` | Index `(org_id, scope_id, at_unix)`. |
| 10 | `sorter_corrections` | `(org_id, scope_id, message_id)` | `rowid BIGINT NOT NULL` (from `scopes.next_correction_rowid`), `UNIQUE(org_id, scope_id, rowid)`, index `(org_id, scope_id, label, at_unix)`. |
| 11 | `snoozes` | `(org_id, scope_id, message_id)` | **Partial index `(wake_at, org_id, scope_id) WHERE woken_at = 0`** replaces `O(N)` per-user snooze scans with `O(due)`. |
| 12 | `ooo_messages` | `(org_id, scope_id, message_key)` | Out-of-office reply dedup. |
| 13 | `ooo_senders` | `(org_id, scope_id, sender)` | Out-of-office per-sender cooldown. |

**31 root-only tables intentionally omitted from `kypost_user_state`:** `backup_audit`, `scheduled_sends`, `send_ledger`, `external_cell_send_ledger`, `ses_messages`, `ses_events`, `ses_suppressions`, `ses_pending`, `ses_pauses`, `direct_deliveries`, `ses_message_aliases`, `agent_tokens`, `calendar_sealed_sends`, `security_windows`, `spent_challenges`, `replay_ids`, `sessions`, `session_revocations`, `auth_challenges`, `import_jobs`, `replica_instances`, `sso_native_flows`, `revoked_native_devices`, `spam_report_intents`, `spam_report_cancel_fences`, `junk_senders`, `junk_sender_links`, `peer_complaint_pins`, `krotri_inflight_leases`, `krotri_dest_circuits`, `actor_daily_report_meters`. These remain exclusively in root `kypost_state`.

### 2.4 Alternatives Considered and Rejected

| Option | Isolation Model | Why Rejected / Accepted |
|---|---|---|
| **A1. Keep per-user schemas + `#931`/`#140` pooling stopgaps** | Separate `kypost_f_*` schemas | **Rejected.** Bounds RAM only by killing backends every 1 s (`server_lifetime=1`) or 64 schemas; still explodes to 3.09M files at 10k mailboxes and 30.9M files at 100k mailboxes (breaks ext4, `pg_catalog`, `pgBackRest`, `pg_upgrade`, DDL migrations, and provisioning latency). |
| **A2. Schema-per-org (`kypost_org_<id>`)** | 1–2 schemas per org | **Rejected.** Krotri Personal/Couple/Family tiers are overwhelmingly 1–2 users per org (~80–90% of mailboxes are 1-user orgs). At 10k–100k mailboxes, schema-per-org still creates 16k–180k schemas — reproducing the exact same `RelCache` OOM, directory-file cliff, and DDL migration cliff as per-user schemas. |
| **A3. Database-per-org** | Separate PG database per org | **Rejected** at org granularity (keep **database-per-cell** as the macro sharding boundary). PgBouncer maintains separate server pools per database; 10k databases cannot share a 300–568 connection pool, cross-DB queries to `kypost_tenancy`/`kypost_native_authority`/`kypost_ingress` break transactional atomicity, and each DB carries its own `pg_catalog` copy. |
| **A4. Partition-per-org (`PARTITION BY LIST (org_id)`)** | Native PG partition per org | **Rejected.** Every partition is a full `pg_class` relation with its own heap file, indexes, TOAST table, and `RelCache` entry. 10k–100k orgs × even 4 partitioned tables creates 40k–400k partitions (> 1M files), severe planner overhead, and `ACCESS EXCLUSIVE` parent lock stalls during `ATTACH`/`DETACH PARTITION`. |
| **A5. Fixed shared tables + fixed hash/range partitions + role-separated RLS (Recommended)** | Composite `(org_id, mailbox_id)` + `FORCE RLS` (`NOBYPASSRLS`) + `ScopedTx` | **Accepted.** Strict `O(1)` catalog (~1,000 `pg_class` rows / ~950 physical files forever), constant ~8–14 MiB backend RSS, 100% prepared-statement reuse, zero DDL during provisioning, instant `DROP TABLE` for 30-day `decisions`, 1-of-16 partition pruning + parallel autovacuum, and cryptographic-strength isolation proof via `NOBYPASSRLS`. |

### 2.5 Quantitative Comparison at 1k / 10k / 100k Mailboxes per Cell

**Workload assumptions per mailbox (typical hosted mail profile):**
- 2,000 live messages/mailbox: 85% (1,700) `< 64 KiB` (avg 12 KiB uncompressed → ~6 KiB LZ4 in `message_bodies`); 15% (300) `>= 64 KiB` in S3 (only 160 B row in `bodies`).
- `messages` row ≈ 320 B (heap + 24 B header + `fillfactor=85` → ~380 B/row); `changes` ≈ 2,000 rows × 90 B; 30-day `decisions` ≈ 600 rows × 220 B; 30-day `processed` ≈ 600 rows × 80 B.
- Cell target pool sizes from `ky-kubernetes`: `standard` CX33 = **52** KyPost PG conns; `scale-5k` CCX33 = **104** KyPost PG conns (or **~48** with optional PR 6b transaction mode).

| Metric | Current (Pre-`#931`) | Stopgap (`#931`+`#140`) | Schema-per-Org (~0.85 orgs/mbx) | **Shared Tables (Proposed)** |
|---|---|---|---|---|
| **Schemas** (1k / 10k / 100k mbx) | 2,007 / 20,007 / 200,007 | 2,007 / 20,007 / 200,007 | ~1,707 / ~17,007 / ~170,007 | **9 / 9 / 9** *(fixed)* |
| **`pg_class` entries / `base/<dboid>/` files** | 309k / 3.09M / **30.9M** *(breaks ext4)* | 309k / 3.09M / **30.9M** | ~263k / ~2.63M / **~26.3M** | **~1,040 (~950 files) at all scales** |
| **`pg_attribute` rows / `pg_catalog` size** | 1.8M (~380 MiB) / 18M (~3.8 GiB) / 180M (~38 GiB) | Same (380 MiB / 3.8 GiB / 38 GiB) | ~1.5M / ~15M / ~150M | **~7,500 (~12 MiB) at all scales** |
| **Per-backend `RssAnon`** (1k / 10k / 100k) | 204–320 MiB / **OOM** / **OOM** | 13–44 MiB *(via churn)* | 175–280 MiB / **OOM** / **OOM** | **8–14 MiB / 8–14 MiB / 8–14 MiB** |
| **Total KyPost PG RAM (52 / 104 conns)** | **10–30 GiB (OOMs CX33)** | 0.7–2.3 GiB / 1.4–4.5 GiB | **9–26 GiB (OOMs)** | **0.4–0.7 GiB / 0.8–1.5 GiB** |
| **PG backend fork rate @ 1,000 req/s** | ~0/s (until OOM) | **~16–52 forks/s** (`server_lifetime=1`) | ~0/s (until OOM) | **~0.03 forks/s** (1 h lifetime) |
| **Prepared statement reuse** | ~0% (schema-qualified/reset) | ~0% (backend killed) | Low | **> 99%** (fixed tables + plans) |
| **`messages` heap (1k / 10k / 100k)** | Mixed with `raw` (~21 / 210 / 2,100 GB) | Same | Same | **0.76 GB / 7.6 GB / 76 GB** *(4.75 GB/part @ 100k)* |
| **`messages` PK + folder idx (total / per part)** | Scattered across 2k–200k tiny trees | Same | Same | 1k: **260 MB** (16 MB/p) · 10k: **2.6 GB** (162 MB/p) · 100k: **26 GB** (1.6 GB/p) |
| **`messages` B-tree height per partition** | 2 (but `N` cold trees) | 2 (`N` cold trees) | 2 (`N` cold trees) | **3** (1k, 10k) / **4** (100k) — hot upper levels pinned in `shared_buffers` |
| **`message_bodies` inline LZ4 (1k / 10k / 100k)** | Inside `messages` (bloats scans) | Same | Same | **10.2 GB / 102 GB / 1.02 TB** *(64 GB/part @ 100k; cold, never scanned by List)* |
| **Provision 1 new user (DDL + files)** | 50–200 ms, 309 files, catalog lock | Same | Same (for 1-user org) | **< 2 ms, 3 `INSERT`s, 0 DDL** |
| **Schema migration (`ADD COLUMN` / `CREATE INDEX`)** | `2N` tables (minutes–hours) | Same | `~1.7N` tables | **1 logical table (ms–seconds)** |

**Sizing conclusion:** On `scale-5k` (CCX33, 32 GiB RAM, `shared_buffers = 8 GB`), 10,000 mailboxes (up to 5,000 simultaneous active users) fit their entire `messages` PK + folder indexes (**2.6 GB**) and hot working set cleanly inside `shared_buffers` with < 1.5 GiB backend RAM. At 50k–100k mailboxes, horizontal cell sharding (multiple cells per `ky-tenancy-cells-decision.md`, each sized to 5k–10k active users / 10k–25k total mailboxes) keeps every active cell comfortably inside NVMe and `shared_buffers` envelopes without ever approaching a catalog or filesystem limit.

---

## 3. Efficacy Across Hot Paths and Operations

### 3.1 Hot-Path Query & I/O Redesign

| # | Hot Path | Current Code & Bottleneck | Redesigned Path & Expected Plan |
|---:|---|---|---|
| 1 | **`GET /api/auth/me`** (`api/auth_pg.go`) | 2 batches + 3rd simple-protocol round trip into `kypost_f_<h>.meta` for `subscriber_id`. | Fold `LEFT JOIN kypost_user_state.scopes` into Batch 2 (scoped by `org_id`/`user_id`). **3 → 2 RTTs**, prepared plan. |
| 2 | **Native admission** (`sso/native_admission_pg.go`) | Queries `kypost_catalog.stores`, `pg_class` (19 tables), plus simple-protocol `PreparedPGContentSQL` across 2 schemas; pins `heldAdmissions` (`Prepared` pool ≈ 420 KiB/mailbox pod RAM). | **1 prepared `pgx.Batch`** verifying `kypost_mail.mailboxes` (`status='active'`, owner, limits, tokens) + `kypost_user_state.scopes` (`status='active'`, `mail_source`). Retire `heldAdmissions` cache completely. |
| 3 | **Inbox / folder listing** (`mailbox/store.go:762`) | `SELECT ..., length(raw) + COALESCE((SELECT size FROM bodies WHERE message_id=m.id), 0) FROM messages m WHERE folder=$1 AND raw IS NOT NULL ORDER BY id DESC` — decompresses inline TOAST `raw` and runs a correlated subquery per row! | `SELECT id, folder, body_state, size_bytes, is_pgp, digest, sender, subject, sent_to, cc, bcc, at_utc, seen, starred, draft, labels, copy_id FROM kypost_mail.messages WHERE org_id=$1 AND mailbox_id=$2 AND folder=$3 AND body_state > 0 ORDER BY id DESC LIMIT $4`. **1-of-16 partition prune + single index scan (`messages_folder_live`), 0 TOAST reads, 0 correlated subqueries.** |
| 4 | **Conversations / Threading** (`api/conversations.go` + `mailbox/client.go:356`) | Lists 500 `INBOX` + 500 `Sent` and loops **up to 1,000 N+1 `SELECT raw` + synchronous S3 `GetObject` calls** to parse `Message-ID`, `In-Reply-To`, `References`! | Compute 16-byte org-keyed HMAC tokens (`thread_own`, `thread_refs`) at `Append`/`Import` time using `HKDF-SHA256(org_data_key, "kypost-thread-id-v1")` over canonical RFC 5322 msg-ids and store on `kypost_mail.messages`. `/api/inbox/conversations` reads them directly in the 2 folder listing queries: **1,000 SQL + S3 GETs → 2 indexed SQL queries, 0 S3 GETs, 0 plaintext metadata in PG/WAL**. |
| 5 | **Message search** (`mailbox/client.go:484-492`) | Downloads PGP-encrypted bodies from S3, parses MIME, then checks `!p.Content.PGPEncrypted` and discards them; fetches inline bodies one by one. | Filter `AND is_pgp = FALSE` before body fetch (**0 wasted S3 GETs on encrypted mail**); batch-fetch candidate inline bodies via `SELECT message_id, raw FROM kypost_mail.message_bodies WHERE org_id=$1 AND mailbox_id=$2 AND message_id = ANY($3)` in 1 query; cap concurrent S3 reads. |
| 6 | **Flag flips & `ListLabels`** (`mailbox/client_store.go:84`) | `UPDATE messages SET seen=1` copies inline compressed `raw` bytes (write amp); `ListLabels` runs `UNION SELECT value::citext FROM messages, jsonb_array_elements_text(messages.labels::jsonb) WHERE raw IS NOT NULL` (full mailbox scan!). | Skinny `messages` (`fillfactor=85`) turns flag/label updates into **pure HOT updates** (0 index writes for `seen`/`starred`, 0 `raw` copy, 0 `mailbox_dirty` bump). `ListLabels` queries `kypost_mail.labels` directly (already kept in sync by `ensureLabelTx` on every write). |
| 7 | **Sync cursors & poller quiet-skip** (`processor/quiet.go`, `mailbox/store.go`) | `StoreStamps` scans all `N` rows in `kypost_catalog.stores`; poller opens `N` schemas. | Poller calls `sys_dirty_mailboxes(since_seq)` reading `kypost_mail.mailbox_dirty(dirty_seq)` in **`O(changed_mailboxes)`**; `Changes(since_rev)` hits `changes` PK in 1-of-16 partition. |
| 8 | **Provisioning & directory-sync bursts** (`mailbox/prepare.go`, `api/server_userscope.go`) | Creates 2 schemas / 65 tables / 113 indexes / 11 triggers (50–200 ms + `pg_catalog` lock contention → 216/1,001 `uncertain` timeouts in Run 21u). | `PrepareAccount` executes 3 `INSERT`s (`mailboxes`, default `folders`, `scopes`) in one transaction (**< 2 ms, zero DDL**). Pair with a bounded 3 s fence wait budget returning HTTP `503` on `ErrFenceWait` instead of stalling callers past their 5 s deadline. |
| 9 | **Idle background sweeps** (`api/tenancy_storage.go`, `app/native_outbound.go`, `api/server_userscope.go`, `mailbox/bodies.go`, `state/snoozes.go`) | `ReadUsageMany` (24-schema chunks), `HasPendingOutboundMany` (8-schema chunks for `max_locks_per_transaction=64`), `rescanDeviceIndex`/`rescanSubscriberIndex` (`os.ReadDir` — broken without volumes!), `SweepBodies`, `DueSnoozes` → **1,028 idle DB calls/s** at 1k users. | Replaced by 5 narrow `SECURITY DEFINER` queries hitting global/partial indexes (`mailboxes_org_active`, `outbox_deliveries` partial index, `body_tombstones(at)`, `snoozes` partial index, `native_devices(device_id)` / `scopes(subscriber_id)` UNIQUE indexes). Idle DB rate drops from **1,028/s → < 10/s constant** at 1k, 10k, and 100k users. |

### 3.2 Write Locking, Write Amplification, Vacuum, and Bloat

- **Per-mailbox/per-scope concurrency (`pgdialect/writes.go`):** Append two new `WriteScope` values without renumbering existing scopes: `MailboxWrite` (keyed by `org_id, mailbox_id`) and `UserStateWrite` (keyed by `org_id, scope_id`). Complex multi-table mutations (`Append`, `Expunge`, `Outbox`, `Prepare`, `Purge`, `SetDevice`) take `pg_advisory_xact_lock` on that key (preserving `TestSingleWriterPerSchema` semantics at per-mailbox/per-scope granularity with zero cell-wide lock). Pure flag flips (`seen`, `starred`) run as lock-free `AtomicWrite` (`READ COMMITTED`) directly on `kypost_mail.messages`.
- **`fillfactor` & HOT updates:**
  - `kypost_mail.mailboxes` and `kypost_user_state.scopes`: `fillfactor = 50`; all hot mutable counters (`records`, `payload_bytes`, `next_message_id`, `next_change_rev`, `stamp`, `pull_seq`, `next_decision_id`, `next_correction_rowid`) are unindexed → updates stay 100% HOT on the same 8 KiB page with zero index churn.
  - `kypost_mail.messages_*` (16 partitions): `fillfactor = 85`; `seen`, `starred`, `labels` are unindexed → flag and label updates are pure HOT updates.
- **TOAST compression:** Set `ALTER TABLE kypost_mail.message_bodies ALTER COLUMN raw SET COMPRESSION lz4` (native in PostgreSQL 18). Email text/HTML compresses ~2× at minimal CPU and prevents `messages` heap bloat.
- **Autovacuum tuning:** On `messages_p00..p15`, `message_bodies_p00..p15`, `changes_p00..p15`, and `processed_p00..p15`, set `autovacuum_vacuum_scale_factor = 0.05` and `autovacuum_analyze_scale_factor = 0.02`. Sixteen hash partitions allow PostgreSQL's `autovacuum_max_workers` to vacuum busy partitions in parallel without single-table wraparound stalls.
- **Zero-bloat 30-day retention:**
  - `kypost_user_state.decisions`: automated partition maintenance job (running on the daemon leader under a fenced advisory lock) pre-creates 4 future weekly UTC partitions and runs `DROP TABLE kypost_user_state.decisions_w<YYYY>_<WW>` once a partition's upper bound is > 30 days old — **< 1 ms, zero dead tuples, zero WAL bloat**.
  - `kypost_user_state.processed`: chunked `DELETE FROM kypost_user_state.processed_p<NN> WHERE ctid IN (SELECT ctid FROM kypost_user_state.processed_p<NN> WHERE seen_at < $cutoff LIMIT 5000)` per partition keeps `VACUUM` bounded while preserving cross-week deduplication.

### 3.3 S3 `ObjectThreshold` Economics (Hetzner Object Storage)

From `memory/load-test-results.md` and `memory/kypost-s3-defaults-v1-vds.md`, Hetzner Object Storage imposes two binding constraints:
1. **64 KiB minimum billable object size** (every object `< 64 KiB` is billed as 64 KiB).
2. **750 requests/s per bucket/IP** rate limit (shared across KyPost, KyDrive, KyNotes if on the same bucket/egress IP, or per dedicated KyPost bucket).

| `ObjectThreshold` | Mail in S3 | S3 Billing Overhead | PG NVMe (`message_bodies` @ 10k mbx, LZ4) | Est. S3 GET+PUT/s @ 5k Active Users | Assessment |
|---|---:|---:|---:|---:|---|
| **`0 B`** (all in S3) | 100% | **~5–6.4× wasted billing** on 10–12 KiB mail | ~0 GB | **700–1,200+ req/s** *(trips 750 req/s cap!)* | **Reject** — violates Hetzner billing floor and rate limit. |
| **`64 KiB` (Recommended hosted default)** | ~15–20% (attachments/newsletters) | **1.0× (zero billing-floor waste)** | **~65–102 GB** (~4–6 GB/partition) | **~100–200 req/s** *(safe headroom)* | **Recommended** — matches Hetzner's exact 64 KiB billing floor, trims PG NVMe ~30–40% vs 128 KiB, avoids S3 cap. |
| **`128 KiB` (Current constant)** | ~10–12% | 1.0× | ~130–160 GB | ~60–120 req/s | Acceptable fallback if NVMe is abundant and S3 egress is tighter. |

Make `KYPOST_BODY_OBJECT_THRESHOLD` configurable (default `64 KiB` in hosted multi-tenant mode; disabled/all-inline in self-hosted single-tenant mode). Changing the threshold affects new appends only — existing rows resolve cleanly via `messages.body_state` (`1 = message_bodies`, `2 = bodies/S3`).

### 3.4 Connection Pooling: PgBouncer Session vs. Transaction Mode

Today `ky-kubernetes` pins `kypost` to PgBouncer `pool_mode = session` (`pool_size = 52` on `standard`, `104` on `scale-5k`) and added `server_lifetime = 1` in `#140` as an OOM stopgap.

- **Immediate win (PRs 1–5, keeping `pool_mode = session`):** Removing `2N` schemas lets us immediately **revert `server_lifetime = 1`** back to `3600` (and raise `KYPOST_DATABASE_MAX_CONN_LIFETIME` to `30m–1h`, removing `MaxSchemasPerConn`). Backends stay warm at ~8–14 MiB with > 99% prepared-statement reuse and zero fork storms.
- **Transaction-mode feasibility (PR 6b, post-cutover optimization):** Eliminating `search_path` switching removes one blocker; our `ScopedTx` uses transaction-local `set_config(..., true)` (`SET LOCAL`), which resets automatically on `COMMIT`/`ROLLBACK` and is 100% transaction-mode safe! The **only** remaining session-scoped features in KyPost are session advisory locks in `state.HoldFences`, `state.WithLock`, and `RegisterInstance` (`pg_advisory_lock`).
- **Dual-DSN split for `transaction` mode:**
  - `KYPOST_DATABASE_URL` → PgBouncer `pool_mode = transaction` with PgBouncer ≥ 1.26.2 `max_prepared_statements = 256` (handles 99.9% of API, processor, and receiving queries; cuts `scale-5k` PG backends from `104` → `~32`).
  - `KYPOST_DATABASE_SESSION_URL` → PgBouncer `pool_mode = session`, `pool_size = 16` (used exclusively by `HoldFences`, `WithLock`, `RegisterInstance`, and maintenance).
  - Recommended as **PR 6b** after PRs 1–5 land and pass UAT Run 22u, keeping pre-launch risk tightly bounded.

### 3.5 Read Replicas and Cell-Level Sharding Fit

- **Read replicas:** Because `ScopedTx` binds tenant GUCs via `SET LOCAL` inside `BEGIN READ ONLY` transactions and runs zero DDL or `search_path` switches, read-only endpoints (`List`, `conversations`, `SearchMessages`, admin usage) can cleanly target a Patroni synchronous standby in the future with LSN-stickiness (`pg_current_wal_lsn()` / short write-stickiness cookie) when a cell approaches read CPU limits. No read-replica routing is required for pre-launch.
- **Cell sharding fit (`ky-tenancy-cells-decision.md`):** Shared tables raise a single cell's database ceiling from ~1k–3k mailboxes (catalog-bound) to **25k–50k mailboxes** on CCX33, while keeping the cell sizing target at 5,000 simultaneous active users (p95 < 500 ms, p99 < 1,000 ms, drop < 0.1%). Each cell remains an independent Patroni cluster + S3 prefix; adding cells scales Krotri horizontally with zero shared-DB bottlenecks.

---

## 4. Security, Privacy, and Operational Invariants

### 4.1 Four-Layer Tenant Isolation by Construction

Moving from schema-per-user to shared tables shifts tenant isolation from `search_path` separation to relational keys. To ensure **a bug in any single Go query cannot read or mutate another tenant's data**, isolation is enforced across four independent layers:

#### Layer 1 — Structural Keys, Composite FKs, and Immutability Triggers
- Every row in `kypost_mail` carries `(org_id, mailbox_id)`; every row in `kypost_user_state` carries `(org_id, scope_id)`.
- Every child FK is composite (`FOREIGN KEY (org_id, mailbox_id, message_id) REFERENCES kypost_mail.messages (org_id, mailbox_id, id)`), making cross-tenant references impossible at the database constraint layer.
- `UNIQUE (mailbox_id)` on `mailboxes` and `UNIQUE (scope_id)` on `scopes` prevent any mailbox or scope from being claimed by a second org.
- A shared `BEFORE UPDATE` trigger on every tenant table (`forbid_tenant_rebind()`) rejects any `UPDATE` that changes `OLD.org_id`, `OLD.mailbox_id`, or `OLD.scope_id` (`RAISE EXCEPTION 'tenant scope is immutable' USING ERRCODE = '42501'`).

#### Layer 2 — Role-Separated PostgreSQL RLS (`NOBYPASSRLS`, Pure Conjunctive, Zero GUC Backdoor)
- **Role separation:**
  - `kypost_owner` (`NOLOGIN`, owns `kypost_mail`, `kypost_user_state`, all tables, triggers, and the 8 system functions below; granted to `kypost_migrator` only during migrations).
  - `kypost` (runtime application role: **`NOSUPERUSER NOBYPASSRLS`**; granted `SELECT, INSERT, UPDATE, DELETE` on tenant tables and `EXECUTE` on the 8 system functions only — **never** `CREATE`, `ALTER`, `DROP`, or table ownership).
- **Pure-conjunctive `FORCE ROW LEVEL SECURITY` on every table in `kypost_mail` and `kypost_user_state`:**
  ```sql
  ALTER TABLE kypost_mail.messages ENABLE ROW LEVEL SECURITY;
  ALTER TABLE kypost_mail.messages FORCE ROW LEVEL SECURITY;

  CREATE POLICY tenant_mailbox_iso ON kypost_mail.messages
      FOR ALL TO kypost
      USING (
          org_id     = NULLIF(current_setting('kypost.org_id', true), '')
      AND mailbox_id = NULLIF(current_setting('kypost.mailbox_id', true), '')
      )
      WITH CHECK (
          org_id     = NULLIF(current_setting('kypost.org_id', true), '')
      AND mailbox_id = NULLIF(current_setting('kypost.mailbox_id', true), '')
      );
  ```
  *(Analogous policy on `kypost_user_state.*` checking `kypost.org_id` and `kypost.scope_id`.)*
- **Why pure conjunctive (NO `OR`, NO `kypost.mode = 'system'` GUC):**
  1. **Security:** Even if an attacker achieved arbitrary SQL execution as `kypost`, they cannot escalate to a "system mode" by running `SET LOCAL kypost.mode = 'system'` — no such bypass exists. An unscoped session (`current_setting` unset or `''`) evaluates `col = NULL` → `UNKNOWN`, failing **closed** (0 rows visible on `SELECT`, `42501` error on `INSERT`/`UPDATE`/`DELETE`).
  2. **Query-plan safety:** An `OR` branch in an RLS predicate defeats PostgreSQL partition pruning and forces full-index or sequential scans. A pure `org_id = ... AND mailbox_id = ...` predicate merges directly with B-tree index quals and triggers **1-of-16 hash partition pruning** on every query.
- **Shared mailboxes:** Extra/shared mailboxes live under the **same `org_id`** as their org members (`kypost_tenancy.mailbox_members`). After authorization checks membership, `ScopedTx` binds `(org_id, extra_mailbox_id)` — identical pure-conjunctive policy, zero special cases.
- **Narrow `SECURITY DEFINER` system functions (complete, audited catalog of 8):**
  All legitimate cell-wide background operations use 8 minimal `SECURITY DEFINER` functions owned by `kypost_owner` (`SET search_path = pg_catalog, kypost_mail, kypost_user_state, kypost_tenancy; REVOKE ALL FROM PUBLIC; GRANT EXECUTE TO kypost;`). **None return message bodies, subjects, senders, headers, or user PII:**

  | # | Function | Caller | Returns / Effect (Zero PII) |
  |---:|---|---|---|
  | 1 | `kypost_mail.sys_org_usage_totals(p_org_ids TEXT[])` | `api/tenancy_storage.go` | `(org_id, total_records, total_payload_bytes)` aggregated over `status='active'` mailboxes. |
  | 2 | `kypost_mail.sys_pending_outbox_mailboxes(p_now BIGINT, p_limit INT)` | `app/native_outbound.go` | `(org_id, mailbox_id, has_due, has_active)` from partial index on `outbox_deliveries` + `outbox(sent_reserved=1)` + `outbox_feedback`. |
  | 3 | `kypost_mail.sys_dirty_mailboxes(p_since_seq BIGINT, p_limit INT)` | `processor/quiet.go` | `(org_id, mailbox_id, dirty_seq)` for poller quiet-skip. |
  | 4 | `kypost_mail.sys_due_body_tombstones(p_before BIGINT, p_limit INT)` | `mailbox/bodies.go` | `(org_id, mailbox_id, object)` expired past `BodyRetention` for S3 deletion. |
  | 5 | `kypost_user_state.sys_due_snoozes(p_now BIGINT, p_limit INT)` | `state/snoozes.go` | `(org_id, scope_id)` having `woken_at = 0 AND wake_at <= p_now`. |
  | 6 | `kypost_user_state.sys_lookup_routing_owner(p_kind TEXT, p_key TEXT)` | `api/device_auth.go`, push routes | `(org_id, scope_id)` for exact `device_id` or `subscriber_id` (caller then opens a normal `ScopedTx` for that owner). |
  | 7 | `kypost_mail.sys_purge_mailbox(p_org_id TEXT, p_mailbox_id TEXT)` | `tenancy/purge.go` | **Checks inside SQL** that a live `kypost_tenancy.org_purges` (or `purged_mailboxes`) row exists for `(p_org_id, p_mailbox_id)` before tombstoning S3 objects into `body_tombstones` and deleting mailbox rows. Fails with `42501` without a recorded purge order. |
  | 8 | `kypost_user_state.sys_purge_scope(p_org_id TEXT, p_scope_id TEXT)` | `tenancy/purge.go` | **Checks inside SQL** that a live `kypost_tenancy.org_purges` (or `purged_mailboxes`) row exists for `(p_org_id, p_scope_id)` before deleting user/mailbox state rows. Fails with `42501` without a recorded purge order. |

#### Layer 3 — Typed Go `ScopedTx` / `ScopedReadTx` Wrapper
- Every store operation enters through `dbbackend.ScopedTx(ctx, Scope{OrgID, EntityID}, fn)` (or `ScopedReadTx`).
- On PostgreSQL, `ScopedTx` pipelines `BEGIN [READ ONLY]`, `SELECT set_config('kypost.org_id', $1, true), set_config('kypost.mailbox_id', $2, true)`, and the first query via `pgx.Batch` (**0 extra network RTT**). Because `is_local = true`, Postgres unconditionally clears the GUCs on `COMMIT` or `ROLLBACK` — eliminating pooled-connection bleed across requests.
- Application SQL still includes explicit `WHERE org_id = $1 AND mailbox_id = $2` so SQLite (which has no RLS) enforces the exact same predicate and PG's planner sees constant-folded partition keys directly.

#### Layer 4 — Automated Negative Proof & Planner Verification
- **Negative RLS proof suite (`TestSharedTableRLSRejectsCrossTenant`):** Runs against real PG18 as the `NOBYPASSRLS` `kypost` role with `pool_size = 1`:
  1. Unscoped `SELECT` on every table in `kypost_mail` and `kypost_user_state` returns 0 rows; unscoped `INSERT`/`UPDATE`/`DELETE` fails with SQLSTATE `42501`.
  2. Tenant A `SELECT` / `UPDATE` / `DELETE` / `JOIN` omitting `WHERE` clauses never sees or mutates Tenant B's rows; explicit `WHERE org_id = 'B'` returns 0 rows.
  3. Pooled connection reuse (`pool_size = 1`) after committed, rolled-back, and errored Tenant A transactions cannot leak GUCs to Tenant B.
  4. `UPDATE ... SET org_id = 'B'` fails with `42501` (`forbid_tenant_rebind`).
  5. `sys_purge_mailbox` without a live `kypost_tenancy.org_purges` / `purged_mailboxes` row fails with `42501`.
- **Planner assertion (`TestSharedTablePartitionPruningAndIndexUse`):** Runs `EXPLAIN (ANALYZE, FORMAT JSON)` as `kypost` under active RLS on `messages`, `message_bodies`, `changes`, `decisions`, and `processed`, asserting exactly **1 partition scanned** (not 16) and **Index Scan** (zero `Seq Scan`).
- **CI AST lint:** Static check failing the build if any Go package references `kypost_mail.` or `kypost_user_state.` outside the `ScopedTx` store packages.

### 4.2 E2EE / Sealed Fields, Privacy, Erasure, and Audit

- **E2EE & sealed data unchanged:** `kypost_volumes.documents` (org-key AEAD), `outbox.ciphertext`, `scheduled_sends.sealed`/`summary`, `native_devices` enrollment keys, and PGP-encrypted bodies (`message_bodies.raw` / S3 objects) remain cryptographically untouched.
- **Zero-plaintext threading tokens (`thread_own`, `thread_refs`):** Derived via `HMAC-SHA256(HKDF(org_data_key, "kypost-thread-id-v1"), canonical_rfc5322_msg_id)[:16]` (in self-hosted single-tenant mode without `volumes.doc_keys`, derived from the local install secret, or left `NULL` with automatic header-parse fallback). Keyless WAL/DB inspection reveals only opaque 16-byte pseudorandom tokens, satisfying KyPost's keyless WAL-scan privacy test (`TestWALScanNoPlaintext`). Re-keying an org simply re-computes tokens for that org's messages; missing tokens (`NULL`) fall back to header parse during lazy backfill.
- **Hosted logging & IP privacy (`KROTRI_LOGGING_PRIVACY_PLAN.md`):** No raw IP addresses or PII are added to any table or log. `kypost_user_state.decisions` and `processed` maintain their documented 30-day rolling retention window (now enforced cleanly by weekly `DROP TABLE` and chunked `ctid` deletes; unparseable `at_unix = 0` legacy decision rows route to `decisions_default` so they retain legacy non-expiry behavior). `native_devices.user_agent` remains scrubbed/empty in hosted mode.
- **Erasure ("Delete everything") & 13-month address tombstones:** `tenancy/purge.go` replaces `DROP SCHEMA kypost_f_* CASCADE` with `sys_purge_mailbox` / `sys_purge_scope`:
  1. Verifies an authoritative `kypost_tenancy.org_purges` (or `purged_mailboxes`) row inside SQL, marks `mailboxes.status = 'purged'` / `scopes.status = 'purged'` as an immediate admission barrier, and records `kypost_tenancy.purged_mailboxes` + `kypost_tenancy.address_tombstones` (retained ≥ 13 months from tombstoning).
  2. Moves every `bodies.object` for that mailbox into `kypost_mail.body_tombstones` with `at = 0` (immediate S3 sweep eligibility). Because `body_tombstones` and `body_orphans` intentionally carry **no FK to `mailboxes`**, they survive parent deletion until `SweepBodies` confirms S3 deletion and deletes each tombstone via `ScopedTx(org_id, mailbox_id)`.
  3. Explicitly deletes all child rows (`bodies`, `outbox*`, `message_bodies`, `messages`, `changes`, `folders`, `labels`, `mailbox_dirty`, `kypost_user_state.*`) and then deletes the `mailboxes` and `scopes` parent rows in the same transaction — leaving zero user PII in `kypost_mail`/`kypost_user_state` while `kypost_tenancy.purged_mailboxes` + `org_purges` block admission and survive backup restore.
- **Audit fail-closed:** `kypost_state.backup_audit`, `kypost_ingress.org_block_audit`, and `kypost_ingress.forward_audit` remain in their fixed root schemas with unchanged fail-closed behavior.

### 4.3 Backups, Restore, Org Moves Between Cells, and Self-Hosted Mode

- **Hosted backups (`pgBackRest`):** Reducing `PGDATA/base/<dboid>/` from 309k–30.9M files to ~950 files slashes `pgBackRest` manifest size, checkpoint `fsync` jitter, and backup/restore wall time by an order of magnitude while keeping continuous WAL PITR identical.
- **Self-hosted backups (`kycap/3` + `restic`):** `backend/internal/backup/postgres.go` (`ImportDatabases` / export) adapts to read/write `kypost_mail` and `kypost_user_state` sliced by `(org_id, mailbox_id)` / `(org_id, scope_id)`. Existing `kycap/3` capsules (holding per-user SQLite `mailbox.db`/`state.db` files) remain 100% restorable into a `shared_v2` PostgreSQL database via the same mapping layer as the migration tool.
- **Org moves between cells (`ky-launch#23`):** Shared tables make cross-cell org moves dramatically simpler and safer than moving `2N` hashed schemas:
  1. Set `kypost_tenancy.orgs.state = 'moving'` (returns `503 Retry-After` for writes to that org; MX defers `451`).
  2. Stream `COPY (SELECT ... FROM <table> WHERE org_id = $1) TO STDOUT (FORMAT binary)` across `kypost_mail`, `kypost_user_state`, `kypost_volumes`, `kypost_tenancy`, `kypost_native_authority`, `kypost_ingress`, and `kypost_state` into the destination cell.
  3. Copy S3 objects under `<src_cell>/<org>/` → `<dst_cell>/<org>/` and rewrite `bodies.object` prefix inside the destination import transaction.
  4. Verify exact per-table row counts + SHA-256 content digests; atomically flip cell routing in KyIdentity/ingress; purge source org rows after soak.
- **Self-hosted single-tenant mode:** Public images keep multi-tenant mode disabled. **Recommended path:** use the **same logical schema** (`org_id = 'local'`, `mailbox_id = <user/mailbox id>`) in both single-tenant SQLite and PostgreSQL (one SQL query set, zero dual-adapter drift, seamless SQLite → Postgres `migrate-to-postgres`). Existing self-hosted SQLite installs stay single-file per user or run a one-time local schema upgrade on startup (flagged in Owner Question #1).

---

## 5. Pre-Launch Migration Plan

### 5.1 Strategy: Short Maintenance Window (Not Dual-Write)

Pre-launch, there are zero paying customers on hosted Krotri; only UAT (`heuc1-uat`, 1,001 `lt21u` orgs) and staging have data, and fresh production cells will bootstrap directly on `shared_v2` with **0 minutes of migration**. An online dual-write/shadow-read migration would add months of complex code and bug surface for no user benefit. A **short maintenance window** running a single idempotent, resumable, checksum-verified CLI command (`kypost-server migrate-shared-tables`) is faster, simpler, and provably lossless.

### 5.2 Execution Steps (`kypost-server migrate-shared-tables`)

1. **Live Pre-Flight (`--check`, read-only, before window):**
   - Verifies PostgreSQL ≥ 18, `kypost_owner` / `kypost` role separation (`kypost` is `NOSUPERUSER NOBYPASSRLS`), and free PG disk headroom ≥ 2.5× current `kypost_f_*` total relation size.
   - Maps every settled `kypost_catalog.stores` entry (`kind IN ('mailbox', 'state')`, excluding root `state/state.db`) to its authoritative `(org_id, mailbox_id|scope_id)` via `kypost_tenancy.user_orgs` + `kypost_native_authority.mailboxes`. Fails closed on any unmapped or orphaned schema.
   - **31-table emptiness guard:** Queries all 31 root-only tables across every per-user `state.db` schema and **aborts loudly** if any row exists in any of them (guarantees zero silent data loss).
2. **Pre-Window Backup:** Take and verify a full `pgBackRest` backup (and verify WAL archiving is healthy).
3. **Enter Maintenance Window:**
   - Scale `kypost` API, daemon, and receiving pods to `0` (Maddy MX holds inbound mail cleanly with `451` temporary deferral — zero mail loss).
   - Confirm zero active `kypost` write sessions in `pg_stat_activity`.
4. **Create Target Schemas (`kypost_owner`):**
   - Apply `kypost_mail`, `kypost_user_state`, RLS policies, 8 `SECURITY DEFINER` functions, and `kypost_migration.progress` checkpoint table:
     ```sql
     CREATE TABLE kypost_migration.progress (
         store_path   TEXT PRIMARY KEY,
         legacy_schema TEXT NOT NULL UNIQUE,
         kind         TEXT NOT NULL CHECK (kind IN ('mailbox', 'state')),
         org_id       TEXT NOT NULL,
         entity_id    TEXT NOT NULL,
         state        TEXT NOT NULL CHECK (state IN ('pending', 'copied', 'verified')),
         row_counts   JSONB NOT NULL DEFAULT '{}',
         content_sha256 TEXT NOT NULL DEFAULT '',
         updated_at   BIGINT NOT NULL
     );
     ```
5. **Resumable Parallel Server-Side Copy (`--workers=4` on CX33, `--workers=8` on CCX33):**
   - Seed `kypost_migration.progress` with all mapped legacy schemas (`ON CONFLICT DO NOTHING` so `--resume` skips already-`verified` schemas).
   - Each worker claims one `pending` schema and copies all tables in **one transaction** using server-side `INSERT INTO kypost_mail.<table> SELECT ... FROM <legacy>.<table> ON CONFLICT DO NOTHING` — **zero row payloads cross the network to Go**:
     - For `mailbox`: populates `mailboxes` (computing `next_message_id = COALESCE(MAX(id), 0) + 1`, `next_change_rev = COALESCE(MAX(revision), 0) + 1`, preserving exact `stamp`, `usage`, `identity`, `namespace`, `reference_generation`), splits `messages` (`body_state` = `1` if `raw` non-empty, `2` if `bodies` row exists, else `0`; `size_bytes` = `COALESCE(length(raw), bodies.size, 0)`; `is_pgp` detected from inline headers/content-type) + `message_bodies` (inline `raw` only), and copies all remaining 17 tables (`folders`, `labels`, `changes`, `incoming_replacements`, `shared_reads`, `imported`, `import_verdicts`, `receipts`, `outbox*`, `bodies*`, `message_junk_*`) verbatim.
     - For `state`: populates `scopes` (extracting typed `meta` columns, `next_decision_id = COALESCE(MAX(id), 0) + 1`, `next_correction_rowid = COALESCE(MAX(rowid), 0) + 1`), copies remaining `meta` keys to `scope_meta`, and copies all 11 active tables verbatim (`decisions` routes automatically into the matching weekly partition; `at_unix` coalesced to `0` if `NULL`).
   - **Threading token backfill:** Inline messages (`body_state = 1`) can have `thread_own`/`thread_refs` populated either in a fast post-copy worker pass (inside the window for UAT, < 15 s) or asynchronously online after cutover (messages with `thread_own IS NULL` fall back transparently to header parsing until backfilled, so large migrations never stall the maintenance window on S3 reads!).
6. **Per-User / Per-Mailbox Verification (`--verify-only` also runnable independently):**
   - For every migrated schema, runs a verification query comparing **exact per-table row counts** AND an **order-independent SHA-256 content digest** (`encode(sha256(string_agg(row_hash, '' ORDER BY pk)), 'hex')` over every primary key and canonical column digest — including `sha256(raw)` for `message_bodies` and `sha256` for `bodies`) between `<legacy>.*` and `kypost_mail`/`kypost_user_state WHERE org_id = $1 AND entity_id = $2`.
   - Verifies `mailboxes.records` and `mailboxes.payload_bytes` match legacy `usage` exactly.
   - Marks `kypost_migration.progress.state = 'verified'`. Any single mismatch aborts cutover with a full diff report.
7. **Cutover Fence & Deploy:**
   - Verify `SELECT count(*) FROM kypost_migration.progress WHERE state <> 'verified'` is `0`.
   - Record `storage_layout = 'shared_v2'` in `kypost_state.meta` (fail-closed startup guard: `shared_v2` binaries refuse to boot on an unmigrated DB, and legacy binaries refuse to boot once `shared_v2` is recorded).
   - Revoke `USAGE` on legacy `kypost_f_*` schemas from runtime role `kypost` (so no code path can accidentally touch them during soak, while preserving them intact for instant rollback).
   - Deploy `shared_v2` KyPost image + revert `ky-kubernetes` PgBouncer `server_lifetime=1` → `3600`, and scale pods back up.
8. **Rollback Paths:**
   - **Pre-cutover / zero-write rollback (< 10 seconds):** Keep pods scaled to `0` (or scale back to `0` before enabling traffic), restore `USAGE` on `kypost_f_*`, delete `storage_layout` from `kypost_state.meta`, `DROP SCHEMA kypost_mail, kypost_user_state, kypost_migration CASCADE`, and redeploy the previous image. Legacy `kypost_f_*` schemas were **never written to or dropped**.
   - **Post-cutover rollback (after live writes):** Restore the pre-window `pgBackRest` snapshot (acceptable for UAT/staging; production launches cleanly on `shared_v2` with zero legacy schemas).
9. **Post-Soak Legacy Schema Drop (`--drop-legacy --confirm`):**
   - After a 24–72 h soak and green UAT Run 22u, run `kypost-server migrate-shared-tables --drop-legacy --confirm`, which drops legacy `kypost_f_*` schemas in **throttled batches of 20 schemas with 500 ms pauses**, deletes their obsolete rows from `kypost_catalog.stores`, drops `kypost_migration`, and runs `VACUUM ANALYZE pg_catalog.pg_class, pg_catalog.pg_attribute, pg_catalog.pg_index, pg_catalog.pg_depend`.

### 5.3 UAT Rehearsal (1,001 `lt21u` Orgs) and Timing Estimates

| Environment / Dataset | Legacy Schemas | Data Size | `--check` (live) | Maintenance Window (Copy + Verify + Cutover) | Throttled Legacy Drop (online, post-soak) |
|---|---:|---:|---:|---:|---:|
| **UAT (`heuc1-uat`, 1,001 `lt21u` orgs)** | ~2,000 | ~1–2 GiB | ~15 s | **~1–2 minutes** (4 workers) | ~50 s (100 batches × 500 ms) |
| **Hypothetical 10k Mailboxes (CCX33)** | 20,000 | ~100 GiB | ~2 min | **~15–20 minutes** (8 workers, async `thread_*` S3 backfill) | ~8 min (1,000 batches × 500 ms) |
| **Fresh Production Cell Launch** | 0 | 0 | N/A | **0 minutes** (bootstraps natively into `shared_v2`) | N/A |

**UAT Run 22u acceptance gate (rehearsing migration + load):**
1. Run `migrate-shared-tables --check`, execute the maintenance window on `heuc1-uat` against all 1,001 existing `lt21u` orgs (verifying 100% row counts & SHA-256 digests), and exercise the < 10 s rollback drill on a staging snapshot first.
2. Re-run the stress test (`300 → 1,000` active users on CX33; `5,000` active users on CCX33 `scale-5k`) with `server_lifetime = 3600` restored:
   - KyPost per-backend `RssAnon` plateaus **≤ 18 MiB**; zero OOMs.
   - Directory-sync provisioning burst of 1,000 accounts: **0 `uncertain` timeouts** (p99 < 250 ms).
   - Idle DB call rate across 1,000+ users: **< 10 calls/s** (down from 1,028/s).
   - Cell SLO met: **p95 < 500 ms, p99 < 1,000 ms, drop < 0.1%**.

---

## 6. Risks and Mitigations

| Risk | Likelihood / Impact | Concrete Mitigation |
|---|---|---|
| **RLS predicate defeats partition pruning or index scan** | Medium / High | Policy is strictly pure-conjunctive (`org_id = ... AND mailbox_id = ...`) with zero `OR` branches; `EXPLAIN (ANALYZE, FORMAT JSON)` CI test asserts 1-of-16 partition scan and zero `Seq Scan` as `NOBYPASSRLS` `kypost` role. |
| **Partition-key uniqueness trap on `processed`** | Prevented by design | Do **not** range-partition `processed` by `seen_at` (would break cross-week dedup). Keep 16-way `HASH(scope_id)` with `PRIMARY KEY (org_id, scope_id, message_id)` + chunked `ctid` deletes. |
| **Hot-row contention on `mailboxes` / `scopes` counters** | Low / Medium | A single mailbox's mutations are already serialized per mailbox (`MailboxWrite`); `fillfactor = 50` + unindexed counter/usage/stamp columns keep updates 100% HOT; pure `seen`/`starred` flag flips do not touch `mailboxes` at all. |
| **`SECURITY DEFINER` privilege escalation** | Low / Critical | Catalog strictly capped at 8 audited functions; every function pins `SET search_path = pg_catalog, ...`, returns zero PII/mail content, and `sys_purge_*` verifies an authoritative `kypost_tenancy` purge record inside SQL. Reviewed by Daybreak Blue council. |
| **Migration catalog lock storm during `DROP SCHEMA`** | Medium / Medium | Never drop `2N` schemas in one transaction; drop in throttled 20-schema batches with 500 ms pauses after soak, followed by `VACUUM ANALYZE pg_catalog.*`. |
| **Hetzner S3 750 req/s limit at `64 KiB` threshold** | Low / Medium | Eliminating `/api/inbox/conversations` N+1 S3 GETs (Section 3.1 #4) and `SearchMessages` PGP S3 GETs (#5) saves far more S3 requests than lowering 128 KiB → 64 KiB adds (~100–200 req/s at 5k active users). Keep `KYPOST_BODY_OBJECT_THRESHOLD` env-tunable. |
| **Self-hosted SQLite regression** | Medium / Medium | Keep `org_id = 'local'` single logical schema so SQLite and Postgres share the same SQL and tests; run full SQLite + Postgres test matrix in CI before removing legacy code in PR 6a. |
| **Missing `decisions` weekly partition at week rollover** | Low / High | Pre-create 4 weeks ahead + attach a `decisions_default` safety partition + alert if lookahead drops below 2 weeks so writes never fail even if the maintenance loop stalls. |

---

## 7. Phased Pre-Launch Build Plan

Sized for a pre-launch timeline (~2–3 weeks of focused engineering + Daybreak Blue council passes, ≤ 3 rounds/PR per owner rule). PRs 1–5 are the **launch-blocking core**; PR 6 is post-cutover cleanup and optional transaction-mode pooling.

| PR | Scope & Deliverables | Daybreak Council? | Required Verification & Tests |
|---|---|---|---|
| **PR 1: Foundation, DDL, Roles & RLS** | `kypost_mail` + `kypost_user_state` DDL migrations, `kypost_owner` / `kypost` role bootstrap, pure-conjunctive `FORCE RLS`, `forbid_tenant_rebind` triggers, 8 `SECURITY DEFINER` functions, `dbbackend.ScopedTx` / `ScopedReadTx` + `MailboxWrite` / `UserStateWrite` scopes, `storage_layout` fence. | **Yes (Daybreak Blue)** — tenancy, RLS, `SECURITY DEFINER` | `TestSharedTableRLSRejectsCrossTenant` (`NOBYPASSRLS`, `pool_size=1`), `TestSharedTablePartitionPruningAndIndexUse` (`EXPLAIN JSON`), `TestSysPurgeRequiresOrder`, CI AST lint. |
| **PR 2: `kypost_mail` Store & Hot-Path Fixes** | Shared-table `mailbox.Store` behind `shared_v2` layout: `mailboxes` counters + usage triggers + `mailbox_dirty`, split `message_bodies` (LZ4), `body_state`/`size_bytes`/`is_pgp`, `List` without `raw`/subquery, `ListLabels` fix, `SearchMessages` `is_pgp` skip + batch body fetch, 3-`INSERT` `PrepareAccount`. | **Yes (Daybreak Blue)** — core mail store, concurrency | Full `internal/mailbox` + `internal/api` + `internal/processor` suite on PG18 `shared_v2`, HOT-update verification (`pg_stat_user_tables.n_tup_hot_upd`), concurrent `Append`/flag/outbox race tests. |
| **PR 3: `kypost_user_state` Store & O(1) Sweeps** | Shared-table `state.Store` (12 active tables + `scopes` + `scope_meta`), weekly `decisions` partition manager + `processed` chunked retention, collapsed `api/auth_pg.go` & `sso/native_admission_pg.go` (retire `heldAdmissions`), O(1) `ReadUsageMany`, `HasPendingOutboundMany`, `SweepBodies`, `DueSnoozes`, device/subscriber DB lookup, 3 s directory-sync fence budget (`503`). | **Yes (Daybreak Blue)** — auth/admission, tenancy | `internal/state`, `internal/sso`, `internal/api` suites on PG18 `shared_v2`, 1,000-account burst provisioning test (0 `uncertain`), idle DB call counter test (< 10/s). |
| **PR 4: HMAC Threading Tokens & 64 KiB S3 Default** | Org-keyed `HKDF-SHA256` 16-byte `thread_own`/`thread_refs` populated on append/import + async lazy backfill; update `api/conversations.go` to read tokens with 0 S3 GETs; configurable `KYPOST_BODY_OBJECT_THRESHOLD` (hosted default `64 KiB`). | **Yes (Daybreak Blue)** — key derivation, privacy | `TestWALScanNoPlaintext` (verify zero plaintext `Message-ID`s in WAL/DB), `TestConversationsZeroS3Reads`, threshold boundary & mixed-state (`body_state=1,2`) tests. |
| **PR 5: Erasure, Backup/Org-Move, Migration CLI & UAT Proof** | Update `tenancy/purge.go` to `sys_purge_*`, update `backup/postgres.go` (`kycap/3` + cell org-move export/import), implement `kypost-server migrate-shared-tables` (`--check`, resumable workers, SHA-256 verifier, `--drop-legacy`), `ky-kubernetes` PR reverting `server_lifetime=1` → `3600`. | **Yes (Daybreak Blue)** — erasure, migration | Migration round-trip + forced-crash `--resume` test, tampered-row verifier rejection test, 13-month tombstone + post-restore erasure survival test, **UAT 1,001-org migration rehearsal + Run 22u acceptance pass**. |
| **PR 6a/6b: Cleanup & Optional Transaction Mode** *(post-cutover)* | **6a:** Remove legacy `kypost_f_*` runtime code & `MaxSchemasPerConn` churn; finalize self-hosted SQLite v2 parity. **6b:** Dual-DSN PgBouncer `pool_mode=transaction` (`max_prepared_statements=256`) + `pool_mode=session` (`pool_size=16`) for `HoldFences`/`WithLock`. | **6a:** Low-risk cleanup; **6b:** Daybreak Blue (pooling/locking) | Full self-hosted SQLite + Postgres CI matrix; `scale-5k` 5,000-user load verification at ~48 KyPost PG backends. |

---

## 8. Cross-Suite Hosted Database Survey & Follow-Ups

Every sibling hosted application was inspected on disk (`/home/yoshi/git/busnes.app/*`) for per-user/per-tenant schemas and Run 21u stress-test DB hazards. **None of the six sibling apps use per-user or per-tenant schemas** — all six already use a single shared schema keyed by `org_id`/`tenant_id` (or Vaultwarden's shared UUID-keyed tables). Separate follow-up tickets (outside this KyPost spec) are listed below:

| App (Repo) | Current Schema Layout | Per-Tenant Schema Hazard? | Observed Efficacy / Run 21u Follow-Ups |
|---|---|---|---|
| **KyIdentity** (`KyIdentity-server`) | Single shared PG schema (`org_id`-keyed; `pgxpool`). | **No.** | (1) Verify per-backend RSS (26 MiB/conn = 475 MiB across 18 backends in Run 21u) stabilizes after `#140` `server_lifetime=300`; (2) atomic pool saturation above ~40 sign-ins/s; (3) cross-zone pod RTT between API and DB; (4) residual global writer lock on `alerts`/logout-delivery. |
| **KyNotes** (`kynotes-server`) | Single shared PG schema (`org_id`-keyed, `pgdialect` + per-org advisory locks). | **No.** | (1) **Critical Run 21u bug:** returned **72× HTTP 401 instead of 503** during DB failover (signing active users out); (2) audit remaining `pgdialect` writer lock gate (`0x4b79_4e6f_0001`); (3) tune per-replica DB admission queue and monitor `SweepOrphanObjects` at scale. |
| **KyDrive** (`KyDrive-server`) | Single shared PG schema (`org_id`-keyed, `volumes`/vault + S3). | **No.** | (1) **Critical Run 21u bug:** returned **67× HTTP 401 instead of 503** during DB failover; (2) PG pool defaults to `SERIALIZABLE` (SSI retry overhead; `perf/scale-5k-users` moving vault writes to `READ COMMITTED`); (3) replace cell-wide upload-completion advisory lock with per-org/per-upload lock. |
| **KyCalendar** (`KyCalendar`) | Single shared PG schema (`org_id`-keyed; returned 503 cleanly on failover). | **No.** | (1) Move feed sealing outside per-org advisory lock (`C1/H2`); (2) audit dual-org cross-org invitation lock ordering; (3) keep session-mode PgBouncer pin (or dual-DSN split) for `Serialized`/`WithLock`. |
| **KyMessages** (`KyMessages-Native`) | Single shared PG schema (`org_id`-keyed + `LISTEN/NOTIFY`). | **No.** | (1) **Critical Run 21u bug:** returned **81× HTTP 401 instead of 503** during DB failover; (2) process-wide `syncMu` + `sso_generation(1)` contention during directory/revocation bursts; (3) ensure `LISTEN/NOTIFY` stays pinned on a dedicated session connection per pod. |
| **KyVault** (`ky-vault-backend`, Vaultwarden fork) | Single shared PG schema (Diesel, UUID/org-keyed; already supports `DATABASE_LISTEN_URL` split). | **No.** | (1) Excluded from Run 21u — qualify under authenticated stress load before launch; (2) `DATABASE_MAX_CONNS = 2` in `standard` sizing likely too low under concurrent vault syncs. |
| **Cluster HA** (`ky-kubernetes` Patroni) | Cell Patroni cluster (`heuc1-db-*`). | N/A | **Run 21u HA blocker:** Patroni rewind role lacked `CONNECT` on `postgres`, preventing sync standby rejoin after OOM failover. Apply and verify `cell/db-a/patroni-rewind-grants.sql` on every cell. |

---

## 9. Open Questions for the Owner

1. **Self-hosted single-tenant SQLite schema parity:** Should self-hosted single-tenant SQLite adopt the same `shared_v2` logical schema (`org_id = 'local'`) so KyPost maintains a single SQL codebase across SQLite and PostgreSQL, or keep a legacy SQLite query adapter?
   - **Recommended:** **Adopt the same logical schema (`org_id = 'local'`)** on both SQLite and PostgreSQL (one SQL query layer, zero dual-code drift, trivial SQLite → Postgres migration; automatic one-time local SQLite upgrade on startup for self-hosters).
2. **PostgreSQL role separation (`kypost_owner` vs. `kypost` `NOBYPASSRLS`):** Approve splitting DB credentials so runtime pods connect as `kypost` (`NOSUPERUSER NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` and only the 8 audited `SECURITY DEFINER` system functions, while migrations run as `kypost_owner`?
   - **Recommended:** **Yes.** Without role separation (`NOBYPASSRLS`), RLS is bypassed by the table owner and provides no defense-in-depth against a query bug or SQL injection.
3. **Hosted S3 `ObjectThreshold` default (`64 KiB` vs. `128 KiB`):** Should hosted multi-tenant mode lower the default S3 spill threshold from `128 KiB` to `64 KiB` (configurable via `KYPOST_BODY_OBJECT_THRESHOLD`) to match Hetzner Object Storage's exact 64 KiB minimum billable size and trim PG NVMe by ~30–40%?
   - **Recommended:** **Yes, `64 KiB` default in hosted mode** (with env override), paired with PR 4's threading-token and `is_pgp` fixes so S3 request rates stay well under Hetzner's 750 req/s cap.
4. **Launch partitioning scope (16-way hash + weekly `decisions` range):** Approve shipping fixed 16-way `HASH(mailbox_id)` partitioning on `messages`/`message_bodies`/`changes`, 16-way `HASH(scope_id)` on `processed`, and weekly `RANGE(at_unix)` on `decisions` from day one (as opposed to adding partitioning post-launch)?
   - **Recommended:** **Yes, from day one.** Changing an unpartitioned table to partitioned later requires a full table rewrite under lock; fixed 16-way hash + weekly range adds only ~58 child relations (~220 KiB `RelCache`) while eliminating future rewrites and giving instant zero-bloat 30-day `decisions` drops.
5. **PgBouncer transaction-mode dual-DSN timing (PR 6b):** Should PgBouncer transaction mode (`KYPOST_DATABASE_URL` transaction pool + `KYPOST_DATABASE_SESSION_URL` session lock pool) ship **after** PRs 1–5 cutover and UAT Run 22u, or be pulled into the pre-launch core?
   - **Recommended:** **Ship after PRs 1–5 (PR 6b).** Shared tables on `session` mode (with `server_lifetime=1` reverted) already hold 104 `scale-5k` backends under ~1.5 GiB total RAM and pass the 5,000-user cell SLO; staging PR 6b separately reduces pre-launch blast radius.
6. **Launch gate on PRs 1–5 + UAT rehearsal:** Confirm that hosted Krotri launch is gated on PRs 1–5 merging, migrating UAT's 1,001 `lt21u` orgs cleanly, and passing Run 22u acceptance gates (so production cells launch natively on `shared_v2` with zero post-launch data move)?
   - **Recommended:** **Yes.** Directly satisfies the owner directive to avoid a post-launch data move.
7. **Parallelizing sibling Run 21u fixes (`401 → 503` on DB failover + Patroni rewind grant):** Confirm whether the coordinator should spin up parallel follow-up PRs for KyNotes/KyDrive/KyMessages returning HTTP 401 on DB failover (220 false sign-outs in Run 21u) and verifying `patroni-rewind-grants.sql` on every cell while KyPost PRs 1–5 execute?
   - **Recommended:** **Yes, in parallel.** Those three `401 → 503` fixes and the Patroni rewind grant are small, independent, and high-severity HA blockers for launch.
