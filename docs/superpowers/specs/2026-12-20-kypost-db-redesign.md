# KyPost Database Redesign (Shared Tables, Pre-Launch)

- **Date:** 2026-12-20 (Final — owner-approved)
- **Status:** Approved by owner (2026-12-20 16:20Z) after Daybreak Blue Council Rounds 1–3 (no code, schema, or deployment changes in this PR)
- **Pinned baseline:** `Busnes-app/KyPost-Server` `origin/main` (`9622a0c9`, including `#931`); `Busnes-app/ky-kubernetes` `origin/master` (`a4a40d2d`, including `#140`)
- **Primary evidence (measured facts):** `~/.local/state/load-tests/2026-12-19-uat-max/REPORT.md` (Run 21u), `Busnes-app/KyPost-Server#931` (1,000-schema PG18 benchmark), `Busnes-app/ky-kubernetes#140`, `docs/agents/product-decisions.md`, `KROTRI_LOGGING_PRIVACY_PLAN.md`
- **Numbers convention:** Every metric derived from Run 21u, `#931`, or direct code inspection is labeled **measured**; every projected post-redesign metric is labeled **modeled estimate** or **target** and mapped to an executable benchmark/test in Section 7.2.

---

## Executive Summary

The hosted UAT stress test (Run 21u, 20 Dec 2026) exposed a structural scaling defect in KyPost's PostgreSQL layout: storing each user and extra mailbox in its own pair of PostgreSQL schemas (`kypost_f_<hash>` for `mailbox.db` and `state.db`) causes unbounded per-backend `RelCache`/`CatCache` growth (**measured:** ~204 KiB per touched schema, ~0.2% freed by `DISCARD ALL`), which OOM-killed the CX33 Patroni leader at 300 active users. Merged stopgaps (`KyPost-Server#931` + `ky-kubernetes#140`) bound backend RAM only by continuously killing and re-forking pooled connections (`server_lifetime=1`), leaving linear `O(N)` catalog growth, millions of Linux directory entries in `PGDATA/base/<dboid>/`, zero prepared-statement reuse, `O(N)` daemon sweeps, and DDL lock contention during provisioning.

**Recommendation:** Before Krotri launch, consolidate the `2N` dynamic `kypost_f_*` schemas into **two fixed shared schemas** — **`kypost_mail`** (21 logical tables; 32-way (see Section 9, decision 4) `HASH(mailbox_id)` partitioning on `messages`, `message_bodies`, and `changes`) and **`kypost_user_state`** (13 logical tables, dropping 31 unused root-table clones; weekly `RANGE(at_unix)` partitioning on `decisions` and target 16-way `HASH(scope_id)` partitioning on `processed`) — plus a private **`kypost_rls`** capability-key schema, while keeping the 7 fixed `O(1)` install-wide schemas structurally intact and **hardening their runtime privilege & RLS boundaries** (inventorying all 110 fixed-schema tables in §1.2A and §4.1).

Tenant isolation is enforced **by construction** across four layers without trusting session-settable GUCs (full DB-tier containment against arbitrary SQL on a runtime `kypost` connection holds once **both** the new shared schemas and the fixed-schema privilege/RLS hardening in PR 1 land):
1. Structural composite `(org_id, mailbox_id)` / `(org_id, scope_id)` keys, composite FKs (`ON DELETE RESTRICT`), and write-once immutability triggers (`forbid_tenant_rebind`).
2. **Capability-bound, role-separated `FORCE ROW LEVEL SECURITY`:** non-superuser roles split by trust boundary (`kypost_owner` table owner, `kypost_sysfn` minimal-grant `SECURITY DEFINER` owner, `kypost` `LOGIN NOBYPASSRLS` API runtime role with PG18 `idle_in_transaction_session_timeout = 15s < statement_timeout = 30s < transaction_timeout = 60s`, plus dedicated `kypost_receiving` and `kypost_purge` workload roles that `kypost` cannot assume). RLS policies **never** trust raw `current_setting('kypost.*')` values; each policy clause evaluates a single composite-returning call `(org_id, mailbox_id) = (SELECT v.org_id, v.mailbox_id FROM kypost_rls.verified_mailbox_cap() AS v)` (1 verifier call per `SELECT`/`INSERT`/`DELETE`, ≤ 2 per `UPDATE`) verifying a short-lived HMAC-SHA256 capability (55 s minted TTL, 60 s hard verifier ceiling, exact `timestamptz` comparison with zero `floor()` slack, documented ≤ 30 s single-statement in-flight window) against `pg_catalog.statement_timestamp()` using a key in `kypost_rls.scope_keys` unreadable by `kypost`. Fixed-schema per-tenant tables are similarly protected: raw ingress tables (`kypost_ingress.deliveries`/`sealed`/`archived`/etc.) are revoked from `kypost` (restricted to `kypost_receiving`), per-tenant fixed tables get capability-bound `FORCE RLS`, and purge authorization (`org_purges`/`org_purge_members` + `sys_purge_*`) is revoked from `kypost` and gated by Ed25519-signed purge orders (`sys_authorize_purge`) + `kypost_purge`.
3. Typed Go `ScopedTx` / `ScopedReadTx` signing short-lived per-transaction capabilities and pipelining `SET LOCAL` + query in zero extra RTTs, alongside explicit `WHERE` predicates for SQLite parity.
4. Automated negative tests (explicitly including `kypost` forging another tenant's GUCs, reading another tenant's ingress delivery, forging purge records, and deleting parent rows), prepared-plan/generic-plan partition-pruning `EXPLAIN` gates, and CI AST lint.

In parallel, this redesign fixes seven hot-path efficacy bottlenecks: splitting cold `raw` bodies out of `messages` for HOT flag updates (with a complete `mailbox_dirty` consumer/mutation-class contract), eliminating up to 1,000 N+1 SQL/S3 reads per `/api/inbox/conversations` call via versioned org-keyed HMAC threading tokens, skipping PGP bodies before S3 fetch in `SearchMessages`, querying `labels` directly in `ListLabels`, replacing `PrepareAccount` DDL storms with 3 `INSERT`s, collapsing auth/admission into single prepared batches, and eliminating `O(N)` idle sweeps. Total DB objects stay **constant at ~1,050 `pg_class` entries (~955 physical files)** regardless of tenant count, with a modeled target of **~8–14 MiB** backend RSS. Pre-launch migration runs under a complete end-to-end Phase A time budget (20 min hard ceiling on UAT / 46 min B5-calibrated target ceiling on a 100 GiB cell, including fencing, bounded metadata/ACL verification, acceptance, and rollback reserve), enumerates and fences every write-capable DB principal at the PostgreSQL permission layer for all of Phase A, and enables bounded **RPO = 0 rollback (~30 s–2 min)** without a full-source re-hash.

A cross-suite survey confirms **KyPost is the only hosted app using per-user schemas**; all six sibling hosted apps already use single shared schemas keyed by `org_id`/`tenant_id` (their separate Run 21u follow-ups are listed in Section 8 under their own independent repo gates).

---

## 1. Problem Statement, Evidence, and Current Schema Map

### 1.1 Measured Run 21u OOM Failure and Stopgap Limits

During UAT Run 21u (`~/.local/state/load-tests/2026-12-19-uat-max/REPORT.md`), the Patroni leader `heuc1-db-fsn1-1` (Hetzner CX33, 4 vCPU, 7.7 GiB RAM, live `shared_buffers = 2.5 GB` vs `2 GB` in `postgresql-sizing.conf`, `work_mem = 16 MB × hash_mem_multiplier = 2`, `max_connections = 300`, no swap) hit kernel OOM at 03:11:08Z under 300 concurrent active users (**all numbers below are measured**):

- **Kernel OOM victim:** a `kypost@kypost` PostgreSQL backend holding **320 MiB private RSS** (+1.4 GiB shared buffers). Across 118 backends, PostgreSQL private RSS totaled ~5.0 GiB.
- **Post-failover idle footprint:** 15 minutes after failover to `heuc1-db-nbg1-1`, with no active load, KyPost's 37 session-mode backends still held **1.16 GiB private RSS** (largest 109 MiB and climbing); KyIdentity's 18 held 475 MiB (~26 MiB/backend); all other apps totaled < 100 MiB.
- **Root cause:** PostgreSQL allocates per-backend `RelCache`/`CatCache` entries in `CacheMemoryContext` for every distinct relation/schema touched and never releases them until backend exit (`DISCARD ALL` frees ~0.2%). On UAT (~1,000 test users), KyPost created ~1,007 schemas (`2N` per-user schemas + 7 fixed schemas).
- **Controlled PG18 reproduction (`KyPost-Server#931`):** Against 1,000 dynamic schemas (500 mailbox + 500 state) over 16 pooled connections running 4,000 concurrent requests:
  - Single long-lived backend `RssAnon` grew from **2.98 MiB → 203.57 MiB** (~204 KiB/schema; 250–320 MiB under full write traffic).
  - Unbounded 16-connection pool reached **1,083.4 MiB** total (climbing toward 3.2+ GiB), p95 **27.4 ms**, p99 **103.4 ms**, elapsed 5.232 s.
  - With stopgap `#931` (`KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN=64`, `KYPOST_DATABASE_MAX_CONN_LIFETIME=5m`, `MaxConnIdleTime=1m`) + `ky-kubernetes#140` (PgBouncer `server_lifetime=300`, `server_idle_timeout=60`, `kypost` per-DB `server_lifetime=1`): 16-connection pool bounded flat at **155.3 MiB** (max 13.2 MiB, cap 17.4 MiB), p95 **24.1 ms**, p99 **37.6 ms**.

**Additional measured Run 21u KyPost failures from the same layout:**
1. **Directory-sync provisioning cliff:** 216 of 1,001 `lt21u` test accounts stalled > 5 s and parked in `uncertain` during concurrent burst provisioning because `PrepareAccount` executes full DDL for 2 schemas (65 tables, 113 indexes, 11 triggers, 309 catalog files) under `pg_catalog` lock contention.
2. **Idle background churn:** KyPost generated **1,028 DB calls/s while completely idle** across 1,000 users due to per-schema probing (`HasPendingOutboundMany`, `StoreStamps`, `ReadUsageMany`, device/subscriber rescans).

**Why `#931`/`#140` is only a pre-launch stopgap:**
- **Connection fork storm:** `server_lifetime = 1` continuously destroys/forks PG backends under load, defeating prepared statement reuse and plan caching.
- **Unbounded catalog & filesystem growth:** At 10k mailboxes/cell, `2N` schemas create **3.09M files in one Linux directory** (`PGDATA/base/<dboid>/`) and ~18M `pg_attribute` rows (~3.8 GiB `pg_catalog`). At 100k mailboxes, 30.9M files break ext4 HTree/inode scaling, `pgBackRest`, `pg_upgrade`, and autovacuum.
- **Linear migration time:** Any DDL change must iterate `2N` schemas (`ensurePGSchemaPatch`), turning milliseconds into hours.

### 1.2 Exact Current Schema Map (`origin/main` `9622a0c9`)

Verified directly from `backend/internal/tenancy/inventory_test.go`, `dbbackend/dbbackend.go`, `state/pg_schema.go`, `mailbox/pg_schema.go`, `ingress/pg_schema.go`, `sso/authority_postgres.go`, `tenancy/tenancy.go`, `volumes/store.go`, and `receipt/keys.go`.

#### A. Fixed `O(1)` Schemas (7 Active in Hosted Mode — Structurally Retained, Privilege- & RLS-Hardened)

The 7 fixed schemas already stay `O(1)` in catalog size and keep their table structure, **but several hold cross-tenant data** (verified against `backend/internal/tenancy/inventory_test.go`, 110 tables total). To prevent cross-tenant reads or forged purge authorization through fixed schemas on a runtime `kypost` API connection, every fixed-schema table is explicitly classified and enforced in §4.1:

| Schema | Tables | Per-Tenant Tables (Enforced via Role Split or Capability `FORCE RLS`) | Platform / Global Tables (Zero Tenant Mail Content) |
|---|---:|---|---|
| `kypost_catalog` | 1 | *(none)* | `stores` (1) — `SELECT`-only for `kypost`. |
| `kypost_receipt` | 3 | *(none)* | `receipt_verify_keys` (`SELECT`-only for `kypost`), `receipt_target`, `receipt_signers` (already isolated to dedicated receipt-signer credential) (3). |
| `kypost_volumes` | 3 | `accounts`, `documents`, `doc_keys` (3) — **capability-bound `FORCE RLS`** on `org_id`/`owner` (+ narrow `SECURITY DEFINER` login resolver). | *(none)* |
| `kypost_ingress` | 25 | **Raw delivery/routing (8) — revoked completely from `kypost` API role** (restricted to `kypost_receiving` / `kypost_sysfn`): `deliveries`, `sealed`, `archived`, `delivery_orgs`, `bindings`, `routes`, `copy_receipts`, `copy_junk`. **User/org rules (14) — capability-bound `FORCE RLS`** on `org_id`/`account`: `mail_blocks`, `mail_block_days`, `org_block_requests`, `org_block_audit`, `forward_destinations`, `forward_settings`, `forward_audit`, `forward_confirmation_admissions`, `forward_jobs`, `forward_attempts`, `forward_arrivals`, `forward_receipts`, `forward_redirect_arrivals`, `forward_redirect_grants`. | `limits`, `mail_block_rcpts`, `org_block_spends` (3) — `kypost_receiving` / `SECURITY DEFINER` counters only. |
| `kypost_state` | 43 | **Active root per-tenant tables (21) — capability-bound `FORCE RLS`** on `org_id`/`user_id` (+ narrow `SECURITY DEFINER` token-hash auth / job-ID dispatch lookups): `sessions`, `session_revocations`, `auth_challenges`, `agent_tokens`, `scheduled_sends`, `send_ledger`, `ses_messages`, `ses_events`, `ses_suppressions`, `ses_pauses`, `direct_deliveries`, `ses_message_aliases`, `calendar_sealed_sends`, `import_jobs`, `revoked_native_devices`, `spam_report_intents`, `spam_report_cancel_fences`, `junk_senders`, `junk_sender_links`, `krotri_inflight_leases`, `actor_daily_report_meters`. **Unused-in-root user-table clones (11):** `processed`, `decisions`, `notifications`, `native_devices`, `pull_notifications`, `deferrals`, `sorter_predictions`, `sorter_corrections`, `snoozes`, `ooo_messages`, `ooo_senders` (empty in hosted root; `REVOKE ALL` from `kypost`). | `meta`, `backup_audit` (append-only `SECURITY DEFINER` insert; no `UPDATE`/`DELETE`), `external_cell_send_ledger`, `ses_pending`, `security_windows`, `spent_challenges`, `replay_ids`, `replica_instances`, `sso_native_flows`, `peer_complaint_pins`, `krotri_dest_circuits` (11). |
| `kypost_tenancy` | 22 | **Per-tenant bindings (7) — capability-bound `FORCE RLS`** on `org_id`/`user_id` (+ narrow `SECURITY DEFINER` auth/routing lookup): `user_orgs`, `subject_orgs`, `import_leases`, `retired_bindings`, `mailbox_members`, `mailbox_report_grants`, `shared_junk_moves`. **Org-scoped, read-only for `kypost` (1)**: `mail_domains`. **Purge & governance tables (14) — `SELECT`-only for `kypost` (ALL writes revoked from runtime `kypost`)**: `org_purges`, `org_purge_members`, `purged_mailboxes`, `address_tombstones`, `restore_reads`, `orgs`, `foreign_orgs`, `receiving_gateways`, `sender_blocks`, `sender_evidence`, `send_domains`, `mail_domain_poll`, `org_storage`, `masked_creations` (writes only via `kypost_purge` / `sys_authorize_purge` verifying signed orders / daemon sync role). | *(classified under governance above; zero raw mail content)* |
| `kypost_native_authority` | 15 | **Directory & mailbox ownership (7) — `SELECT` gated by capability-bound `FORCE RLS`** (+ narrow `SECURITY DEFINER` address/account resolver); writes revoked from runtime `kypost` (authority sync / provisioning `SECURITY DEFINER` only): `directory`, `directory_primary_emails`, `accounts`, `mailboxes`, `addresses`, `address_history`, `routes_pending`. | `meta`, `directory_events`, `logouts`, `sign_ons`, `release_floors`, `recovery_floors`, `recovery_barriers`, `lifecycle_records` (8) — `SELECT`-only for `kypost`. |
| *`kypost_cloudflare`* | *5* | *(unused in hosted Maddy mode; self-hosted Cloudflare Email Routing only)* | `tables`, `revisions`, `ledger`, `blocks`, `status`. |

#### B. Dynamic `2N` Schemas (`kypost_f_<32-hex-sha256>` — Replaced by This Redesign)

Every hosted user creates two `kypost_f_*` schemas (and every extra/shared mailbox creates two more):

1. **Per-user / per-extra-mailbox `state.db`** (`state/users/<userID>/state.db` or `state/mailboxes/<mailboxID>/state.db`):
   - Runs all of `state/pg_schema.go`, creating **43 base tables**, **~81 indexes** (43 PK/unique + 38 explicit), **~43 TOAST tables + 43 TOAST indexes**, and **3 sequences** = **~213 `pg_class` entries / files**.
   - **Code audit (`backend/internal/{api,processor,sso}/`):** Only **12 of the 43 tables** are ever used per user/mailbox (`meta`, `processed`, `decisions`, `notifications`, `native_devices`, `pull_notifications`, `deferrals`, `sorter_predictions`, `sorter_corrections`, `snoozes`, `ooo_messages`, `ooo_senders`). The remaining **31 tables** are always-empty clones of root-only `kypost_state` tables.
2. **Per-mailbox `mailbox.db`** (`state/users/<userID>/mailbox/mailbox.db` or `state/mailboxes/<mailboxID>/mailbox.db`):
   - Runs `mailbox/pg_schema.go` + `outbox_feedback.go` + `junk.go`, creating **22 base tables**, **32 indexes**, **~20 TOAST tables + 20 TOAST indexes**, **2 sequences**, **9 PL/pgSQL functions**, and **11 triggers** = **~96 `pg_class` entries / files**.

**Measured per single-mailbox user total:** **2 schemas, 65 base tables, 113 indexes, ~126 TOAST relations, 5 sequences, 9 functions, 11 triggers = ~309 `pg_class` rows / disk files and ~1,800 `pg_attribute` rows.**

---

## 2. Target Shared-Table Architecture & Alternatives Analysis

### 2.1 Design Principles

1. **Constant `O(1)` catalog size:** Total schemas, tables, indexes, functions, and `PGDATA/base/<dboid>/` files are independent of user, mailbox, or org count.
2. **Minimal structural blast radius on fixed schemas + complete privilege/RLS coverage:** Keep the 7 fixed schemas' table layout intact, replace the `2N` dynamic schemas with `kypost_mail`, `kypost_user_state`, and `kypost_rls`, and close every cross-tenant escape hatch in the 7 fixed schemas via role separation (`kypost_receiving`, `kypost_purge`) and capability-bound `FORCE RLS` (§1.2A, §4.1).
3. **Zero cross-tenant sequence oracles & zero ID renumbering:** Replace per-schema `IDENTITY` sequences on `messages`, `changes`, `decisions`, and `sorter_corrections` with per-mailbox/per-scope monotonic counters on parent rows (`mailboxes`, `scopes`). Existing IDs and `n1:<gen>:<id>` references survive migration unchanged.
4. **Hot/cold column split:** Keep `messages` skinny (~300 B/row, `fillfactor=85`) for fast listings and pure HOT updates on `seen`/`starred`; isolate inline `raw BYTEA` bodies in `kypost_mail.message_bodies`.
5. **Respect PostgreSQL 18 partition-key uniqueness rules:** Partition only on keys contained in every PK/UNIQUE constraint (`HASH(mailbox_id)` on `messages`/`message_bodies`/`changes`; `RANGE(at_unix)` on append-only `decisions`; `HASH(scope_id)` — **not** `RANGE(seen_at)` — on deduplicating `processed`).

### 2.2 Target Schema 1: `kypost_mail` (21 Logical Tables)

All tenant tables carry leading `(org_id TEXT NOT NULL, mailbox_id TEXT NOT NULL)`. For a user's primary mailbox, `mailbox_id == user.ID`; for an extra/shared mailbox, `mailbox_id == native_mailbox.ID` (globally unique in `kypost_native_authority.mailboxes`).

```sql
CREATE SCHEMA kypost_mail AUTHORIZATION kypost_owner;

-- 1. Parent mailbox row: absorbs identity, namespace, reference_generation, usage,
--    per-mailbox monotonic counters, one-way lifecycle status, and stamp.
--    fillfactor=50 + unindexed mutable counters keeps updates 100% HOT.
CREATE TABLE kypost_mail.mailboxes (
    org_id               TEXT     NOT NULL,
    mailbox_id           TEXT     NOT NULL,
    issuer               TEXT     NOT NULL,
    subject              TEXT     NOT NULL,
    status               TEXT     NOT NULL DEFAULT 'pending'
                                  CHECK (status IN ('pending', 'active', 'purged')),
    purged_at            BIGINT   NOT NULL DEFAULT 0,
    message_bytes_limit  BIGINT   NOT NULL,
    payload_bytes_limit  BIGINT   NOT NULL,
    records_limit        BIGINT   NOT NULL,
    namespace_token      TEXT     NOT NULL,
    ref_gen_token        TEXT     NOT NULL,
    active_thread_key_ver SMALLINT NOT NULL DEFAULT 1,
    -- Hot unindexed mutable accounting/counter columns:
    records              BIGINT   NOT NULL DEFAULT 0,
    payload_bytes        BIGINT   NOT NULL DEFAULT 0,
    next_message_id      BIGINT   NOT NULL DEFAULT 1,
    next_change_rev      BIGINT   NOT NULL DEFAULT 1,
    stamp                BIGINT   NOT NULL DEFAULT 1,
    created_at           BIGINT   NOT NULL,
    PRIMARY KEY (org_id, mailbox_id),
    UNIQUE (mailbox_id)
) WITH (fillfactor = 50);

CREATE INDEX mailboxes_org_active
    ON kypost_mail.mailboxes (org_id) INCLUDE (records, payload_bytes)
    WHERE status = 'active';

-- 2. Poller quiet-skip wake queue (replaces O(N) kypost_catalog.StoreStamps scans;
--    see Section 3.2 for exhaustive consumer & mutation-class contract).
CREATE SEQUENCE kypost_mail.mailbox_dirty_seq;
ALTER SEQUENCE kypost_mail.mailbox_dirty_seq OWNER TO kypost_owner;

CREATE TABLE kypost_mail.mailbox_dirty (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    dirty_seq   BIGINT NOT NULL DEFAULT pg_catalog.nextval('kypost_mail.mailbox_dirty_seq'),
    PRIMARY KEY (org_id, mailbox_id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);
CREATE INDEX mailbox_dirty_seq ON kypost_mail.mailbox_dirty (dirty_seq);

-- 3–4. Folders and Labels.
CREATE TABLE kypost_mail.folders (
    org_id      TEXT NOT NULL,
    mailbox_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);

CREATE TABLE kypost_mail.labels (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    name        CITEXT NOT NULL,
    PRIMARY KEY (org_id, mailbox_id, name),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
);

-- 5. Skinny messages table: 32-way HASH(mailbox_id) (Section 9, decision 4).
--    body_state: 0 = expunged tombstone, 1 = inline in message_bodies, 2 = S3 in bodies.
CREATE TABLE kypost_mail.messages (
    org_id         TEXT     NOT NULL,
    mailbox_id     TEXT     NOT NULL,
    id             BIGINT   NOT NULL, -- allocated from mailboxes.next_message_id
    folder         TEXT     NOT NULL,
    body_state     SMALLINT NOT NULL CHECK (body_state IN (0, 1, 2)),
    size_bytes     BIGINT   NOT NULL DEFAULT 0,
    is_pgp         BOOLEAN  NOT NULL DEFAULT FALSE,
    digest         TEXT     NOT NULL,
    sender         TEXT     NOT NULL,
    subject        TEXT     NOT NULL,
    sent_to        TEXT     NOT NULL,
    cc             TEXT     NOT NULL,
    bcc            TEXT     NOT NULL,
    at_utc         TEXT     NOT NULL,
    seen           BOOLEAN  NOT NULL DEFAULT FALSE,
    starred        BOOLEAN  NOT NULL DEFAULT FALSE,
    draft          BOOLEAN  NOT NULL DEFAULT FALSE,
    labels         TEXT     NOT NULL DEFAULT '[]',
    copy_id        TEXT     NOT NULL DEFAULT '',
    -- Versioned org-keyed 16-byte HMAC-SHA256 threading tokens (Section 4.3):
    thread_key_ver SMALLINT NOT NULL DEFAULT 0,
    thread_own     BYTEA,
    thread_refs    BYTEA[],
    PRIMARY KEY (org_id, mailbox_id, id),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, mailbox_id, folder) REFERENCES kypost_mail.folders (org_id, mailbox_id, name) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);
-- 32 fixed child partitions messages_p00..p31, WITH (fillfactor = 85,
-- autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02).

CREATE INDEX messages_folder_live
    ON kypost_mail.messages (org_id, mailbox_id, folder, id DESC)
    WHERE body_state > 0;
CREATE INDEX messages_folder_digest
    ON kypost_mail.messages (org_id, mailbox_id, folder, digest)
    WHERE body_state > 0;
CREATE INDEX messages_thread_backfill
    ON kypost_mail.messages (org_id, mailbox_id, id)
    WHERE body_state > 0 AND thread_key_ver = 0;

-- 6. Cold inline bodies (< ObjectThreshold): 32-way HASH(mailbox_id), LZ4 TOAST.
CREATE TABLE kypost_mail.message_bodies (
    org_id      TEXT   NOT NULL,
    mailbox_id  TEXT   NOT NULL,
    message_id  BIGINT NOT NULL,
    raw         BYTEA  NOT NULL, -- ALTER COLUMN raw SET COMPRESSION lz4
    PRIMARY KEY (org_id, mailbox_id, message_id),
    FOREIGN KEY (org_id, mailbox_id, message_id)
        REFERENCES kypost_mail.messages (org_id, mailbox_id, id) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);

-- 7. Sync change log: 32-way HASH(mailbox_id).
CREATE TABLE kypost_mail.changes (
    org_id      TEXT    NOT NULL,
    mailbox_id  TEXT    NOT NULL,
    revision    BIGINT  NOT NULL, -- allocated from mailboxes.next_change_rev
    message_id  BIGINT  NOT NULL,
    folder      TEXT    NOT NULL,
    removed     BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (org_id, mailbox_id, revision),
    FOREIGN KEY (org_id, mailbox_id) REFERENCES kypost_mail.mailboxes (org_id, mailbox_id) ON DELETE RESTRICT
) PARTITION BY HASH (mailbox_id);
CREATE INDEX changes_message_rev
    ON kypost_mail.changes (org_id, mailbox_id, message_id, revision);
```

**Remaining 14 unpartitioned tables in `kypost_mail`** (all keyed by leading `(org_id, mailbox_id)` with composite FKs to `mailboxes`/`messages`; `body_tombstones` and `body_orphans` **intentionally omit** a FK to `mailboxes` so S3 deletion tombstones survive mailbox erasure until `SweepBodies` confirms S3 object removal):

| # | Table | Primary Key | Key Constraints & Hot Indexes |
|---:|---|---|---|
| 8 | `incoming_replacements` | `(org_id, mailbox_id, source_id)` | `UNIQUE(org_id, mailbox_id, marker)`, `UNIQUE(org_id, mailbox_id, replacement_id)`, FKs to `messages`. |
| 9 | `shared_reads` | `(org_id, mailbox_id, member, message_id)` | Index `(org_id, mailbox_id, message_id)`, FK `ON DELETE RESTRICT` to `messages`. |
| 10 | `imported` | `(org_id, mailbox_id, message_id)` | FK to `messages`. |
| 11 | `import_verdicts` | `(org_id, mailbox_id, message_id)` | `label`, `detail`; FK to `messages`. |
| 12 | `receipts` | `(org_id, mailbox_id, gateway, delivery)` | Index `(org_id, mailbox_id, message_id)`, FK to `messages`. |
| 13 | `outbox` | `(org_id, mailbox_id, id)` | `ciphertext BYTEA`, `sent_bytes`, `sent_reserved`, `sent_id`, `created_at`; partial index `(org_id, mailbox_id) WHERE sent_reserved = 1`. |
| 14 | `outbox_independent` | `(org_id, mailbox_id, job)` | FK to `outbox(org_id, mailbox_id, id)`. |
| 15 | `outbox_deliveries` | `(org_id, mailbox_id, job, sequence)` | State CHECK unchanged; **partial index `(next_attempt, org_id, mailbox_id) WHERE state IN ('queued','retryable','submitting')`**. |
| 16 | `outbox_feedback` | `(org_id, mailbox_id, job, sequence)` | FK `ON DELETE RESTRICT` to `outbox_deliveries`. |
| 17 | `bodies` | `(org_id, mailbox_id, message_id)` | `object TEXT NOT NULL UNIQUE`, `size BIGINT`, `sha256 BYTEA`, `missing_since BIGINT`, `missing_tries BIGINT` (failed reads, `mailbox/lost.go`; partial index `bodies_missing`); FK to `messages`. |
| 18 | `body_tombstones` | `(org_id, mailbox_id, object)` | `UNIQUE(object)`, `at BIGINT NOT NULL`; **no FK to `mailboxes`**; index `(at)`. |
| 19 | `body_orphans` | `(org_id, mailbox_id, object)` | `UNIQUE(object)`, `seen_at BIGINT NOT NULL`; **no FK to `mailboxes`**; index `(seen_at)`. |
| 20 | `message_junk_links` | `(org_id, mailbox_id, message_id, intent_id, generation)` | `canceled BIGINT`. |
| 21 | `message_junk_fences` | `(org_id, mailbox_id, message_id, actor, nonce)` | `cancel_fence_generation BIGINT`. |

**Shared triggers (replacing `9 × N` functions and `11 × N` triggers):** `kypost_mail` defines **5 shared `TG_OP` usage trigger functions** (`trg_messages_usage`, `trg_message_bodies_usage`, `trg_bodies_usage`, `trg_outbox_usage`, `trg_outbox_delivery_usage`) plus **2 shared `mailbox_dirty` wake triggers** (Section 3.2) and **2 shared immutability/status triggers** (`forbid_tenant_rebind`, `forbid_status_regression`).

### 2.3 Target Schema 2: `kypost_user_state` (13 Logical Tables — 31 Empty Clones Removed)

Each scope is keyed by `(org_id TEXT NOT NULL, scope_id TEXT NOT NULL)`, where `scope_id == user.ID` (`scope_kind = 'user'`) for primary user state and `scope_id == mailbox.ID` (`scope_kind = 'mailbox'`) for extra-mailbox mail processing.

```sql
CREATE SCHEMA kypost_user_state AUTHORIZATION kypost_owner;

-- 1. Parent scope row: typed hot meta columns + per-scope monotonic counters.
CREATE TABLE kypost_user_state.scopes (
    org_id                TEXT   NOT NULL,
    scope_id              TEXT   NOT NULL,
    scope_kind            TEXT   NOT NULL CHECK (scope_kind IN ('user', 'mailbox')),
    status                TEXT   NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'active', 'purged')),
    purged_at             BIGINT NOT NULL DEFAULT 0,
    mail_source           TEXT   NOT NULL DEFAULT '',
    subscriber_id         TEXT,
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

-- 2. Rare / extensible KV metadata (lossless migration for remaining meta keys).
CREATE TABLE kypost_user_state.scope_meta (
    org_id    TEXT NOT NULL,
    scope_id  TEXT NOT NULL,
    key       TEXT NOT NULL,
    value     TEXT NOT NULL,
    PRIMARY KEY (org_id, scope_id, key),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
);

-- 3. Decisions (as built since layout release 20: 24 hours, swept every 10 minutes, wherever this
--    document says 30 days for decisions; strict 30-day rolling retention per KROTRI_LOGGING_PRIVACY_PLAN.md Decision #3):
--    Two-stage hybrid retention over weekly RANGE(at_unix) partitions:
--    (a) Chunked DELETE on the single oldest active weekly partition straddling the 30-day cutoff
--        (WHERE at_unix < now - 30d) so rows at the start of a week expire at their own 30-day cutoff
--        rather than lingering up to ~37 days.
--    (b) Instant < 1 ms DROP TABLE once a weekly partition's upper bound is wholly past 30 days.
--    Late or malformed timestamps (at_unix = 0 or out-of-window) route to decisions_default,
--    which is swept on inserted_at < now - 30d so no row escapes the 30-day cap.
CREATE TABLE kypost_user_state.decisions (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    at_unix     BIGINT NOT NULL,
    id          BIGINT NOT NULL, -- allocated from scopes.next_decision_id
    inserted_at BIGINT NOT NULL DEFAULT (pg_catalog.floor(pg_catalog.extract(epoch from pg_catalog.clock_timestamp()))::bigint),
    message_id  TEXT   NOT NULL DEFAULT '',
    sender      TEXT   NOT NULL DEFAULT '',
    sent_to     TEXT   NOT NULL DEFAULT '',
    subject     TEXT   NOT NULL DEFAULT '',
    label       TEXT   NOT NULL DEFAULT '',
    status      TEXT   NOT NULL DEFAULT '',
    detail      TEXT   NOT NULL DEFAULT '',
    at_utc      TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, scope_id, at_unix, id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
) PARTITION BY RANGE (at_unix);
CREATE INDEX decisions_message
    ON kypost_user_state.decisions (org_id, scope_id, message_id);
CREATE INDEX decisions_at_unix
    ON kypost_user_state.decisions (at_unix); -- supports chunked 30-day cutoff delete on oldest active weekly partition
-- Index on decisions_default ONLY for bounded 30-day retention sweep of late/malformed timestamps:
-- CREATE INDEX decisions_default_inserted_at ON kypost_user_state.decisions_default (inserted_at);

-- 4. Processed deduplication table: 16-way HASH(scope_id) (NOT RANGE(seen_at), which would
--    break cross-week (org_id, scope_id, message_id) deduplication under PG's partition PK rule).
CREATE TABLE kypost_user_state.processed (
    org_id      TEXT   NOT NULL,
    scope_id    TEXT   NOT NULL,
    message_id  TEXT   NOT NULL,
    seen_at     BIGINT NOT NULL,
    PRIMARY KEY (org_id, scope_id, message_id),
    FOREIGN KEY (org_id, scope_id) REFERENCES kypost_user_state.scopes (org_id, scope_id) ON DELETE RESTRICT
) PARTITION BY HASH (scope_id);
CREATE INDEX processed_seen_at ON kypost_user_state.processed (seen_at);
```

**Remaining 9 unpartitioned tables in `kypost_user_state`** (leading `(org_id, scope_id)` PK + FK `ON DELETE RESTRICT` to `scopes`): `notifications` (`endpoint`), `native_devices` (`device_id`, plus **`UNIQUE(device_id)`** and index `(org_id, scope_id, push_token, platform)`), `pull_notifications` (`seq`), `deferrals` (`message_id`, idx `(org_id, scope_id, first_at)`), `sorter_predictions` (`message_id`, idx `(org_id, scope_id, at_unix)`), `sorter_corrections` (`message_id`, `UNIQUE(org_id, scope_id, rowid)`, idx `(org_id, scope_id, label, at_unix)`), `snoozes` (`message_id`, **partial index `(wake_at, org_id, scope_id) WHERE woken_at = 0`**), `ooo_messages` (`message_key`), and `ooo_senders` (`sender`).

**31 root-only tables omitted from `kypost_user_state`** (remain exclusively in root `kypost_state`): `backup_audit`, `scheduled_sends`, `send_ledger`, `external_cell_send_ledger`, `ses_messages`, `ses_events`, `ses_suppressions`, `ses_pending`, `ses_pauses`, `direct_deliveries`, `ses_message_aliases`, `agent_tokens`, `calendar_sealed_sends`, `security_windows`, `spent_challenges`, `replay_ids`, `sessions`, `session_revocations`, `auth_challenges`, `import_jobs`, `replica_instances`, `sso_native_flows`, `revoked_native_devices`, `spam_report_intents`, `spam_report_cancel_fences`, `junk_senders`, `junk_sender_links`, `peer_complaint_pins`, `krotri_inflight_leases`, `krotri_dest_circuits`, `actor_daily_report_meters`.

### 2.4 Alternatives Considered and Rejected

| Option | Isolation Model | Why Rejected / Accepted |
|---|---|---|
| **A1. Keep per-user schemas + `#931`/`#140` stopgaps** | `2N` `kypost_f_*` schemas | **Rejected.** Bounds RAM only by killing backends every 1 s (`server_lifetime=1`); still creates 3.09M files at 10k mailboxes and 30.9M at 100k mailboxes (breaks ext4, `pg_catalog`, `pgBackRest`, `pg_upgrade`, migrations, and provisioning latency). |
| **A2. Schema-per-org (`kypost_org_<id>`)** | 1–2 schemas per org | **Rejected.** Krotri Personal/Couple/Family plans are predominantly 1–2 users/org (~80–90% 1-user orgs). At 10k–100k mailboxes, schema-per-org still creates 16k–180k schemas — reproducing the same `RelCache` OOM and directory-file cliffs. |
| **A3. Database-per-org** | Separate PG DB per org | **Rejected** at org granularity (keep **database-per-cell** as the macro sharding boundary). PgBouncer pools cannot be shared across 10k databases, and cross-DB transactions against `kypost_tenancy`/`kypost_native_authority`/`kypost_ingress` lose atomicity. |
| **A4. Partition-per-org (`PARTITION BY LIST (org_id)`)** | Native PG partition per org | **Rejected.** Every partition is a full `pg_class` relation with its own heap/index/TOAST files and `RelCache` entry — producing 40k–400k+ partitions (> 1M files) and `ACCESS EXCLUSIVE` attach/detach lock stalls. |
| **A5. Fixed shared tables + fixed hash/range partitions + capability-bound RLS (Recommended)** | Composite keys + `FORCE RLS` bound to unforgeable HMAC capability (`NOBYPASSRLS`) + `ScopedTx` | **Accepted.** Strict `O(1)` catalog (~1,050 `pg_class` entries / ~955 physical files forever), constant target ~8–14 MiB backend RSS, prepared-statement reuse, zero DDL during provisioning, zero-bloat weekly `decisions` drops, and DB-enforced tenant isolation that resists both missing predicates and arbitrary SQL/GUC forgery on the runtime connection. |

### 2.5 Quantitative Comparison at 1k / 10k / 100k Mailboxes per Cell

> **Note on status:** Figures for *Current (Pre-`#931`)* and *Stopgap (`#931`+`#140`)* at 1k mailboxes are **measured** from Run 21u / `#931` and projected linearly from verified catalog counts (`309 pg_class/mailbox`). Figures for *Shared Tables (Proposed)* are **analytical sizing models / targets** under the explicit assumptions below and MUST be validated by the PR 1 / PR 2 / PR 5 benchmarks in Section 7.2.

**Modeling assumptions per mailbox:** 2,000 live messages (85% `< 64 KiB`, avg 12 KiB uncompressed → modeled ~6 KiB LZ4 in `message_bodies`; 15% `>= 64 KiB` in S3 with 160 B row in `bodies`), skinny `messages` ≈ 380 B/row at `fillfactor=85`, `changes` ≈ 2,000 × 90 B, 30-day `decisions` ≈ 600 × 220 B, 30-day `processed` ≈ 600 × 80 B. Pool sizes from `ky-kubernetes`: `standard` CX33 = 52 KyPost PG conns; `scale-5k` CCX33 = 104 conns (modeled ~48 with optional PR 6b transaction mode).

| Metric | Current (Pre-`#931`) | Stopgap (`#931`+`#140`) | Schema-per-Org (~0.85 orgs/mbx) | **Shared Tables (Proposed — Modeled Target)** |
|---|---|---|---|---|
| **Schemas** (1k / 10k / 100k mbx) | 2,007 / 20,007 / 200,007 *(exact)* | 2,007 / 20,007 / 200,007 *(exact)* | ~1,707 / ~17,007 / ~170,007 | **10 / 10 / 10** *(7 fixed + `kypost_mail`, `kypost_user_state`, `kypost_rls`)* |
| **`pg_class` entries / `base/<dboid>/` files** | 309k / 3.09M / **30.9M** *(exact)* | 309k / 3.09M / **30.9M** | ~263k / ~2.63M / **~26.3M** | **~1,050 (~955 files) constant** |
| **`pg_attribute` rows / `pg_catalog` size** | 1.8M (~380 MiB) / 18M (~3.8 GiB) / 180M (~38 GiB) | Same | ~1.5M / ~15M / ~150M | **~7,800 (~12 MiB) constant** |
| **Per-backend `RssAnon`** | **204–320 MiB** *(measured @1k)* → **OOM** | **13–44 MiB** *(measured via churn)* | ~175–280 MiB → **OOM** | **Target: ≤ 14 MiB (cap 18 MiB)** *(B1)* |
| **Total KyPost PG RAM (52 / 104 conns)** | **10–30 GiB (OOMs CX33)** | 0.7–2.3 / 1.4–4.5 GiB | **9–26 GiB (OOMs)** | **Target: ≤ 0.75 GiB / ≤ 1.5 GiB** *(B1)* |
| **PG backend fork rate @ 1,000 req/s** | ~0/s (until OOM) | **~16–52 forks/s** (`server_lifetime=1`) | ~0/s (until OOM) | **Target: < 0.05 forks/s** (1 h lifetime) |
| **Prepared statement hit rate** | ~0% | ~0% | Low | **Target: > 99%** *(B2)* |
| **`messages` heap (1k / 10k / 100k)** | Mixed with `raw` (~21 / 210 / 2,100 GB) | Same | Same | **Modeled: 0.76 / 7.6 / 76 GB** *(4.75 GB/part @100k)* |
| **`messages` PK + folder idx (total / per part)** | Scattered across 2k–200k trees | Same | Same | **Modeled:** 1k: 260 MB (16 MB/p) · 10k: 2.6 GB (162 MB/p) · 100k: 26 GB (1.6 GB/p) *(B3)* |
| **`messages` B-tree height per partition** | 2 (`N` cold trees) | 2 (`N` cold trees) | 2 (`N` cold trees) | **Modeled: 3** (1k, 10k) / **4** (100k) *(B3)* |
| **`message_bodies` inline LZ4 (1k / 10k / 100k)** | Inside `messages` | Same | Same | **Modeled: 10.2 / 102 / 1,020 GB** *(cold; never scanned by List)* |
| **Provision 1 new user** | **50–200 ms**, 309 files *(measured cliff)* | Same | Same (1-user org) | **Target: < 2 ms p95, < 50 ms p99**, 3 `INSERT`s *(B4)* |

*(Benchmark tags `B1`–`B5` refer to the concrete validation plans in Section 7.2.)*

### 2.6 Operational "When a Cell Is Full" Gate

A hosted cell is an independent Patroni cluster + S3 prefix. Rather than waiting for performance degradation, a cell enforces an automated two-tier **Cell-Full Operational Gate** (monitored continuously; tripping any **Admission-Close** mark stops new-org placement into that cell while keeping existing orgs well inside SLO; tripping any **Rebalance** mark triggers org moves to a newer cell):

| Dimension (CCX33 `scale-5k` Cell) | Admission-Close Threshold (Stop New Orgs) | Hard Cap / Rebalance Trigger |
|---|---|---|
| **Simultaneous active users** (7-day p95 peak) | **4,000** active users | **5,000** active users (SLO gate: p95 < 500 ms, p99 < 1,000 ms, drop < 0.1%) |
| **Total provisioned mailboxes** | **20,000** mailboxes | **25,000** mailboxes *(largest intended cell size; B3 benchmark target)* |
| **Hot index working set vs. `shared_buffers` (8 GB)** | `messages` + `changes` + active indexes > **6.0 GB** (75% of `shared_buffers`) OR buffer hit ratio **< 99.0%** over 24 h | > **7.0 GB** or buffer hit ratio **< 98.5%** |
| **PG NVMe disk utilization** (incl. `pg_wal` + `pgBackRest` spool) | **65%** used | **80%** used |
| **DB CPU / autovacuum headroom** | Sustained leader CPU **> 60%** (1 h) OR any partition dead-tuple ratio > **20%** sustained | Sustained leader CPU **> 75%** OR wraparound age > **400M** xids |

*(On `standard` CX33 cells, the same percentage gates apply with scaled caps: 1,000 active users / 5,000 mailboxes admission-close, 1.5 GB index working set against 2 GB `shared_buffers`.)*

---

## 3. Efficacy Across Hot Paths and Operations

### 3.1 Hot-Path Query & I/O Redesign

| # | Hot Path | Current Code & Measured Bottleneck | Redesigned Path & Target Plan |
|---:|---|---|---|
| 1 | **`GET /api/auth/me`** (`api/auth_pg.go`) | 2 batches + 3rd simple-protocol RTT into `kypost_f_<h>.meta` for `subscriber_id`. | Fold `LEFT JOIN kypost_user_state.scopes` into Batch 2. **3 → 2 RTTs**, prepared plan. |
| 2 | **Native admission** (`sso/native_admission_pg.go`) | Queries `kypost_catalog.stores`, `pg_class` (19 tables), + simple-protocol 2-schema checks; pins `heldAdmissions` (`Prepared` pool ≈ 420 KiB/mailbox pod RAM). | **1 prepared `pgx.Batch`** checking `mailboxes` (`status='active'`, owner, limits, tokens) + `scopes` (`status='active'`, `mail_source`). Retire `heldAdmissions`. |
| 3 | **Inbox / folder listing** (`mailbox/store.go:762`) | `SELECT ..., length(raw) + COALESCE((SELECT size FROM bodies ...), 0)` — decompresses inline TOAST `raw` and runs a correlated subquery per row. | Index scan on `messages_folder_live (org_id, mailbox_id, folder, id DESC) WHERE body_state > 0` within 1 of 32 partitions; reads `size_bytes`, `is_pgp`, `body_state` directly. **0 TOAST reads, 0 subqueries.** |
| 4 | **Conversations / Threading** (`api/conversations.go` + `mailbox/client.go:356`) | Lists 500 `INBOX` + 500 `Sent` and loops **up to 1,000 N+1 `SELECT raw` + synchronous S3 GETs** for `Message-ID`/`In-Reply-To`/`References`. | Read versioned 16-byte org-keyed HMAC tokens (`thread_key_ver`, `thread_own`, `thread_refs`) directly in the 2 folder queries (Section 4.3). **1,000 SQL/S3 GETs → 2 indexed SQL queries, 0 S3 GETs.** |
| 5 | **Message search** (`mailbox/client.go:484-492`) | Downloads PGP bodies from S3, parses MIME, then discards `!p.Content.PGPEncrypted`; N+1 inline fetches. | Filter `AND is_pgp = FALSE` before body fetch (**0 wasted S3 GETs on PGP mail**); batch-fetch inline bodies in 1 `message_id = ANY($3)` query; bound concurrent S3 GETs. |
| 6 | **Flag flips & `ListLabels`** (`mailbox/client_store.go:84`) | `UPDATE messages SET seen=1` copies inline compressed `raw`; `ListLabels` runs full-table JSONB expansion on `messages.labels`. | Skinny `messages` (`fillfactor=85`) executes `seen`/`starred` as **pure HOT updates** (0 index writes, 0 `raw` copy, 0 `mailbox_dirty` wake). `ListLabels` queries `kypost_mail.labels` directly. |
| 7 | **Sync cursors & poller quiet-skip** (`processor/quiet.go`) | `StoreStamps` scans all `N` rows in `kypost_catalog.stores`. | Poller calls `sys_dirty_mailboxes(since_seq)` reading `mailbox_dirty(dirty_seq)` in `O(changed_mailboxes)` (Section 3.2); `Changes(since_rev)` hits the PK of 1 of 32 `changes` partitions. |
| 8 | **Provisioning & directory-sync bursts** (`mailbox/prepare.go`) | 2-schema DDL (309 files, `pg_catalog` lock contention → **measured 216/1,001 `uncertain` timeouts** in Run 21u). | `PrepareAccount` runs 3 `INSERT`s (`mailboxes`, default `folders`, `scopes`) in 1 tx (**target < 2 ms p95, 0 DDL**), paired with a 3 s fence budget returning HTTP `503` on `ErrFenceWait`. |
| 9 | **Background sweeps & idle churn** (`tenancy_storage.go`, `native_outbound.go`, `server_userscope.go`, `bodies.go`, `snoozes.go`) | 24-schema usage chunks, 8-schema outbox chunks, `os.ReadDir` device rescans → **measured 1,028 idle DB calls/s** at 1k users. | Replaced by narrow `SECURITY DEFINER` partial/unique-index queries (`mailboxes_org_active`, `outbox_deliveries` partial idx, `body_tombstones(at)`, `snoozes` partial idx, `native_devices(device_id)` / `scopes(subscriber_id)`). **Target: < 10 idle DB calls/s constant** *(B4)*. |

### 3.2 Complete `StoreStamp` Consumer Inventory & `mailbox_dirty` Mutation Contract

An exhaustive audit of `origin/main` (`9622a0c9`) confirms **exactly two** runtime consumers of `kypost_catalog.stores.stamp` (`StoreStamp`/`StoreStamps`):

1. **`processor/quiet.go`** (`stampQuiet`, `loadQuietStamps`, `skipQuiet`): Skips polling a native mailbox for up to `quietRecheck` (10 min, jittered `[5m, 10m]`) when unchanged since a clean pass. Needs wakeup on mail arrivals, expunges, folder moves, draft state changes, label edits, and `import_verdicts` updates. Timed snoozes are decoupled onto `sys_due_snoozes`, with `quietRecheck` kept as a 10-minute safety backstop.
2. **`app/native_outbound.go`** (`startNativeOutboundRuntime`): Previously read `StoreStamps` (bumped by `touchOutboxStamp` in `QueueOutbound`/`CompleteOutbound`) solely to avoid probing empty per-user schemas. **Under shared tables, `native_outbound.go` is decoupled from `mailbox_dirty` entirely** and calls `kypost_mail.sys_pending_outbox_mailboxes(now, limit)` directly on the `outbox_deliveries` partial index + `outbox(sent_reserved=1)` + `outbox_feedback`.

**Exhaustive `kypost_mail` mutation-class wake matrix (enforced by 2 shared triggers so no caller can forget, with mandatory per-class tests):**

| Mutation Class | Wakes `mailbox_dirty`? | Enforcement Mechanism | Required Test |
|---|---|---|---|
| `messages` `INSERT` (receive, append, import, draft, replacement) | **Yes** | `AFTER INSERT` trigger on `messages` | `TestDirtyWakesOnMessageInsert` |
| `messages` `DELETE` or expunge (`body_state → 0`) | **Yes** | `AFTER DELETE` / `UPDATE OF body_state` trigger on `messages` | `TestDirtyWakesOnMessageExpunge` |
| `messages` `UPDATE` of `folder`, `body_state`, `draft`, `labels` | **Yes** | `AFTER UPDATE OF folder, body_state, draft, labels` trigger (matches existing `mailbox_stamp` contract) | `TestDirtyWakesOnStructuralMessageUpdate` |
| `import_verdicts` `INSERT` / `UPDATE` / `DELETE` | **Yes** | `AFTER INSERT OR UPDATE OR DELETE` trigger on `import_verdicts` (matches `import_verdicts_stamp`) | `TestDirtyWakesOnImportVerdict` |
| `messages` `UPDATE` of **`seen` or `starred` ONLY** | **No** *(pure HOT)* | Excluded from `UPDATE OF` column list; zero `mailbox_dirty` write | `TestSeenStarredSkipsMailboxDirtyAndStaysHOT` (asserts `n_tup_hot_upd` increments, `dirty_seq` unchanged) |
| `shared_reads` `INSERT` / `DELETE` | **No** | Per-member read tracking only; no poller consumer | `TestSharedReadsSkipsMailboxDirty` |
| `outbox` / `outbox_deliveries` / `outbox_feedback` | **No** *(decoupled)* | Outbox worker queries `sys_pending_outbox_mailboxes` directly | `TestOutboxDiscoveryIndependentOfMailboxDirty` |
| `bodies` / `body_tombstones` / `body_orphans` | **No** *(decoupled)* | Body sweeper queries `sys_due_body_tombstones` directly | `TestBodySweepSkipsMailboxDirty` |
| `messages` `UPDATE` of `thread_key_ver`/`thread_own`/`thread_refs` (backfill) | **No** | Excluded from `UPDATE OF` list; avoids waking poller on background backfill | `TestThreadBackfillSkipsMailboxDirty` |

#### Poller Wake Loop, Per-Mailbox `settled_seq` & Closing the `sharedv2_quiet.go` Recheck Gap (Required Before Cutover)

Pre-sorting same-cell local deliveries in `--mode server` (`deliverLocal`) and encrypted deliveries at import makes new mail visible in `Primary` immediately, but **push notifications, decision recording, and fallback sorting still wait for `kypost-daemon`'s poller**. Auditing merged PR 3c (`backend/internal/processor/sharedv2_quiet.go`) against UAT's 2,000-mailbox behavior uncovered a latent gap that must be closed before the `shared_v2` cutover:

- **Current gap (`processor/sharedv2_quiet.go:20-23, 118` and `processor/poller.go:427-434, 492`):** Even though `sharedQuiet` already queries `sys_dirty_mailboxes` and `sys_due_snoozes`, (1) `Poller.Run()` still drives it on a 90 s `time.NewTicker` with **no eager tick at startup**; (2) `sharedQuiet.marks`/`quiet` are **in-memory only**, so every `kypost-daemon` restart forces a cold full-fleet sweep across all mailboxes at `maxConcurrentUserTicks = 4` behind `tickSem`; and (3) `sharedQuiet.skip` (`sharedv2_quiet.go:118`) still enforces `quietRecheckFor` (`[5m, 10m]`), which re-polls ~20% of all idle mailboxes every 90 s (~400 mailboxes/tick at 2k; ~4,000/tick at 20k) even though `sys_dirty_mailboxes` covers all arrivals/structural mutations and `sys_due_snoozes` covers snoozes.
- **Required pre-cutover design (Part B):**
  1. **Per-mailbox `settled_seq` on `kypost_mail.mailbox_dirty` (no global watermark):** Drop any global `last_dirty_seq` watermark (because a visible higher sequence number proves nothing about an invisible uncommitted lower sequence). Instead, add `settled_seq BIGINT NOT NULL DEFAULT 0` to `kypost_mail.mailbox_dirty` with a partial index `mailbox_dirty_unsettled ON kypost_mail.mailbox_dirty (dirty_seq, org_id, mailbox_id) WHERE dirty_seq > settled_seq`. Update the `mailbox_dirty` triggers' `ON CONFLICT (org_id, mailbox_id) DO UPDATE` clause to `SET dirty_seq = GREATEST(kypost_mail.mailbox_dirty.dirty_seq, kypost_mail.mailbox_dirty.settled_seq) + 1` (or `GREATEST(kypost_mail.mailbox_dirty.dirty_seq + 1, EXCLUDED.dirty_seq)`) so concurrent writers on the same mailbox can never move `dirty_seq` backwards below `settled_seq` even if sequence numbers are drawn out of row-lock order.
  2. **Fast unsettled-mailbox wake loop (2–3 s cadence, primary visibility):** Runs independently of any full sweep against the **primary** (never an async standby), querying unsettled mailboxes (`WHERE dirty_seq > settled_seq` via the partial index) + `sys_due_snoozes(now)` (0.5 QPS constant at idle, `O(unsettled)` work, PgBouncer transaction-mode safe for PR 6b). For each mailbox, the worker records the `read_seq = dirty_seq` observed **before** reading messages/verdicts, processes the mailbox, and — only on a clean, error-free pass — executes `UPDATE kypost_mail.mailbox_dirty SET settled_seq = GREATEST(settled_seq, $read_seq) WHERE org_id = $1 AND mailbox_id = $2`. Concurrency properties:
     - *Late-committing transaction:* Tx A on M1 commits with `dirty_seq = 10` after Tx B on M2 committed and settled `11`; M1 immediately appears with `10 > 0` on the next 2–3 s tick — no snapshot arithmetic or global cursor can skip it.
     - *Write during processing:* A new write to M1 commits `dirty_seq = 25` while a worker is processing `read_seq = 10`; settling advances `settled_seq` only to `10`, leaving `25 > 10` unsettled for the next 2–3 s tick.
     - *Two concurrent workers / leadership overlap:* One daemon dispatches each unsettled mailbox to at most one in-flight worker; across a brief `RoleDaemon` handover overlap, per-mailbox processing is idempotent and `GREATEST(settled_seq, $read_seq)` ensures a slower worker finishing earlier `read_seq` can never regress a newer worker's `settled_seq`, while a failed/partial pass leaves `settled_seq` unchanged for retry.
     - *Daemon restart:* No saved cursor is needed in `kypost_state.meta`; unsettled rows stay durable in `mailbox_dirty`, and an **eager first pass on winning `RoleDaemon`** processes downtime arrivals immediately (0 s wait instead of sleeping 90 s).
  3. **Atomic decision + pending notification recording:** Recording a message's decision (including clearing `import_verdicts` / marking processed) and enqueueing its pending push notification MUST happen atomically in the same `kypost_user_state` transaction so a crash between recording the decision and pushing cannot silently lose that notification.
  4. **Low-priority periodic safety-net pass (bounded complete-pass limit):** Replace the `[5m, 10m]` `quietRecheckFor` churn in `processor/sharedv2_quiet.go:118` with a separate low-concurrency (1–2 workers) full reconciliation pass used **only** as a defense-in-depth safety net (never blocking or preempting the 2–3 s unsettled loop), paced so one complete pass across a full cell (up to 25,000 mailboxes) finishes within a hard time limit of **≤ 6 hours** (~1.2 mailboxes/s on 2 workers). Required tests: late-commit order across a daemon restart, write-during-processing re-wake, and concurrent worker `GREATEST(settled_seq, $read_seq)` non-regression.

**As built (Part B: wake loop, settled mailboxes, durable notifications).** `mailbox_dirty.settled_seq` (default 0) and the partial index `mailbox_dirty_unsettled (dirty_seq, org_id, mailbox_id) WHERE dirty_seq > settled_seq` replace any global watermark; both triggers' upsert sets `dirty_seq = GREATEST(old dirty_seq + 1, EXCLUDED.dirty_seq)`, so a write always lands above the mailbox's `settled_seq` whatever order concurrent writers drew sequence numbers in. `sys_unsettled_mailboxes` (#20, `kypost` only) lists `(org, mailbox, dirty_seq)` of unsettled mailboxes as a keyset page on `(dirty_seq, org, mailbox)`, at most 1,000 a call; it spans orgs like the other sweep discovery functions, and the pass and the settle run under each mailbox's capability. `mailbox.SettleDirtyShared` sets `settled_seq = GREATEST(settled_seq, LEAST(read_seq, dirty_seq))`: it never goes back (a slower worker) and never passes `dirty_seq`. The poller's `sharedWake` (`processor/sharedv2_wake.go`, replacing PR 3c's `sharedQuiet`) has one lister and `KYPOST_WAKE_WORKERS` workers (`wakeWorkerCount`: a quarter of `KYPOST_DATABASE_POOL_SIZE` by default, from 2 to 32, so 4 for the default pool of 16; at most half of it, the share transactions may hold). The lister walks the unsettled mailboxes a page at a time from the oldest `dirty_seq` (and, at the start of each walk, every due-snooze page, from the primary), takes a page's organisations in turn (each one's first mailbox, then each one's second…), and hands each mailbox not in flight or backing off to the first free worker as soon as one is free. The cursor moves past a page only once all of it was handed out; the walk starts again from the oldest row when it reaches the end of the set (after a 2.5 s pause, so a snooze its pass did not consume is not listed in a loop) and whenever 10 s have passed since the walk began, so a row skipped while in flight or backing off is listed again within one restart. Throughput is the workers' alone: a backlog drains in unsettled mailboxes × time per pass / workers, and a row that failed waits for its backoff and then up to 10 s more (table below). A clean pass settles at the `dirty_seq` listed before it; a pass that fails or leaves work (a deferred or failed message, a held checkpoint, a pending notification) is not settled and backs off 2.5 s doubling to 5 min. A listing error hands out and settles nothing, is logged, and backs the lister off 5 s doubling to 1 min; it is never read as "nothing due". A due snooze passes its mailbox without settling it. A one-worker safety-net pass visits every mailbox and never settles: it is paced at 5 h over the count the previous pass listed (busy mailboxes included, so a pass that found all of them in flight does not pace the next for zero), at least 100 ms and at most 1 min a mailbox (the first pass assumes 25,000, 720 ms). Below 300 mailboxes a pass is quicker than 5 h; above 180,000 it is slower. Nothing is held in memory that a restart needs: the first walk lists whatever is unsettled, however late it committed. A decision and its new-mail notification are one `kypost_user_state` transaction (`state.RecordProcessedDecisionNotifying`, `AddDecisionNotifying`). The `pending_notifications` row holds the message ID, label, keywords, the claim, the attempt count, `created_at`, the lease and the destinations still open per channel (`open_web`: a hash of each web subscription's endpoint; `open_native`: device IDs; NULL means every current one); it stores no sender, subject or body. Each claim gets its own random token, and every write (`HoldPendingNotification`, `SettlePendingNotification`) requires it, so a worker whose claim was taken over writes nothing. The writer claims the row for 5 min on the database clock and sends web and native side by side, each channel checking its claim before it sends and sending only to its open destinations; the claim is checked again, and its lease renewed, before every further destination, so a worker that lost it stops after the send it is in; the push helpers report each destination delivered, gone (subscription expired or device unregistered: removed) or still open (a relay error, a timeout, the budget run out). The row is deleted once nothing is open, else left with the open destinations and a lease of `notificationRetry` (1 min doubling to 30 min). Each mailbox pass first claims due rows (`UPDATE … FOR UPDATE SKIP LOCKED`, at most 50, counting the attempt) and drops (deletes, with an error log for an expired one) any that are 2 h old (`notificationMaxAge`), no longer match the user's notification settings, or whose message is no longer unread in INBOX or is gone (`mailbox.Client.NotifyMessage`); the rest are resent with sender and subject read from the message at send time. An open destination still open when the next retry would pass 2 h is dropped then, logged. A failed claim or message read fails the pass, so the mailbox stays unsettled; a verdict pass whose recording failed (`recordFiledVerdicts`) does too. A pass that ends with any row still pending (waiting for a retry, a dead worker's, still leased, or one whose settle failed) returns `errNotificationsHeld` and is not clean, so the mailbox stays unsettled and is passed again on its backoff: a retry waits at most its pause plus the mailbox backoff, never the safety net. A resend is recognised by the receivers: web push reuses the tag `kypost-email-<ref>` (a same-tag replacement does not alert again), the native payload and pull entry reuse the `messageId` on which the Android app keys its notification (replaced, though it may alert again) and its history (deduplicated). What no check can close is a destination reached but not yet settled when the worker dies: it is sent again, under the same tag and `messageId`. The iOS payload carries the `messageId` too, but the APNs relay sets no `apns-collapse-id`, so a repeat there is shown as a second notification until it does. A repeat adds no second pull-queue entry (`state.PullNotification.Since`): it is queued only for devices without an entry for that message and mailbox made since the notification was recorded (an older entry is an earlier notification; a woken snooze notifies again), and not at all once 100 entries were made since, because its own would already have been trimmed and adding it again would push out an undelivered one. On a hosted cell a resend shows no subject, as the first notification of mail sorted at import does not. Today's layout keeps no rows and sends web, then native, once, as before. `sys_purge_scope` deletes `pending_notifications` with the scope. Not wired: the cutover (PR 5) injects the mailbox pass and the cell's mailbox list and starts the loop on winning `RoleDaemon`.

**How long a backlog takes (calculated).** Drain time = unsettled mailboxes × time per pass / workers. `TestSharedWakeBacklogDrainsAtTheFormula` checks the formula on a fake clock with simulated pass times, 20 organisations and new mail arriving faster than it can be passed; the time a real pass takes is measured in the cutover's B4 run. Add up to 2.5 s for the next walk to begin, and, for a row whose pass failed, its backoff (5 s after the first failure) and up to 10 s until the walk starts again.

The formula assumes the backlog is spread evenly over the organisations. They take turns, so while other organisations keep receiving mail, one with more than its share drains at an equal share of the workers: its own unsettled mailboxes × organisations with work × time per pass / workers. That is the price of a large organisation never holding up a small one; the total still drains at the formula's rate.

| Unsettled mailboxes | Time per pass | 4 workers (pool 16) | 22 workers (pool 88) |
|---|---|---|---|
| 1,000 | 50 ms | 12.5 s | 2.3 s |
| 1,000 | 200 ms | 50 s | 9.1 s |
| 5,000 | 50 ms | 62.5 s | 11.4 s |
| 5,000 | 200 ms | 250 s | 45.5 s |

For 5,000 evenly spread in under a minute, 12.5 s are reserved (the start and one restart of the walk) and 47.5 s remain for the passes: workers ≥ 5,000 × time per pass / 47.5 s, so 6 at 50 ms and 22 at 200 ms. By default that is a pool of 24 or 88; with `KYPOST_WAKE_WORKERS` set, a pool of at least 12 or 44 allows it. 4 workers suffice only if a pass takes at most 38 ms. 22 workers at 200 ms make 110 passes a second, about 1,100 statements a second at 10 a pass, on at most 22 connections. PR 5 takes the pass time from B4 and sets the pool and the workers by this rule.

### 3.3 Write Locking, Vacuum, Bloat, and TOAST Tuning

- **Per-mailbox/per-scope concurrency (`pgdialect/writes.go`):** Append `MailboxWrite` (keyed by `org_id, mailbox_id`) and `UserStateWrite` (keyed by `org_id, scope_id`) without renumbering existing `WriteScope` constants. Complex multi-table mutations (`Append`, `Expunge`, `Outbox`, `Prepare`, `Purge`, `SetDevice`) take `pg_advisory_xact_lock` on that entity key (zero cell-wide serialization); pure `seen`/`starred` flag flips run lock-free `AtomicWrite` (`READ COMMITTED`); any write that fires `mailbox_dirty` (labels, folder, `body_state`, draft) takes the lock, since it and `Append` take the dirty row and the parent row in opposite orders.
- **`fillfactor` & HOT:** `mailboxes` and `scopes` use `fillfactor = 50` with all hot mutable counters unindexed; `messages_p00..p15` use `fillfactor = 85` with `seen`, `starred`, `labels` unindexed.
- **TOAST compression:** `ALTER TABLE kypost_mail.message_bodies ALTER COLUMN raw SET COMPRESSION lz4`.
- **Autovacuum & strict 30-day retention:** `autovacuum_vacuum_scale_factor = 0.05`, `autovacuum_analyze_scale_factor = 0.02` on hash partitions (parallelized across `autovacuum_max_workers`). For `kypost_user_state.decisions`, retention runs in two stages so no row exceeds the 30-day privacy cap: (1) chunked `DELETE` (`LIMIT 5000` via `decisions_at_unix`) deletes rows with `at_unix < now - 30d` from the single oldest retained weekly partition straddling the 30-day boundary (plus `decisions_default` `WHERE inserted_at < now - 30d` for late/malformed timestamps), and (2) once a weekly partition's upper bound is wholly past 30 days, `DROP TABLE` reclaims the entire partition (and any stage-1 dead tuples) in `< 1 ms`. `processed` uses chunked `ctid` deletes (`LIMIT 5000` per partition). Required test (`TestDecisionsExact30DayCutoffAcrossWeeklyPartition`): seed rows at both ends of a weekly partition (`T_start` and `T_end = T_start + 7d - 1s`, plus a malformed row in `decisions_default`) and assert each expires at its own 30-day cutoff (`T_start` deleted at `T_start + 30d + 1s` while `T_end` survives; `T_end` gone and partition dropped at `T_end + 30d + 1s`).

### 3.4 S3 `ObjectThreshold` Economics (Hetzner Object Storage)

**Measured provider constraints (`memory/load-test-results.md`):** Hetzner Object Storage enforces a **64 KiB minimum billable object size** and a **750 requests/s per-bucket/IP limit**.

| `ObjectThreshold` | Modeled Share in S3 | S3 Billing Overhead | Modeled PG NVMe @10k mbx (LZ4) | Modeled S3 ops/s @5k Active | Assessment |
|---|---:|---:|---:|---:|---|
| **`0 B`** | 100% | **~5–6.4× waste** on typical 10–12 KiB mail | ~0 GB | **~700–1,200+ req/s** *(trips 750 cap)* | **Reject.** |
| **`64 KiB` (Working target)** | ~15–20% | **1.0× (exact billing floor)** | ~65–102 GB | ~100–200 req/s | **Working target — finalize from measured PR 4 size-distribution & request-cost benchmark (Owner Q3).** |
| **`128 KiB` (Current constant)** | ~10–12% | 1.0× | ~130–160 GB | ~60–120 req/s | Safe fallback if S3 req/s headroom is tighter than NVMe. |

Make `KYPOST_BODY_OBJECT_THRESHOLD` env-configurable (hosted multi-tenant only; self-hosted single-tenant keeps all bodies inline). Changing the threshold affects new appends only; existing messages resolve transparently via `messages.body_state`.

**As built (PR 4a).** `KYPOST_BODY_OBJECT_THRESHOLD` is a whole number of bytes from 8 KiB to 4 MiB; unset keeps **128 KiB** (the 64 KiB "working target" above is not the default: the launch default is the owner's decision, Owner Q3, made from measurement). Unset or empty (Compose passes an unset variable as empty) keeps the default; `0` and values outside the range refuse a multi start; single mode refuses a non-empty value. It is per host, not in the replica fingerprint: every body resolves through its row, so replicas that differ only place new bodies differently. A value below 64 KiB starts with a warning naming the 64 KiB billing floor and the 750 req/s cap. On today's layout a moved body is found through its `bodies` row (no `messages.body_state` yet). `kypost-server body-size-histogram -corpus synthetic|real -mail-rate R -read-rate R` reads stored body sizes of today's hosted layout (inline `raw` and `bodies.size`). It runs in the hosted build, refuses bad flags (rates NaN, infinite or over 100,000/s; a timeout under 1 ms) before connecting, runs the database startup check (`dbbackend.Check`), then reads 32 mailbox schemas per read-only transaction under a statement timeout, refusing more than `-max-schemas` (default 5,000) and failing if a listed schema changed before its read, and prints aggregates only: a histogram and, per candidate 8/16/32/64/128/256 KiB, the share moved to objects, billable bytes with the floor, database bytes left, modeled PUT and GET per second against 750, and days until a 75 GB and a 160 GB disk fills at the mail rate. The corpus label is required, so the stress worker's synthetic run cannot pass as real mail.

### 3.5 Connection Pooling (PgBouncer Session vs. Transaction Mode) & Read Replicas

- **Immediate PR 1–5 gain (`pool_mode = session`):** Removing `2N` schemas lets `ky-kubernetes` revert `#140`'s `server_lifetime = 1` back to `3600` (and remove `MaxSchemasPerConn` churn). Backends stay warm with target `RssAnon ≤ 14 MiB` and > 99% prepared-statement reuse.
- **Transaction-mode dual-DSN path (PR 6b, post-cutover):** `ScopedTx` uses transaction-local `set_config(..., true)`, which is transaction-mode safe. Known session-scoped holdouts today are `state.HoldFences`, `state.WithLock`, and `RegisterInstance` (`pg_advisory_lock`). Splitting `KYPOST_DATABASE_URL` (`pool_mode = transaction`, PgBouncer ≥ 1.26.2 `max_prepared_statements = 256`) and `KYPOST_DATABASE_SESSION_URL` (`pool_mode = session`, `pool_size = 16`) can halve `scale-5k` PG backends (104 → ~48), **gated on a mandatory full session-state code audit** (`SET`, temp tables, `LISTEN/NOTIFY`, `pg_advisory_lock`, `PREPARE`, `WITH HOLD` cursors) before enablement (Owner Q5).
- **Read replicas:** `ScopedReadTx` (`BEGIN READ ONLY` + `SET LOCAL` capability) is cleanly compatible with future Patroni standby read routing + LSN stickiness; not required pre-launch.

---

## 4. Security, Privacy, and Operational Invariants

### 4.1 Four-Layer Tenant Isolation by Construction (Unforgeable Capability-Bound RLS)

#### Threat Model (Explicit & Honest — Exact Scope of Isolation Claim)
- **Exact scope:** Full DB-tier isolation against arbitrary SQL on a runtime `kypost` API connection holds **only across the union of `kypost_mail`, `kypost_user_state`, AND the fixed-schema privilege/RLS controls in §1.2A & Layer 2 below** (delivered together in PR 1). Capability RLS on `kypost_mail`/`kypost_user_state` alone would not stop cross-tenant reads through `kypost_ingress` or forged `kypost_tenancy.org_purges` writes if fixed-schema grants remained open; both are enforced before any arbitrary-SQL isolation claim applies.
- **What Layers 1–4 block (once PR 1's new + fixed-schema controls are active):** (1) any Go query missing or mistyping a `WHERE org_id/mailbox_id` predicate; (2) any pooled-connection state bleed across transactions; (3) **SQL injection or arbitrary SQL executed over a runtime `kypost` API DB connection**, including direct `SET LOCAL kypost.org_id = '<victim>'`, mid-query `set_config(...)` forgery, cross-tenant reads of `kypost_ingress.deliveries` or any Class T fixed-schema table, and direct parent-table `DELETE` cascades; and (4) unauthorized purge execution or forged `org_purges` writes from runtime `kypost`.
- **What DB-tier RLS cannot block (stated honestly):** full **Go application process RCE** on a KyPost pod holding the `kypost_rls` capability-signing key (a compromised Go process already holds the signing key, org data keys, and credentials to mint capabilities for any tenant in the cell), or compromise of privileged non-API workloads (`kypost_receiving` / `kypost_purge`) within their own scoped privileges. Key and workload separation still contain DB-layer compromises, compromised SQL/debug sessions, and arbitrary SQL injection bugs in the internet-facing API tier before they can cross tenants or trigger unauthorized purges.

#### Layer 1 — Structural Keys, Composite FKs, and Immutability Triggers
- Leading `(org_id, mailbox_id)` / `(org_id, scope_id)` PKs and composite FKs on every tenant table; `UNIQUE(mailbox_id)` and `UNIQUE(scope_id)` enforce single-org ownership.
- Shared `BEFORE UPDATE` trigger `forbid_tenant_rebind()` raises SQLSTATE `42501` if any `UPDATE` modifies `org_id`, `mailbox_id`, or `scope_id`.
- Shared `BEFORE UPDATE` trigger `forbid_status_regression()` enforces one-way transitions on `mailboxes.status` and `scopes.status`: `pending → active` is permitted normally; transitioning into `'purged'` requires a live authoritative `org_purges` row (executed via `sys_purge_*`); and `'purged'` is terminal and irreversible (`42501` on any attempt to leave `'purged'`).

#### Layer 2 — Workload Role Separation, Fixed-Schema Hardening & Capability-Bound `FORCE ROW LEVEL SECURITY`

1. **Five non-superuser roles (least privilege, zero `SET ROLE` escalation from `kypost`):** (PR 5a adds a sixth for the transition, `kypost_system`: every tenant's rows, but only in the install-wide tables of `sharedv2/system_areas.txt`, until each area's code runs under a tenant's scope. Mail and mailbox state never.)
   - **`kypost_owner`** (`NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`): owns schemas `kypost_mail`, `kypost_user_state`, `kypost_rls` (and the 7 fixed schemas) and all tables, sequences, indexes, and triggers. Assumed only by `kypost_migrator` during migrations.
   - **`kypost_sysfn`** (`NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS`): owns **only** the capability verifiers (`kypost_rls.verified_*_cap`) and the 9 audited `SECURITY DEFINER` system/purge functions below (including `kypost_tenancy.sys_authorize_purge`). Granted **explicit minimal table DML** (read-only on routing/usage/queue/scope-key/verify-key tables; `INSERT`/`UPDATE` on `org_purges`/`org_purge_members`/`body_tombstones`; `UPDATE`/`DELETE` ONLY on purge target tables; **zero `CREATE`, `ALTER`, `DROP`, `TRUNCATE`**; zero `SELECT` on `messages.subject`/`message_bodies.raw`).
   - **`kypost`** (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`): **internet-facing API runtime role**. Configured with server-side PG18 lifetime bounds (matching Go pool DSN settings so `dbbackend/shared.go`'s legacy `60s` statement timeout is tightened to `30s`):
     ```sql
     ALTER ROLE kypost SET idle_in_transaction_session_timeout = '15s';
     ALTER ROLE kypost SET statement_timeout = '30s';
     ALTER ROLE kypost SET transaction_timeout = '60s';
     ```
     **PG18 `transaction_timeout` interaction note:** In PostgreSQL 17/18, if `transaction_timeout` is `<=` another applicable timeout (`statement_timeout` or `idle_in_transaction_session_timeout`), the longer timeout is ignored because `transaction_timeout` fires first. Because our values satisfy the strict ordering **`15s (idle_in_tx) < 30s (statement) < 60s (transaction)`**, all three timeouts remain independently effective: idle-in-transaction sessions terminate at 15 s (`25P03`), runaway single statements cancel at 30 s (`57014`), and multi-statement active transactions terminate at 60 s (`25P04`).
     Granted `USAGE` (**never `CREATE`**) on `kypost_mail`, `kypost_user_state`, `kypost_rls`, and fixed app schemas; `USAGE` on `kypost_mail.mailbox_dirty_seq`; `EXECUTE` on the capability verifiers and **only the 6 read-only/routing `sys_*` functions (#1–#6 below)** (**NO `EXECUTE`** on `sys_purge_mailbox` or `sys_purge_scope`!); **zero privileges on `kypost_rls.scope_keys` and `kypost_rls.purge_verify_keys`**.
     - **Least-privilege DML on `kypost_mail` & `kypost_user_state` (no runtime `DELETE` on parent/cascade tables):**
       - On parent/lifecycle-gated tables — **`kypost_mail.mailboxes`, `kypost_mail.messages`, `kypost_mail.outbox`, `kypost_mail.outbox_deliveries`, and `kypost_user_state.scopes`** — grant **`SELECT, INSERT, UPDATE` ONLY (NO `DELETE`)** to `kypost` (paired with `ON DELETE RESTRICT` on all child FKs). Runtime expunge updates `messages.body_state = 0` and deletes leaf body rows; parent row deletion is permitted **exclusively** through `sys_purge_mailbox` / `sys_purge_scope` invoked by `kypost_purge`.
       - On leaf/mutable child tables where runtime deletion is legitimate (`message_bodies`, `bodies`, `body_tombstones`, `body_orphans`, `folders`, `labels`, `shared_reads`, `import_verdicts`, `outbox_feedback`, and leaf `kypost_user_state` child tables), grant `SELECT, INSERT, UPDATE, DELETE` gated by `FORCE ROW LEVEL SECURITY`.
     - **Least-privilege DML & RLS across the 7 fixed schemas (per §1.2A classification):**
       - **`kypost_ingress` raw deliveries revoked completely:** `REVOKE ALL ON kypost_ingress.{deliveries,sealed,archived,delivery_orgs,bindings,routes,copy_receipts,copy_junk,limits,mail_block_rcpts,org_block_spends} FROM kypost, PUBLIC;`. User/org rule tables (`mail_blocks*`, `org_block_*`, `forward_*`) enforce capability-bound `FORCE RLS` (`verified_org_cap()` / `verified_scope_cap()`).
       - **`kypost_tenancy` purge & governance writes revoked:** `REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON kypost_tenancy.{org_purges,org_purge_members,purged_mailboxes,address_tombstones,restore_reads,orgs,foreign_orgs,receiving_gateways,sender_blocks,sender_evidence,send_domains,org_storage,masked_creations} FROM kypost, PUBLIC;` (`kypost` gets `SELECT` only where needed for read-only admission/status checks; `user_orgs`, `subject_orgs`, `mailbox_members`, etc. enforce capability-bound `FORCE RLS`).
       - **`kypost_volumes`, `kypost_state` (21 active per-tenant tables), and `kypost_native_authority` (7 per-tenant tables):** enforce capability-bound `FORCE RLS` (using `verified_org_cap()` / `verified_scope_cap()` + narrow `SECURITY DEFINER` auth/routing bootstrap functions returning only opaque lookup keys); the 11 unused per-user clones in root `kypost_state` have `REVOKE ALL FROM kypost`; `kypost_state.backup_audit` is append-only (`INSERT` via `SECURITY DEFINER` only, no `UPDATE`/`DELETE`).
   - **`kypost_receiving`** (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`): dedicated credential for `kypost-receiving` pods (and daemon ingress import worker). Granted DML on `kypost_ingress.*` and scoped delivery writes; **zero `EXECUTE` on purge functions, zero writes to `org_purges`/`org_purge_members`**.
   - **`kypost_purge`** (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`): dedicated credential for the `kypost-daemon` purge worker (not mounted on `kypost` API pods; `kypost` has no membership or `SET ROLE` path into `kypost_purge`). The **only** login role granted `EXECUTE` on `kypost_tenancy.sys_authorize_purge`, `kypost_mail.sys_purge_mailbox`, and `kypost_user_state.sys_purge_scope`.
   - **Schema lock-down (pinned in PR 1 migration):** `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` and `REVOKE ALL ON SCHEMA kypost_mail, kypost_user_state, kypost_rls, kypost_tenancy, kypost_ingress, kypost_state, kypost_volumes, kypost_native_authority FROM PUBLIC;`. Every schema in any function body is owned by `kypost_owner` with `CREATE` denied to runtime roles and `PUBLIC`.

2. **Why raw custom GUCs are NOT trusted — and how single-call capability-bound RLS with transaction-lifetime enforcement works:**
   Custom GUCs (`SET LOCAL kypost.org_id = ...`) are freely settable by any session on a `kypost` connection; checking `current_setting('kypost.org_id')` directly only defends against accidental missing `WHERE` clauses, not forged `SET` statements. Furthermore, checking expiry against `transaction_timestamp()` alone would allow a transaction opened before `exp` to outlive `exp` (and `statement_timeout` does not bound multi-statement transactions, while `transaction_timeout` is `PGC_USERSET`). Instead:
   - Private table `kypost_rls.scope_keys(key_id SMALLINT PRIMARY KEY, secret BYTEA NOT NULL, active BOOLEAN NOT NULL, expires_at BIGINT NOT NULL)` (owned by `kypost_owner`; `SELECT` granted **only** to `kypost_sysfn`; zero grants to `kypost` or `PUBLIC`) holds overlapping 256-bit HMAC signing keys shared only with the Go `ScopedTx` signer (from K8s Secret / `SecretDir`, supporting zero-downtime key rotation via `key_id`).
   - Two tiny `STABLE SECURITY DEFINER` composite-returning functions owned by `kypost_sysfn` (`kypost_rls.verified_mailbox_cap() RETURNS TABLE(org_id TEXT, mailbox_id TEXT)` and `kypost_rls.verified_scope_cap() RETURNS TABLE(org_id TEXT, scope_id TEXT)`) with `SET search_path = pg_catalog` and **pure `pg_catalog.sha256()` RFC 2104 HMAC-SHA256** verify `(kind, org_id, entity_id, exp, kid, mac)` over an unambiguous **length-prefixed canonical input** (`'v1' || int4_be(len(kind)) || kind || int4_be(len(org_id)) || org_id || int4_be(len(entity_id)) || entity_id || int8_be(exp) || int2_be(kid)`), compare the 32-byte MAC via constant-time XOR-fold over `pg_catalog.get_byte`, and enforce **three non-overridable wall-clock & transaction-lifetime bounds** using strictly `STABLE` PostgreSQL `timestamptz` built-ins — `tx_ts = pg_catalog.transaction_timestamp()`, `stmt_ts = pg_catalog.statement_timestamp()`, and `exp_ts = pg_catalog.to_timestamp(exp)`:
     1. **`stmt_ts <= exp_ts`** — exact microsecond `timestamptz` comparison (no `floor()` integer-second truncation, so **zero** post-`exp` ~1 s boundary slack: expiry takes effect at exact UTC second `exp.000000`). Because `statement_timestamp()` advances to current wall-clock time at the start of **every** new SQL statement in an open transaction while staying truthfully `STABLE` for `InitPlan` optimization, holding a transaction open past `exp` refuses the next statement even if the session ran `SET LOCAL transaction_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0;`.
     2. **`stmt_ts - tx_ts <= interval '60 seconds'`** — hard unforgeable 60 s ceiling on transaction age enforced inside the verifier itself (matching `kypost`'s `transaction_timeout = '60s'` default, immune to session `SET`).
     3. **`exp_ts <= tx_ts + interval '60 seconds'` AND `exp_ts <= stmt_ts + interval '60 seconds'`** — rejects any overlong capability that a single bounded transaction could outlive or replay beyond 60 s. (`ScopedTx` mints `exp = now_unix + 55`, leaving 5 s NTP skew margin below the 60 s hard cap while never exceeding 60 s.)
     **Explicit permitted in-flight window:** Because `statement_timestamp()` is captured at statement start and the verifier `InitPlan` evaluates once per statement, a single already-running statement started just before `exp_ts` may finish returning rows after `exp_ts` up to **`statement_timeout` (`≤ 30 s`)**. No new statement may begin after `exp_ts`, and a single statement exceeding 30 s is canceled with `57014`. On any verifier failure, it returns `(NULL, NULL)`.
   - **Single composite-returning call per policy clause (never calling the verifier twice in `USING`):**
     ```sql
     ALTER TABLE kypost_mail.messages ENABLE ROW LEVEL SECURITY;
     ALTER TABLE kypost_mail.messages FORCE ROW LEVEL SECURITY;

     CREATE POLICY tenant_mailbox_iso ON kypost_mail.messages
         FOR ALL TO kypost
         USING (
             (org_id, mailbox_id) = (
                 SELECT v.org_id, v.mailbox_id
                 FROM kypost_rls.verified_mailbox_cap() AS v
             )
         )
         WITH CHECK (
             (org_id, mailbox_id) = (
                 SELECT v.org_id, v.mailbox_id
                 FROM kypost_rls.verified_mailbox_cap() AS v
             )
         );
     ```
     *(Analogous single-call policy on every table in `kypost_user_state` calling `kypost_rls.verified_scope_cap()`.)*
   - **Verified call-count & security invariants:**
     - **Call count (honest & empirically verified in B1):** Because `(org_id, mailbox_id) = (SELECT v.org_id, v.mailbox_id FROM ...)` compiles to a single multi-column uncorrelated `InitPlan` returning `($0, $1)` and decomposing to `org_id = $0 AND mailbox_id = $1`:
       - `SELECT`, `INSERT`, and `DELETE` invoke `verified_*_cap()` **exactly once per statement** (never per row).
       - `UPDATE` evaluates `USING` and `WITH CHECK`, invoking `verified_*_cap()` **at most twice per statement** (1 per policy clause, never per row).
       - **B1** (`track_functions = 'all'` via `pg_stat_user_functions`) and **B2** (`EXPLAIN (ANALYZE, FORMAT JSON)`) explicitly verify both the call-count ratio (`1.0` on `SELECT`/`INSERT`/`DELETE`, `≤ 2.0` on `UPDATE`), verifier microsecond latency, and PG18 Run-Time Partition Pruning (`Subplans Removed = 31`, 15 with 16 partitions) under `force_generic_plan`! (If PG18 `partprune.c` ever requires explicit scalar bindings for generic-plan hash pruning on composite `SubLink`, B2 catches it in PR 1 before PR 2 begins.)
     - **Why this defeats direct GUC forgery, mid-query `set_config`, and held-transaction replay:**
       - `SET LOCAL kypost.org_id = 'victim'; SET LOCAL kypost.mailbox_id = 'vmbx';` → MAC fails → `(NULL, NULL)` → `(org_id, mailbox_id) = (NULL, NULL)` is `UNKNOWN` → **0 rows read, `42501` on write**.
       - Mid-query `set_config('kypost.org_id', 'victim', true)` inside a valid Tenant A transaction → `InitPlan` output `($0, $1)` can **only** ever be Tenant A or `(NULL, NULL)`, never `'victim'`.
       - Transaction held open past `exp_ts` (even after `SET LOCAL transaction_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0;`) → next statement re-evaluates the `InitPlan`, reads live `statement_timestamp()`, sees `stmt_ts > exp_ts` (or `stmt_ts - tx_ts > interval '60 seconds'`), returns `(NULL, NULL)` → **0 rows read, `42501` on write**.
   - **Shared mailboxes:** Extra/shared mailboxes share the same `org_id`; after `kypost_tenancy.mailbox_members` authorizes access, `ScopedTx` mints a capability for `(org_id, extra_mailbox_id)`. Zero special-case policy branches.

3. **Hardened catalog of `SECURITY DEFINER` system & purge-authorization functions:**
   Every function below is owned by `kypost_sysfn` (`NOLOGIN NOSUPERUSER`), declares **`SET search_path = pg_catalog`** (zero user/temp schemas), **explicitly schema-qualifies every identifier and operator in its body**, executes `REVOKE ALL ON FUNCTION ... FROM PUBLIC;` in the creating migration transaction, and **returns zero message bodies, subjects, senders, headers, or PII**. Functions #1–#6 are granted `EXECUTE` to `kypost` (and daemon); **purge functions #7–#9 are granted `EXECUTE` ONLY to `kypost_purge` (NEVER to runtime `kypost`!)**:

   | # | Function | Allowed Caller Role | Minimal `kypost_sysfn` Grants & Behavior |
   |---:|---|---|---|
   | 1 | `kypost_mail.sys_org_usage_totals(p_org_ids TEXT[])` | `kypost` (`api/tenancy_storage.go`) | `SELECT` on `mailboxes`; returns `(org_id, total_records, total_payload_bytes)` for `status='active'`. |
   | 2 | `kypost_mail.sys_pending_outbox_mailboxes(p_now BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INT)` | `kypost` (`app/native_outbound.go`) | `SELECT` on `outbox_deliveries`, `outbox`, `outbox_feedback`; returns `(org_id, mailbox_id, has_due, has_active)` for mailboxes after `(p_after_org, p_after_mailbox)`, ordered by (org, mailbox) (a keyset page; PR 3c). |
   | 3 | *(removed in PR 5a-3: the wake loop reads the unsettled mailboxes, #20)* | | |
   | 4 | `kypost_mail.sys_due_body_tombstones(p_before BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INT)` | `kypost` (`api/sharedv2_sweeps.go`) | `SELECT` on `body_tombstones`; returns the distinct `(org_id, mailbox_id)` with a tombstone expired past `BodyRetention`, after `(p_after_org, p_after_mailbox)` in (org, mailbox) order (a keyset page; PR 3c). |
   | 4c | `kypost_mail.sys_unfinished_outbox_mailboxes(p_claimed BIGINT, p_after_org TEXT, p_after_mailbox TEXT, p_limit INT)` | `kypost` (`app/native_outbound.go`, hourly) | `SELECT` on `outbox_deliveries`, `outbox`; returns the distinct `(org_id, mailbox_id)` with a message no attempt will end, the conditions of `Store.UnfinishedOutbound` (a keyset page as #4; PR 5a-3). |
   | 5 | `kypost_user_state.sys_due_snoozes(p_now BIGINT, p_after_org TEXT, p_after_scope TEXT, p_limit INT)` | `kypost` (`state.DueSnoozesShared`, read to the last page by the poller's quiet skip) | `SELECT` on `snoozes`; returns the distinct `(org_id, scope_id)` where `woken_at = 0 AND wake_at <= p_now`, after `(p_after_org, p_after_scope)` in (org, scope) order (a keyset page; PR 3c). |
   | 5b | `kypost_user_state.sys_sealed_push_auth()` | `kypost` (`state.PreflightPushAuthKey`, at start without the key) | `SELECT` on `native_devices`, `notifications`; returns only whether any sealed Web Push secret exists (PR 5a-3). |
   | 6 | `kypost_user_state.sys_lookup_routing_owner(p_kind TEXT, p_key TEXT)` | `kypost` (`api/device_auth.go`, push routes) | `SELECT` on `native_devices`, `scopes`; returns `(org_id, scope_id)` for exact `device_id` or `subscriber_id`. |
   | 7 | `kypost_tenancy.sys_purge_list(p_org_id, p_issuer, p_subject)`, `sys_authorize_purge(p_order BYTEA, p_key_id SMALLINT, p_ed25519 BYTEA, p_slhdsa BYTEA)`, `sys_advance_purge(p_org_id, p_subject, p_state)`, `kypost_native_authority.sys_purge_ledger(p_org_id, p_subject, p_ipad BYTEA, p_opad BYTEA)` | **`kypost_purge` ONLY** | As built (PR 5b). The database makes the list of what an erasure covers. KyIdentity signs an order that names the org or member, this database and its cell, the list's SHA-256 and length, a nonce and the time, with Ed25519 **and** SLH-DSA-SHA2-192s; both must verify against the pinned pair of the cell. The database makes the list again and refuses any difference, a replay, an order older than 5 minutes and one for another database (`42501`), and it lists nothing that a record gives to another org (`sys_other_orgs(p_org_id, p_ids)`, a yes or no that `kypost_system` may ask too). It then records `org_purges` and `org_purge_members`, whose entries are fixed from then on; so is the owner of a shared mailbox among a member's entries. `sys_purge_ledger` scrubs the address ledger, once `address_tombstones` has a tombstone for every address; `sys_advance_purge` moves the state on, and only when the database holds no row of the erasure any more, and past the bucket only once the purge runner has finished (`done_at`). |
   | 8 | `kypost_mail.sys_purge_mailbox(p_org_id TEXT, p_mailbox_id TEXT)` | **`kypost_purge` ONLY** | Atomically checks `EXISTS (... FROM kypost_tenancy.org_purges p JOIN kypost_tenancy.org_purge_members m ... WHERE p.state = 'admission_blocked' AND p.auth_order_hash IS NOT NULL AND m.id = p_mailbox_id FOR SHARE)` (`42501` if absent, or if a member's purge covers it and the ledger has another owner), transitions `mailboxes.status = 'purged'` (one-way), copies `bodies.object` → `body_tombstones(at = 0)`, deletes child & parent rows explicitly. |
   | 9 | `kypost_user_state.sys_purge_scope(p_org_id TEXT, p_scope_id TEXT)` | **`kypost_purge` ONLY** | Same atomic signed `org_purges` + `org_purge_members` `FOR SHARE` check (`42501` if absent), sets `scopes.status = 'purged'` (one-way), deletes child & parent rows explicitly. |
   | 10 | `kypost_mail.sys_retire_mailbox_rows(p_limit INT)` | `kypost` under the mailbox's own capability (`mailbox/shared_retire.go`) | Retires expunged rows and finished outbox jobs past `BodyRetention` (§4.2 item 6). |
   | 11 | `kypost_user_state.sys_rotate_decision_partitions()` | `kypost` (`state.ExpireSharedDecisions`, through `dbbackend.SystemTx`) | The one function owned by **`kypost_owner`**, since only the table's owner may run partition DDL: drops each weekly `decisions_w<N>` partition wholly older than 24 hours and creates the weeks from the cutoff's through four ahead (`lock_timeout = 1s`). Reads no tenant row. |
   | 12 | `kypost_user_state.sys_expire_decisions(p_now BIGINT, p_limit INT)` | `kypost` (`state.ExpireSharedDecisions`, through `dbbackend.SystemTx`) | `SELECT`/`DELETE` on `decisions` and `decisions_default`: deletes up to `p_limit` rows (never over 1,000 a call) with `0 < at_unix < cutoff`, then `decisions_default` rows inserted before the cutoff. The cutoff is `LEAST(p_now, database time) - 24 hours`, so no caller can expire a row early. |
   | 13 | `kypost_state.sys_resolve_session(p_token_hash TEXT, p_exp BIGINT, p_proof TEXT)` | `kypost` (`api/sharedv2_auth.go`, in the bootstrap transaction; PR 3b) | Column `SELECT` on `sessions (token_hash, user_id, expires_at)` and `kypost_tenancy.user_orgs`: only with a valid proof (`kypost_rls.verify_proof`, label `session-v1`: an HMAC under an active scope key, which the `kypost` role cannot read, of the token hash and an expiry at most 30 s ahead), and when exactly one unexpired session of an org-bound account matches, binds the transaction to its scope (`kypost_rls.bind_capability`, executable only by `kypost_sysfn`) and returns `(org_id, scope_id)`; else no row and no binding. Defined in `08_fixed.sql`, as it reads fixed tables. |
   | 14 | `kypost_volumes.sys_resolve_login(p_issuer TEXT, p_subject TEXT, p_username TEXT, p_kind TEXT, p_exp BIGINT, p_proof TEXT)` | `kypost` (`sso/sharedv2_admission.go`; PR 3b) | Column `SELECT` on `accounts (id, issuer, subject, username)` and `kypost_tenancy.user_orgs`: only with a valid `login-v1` proof over (issuer, subject, username, kind), it matches the (issuer, subject) account when an issuer is given, else the username, with no fallback between them; when exactly one org-bound account matches, binds `p_kind` (`scope`, or `mailbox` for its primary mailbox) for it and returns `(org_id, scope_id)`, and an unknown, wrong-issuer, unbound or doubly bound key returns no row and binds nothing. The binder refuses a transaction bound to another (org, entity). The address and job-dispatch resolvers follow in PR 3c with their callers. |
   | 15 | `kypost_ingress.sys_prune_mail_blocks()` | `kypost`, `kypost_receiving` (`ingress.PruneMailBlocksShared`, through `dbbackend.SystemTx`; PR 3c) | Column `SELECT`/`DELETE` on `mail_block_days (day)` and `org_block_requests (expires)`: deletes block counts older than 30 days and expired org block requests, by the database clock. Takes no argument, so no caller can prune more than retention allows. |
   | 16 | `kypost_ingress.sys_prune_forward_jobs()` | `kypost`, `kypost_receiving` (`ingress.PruneForwardJobsShared`; PR 3c) | Column `SELECT`/`DELETE` on `forward_jobs`, `forward_attempts` (also `UPDATE (outcome)`) and `forward_receipts`, `SELECT` on `deliveries (gateway, id, state)`: `ingress.PruneForwardJobs` across tenants (expired or settled jobs and attempts begun over 40 s ago lose their job; those attempts become `uncertain`; attempts and receipts go after 30 days). No argument, database clock. |
   | 17 | `kypost_native_authority.sys_resolve_address(p_address TEXT, p_base TEXT)` | `kypost` (`sso.NativeAddressOwnerShared`; out-of-office and local delivery; PR 3c) | Column `SELECT` on `addresses (address, mailbox, state)`, `mailboxes (id, issuer, subject, state)` and `kypost_tenancy.subject_orgs`: returns `(org_id, mailbox_id)` for the address as written when the ledger holds it in any state, else for `p_base` (its plus base), only when that address and its mailbox are active and the owner is org-bound and exactly one row matches; else no row. |
   | 18 | `kypost_state.sys_resolve_relay_message(p_message_id TEXT)` | `kypost` (`state.SESMessageAccountShared`; relay feedback; PR 3c) | Column `SELECT` on `ses_messages (message_id, user_id)` and `ses_message_aliases (message_id, canonical_id)` and `kypost_tenancy.user_orgs`: returns `(org_id, scope_id)` for the recorded message ID or its alias's canonical ID, with the org from the sender's binding, when exactly one row matches; else no row. Provisioning requires unique keys on every lookup column of #13, #14, #17 and #18. |
   | 22 | `kypost_mail.sys_restored_mailboxes()` | `kypost` (`mailbox.RestoredMailboxesShared`; restore release; PR 5a-4) | `SELECT` on `mailboxes` and `outbox_deliveries`: for every mailbox that is not purged its ID, its reference generation and how many of its deliveries are queued or retryable. No mail content, no address. |
   | 23 | `kypost_user_state.sys_restored_left(p_before TEXT)` | `kypost` (`state.RestoredLeftShared`; restore release; PR 5a-4) | `SELECT` on `native_devices` and `notifications`: two counts, of paired devices and browser targets older than `p_before`. |
   | 24 | `kypost_mail.sys_forget_messages(p_ids BIGINT[])` | `kypost` under the mailbox's own capability (`mailbox/shared.go`, a delete for good) and #10 | Of the given IDs only those the mailbox itself has expunged: blanks their sorting decisions and queued phone notifications (§4.2 item 6). Returns nothing. |

#### Layer 3 — Typed Go `ScopedTx` / `ScopedReadTx` Wrapper
- Every tenant store call enters via `dbbackend.ScopedTx(ctx, Scope{Kind, OrgID, EntityID}, fn)` (or `ScopedReadTx`).
- On PostgreSQL, `ScopedTx` computes the short-lived HMAC capability (`exp = now_unix + 55`, leaving 5 s NTP skew margin under the 60 s hard PG cap) in Go memory using the active key from `SecretDir` and pipelines `BEGIN [READ ONLY]`, one `SELECT pg_catalog.set_config(...)` call setting all 5 transaction-local GUCs (`is_local = true`), and the first query in one `pgx.Batch` (**0 extra RTTs**). Explicit `WHERE org_id = $1 AND mailbox_id = $2` remains on every query for SQLite parity.

#### Layer 4 — Automated Negative Proof & Prepared-Plan Pruning Verification
- **`TestSharedTableRLSRejectsCrossTenantAndGUCForgery`** (runs against real PG18 as `kypost` `NOBYPASSRLS` with `pool_size = 1`):
  1. **Direct GUC forgery test (mandatory):** `kypost` executes `SET LOCAL kypost.org_id = '<tenantB>'; SET LOCAL kypost.mailbox_id = '<mbxB>'; SELECT * FROM kypost_mail.messages;` (and every other tenant table) → **0 rows returned**; `INSERT`/`UPDATE`/`DELETE` → SQLSTATE `42501`.
  2. **Forged / expired / wrong-kind capability test:** forged MAC, `exp < now`, or a valid `scope` capability presented to `kypost_mail.*` → **0 rows** / `42501`.
  3. **Held-transaction expiry, in-flight window & PG18 timeout ordering tests (mandatory):**
     - `TestCapabilityRefusedWhenTransactionHeldPastExpiry`: opens a transaction as `kypost` with a short-lived capability (`exp = now + 2s`), confirms `SELECT` returns Tenant A's rows, sleeps past `exp.000000` (testing exact sub-second boundary cutoff with zero `floor()` slack, both under default role timeouts and after `SET LOCAL transaction_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0;`) → subsequent `SELECT` returns **0 rows** and `INSERT`/`UPDATE` fails with `42501`; also verifies capabilities with `exp_ts > tx_ts + 60s` are rejected immediately.
     - `TestCapabilityInFlightStatementBoundedByStatementTimeout`: starts a single `SELECT` 0.5 s before `exp_ts` that runs past `exp_ts`; confirms it completes inside the permitted `≤ statement_timeout` window, cancels with `57014` when exceeding `statement_timeout`, and refuses any subsequent statement in the same transaction.
     - `TestRoleTimeoutsOrderingInPG18`: confirms on live PG18 that the strict `idle_in_tx < statement < transaction` ordering triggers `25P03` (idle), `57014` (single slow statement), and `25P04` (multi-statement active transaction) independently without `transaction_timeout` masking either shorter timeout.
  4. **Mid-query `set_config` race test:** inside a valid Tenant A `ScopedTx`, executing `SELECT * FROM kypost_mail.messages WHERE pg_catalog.set_config('kypost.org_id', '<tenantB>', true) IS NOT NULL` never returns a Tenant B row.
  5. **Key confidentiality test:** `SELECT * FROM kypost_rls.scope_keys` as `kypost` fails with `42501 permission denied`.
  6. **Parent `DELETE` denial test (`TestRuntimeDeleteDeniedOnParentTables`, mandatory):** As `kypost` holding a **valid** capability for `(orgA, mbxA)` / `(orgA, scopeA)`, execute `DELETE FROM kypost_mail.mailboxes`, `DELETE FROM kypost_mail.messages`, `DELETE FROM kypost_mail.outbox`, `DELETE FROM kypost_mail.outbox_deliveries`, and `DELETE FROM kypost_user_state.scopes` → every statement fails with SQLSTATE **`42501 permission denied`** and leaves all rows intact; executing the authorized purge path via `kypost_purge` (`sys_authorize_purge` with a valid KyIdentity/staff Ed25519 signature → `sys_purge_mailbox` / `sys_purge_scope`) succeeds and cleanly tombstones S3 objects before deleting child and parent rows.
  7. **Fixed-schema cross-tenant denial test (`TestRuntimeDeniedOtherTenantIngressAndFixedTables`, mandatory):** As runtime role `kypost` holding a valid capability for Tenant A, `SELECT * FROM kypost_ingress.deliveries` (and `sealed`, `archived`, `bindings`, `routes`) fails with **`42501 permission denied`** (revoked from `kypost`), and querying any per-tenant fixed table (`kypost_ingress.mail_blocks`, `kypost_volumes.documents`, `kypost_state.sessions`, `kypost_state.scheduled_sends`, `kypost_native_authority.mailboxes`, `kypost_tenancy.user_orgs`) returns **0 rows** for Tenant B.
  8. **Purge-authorization forgery denial test (`TestRuntimeCannotForgePurgeAuthorization`, mandatory):** As runtime role `kypost`, direct `INSERT`/`UPDATE`/`DELETE` on `kypost_tenancy.org_purges` and `kypost_tenancy.org_purge_members` fails with **`42501 permission denied`**; direct `SELECT kypost_mail.sys_purge_mailbox(...)` / `sys_purge_scope(...)` / `sys_authorize_purge(...)` fails with **`42501 permission denied`**; calling `sys_authorize_purge` as `kypost_purge` with a forged/unsigned/replayed signature fails with **`42501`** — leaving every victim mailbox 100% intact.
  9. **Missing-predicate, pool-reuse (`pool_size=1`), and immutability (`UPDATE SET org_id`) tests:** all fail closed (`0` rows / `42501`).
- **`TestSharedTablePreparedPlanPruningAndIndexUse`** (runs via real `pgxpool` with prepared statements enabled as `kypost` `NOBYPASSRLS`):
  - Runs `EXPLAIN (ANALYZE, FORMAT JSON)` on every hot query across `messages`, `message_bodies`, `changes`, `decisions`, `processed` — testing **both** with explicit `WHERE org_id = $1 AND mailbox_id = $2` and relying solely on the capability RLS predicate — plus all 9 `SECURITY DEFINER` functions, under **(a) `force_custom_plan`**, **(b) `force_generic_plan`**, and **(c) default `auto` after ≥ 10 repeated prepared executions**.
  - Asserts `Subplans Removed == 31` (1 of 32 hash partitions scanned; 15 on a database with 16), active-week pruning on `decisions`, and Index Scan (zero `Seq Scan`).
- **CI AST lint:** Fails CI if any Go package references `kypost_mail.` or `kypost_user_state.` outside the `ScopedTx` store packages.

### 4.2 Erasure State Machine, Evidence, and Post-Restore Reconciliation

Building on KyPost's existing `tenancy_purge.go` and `tenancy_restore.go`, every org or member erasure follows an **atomic, monotonic, one-way 4-state lifecycle** in `kypost_tenancy.org_purges` (enforced by a `BEFORE UPDATE OR DELETE` trigger `forbid_purge_regression()` disallowing row deletion or backward state transitions):

| State | Atomic Actions | Durable Evidence Required Before Advancing |
|---|---|---|
| **1. `admission_blocked`** | `StartPurge` locks `orgs` row, writes `org_purges(state='admission_blocked', started_at)` + `org_purge_members` snapshot, and **writes the signed erasure intent to the independent S3 erasure ledger before any row deletes**. Revokes sessions, deletes agent tokens & scheduled sends, cancels active imports, transitions `mailboxes.status` & `scopes.status` → `'purged'` (irreversible), purges ingress routes/bindings/blocks. | `org_purges.started_at`, `state = 'admission_blocked'`, independent S3 erasure-ledger intent written, `mailboxes`/`scopes` status `'purged'`, 0 active sessions & routes verified. |
| **2. `db_rows_removed`** | `sys_purge_mailbox` & `sys_purge_scope` copy all `bodies.object` keys to `body_tombstones(at = 0)` and delete all `kypost_mail.*` + `kypost_user_state.*` rows; `volumes.PurgeDocuments` + `volumes.PurgeKey` destroy sealed documents and the org data key (cryptographic shredding); `purgeLedger` writes 13-month `kypost_tenancy.address_tombstones` + `purged_mailboxes`; `purgeLeft` verifies 0 rows across every store. | `org_purges.db_removed_at`, `state = 'db_rows_removed'`, `purged_mailboxes` + `address_tombstones` rows committed, `backup_audit` row (`outcome = 'db_verified'`, counts = 0). |
| **3. `s3_objects_deleted`** | Deletes all current objects under `<cell>/<org>/` (or member `<cell>/<org>/<mailbox>/`) via `objects.RemoveAll`, sweeps matching `body_tombstones`/`body_orphans` rows, and confirms **0 remaining live objects** via `ListObjectsV2` prefix verification. Records `storage_erasure_due_at = s3_deleted_at + max(s3_version_lifecycle_days, pgbackrest_retention_days)` (35 days hosted default) and appends a signed completion record to the independent erasure ledger. | `org_purges.s3_deleted_at`, `state = 's3_objects_deleted'`, `storage_erasure_due_at`, `backup_audit` row (`outcome = 's3_verified'`, `remaining_objects = 0`), independent erasure-ledger completion receipt written. |
| **4. `backups_expired`** *(terminal)* | Reached once `now >= storage_erasure_due_at` AND verified that the oldest retained `pgBackRest` snapshot and S3 noncurrent-version lifecycle cutoff postdate `s3_deleted_at`. | `org_purges.backups_expired_at`, `state = 'backups_expired'`, `backup_audit` row (`outcome = 'backups_expired'`). |

**Surviving Backup Restore (Independent Erasure Ledger Specification + Mandatory Restore Reconciliation):**
Restoring a `pgBackRest` snapshot taken before an erasure would otherwise resurrect deleted DB rows and dangling S3 pointers. KyPost prevents resurrection via an **Independent Erasure Ledger** paired with KyIdentity and mandatory restore hold reconciliation (`tenancy.FenceRestored` + `restore_reads`):

1. **Ledger Record Schema & Field-Level PII / Sensitivity Classification:**
   Each erasure transition (`intent` at State 1, `s3_deleted` at State 3, and immediate user message expunges — covering **both** inline `body_state = 1` and S3-backed `body_state = 2` messages) writes an immutable JSON object at `<cell>/<YYYY-MM>/<event_id>.json`:
   ```json
   {
     "version": 1,
     "event_id": "01J...",
     "cell": "heuc1",
     "kind": "org_purge | member_purge | message_expunge",
     "phase": "intent | s3_deleted",
     "recorded_at_unix": 1797782400,
     "org_id": "org_...",
     "scope_hash": "hex(HMAC-SHA256(ledger_hmac_key, kind || org_id || subject_or_mailbox_id))",
     "mailbox_ids": ["mbx_..."],
     "aead_key_ver": 1,
     "expunged_messages_sealed": "base64(AEAD_Encrypt(ledger_aead_key_v1, json_array_of_{org_id, mailbox_id, message_id}))",
     "object_keys_sealed": "base64(AEAD_Encrypt(ledger_aead_key_v1, json_array_of_s3_keys))",
     "address_tombstones": ["hex(HMAC-SHA256(tombstone_key, lower_address))"],
     "db_lsn_at_intent": "0/1A2B3C4D",
     "sig_key_ver": 1,
     "sig": "hex(Ed25519_Sign(cell_ledger_signing_key_v1, canonical_payload))"
   }
   ```

   | Field(s) | PII / Sensitivity Classification | Protection & Rationale |
   |---|---|---|
   | `version`, `event_id`, `cell`, `kind`, `phase`, `recorded_at_unix`, `aead_key_ver`, `sig_key_ver`, `db_lsn_at_intent`, `sig` | **Operational metadata (Non-PII)** | Ordering, key-version routing, and authenticity metadata only. |
   | `org_id`, `mailbox_ids` | **Pseudonymous tenant/entity IDs (Internal-sensitive)** | Opaque random identifiers (no email, name, subject, or IP); restricted to private bucket + IAM because erasure timing/volume is sensitive. |
   | `scope_hash`, `address_tombstones` | **Keyed pseudonymous digests (Sensitive, non-reversible without key)** | `HMAC-SHA256` using dedicated keys (`TombstoneKey` / `ledger_hmac_key`); zero plaintext addresses or subjects. |
   | `expunged_messages_sealed`, `object_keys_sealed` | **Sensitive structural metadata (AEAD-encrypted & Ed25519-signed)** | `expunged_messages_sealed` carries the authenticated `(org_id, mailbox_id, message_id)` identifiers for **every** expunged message (including inline `body_state = 1` messages that have no S3 object!), and `object_keys_sealed` carries any S3 object keys (`<cell>/<org>/<mailbox>/<obj>`). Both are AEAD-encrypted with `ledger_aead_key_vN` (distinct from `volumes.PurgeKey` and DB secrets) and covered by `sig`. Zero message content, subjects, or headers ever enter the ledger. |

2. **Ledger Key Custody, Lifecycle, Rotation & Split Access Controls (`ledger_aead_key` & `cell_ledger_signing_key` — Self-Run OpenBao Vault, Owner Decision Q8):**
   - **Generation & storage (outside cell DB and storage accounts):** Both `ledger_aead_key` (256-bit AES-256-GCM / XChaCha20-Poly1305) and `cell_ledger_signing_key` (Ed25519 keypair) — plus `ledger_hmac_key` — are generated via `CSPRNG` and stored inside a **self-run OpenBao vault** (open-source Vault fork) hosted on the ops host or a dedicated small server **outside the cell**. Keys **never** touch the cell's Patroni PostgreSQL database or its S3 storage accounts (and are never derived from DB passwords, `volumes` keys, or S3 keys) — so a Patroni/`pgBackRest` DB restore or mail-bucket incident **cannot roll back, alter, or erase** any ledger key version.
   - **Backup & disaster recovery of ledger keys:** OpenBao encrypted Raft/storage snapshots are backed up independently of cell storage, and the **owner holds an offline escrow copy** (hardware-key-wrapped outside the cell's Patroni and S3 accounts), verified in annual restore drills so losing a cell node or the OpenBao host never strands `object_keys_sealed`.
   - **Rotation & key versioning:** Rotated annually (or on incident) by minting version `v(N+1)` in OpenBao. Runtime pods immediately write with `aead_key_ver = N+1` / `sig_key_ver = N+1`, while OpenBao retains decrypt + public-verify access for all prior versions for **≥ 14 months** (strictly exceeding 13-month tombstone retention + 35-day backup retention) before retirement.
   - **Strict credential separation via separate scoped OpenBao policies (restore reconciliation NEVER uses the runtime writer credential):**
     - **Runtime `kypost` pods** authenticate to OpenBao under a dedicated **runtime-writer policy** granting ONLY encrypt/sign access to active version `vN` (`ledger_aead_key` encrypt-only / `transit/encrypt` and `cell_ledger_signing_key` sign-only / `transit/sign`, plus `ledger_hmac_key` active HMAC), paired with the `erasure-ledger-writer` S3 IAM credential (**`s3:PutObject` ONLY**; no delete/version/retention/lifecycle grants).
     - **Restore reconciliation (`tenancy_restore` / recovery operator job)** authenticates to OpenBao under a **separate scoped recovery policy** (completely independent of the runtime pod identity and writer credential) granting `transit/decrypt` / read access to `ledger_aead_key` versions `v1..vN`, read/verify access to `cell_ledger_signing_key` **public** verification keys `v1..vN` (unsigned or tampered records abort restore reconciliation loudly), and read access to `ledger_hmac_key` / `TombstoneKey`, paired with the `erasure-ledger-reader` S3 IAM credential (**`s3:ListBucket` + `s3:GetObject` ONLY**). Bucket SSE-S3 provides defense-in-depth at the storage layer.

3. **Durability Independent of Both the DB AND the Reconciled Mail-Body S3 Bucket (Dual Independent Copies for Inline Expunges):**
   - **Authoritative copy #1 (org & member erasures):** **KyIdentity** (`GET /api/suite/orgs` `deleted` and `GET /api/suite/erased`), running on an independent database/service outside KyPost's Patroni cluster and `pgBackRest` backup repository.
   - **Independent copy #2 (primary — all erasures incl. inline & S3 message expunges):** Dedicated **separate S3 bucket in an isolated storage account/project** — separate from both the `pgBackRest` repository bucket AND the KyPost mail-body S3 bucket it reconciles — configured with **S3 Object Lock (Compliance/Governance mode, 13-month retention)** + versioning.
   - **Independent copy #3 (secondary surviving copy for inline `expunged_messages_sealed` records):** Every `message_expunge` record is also synchronously mirrored to an **independent append-only sealed message-expunge ledger outside the primary S3 bucket and cell DB** (hosted alongside KyIdentity or the off-cell OpenBao ops host with independent backups), so losing the primary S3 ledger bucket does not lose post-snapshot inline expunge coverage.

4. **Failure & Recovery Behavior If the Ledger Is Unavailable or Rolled Back (Strict Fail-Closed for Inline Expunges):**
   - **During live erasure:** **Fail-closed** — if writing the State 1 `intent` record (or mirroring `expunged_messages_sealed` for an inline expunge) fails, `StartPurge` / `Expunge` retries with backoff and **refuses to advance from `admission_blocked` to `db_rows_removed` (or commit the inline expunge)** without durable external intent.
   - **During restore hold (`FenceRestored`):** **Fail-closed** — if the primary S3 erasure ledger is unavailable or fails `Ed25519` signature verification, restore reconciliation automatically switches to the **independent secondary sealed message-expunge ledger** (verifying `Ed25519` signatures and decrypting `expunged_messages_sealed` via OpenBao) plus KyIdentity (`/api/suite/orgs` + `/api/suite/erased`).
   - **If NO independent surviving inline-expunge ledger covers `[restored_db_timestamp, restore_time]`:**
     - **S3-orphan reconciliation alone CANNOT release the read hold!** Checking the mail-body S3 bucket can reconcile S3-backed bodies, **but inline expunged messages (`body_state = 1`) have no S3 object** — so an S3-only fallback could resurrect deleted inline mail.
     - Therefore, `restore_reads` **MUST refuse to release the read hold (`503` stays engaged)** unless an independent surviving inline-expunge ledger spanning the full post-snapshot interval is restored and reconciled. If all independent inline-expunge copies were catastrophically lost simultaneously, reads stay held and the event is escalated to the owner as a formal data-protection incident rather than silently resuming reads via an S3-only fallback.

5. **Mandatory Restore Reconciliation Gate & Tests:**
   - Before `restore_reads` allows releasing the hold (while all client reads stay blocked `503`), KyPost replays States `1 → 3` for every post-snapshot org/member erasure from KyIdentity + the erasure ledger, decrypts every post-snapshot `expunged_messages_sealed` entry (from primary S3 ledger or secondary independent ledger) to remove the matching restored inline (`kypost_mail.message_bodies`) or S3 (`kypost_mail.bodies` + S3 object) body and transition the `kypost_mail.messages` row to expunged tombstone (`body_state = 0`, zeroing `size_bytes` and clearing headers/metadata consistent with live `Expunge`), reconciles any missing S3 objects, and verifies 0 resurrected DB rows and 0 live S3 objects.
   - **Mandatory tests:**
     - `TestRestoreReappliesPostSnapshotErasuresAndS3Deletes`: snapshots PG + S3, completes an org erasure + S3-backed message expunge, restores the pre-erasure PG snapshot, verifies hold blocks release when the ledger is unreachable or tampered, runs full reconciliation, and asserts 0 resurrected DB rows, 0 live S3 objects, and intact 13-month address tombstones.
     - `TestRestoreReappliesInlineMessageExpunge`: snapshots PG before expunging an **inline** message (`body_state = 1`, stored in `kypost_mail.message_bodies` with no S3 object), writes the authenticated `expunged_messages_sealed` ledger record and completes the expunge, restores the pre-expunge PG snapshot, runs restore reconciliation before releasing the hold, and asserts the restored inline `message_bodies` row is deleted and `messages.body_state = 0` before client reads resume.
     - `TestLostLedgerFallbackCannotReleaseHoldOverInlineExpunges`: snapshots PG before expunging an inline message (`body_state = 1`), restores the pre-expunge PG snapshot with **all** independent inline-expunge ledgers unavailable (or lacking coverage of the post-snapshot window), invokes the S3-orphan check, and asserts `restore_reads` is **refused** and client reads remain held (`503`) so the deleted inline message cannot reappear.
6. **Expunged-message and finished-job retention (PR 2b, `kypost_mail.sys_retire_mailbox_rows`):**
   - **At expunge:** the `messages` row keeps only `id`, `folder`, `body_state = 0`, the `seen`/`starred`/`draft` flags, `copy_id`, `thread_key_ver`, `digest` and `expunged_at`. Sender, subject, recipients, date, labels, thread tokens, `size_bytes` and `is_pgp` are cleared, and the body is deleted (inline) or tombstoned (object). Its receipt loses its `envelope` (sender and recipients) and keeps `digest` and `message_id`. In the same transaction `sys_forget_messages` (#24) blanks what names the message outside the mailbox, also under the ID it had before its incoming encryption: `sender`, `sent_to`, `subject` and `detail` in the sorting history (`kypost_user_state.decisions`; label, status and time stay), and `title`, `body` and `data` of the phone notifications (`pull_notifications`) queued for everybody in the organization who reads the mailbox. A blank notification keeps its number and isn't handed to a phone, so the phone's place in the queue stays right. `digest` stays for two comparisons that need it while the row exists: an outbox job's check of its filed Sent copy, and a replay of the same delivery ID being checked against the stored bytes (`ErrConflict` on a mismatch).
   - **At retirement (15 days after expunge; `BodyRetention`, the same number in `sys_retire_mailbox_rows`):**
     - The `messages` row and its `message_bodies`, `imported`, `import_verdicts`, `incoming_replacements`, `message_junk_links`, `message_junk_fences` and `shared_reads` rows are deleted.
     - The receipt keeps only its delivery key `(gateway, delivery)`, the gateway's opaque IDs. `envelope` and `digest` become empty and `message_id` becomes 0.
     - A sorting decision or notification written while the message was being deleted is blanked as above.
     - Phone notifications queued longer ago than that go too, besides the limit of 100 per person. The queue's counter stays.
     - The message's `changes` events keep `revision`, `message_id` and `removed`, and their `folder` becomes empty.
     - The object body's `body_tombstones` row (a random object ID and a time) goes after the sweep deletes the object.
     - Finished outbox jobs (every delivery accepted or failed, no Sent reservation, no feedback) older than 15 days are deleted with their deliveries and independent marker.
   - **What remains, and for how long:** only the bare delivery key and the folderless change events remain, until the mailbox is purged. Neither holds a content-derived or personal value. The delivery key must outlive the message: receiving holds a delivery until every bound mailbox's obligation is imported or retired, with no time bound, and reads that obligation as "this mailbox has a receipt for `(gateway, delivery)`". A retry of a retired delivery is therefore answered as delivered (ID 0) and never stored again.
   - **Assumption:** gateway delivery IDs must be unique per mailbox for the receipt's lifetime (a reused ID would be treated as already delivered). The minting component guarantees it for each gateway: the Cloudflare Worker keys every message with a fresh UUIDv7 (`receiving-worker/continuous.mjs`, checked by `cfreceiving.ValidKey`); SMTP uses the receiving MTA's per-message ID, and `kypost_ingress.deliveries` keys `(gateway, id)` and refuses to reopen an archived one (`ingress.Store.Bind`); local delivery uses `<outbox job ID>:<sequence>`, where every job ID is a server-minted UUIDv4 (`api/native_outbound.go`, `api/scheduled_send.go`, `api/kycalendar_*`), never client input.
   - **Mandatory test:** `TestRetireExpungedRemovesRowsAndPersonalFields` takes every `kypost_mail` column that names a message from the catalog: each foreign key to `messages`, plus each column named `message_id`, `source_id`, `replacement_id` or `sent_id`. Every one must be in the test's covered list, which also names the columns with no foreign key (`changes`, which is partitioned; `receipts`; and the two junk tables), so a new relationship fails the test until retirement covers it. It asserts that no row names the retired message except its change events, which must have no folder. The receipt must be the bare key, and replays with the same or different bytes are answered without storing.

### 4.3 E2EE / Sealed Data, Privacy, and Threading Tokens

- **E2EE & sealed fields unchanged:** `kypost_volumes.documents` (org-key AEAD), `outbox.ciphertext`, `scheduled_sends.sealed`/`summary`, `native_devices` enrollment keys, and PGP-encrypted bodies remain unchanged.
- **Hosted IP privacy (`KROTRI_LOGGING_PRIVACY_PLAN.md`):** Zero raw IPs or PII added to any table or log; strict 30-day rolling retention on `decisions` (chunked 30-day cutoff delete on the oldest active weekly partition + wholly-expired `DROP TABLE` + `decisions_default` `inserted_at` sweep) and `processed` (chunked `ctid` deletes); `native_devices.user_agent` remains scrubbed in hosted mode; `backup_audit`, `org_block_audit`, and `forward_audit` stay fail-closed.
- **Versioned org-keyed HMAC threading tokens (`thread_key_ver`, `thread_own`, `thread_refs`):**
  - **Derivation:** `HMAC-SHA256(HKDF-SHA256(org_data_key_vN, salt=org_id, info="kypost-thread-id-v1|" || ver), canonical_msg_id)[:16]` (in self-hosted mode without `volumes.doc_keys`, derived from the local install secret or left `thread_key_ver = 0` with header-parse fallback).
  - **Threat model & within-org equality leakage:**
    - *Cross-org / keyless WAL or DB dump:* Tokens are opaque 16-byte pseudorandom tags keyed per org; two different orgs receiving the exact same `Message-ID` produce unlinkable tags (`TestWALScanNoPlaintext`).
    - *Within-org equality leakage (accepted trade-off):* Two messages in the **same org** sharing a `Message-ID` / `In-Reply-To` / `References` produce identical tags. A raw DB reader without the org key can therefore infer which rows within one org belong to the same thread graph, though not plaintext `Message-ID`s or domains. This is accepted because PG already stores unencrypted envelope metadata (`at_utc`, `folder`, `sender`, `subject`) per message, and outer `Message-ID` headers traverse SMTP MTAs in plaintext.
  - **Key versioning, rotation, deletion, and resumable backfill:**
    - `mailboxes.active_thread_key_ver` tracks the current org key version; each message records `thread_key_ver`. On key rotation, `active_thread_key_ver` increments; `/api/inbox/conversations` falls back transparently to header parsing for any listed message whose `thread_key_ver <> active_thread_key_ver` while a resumable keyset worker (`WHERE org_id=$1 AND mailbox_id=$2 AND thread_key_ver < $ver AND id > $cursor ORDER BY id LIMIT 200`, using `messages_thread_backfill` index) recomputes tokens in bounded batches without waking `mailbox_dirty`. Org erasure destroys `org_data_key` (`volumes.PurgeKey`) and deletes all `messages` rows.
  - **Safe canonicalisation of malformed / huge headers:**
    - Read at most **64 KiB** of header bytes (stop at `\r\n\r\n`/`\n\n`); parse angle-bracketed `<id>` tokens using a **linear-time, non-backtracking scanner** (no catastrophic regex); drop any single token **> 512 bytes**; cap extracted `thread_refs` at **64 unique tokens per message**; strip RFC 5322 comments/CFWS, lowercase ASCII domain part, deduplicate preserving order; silently skip malformed tokens without failing append or listing.

**As built (PR 4b).** Key: `HKDF-SHA256(doc_keys org data key, salt = none, info = JSON ["kypost:thread:1", ver, org, mailbox])` (`vol.Object.ThreadKey`), the same 32-byte org data key that already seals body objects and keyless subjects (AES-256-GCM, `vol.Object`). The info names the version, org and mailbox but not the cell, so a token never changes with placement. Token = `HMAC-SHA256(key, canonical id)[:16]`. There is no `org_data_key_vN`: a new version changes only the info, so rotation gives unrelated tokens but does **not** recover from a leaked org data key (that needs an org data key rotation, which re-seals bodies too). Canonical ids come from `mailmsg.ThreadIDs` with the pattern today's grouping has always used (`<` anything but space and angle brackets `>`, so an id without `@` is an id), bounded at 512 bytes (checked in bytes after matching, since the pattern's bound counts characters) and RE2 (linear time); only the ASCII letters after an id's last `@` are lowercased, every other byte (valid UTF-8 or not) kept as sent, so lowercasing never changes an id's length. Message-Id and In-Reply-To are read from their start and References from its end through a shared 64 KiB budget, plus References' first 512 bytes for the thread root; parents are In-Reply-To, the root, then the newest References (a reply's direct parent is last), deduplicated, at most 64. Comments are not stripped (an id inside a comment still counts, as it always has). Against today's grouping this only joins more (case-insensitive domains), except an id over 512 bytes, or a shared id that sits only in the middle of a References chain past 64 ids or 64 KiB (`TestThreadIDsGroupLikeToday`). Rows: `thread_key_ver = 0` has no tokens (no org data key, or written before tokens); the active version with `thread_refs IS NULL` is unknown (the body is too large, not mail, or confirmed lost; the listing treats it as a message without ids); `thread_refs = '{}'` is "no parents". Every writer (`insertMessageShared`, the CAS body replacement) reads `active_thread_key_ver` under the parent row's lock in the same transaction as its write, so a rotation (`UPDATE ... active_thread_key_ver + 1`) waits for it; expunge sets both token columns to NULL. `mailboxes.thread_ver_done` (partial index `mailboxes_thread_backfill`) records the version every live row has reached. `sys_thread_backfill_mailboxes` (#19, keyset like #4, `kypost` only, at most 1,000 per call whatever the caller asks) lists active mailboxes below it. It spans orgs as the other sweep discovery functions (#1–#5) do, by design: the runtime role runs the backfill for every org it serves, a pair tells it only that a mailbox has rows to rewrite, and the rewrite itself runs under that mailbox's capability. The backfill reads each older row's body outside any write, sets the tokens by compare-and-set (`thread_key_ver < ver`), and marks the mailbox done only if no live row is older. It decides an unreadable body by certainty: too large or not mail is unknown; a body confirmed lost (no body row in the read's snapshot, the object store answering not-found for the exact key, or an object failing its size or digest check) is unknown too, but only through an update that locks the message row and re-reads its body pointer in a fresh statement, so a move or a replacement is never taken for a loss, and it is returned (`ThreadBackfill.Lost`) for one log line per version with only the mailbox and message ids. Any other error (an object store that is unreachable or refuses, a key that will not open) leaves the row at its version, the pass goes on with the mailbox's other rows, the mailbox is not marked, and the next pass retries; other mailboxes never wait on it. A mailbox without an org data key is marked done with its rows at version 0. The listing reads the active version once per request (`mailbox.Client.ThreadVersion`) and passes it to every `mailbox.Client.ThreadIDs` call of that request (INBOX and each Sent folder), which answers rows at that version from their tokens without a body read and keys any other row's headers at it, so a rotation mid-request cannot split a conversation; the IMAP path and today's layout still read headers. Not wired: no runtime caller rotates or runs the backfill until the cutover (PR 5); there is no `TestWALScanNoPlaintext`.

### 4.4 Backups, Org Moves Between Cells, and Self-Hosted Mode

- **Hosted `pgBackRest`:** Reducing `PGDATA/base/<dboid>/` from 309k–30.9M files to ~955 files cuts manifest size and checkpoint `fsync` jitter dramatically while keeping continuous WAL PITR identical.
- **Self-hosted `kycap/3` + `restic`:** `backend/internal/backup/postgres.go` streams `(org_id, mailbox_id)` / `(org_id, scope_id)` slices into/out of `kypost_mail` and `kypost_user_state`, preserving restore compatibility with existing `kycap/3` capsules.
- **Org moves between cells (`ky-launch#23`):** Freeze org (`orgs.state = 'moving'`, `503` writes, `451` MX) → `COPY (... WHERE org_id = $1) TO STDOUT (FORMAT binary)` across shared tables → copy S3 `<src_cell>/<org>/` → `<dst_cell>/<org>/` and rewrite `bodies.object` prefix → chunked SHA-256 verification → flip routing → purge source after soak.
- **Self-hosted single-tenant mode:** Public images keep multi-tenant mode disabled. **New installs** bootstrap directly on the `shared_v2` logical schema (`org_id = 'local'`); **existing self-hosted SQLite installs** use an explicit, backup-protected one-time upgrade path (verified snapshot before conversion, never silent mutation — Owner Q1).

---

## 5. Pre-Launch Migration Plan

### 5.1 Rollback Boundary, End-to-End Phase A Time Budgets & Delivery/Client Expectations

Pre-launch, there are zero paying customers (only UAT's 1,001 `lt21u` orgs and staging; fresh production cells bootstrap natively on `shared_v2` with **0 minutes of migration**). We use a short maintenance window split into two explicit phases with **end-to-end Phase A time budgets accounting for EVERY step** (writer fencing, copy + verify, pre-traffic acceptance, bounded final check, **and** rollback/reopen reserve):

- **Phase A — DB-Enforced Write Freeze + Copy/Verify + Bounded Pre-Traffic Acceptance Window (External traffic HELD — RPO = 0, bounded rollback ~30 s–2 min):**
  - Client HTTP ingress returns `503` with `Retry-After: 300` (a **client retry hint, not a guarantee**: Krotri clients preserve sessions and back off cleanly, while third-party/impatient clients may retry early and are safely absorbed by Traefik before hitting Postgres).
  - **Tested Maddy MX `451` deferral behavior (`backend/internal/app/receiving_config.go:279,290,352`):** Scaling `kypost-receiving` to `0` causes the MX `bind`/`accept` helper to exit with **`code 1`**, which Maddy's generated `check.command` (`RCPT TO`) and `target.command` (`DATA`) map directly to **`reject 451 4.3.0 "Receiving storage unavailable"`** (feedback intake maps `code 1` to `451 4.3.0 "Feedback temporarily unavailable"`, already covered in `testdata/receiving-single.conf` and `receiving_cells_test.go:324,535`). PR 5 adds an explicit end-to-end unavailable-receiver test (`TestPhaseAMaddyReturns451WhenReceivingScaledToZero`) running live Maddy against a stopped `kypost-receiving` endpoint, verifying `RCPT TO` returns `451 4.3.0` with zero DB connections from MX, and confirming a retried delivery succeeds (`250`) once `kypost-receiving` restarts.
  - **Qualified RFC 5321 retry expectation:** Under **RFC 5321 §4.5.4.1**, retry intervals (`≥ 30 min` initial retry, `≥ 4–5 days` total retry duration) are **`SHOULD` recommendations, not a protocol guarantee** across non-compliant senders. Standard-compliant MTAs (Gmail, Microsoft 365, Amazon SES, Fastmail, Postfix defaults — typically retrying within 1–15 min over 24–72+ h) are **expected to absorb a 20–46 minute `451 4.3.0` deferral without bounces**, while misconfigured or non-compliant external senders that treat `451` aggressively could still fail — which is why Phase A is strictly time-bounded and executed pre-launch / during low-traffic windows.
  - **Complete End-to-End Phase A Time Budgets (every phase accounted for):**
    - **UAT (`heuc1-uat`, 1,001 `lt21u` orgs, ~1–2 GiB) — Hard End-to-End Ceiling = `20 minutes`:**
      - Writer fencing + principal audit + freeze marker: **≤ 2 min**
      - Copy + chunked canonical SHA-256 verify: **≤ 10 min cutoff** (target ~1–2 min)
      - Bounded pre-traffic acceptance checklist + bounded final ACL/metadata check: **≤ 5 min**
      - Reserved abort/rollback + legacy-reopen allowance: **≤ 3 min** (bounded target ~30 s–2 min; **no full-source re-hash on rollback**)
    - **Hypothetical large cell (up to 10k mailboxes / ~100 GiB) — Modeled Target Budget = `~25–30 min nominal / 46 min target ceiling`** *(calibrated empirically by Benchmark B5 before scheduling — **not** a pre-measured guarantee)*:
      - Writer fencing + principal audit + freeze marker: **≤ 3 min**
      - Copy + chunked SHA-256 verify: **modeled target ~15–20 min** (B5-calibrated cutoff **≤ 35 min**; if B5 projects > 35 min, split/rebalance rather than running an offline window)
      - Bounded pre-traffic acceptance checklist + bounded final ACL/metadata check: **≤ 5 min**
      - Reserved abort/rollback + legacy-reopen allowance: **≤ 3 min** (zero full-source re-hash!)
    - **Fresh production cells:** **`0 minutes`** (native `shared_v2` bootstrap).
  - **Deterministic Operator Abort Rule on Budget Breach:** A countdown timer starts when ingress goes `503` / `kypost-receiving` scales to `0`. If copy + verify is incomplete at `T + (Ceiling − 8 min)` (`T + 12 min` on UAT; `T + 38 min` on a B5-calibrated large cell), OR any acceptance check fails, OR Go/No-Go has not cleared at `T + (Ceiling − 3 min)`: **ABORT immediately** inside the reserved 3-minute rollback allowance → execute the **bounded final ACL/metadata check (≤ 15 s; zero row scans)** → run **RPO = 0 rollback (~30 s–2 min)** (`DROP SCHEMA kypost_mail, kypost_user_state, kypost_rls, kypost_migration CASCADE`, delete any `kypost_migration_canary` rows, delete `storage_layout`, restore saved legacy grants & `LOGIN`, verify legacy principal audit, redeploy legacy image) → **reopen traffic on legacy**. Never stretch a failing maintenance window past its ceiling; diagnose offline from `kypost_migration.table_checkpoints`.
- **Phase B — Post-Cutover (External traffic OPEN — explicit RPO disclosure):**
  - Once external traffic opens, **rollback = `pgBackRest` restore to the pre-window backup**, which explicitly has **RPO = pre-window backup timestamp** (live client writes committed after Phase B opened would be lost).
  - **Policy:** Legacy `kypost_f_*` schemas remain untouched and revoked from `kypost` until an explicit post-soak operator decision runs `--drop-legacy --confirm`. If this migration were ever required *post-launch* on paying customers, a tested reverse-CDC change-capture stream back to legacy schemas (or forward-only remediation) would be mandatory — which is why this redesign MUST land pre-launch.

### 5.2 Exhaustive Principal & Writer Freeze, Bounded Source-Immutability Check & Execution Steps (`kypost-server migrate-shared-tables`)

#### Complete Inventory & Multi-Layer Fence of Every Legacy-Schema Writer (Active for ALL of Phase A)

Verified from `ky-kubernetes` (`origin/master:cell/apps/render.py`) and `KyPost-Server`:

| Legacy Writer / Principal Class | Phase A Fence Mechanism |
|---|---|
| **`kypost` Deployment** (API replicas: REST/IMAP, `/api/auth/oidc/backchannel-logout`, suite directory & SES/SNS webhooks, purge endpoints) | Traefik maintenance middleware (`503 Retry-After: 300`) + scale Deployment to `0` during copy/verify; acceptance-window canary pods run with legacy `kypost_f_*` schemas `REVOKE`d at PG ACL level. |
| **`kypost-daemon` Deployment** (poller, native outbox, scheduled sends, snoozes, `SweepBodies`, retention cleanup, `runPurges`) | Scale Deployment to `0` for copy/verify; acceptance-window pods run `shared_v2`-only with legacy schemas `REVOKE`d. |
| **`kypost-receiving` Deployment & `kypost-mx-<hid>` (Maddy MX)** | Scale `kypost-receiving` to `0` (verified Maddy `receiving_config.go` exit `code 1` → `451 4.3.0 "Receiving storage unavailable"`, zero DB access from MX pods). |
| **External webhooks / callers** (KyIdentity backchannel logout & directory push, Amazon SES/SNS feedback, billing/provisioning hooks) | Blocked at Traefik (`503`) + `kypost` scaled to `0`; standard callers retry on `503`. |
| **K8s CronJobs, maintenance Jobs & ad-hoc admin sessions** | Suspend all KyPost `CronJob`s (`spec.suspend = true`), verify zero running KyPost `Job` pods, and fence every write-capable DB principal below. |
| **Exhaustive PostgreSQL Principal & Privilege Fence (ALL principals, not just `kypost`)** | Preflight & Step 3 recursively audit `pg_roles`, `pg_auth_members` (direct, inherited, AND `SET ROLE` escalation paths), `pg_namespace.nspowner`, `pg_class.relowner`, `has_schema_privilege`, `has_table_privilege`, `pg_default_acl`, `PUBLIC`, alternate credentials, and `rolsuper` roles to enumerate **every DB principal with write capability on any `kypost_f_*` schema**. Every non-allowlisted login principal gets `ALTER ROLE <r> NOLOGIN` + `pg_terminate_backend`; every non-allowlisted role (and `PUBLIC`) has `ALL` privileges on `kypost_f_*` schemas/tables `REVOKE`d (original grants persisted in `kypost_migration.saved_grants`). Only `kypost_migrator` remains active during copy/verify, using a **strictly `default_transaction_read_only = on` reader connection** on legacy schemas. Before re-enabling `ALTER ROLE kypost LOGIN` for the pre-traffic canary window, `kypost_f_*` remains `REVOKE`d from `kypost` for 100% of Phase A. |

#### Step-by-Step Runbook

1. **Live Pre-Flight (`--check`, read-only, before window):**
   - Verifies PG ≥ 18, `kypost_owner`/`kypost_sysfn`/`kypost` role separation (`kypost` `NOBYPASSRLS`), `kypost_rls.scope_keys` loaded, and PG disk headroom ≥ 2.5× current `kypost_f_*` size.
   - **Principal-privilege audit:** Runs the recursive `pg_roles`/`pg_auth_members`/`has_table_privilege` audit enumerating every DB principal with direct, inherited, `SET ROLE`, ownership, or superuser write capability on `kypost_f_*` (plus alternate credentials and admin/cron roles), emitting the **Principal Access Manifest** to be fenced in Step 3. Fails closed if an unexpected superuser or unknown writer credential is discovered without operator acknowledgment.
   - Maps every settled `kypost_catalog.stores` entry (`kind IN ('mailbox','state')`, excluding root `state/state.db`) to `(org_id, entity_id)` via `kypost_tenancy.user_orgs` + `kypost_native_authority.mailboxes`; aborts on any orphan.
   - **31-table emptiness guard:** Verifies all 31 root-only tables across every per-user `state.db` have `0` rows (aborts loudly otherwise).
2. **Pre-Window Backup:** Take and verify a full `pgBackRest` backup + confirm WAL archiving.
3. **Enter Maintenance Window, Fence Every Write-Capable Principal & Record Freeze Marker (Countdown Timer Starts; Budget ≤ 2–3 min):**
   - Apply every workload & DB-principal fence in the table above (Traefik `503`, `kypost-receiving` → `0` / Maddy `451 4.3.0`, scale `kypost` & `kypost-daemon` to `0`, suspend CronJobs, save grants into `kypost_migration.saved_grants`, `ALTER ROLE <r> NOLOGIN` + `pg_terminate_backend` + `REVOKE ALL` on `kypost_f_*` for every non-allowlisted principal from the Principal Access Manifest, confirm `0` non-allowlisted sessions in `pg_stat_activity`).
   - **Record Bounded Freeze Marker (`kypost_migration.freeze_marker`):** Capture cluster `pg_current_wal_lsn()`, `pg_stat_database.stats_reset` timestamp (to detect any stat reset or failover!), per-table `(oid, relfilenode, pg_relation_size(oid))` across all `kypost_f_*` tables (immune to `VACUUM FREEZE` and `pg_stat_reset()`!), plus corroborating `pg_stat_user_tables` write counters (`n_tup_ins + n_tup_upd + n_tup_del`, explicitly tagged as **corroborating telemetry only, never the sole write ledger**). *(Note: `max_xmin` is intentionally NOT used because `VACUUM FREEZE` rewrites `xmin → 2` without any logical write and causes false positives.)*
4. **Provision Target Schemas & Checkpoint Tables (`kypost_owner`):**
   - Apply `kypost_mail`, `kypost_user_state`, `kypost_rls`, `FORCE RLS`, 9 hardened `SECURITY DEFINER` functions, and persisted chunk-level checkpoint tables:
     ```sql
     CREATE TABLE kypost_migration.progress (
         store_path    TEXT PRIMARY KEY,
         legacy_schema TEXT NOT NULL UNIQUE,
         kind          TEXT NOT NULL CHECK (kind IN ('mailbox', 'state')),
         org_id        TEXT NOT NULL,
         entity_id     TEXT NOT NULL,
         state         TEXT NOT NULL CHECK (state IN ('pending', 'copying', 'verified')),
         updated_at    BIGINT NOT NULL
     );

     CREATE TABLE kypost_migration.table_checkpoints (
         store_path      TEXT   NOT NULL REFERENCES kypost_migration.progress (store_path),
         table_name      TEXT   NOT NULL,
         last_pk_json    JSONB,
         chunks_done     INT    NOT NULL DEFAULT 0,
         rows_verified   BIGINT NOT NULL DEFAULT 0,
         src_sha256      TEXT   NOT NULL DEFAULT '',
         dst_sha256      TEXT   NOT NULL DEFAULT '',
         state           TEXT   NOT NULL CHECK (state IN ('pending', 'copied', 'verified')),
         updated_at      BIGINT NOT NULL,
         PRIMARY KEY (store_path, table_name)
     );
     ```
5. **Resumable Parallel Chunked Copy & Compare-on-Resume (`--workers=4..8`, chunk size = 1,000 rows):**
   - Workers read legacy schemas strictly via a `default_transaction_read_only = on` connection and copy each `(legacy_schema, table_name)` in deterministic topological FK order (parents before children; reverse FK order when pruning) in bounded keyset-paginated chunks of **1,000 rows** ordered by primary key (constant worker RAM even on 500k-message whale mailboxes).
   - **No blind `ON CONFLICT DO NOTHING` on resume:** Every chunk executes a **compare-and-repair upsert** (`INSERT INTO target ... ON CONFLICT (pk) DO UPDATE SET <non-pk cols> = EXCLUDED.<cols> WHERE target.* IS DISTINCT FROM EXCLUDED.*`), and on `--resume` any table in `state <> 'verified'` also prunes any extra target rows in that `(org_id, entity_id)` key range not present in legacy (reverse FK order) before re-verifying from chunk 0.
   - Maps `mailboxes` (`next_message_id`, `next_change_rev`, `usage`, `stamp`), splits `messages` (`body_state`, `size_bytes`, `is_pgp`, `thread_key_ver = 0` for async post-cutover backfill or fast inline pass) + `message_bodies`, and maps `scopes` + `scope_meta` + 11 active `kypost_user_state` tables (`at_unix` `NULL` → `0` into `decisions_default`).
6. **Copy-Time Bounded Chunked Canonical SHA-256 Verification (`--verify-only` also standalone):**
   - **No unbounded `string_agg`:** For every `(legacy_schema, table_name)`, streams bounded **1,000-row** keyset-ordered chunks from both immutable frozen source and target and computes an **unambiguous, typed, length-prefixed canonical row hash** (`0x00` for `NULL`, `0x01 || int4_be(len) || typed_bytes` per column in fixed ordinal order, with `bytea` bodies pre-hashed via `pg_catalog.sha256(raw)` so large inline payloads stay bounded).
   - Chains each chunk into a persisted rolling digest (`rolling_sha256 = sha256(prev || int4_be(chunk_rows) || chunk_sha256)`) stored in `table_checkpoints` (`src_sha256`, `dst_sha256`, `rows_verified`). Also verifies `mailboxes.records` and `mailboxes.payload_bytes` match legacy `usage` exactly.
   - Marks `table_checkpoints.state = 'verified'` (and `progress.state = 'verified'` once all tables match). **Any single count or chunk-hash mismatch aborts cutover with the exact `(store_path, table_name, chunk_index, src_hash, dst_hash)`.** These copy-time digests over the DB-permission-locked source serve as the verified baseline — **no unbounded full-source re-hash is ever run on rollback or cutover.**
7. **Cutover Fence, Pre-Traffic Acceptance Window & Narrow Bounded Final Check (≤ 5 min; Rollback Reserve ≤ 3 min):**
   - Verify `SELECT count(*) FROM kypost_migration.progress WHERE state <> 'verified'` is `0` AND elapsed time `< Ceiling − 8 min` (else abort immediately inside the rollback reserve).
   - Record `storage_layout = 'shared_v2'` in `kypost_state.meta` (fail-closed startup guard); confirm legacy `kypost_f_*` schemas remain `REVOKE`d from `kypost` and every other non-allowlisted principal; ONLY THEN run `ALTER ROLE kypost LOGIN;` and deploy `shared_v2` pods + revert PgBouncer `server_lifetime=1 → 3600` while **external client ingress (`503`) and `kypost-receiving` (`0` / Maddy `451 4.3.0`) stay held**.
   - Execute the **bounded pre-traffic acceptance checklist** (≤ 5 min):
     1. Live RLS forgery & held-tx expiry probes as `kypost` (`SET LOCAL` another tenant's IDs → 0 rows).
     2. Read-only smoke across sampled migrated orgs (`/api/auth/me`, admission, `List`, `conversations`, `ListLabels`, `ReadUsageMany`, `Changes`).
     3. End-to-end write/append/flag/search/purge test scoped strictly to a reserved synthetic `kypost_migration_canary` org inside `kypost_mail` + `kypost_user_state` (zero writes to any migrated org in `kypost_f_*` or the 7 fixed schemas; any canary state is cleanly removed on abort).
     4. Live `EXPLAIN` partition-pruning check + PG backend `RssAnon` check.
   - **Narrow, Bounded Final Immutability & Principal Re-Check (bounded ≤ 5 s on UAT / ≤ 15 s at 100 GiB — zero full-table scans! Executed BOTH before Phase B cutover AND before legacy reopen on rollback):**
     1. **Principal & ACL re-audit (~50 ms):** Re-run the recursive principal-privilege audit confirming **zero** non-allowlisted principals acquired direct, inherited, `SET ROLE`, or ownership write privileges on any `kypost_f_*` schema during Phase A, and `0` unauthorized sessions ran in `pg_stat_activity`.
     2. **Metadata invariance check (~1–5 s, immune to `VACUUM FREEZE`):** Verify `(relfilenode, pg_relation_size(oid))` unchanged across every `kypost_f_*` table against `kypost_migration.freeze_marker`.
     3. **Corroborating stats & failover check (~50 ms):** Check `pg_stat_database.stats_reset` unchanged; if unchanged, confirm `pg_stat_user_tables` write-counter delta = `0` across all `kypost_f_*` tables. If `stats_reset` changed (e.g., stats reset or Patroni failover occurred mid-window), do **not** false-positive and do **not** rely on stats: run a bounded 20-chunk (`20,000`-row, `≤ 5 s`) spot-check against `table_checkpoints.src_sha256` alongside the ACL invariance proof before proceeding (or abort if any mismatch/ACL breach occurred).
   - **Go / No-Go (must clear before `T + (Ceiling − 3 min)`):** Pass → re-verify `kypost` holds only `shared_v2` `NOBYPASSRLS` grants → open Traefik ingress, resume CronJobs, and bring up `kypost-receiving` (entering Phase B). Fail or cutoff reached → run bounded RPO = 0 rollback (~30 s–2 min, inside the 3 min reserve): run the narrow final ACL/metadata check above, drop `kypost_mail`/`kypost_user_state`/`kypost_rls`/`kypost_migration` + canary rows, remove `storage_layout`, restore `saved_grants` + `LOGIN`, re-verify legacy principal grants, redeploy legacy image, and reopen ingress & MX!
8. **Post-Soak Legacy Cleanup (`--drop-legacy --confirm`):**
   - Only after 24–72 h soak, green Run 22u, and explicit operator sign-off: drop legacy `kypost_f_*` schemas in throttled 20-schema batches (500 ms pause), delete their rows from `kypost_catalog.stores`, drop `kypost_migration`, and run `VACUUM ANALYZE pg_catalog.pg_class, pg_catalog.pg_attribute, pg_catalog.pg_index, pg_catalog.pg_depend`.

### 5.3 Representative Data-Volume Benchmark & Timing Targets

> **Important:** UAT's 1,001 `lt21u` orgs hold only ~1–2 GiB of light synthetic mail; exercising org count alone is **not** sufficient proof of production-density migration speed or memory safety. Before PR 5 merges, **Benchmark B5** (Section 7.2) MUST measure migration throughput on a representative **1,000-mailbox / 2M-message / ~15 GiB staging corpus** (including 20k+ message whale mailboxes) on CCX33, validating chunk memory, WAL rate, forced-crash `--resume` compare/repair, and wall time.

| Environment / Dataset | Legacy Schemas | Data Volume | `--check` (Target) | Complete Phase A Budget (Fence + Copy/Verify + Accept + Rollback Reserve) | Throttled Legacy Drop (Target) |
|---|---:|---:|---:|---|---|
| **UAT (`heuc1-uat`, 1,001 `lt21u` orgs)** | ~2,000 | ~1–2 GiB | ~15 s | Target ~7–9 min nominal / **Hard ceiling: `20 min`** (`2 + 10 + 5 + 3`) | ~50 s (100 × 500 ms) |
| **PR 5 Staging Data-Volume Benchmark (B5)** | 2,000 | **~15 GiB** (2M msgs, whale boxes) | ~30 s | **Measured in B5** (target < 10 min copy/verify; ≤ 2 min rollback drill) | ~50 s |
| **Hypothetical 10k Mailboxes (CCX33)** | 20,000 | ~100 GiB | ~2 min | **Modeled target:** ~25–30 min nominal / **`46 min` target ceiling** (`3 + 35 + 5 + 3`, B5-calibrated) | ~8 min |
| **Fresh Production Cell Launch** | 0 | 0 | N/A | **`0 min`** (native `shared_v2` bootstrap) | N/A |

---

## 6. Risks and Mitigations

| Risk | Likelihood / Impact | Concrete Mitigation |
|---|---|---|
| **GUC forgery or SQLi crossing tenants on `kypost` conn** | Closed at DB tier | RLS policies never trust raw `current_setting`; they compare only against `kypost_rls.verified_*_cap()` HMAC outputs using keys unreadable by `kypost` (tested explicitly in Layer 4). Go-process RCE threat boundary documented honestly in Section 4.1. |
| **Generic prepared plan defeats partition pruning under RLS** | Medium / High | Capability verifiers are `STABLE` scalar `InitPlan`s returning scalar keys; mandatory CI gate runs `EXPLAIN (ANALYZE, FORMAT JSON)` under `force_custom_plan`, `force_generic_plan`, and 10+ pooled executions (B2). |
| **Post-cutover rollback data loss** | Managed pre-launch | Bounded pre-traffic acceptance window gives **RPO = 0** rollback (~30 s–2 min, inside the 3 min reserve; no full-source re-hash) before opening traffic; post-cutover RPO = pre-window backup stated explicitly; fresh production cells launch natively with zero migration. |
| **Backup restore resurrects erased data or S3 objects** | Prevented by protocol | Independent external erasure ledger (KyIdentity + append-only S3 ledger) + mandatory `FenceRestored` reconciliation re-applying DB deletes, S3 deletes, and 13-month tombstones before hold release (`TestRestoreReappliesPostSnapshotErasuresAndS3Deletes`). |
| **`SECURITY DEFINER` search_path or privilege escalation** | Low / Critical | Dedicated non-superuser `NOLOGIN` `kypost_sysfn` with minimal per-table grants, `SET search_path = pg_catalog`, fully schema-qualified bodies, `REVOKE ALL FROM PUBLIC` in migration, locked-down schema `CREATE` grants, one-way purge triggers. |
| **Migration OOM or silent divergence on crash/resume** | Prevented by design | Bounded 1,000-row keyset chunks with typed canonical SHA-256 rolling checkpoints; compare-and-repair upsert + extra-row prune + full chunk re-verification on `--resume`; validated on 15 GiB / whale-mailbox corpus (B5). |
| **Skipping flag updates breaks a `StoreStamp` consumer** | Prevented by audit | Exhaustive 2-consumer inventory (Section 3.2): outbox decoupled to partial index, poller `mailbox_dirty` triggers match exact existing `mailbox_stamp`/`import_verdicts_stamp` columns, per-class tests required. |
| **Late/malformed `decisions` timestamps escape 30-day cap** | Low / Medium | `decisions_default` carries `inserted_at` index swept daily (`< now - 30d`), enforcing `KROTRI_LOGGING_PRIVACY_PLAN.md` even on unparseable timestamps. |

---

## 7. Phased Pre-Launch Build Plan & Benchmark/Test Matrix

### 7.1 Phased PR Breakdown (~2–3 Weeks Pre-Launch; ≤ 3 Daybreak Rounds/PR)

| PR | Scope & Deliverables | Daybreak Council? | Key Gates |
|---|---|---|---|
| **PR 1: Foundation, Workload Roles, Capability RLS & Fixed-Schema Hardening** | `kypost_mail`, `kypost_user_state`, `kypost_rls` DDL (`ON DELETE RESTRICT` child FKs); 5-role split (`kypost_owner`, `kypost_sysfn`, `kypost` `NOBYPASSRLS` with `DELETE` revoked on `mailboxes`/`messages`/`outbox`/`outbox_deliveries`/`scopes`, `kypost_receiving`, `kypost_purge`); fixed-schema privilege & capability-RLS hardening per §1.2A (revoking `kypost` access to raw `kypost_ingress` deliveries and direct writes to `org_purges`/`org_purge_members`, applying `FORCE RLS` to Class T fixed tables); schema lock-down; RFC 2104 `pg_catalog.sha256` capability verifiers; hardened `SECURITY DEFINER` catalog including signed `sys_authorize_purge`; `forbid_tenant_rebind`/`forbid_status_regression`/`forbid_purge_regression`; `ScopedTx` + `MailboxWrite`/`UserStateWrite`; `storage_layout` fence. | **Yes (Daybreak Blue)** | Layer 4 GUC-forgery, `TestRuntimeDeleteDeniedOnParentTables`, `TestRuntimeDeniedOtherTenantIngressAndFixedTables`, `TestRuntimeCannotForgePurgeAuthorization`, `force_generic_plan` + 10-exec prepared pruning (`B2`), CI AST lint. |
| **PR 2: `kypost_mail` Store, HOT Updates & `mailbox_dirty` Contract** | Shared-table `mailbox.Store`: `mailboxes` counters + 5 usage triggers + 2 `mailbox_dirty` triggers, LZ4 `message_bodies`, `body_state`/`size_bytes`/`is_pgp`, `List` without TOAST/subquery, `ListLabels` direct lookup, `SearchMessages` `is_pgp` skip + batch fetch, 3-`INSERT` `PrepareAccount`. | **Yes (Daybreak Blue)** | All 9 `mailbox_dirty` mutation-class tests (Section 3.2), HOT-update counter proof, CCX33 25k-mailbox growth benchmark (`B3`), `B1` RSS test. |
| **PR 3: `kypost_user_state` Store & `O(1)` Sweeps** | Shared-table `state.Store` (13 tables, dropping 31 unused clones), two-stage `decisions` 30-day retention (chunked oldest-weekly-partition cutoff + wholly-expired `DROP TABLE` + `decisions_default` `inserted_at` sweep), `processed` chunked deletes, collapsed `auth_pg.go` & `native_admission_pg.go` (retire `heldAdmissions`), `O(1)` usage/outbox/body/snooze/device/subscriber lookups, 3 s directory-sync fence (`503`). | **Yes (Daybreak Blue)** | `TestDecisionsExact30DayCutoffAcrossWeeklyPartition`, 1,000-account burst provisioning + idle DB call benchmark (`B4`), full `state`/`sso`/`api` PG18 suites. |
| **PR 4: Versioned HMAC Threading Tokens & Threshold Benchmark** | `thread_key_ver`/`thread_own`/`thread_refs` with safe linear-time 64 KiB/512 B/64-ref canonicaliser, rotation + resumable backfill, `/api/inbox/conversations` 0-S3-GET path, configurable `KYPOST_BODY_OBJECT_THRESHOLD` + corpus histogram/cost benchmark. | **Yes (Daybreak Blue)** | `TestWALScanNoPlaintext`, malformed/huge-header fuzz tests, rotation/backfill resume test, S3 size-distribution measurement for Owner Q3. |
| **PR 5: 4-State Erasure, Restore Reconciliation, Migration CLI & UAT Proof** *(with prerequisite ops PR standing up the self-run OpenBao vault)* | Prerequisite ops PR (or bundled infra step): stand up the self-run OpenBao vault on the ops host / separate small server outside the cell with scoped runtime-writer & recovery policies, secondary independent sealed message-expunge ledger, and owner offline escrow. In KyPost: 4-state `org_purges` (via `kypost_purge` + `sys_authorize_purge`) + dual-copied independent erasure ledger (OpenBao key custody + `expunged_messages_sealed` + split IAM) + fail-closed `tenancy_restore.go` reconciliation; `backup/postgres.go` (`kycap/3` + cell org-move); `migrate-shared-tables` (recursive principal audit/fence, 1,000-row chunked compare-and-repair + canonical SHA-256 checkpoints, bounded final check); `ky-kubernetes` `server_lifetime=1 → 3600`; staging 15 GiB benchmark (`B5`) + UAT 1,001-org rehearsal & Run 22u. | **Yes (Daybreak Blue)** | `TestRestoreReappliesPostSnapshotErasuresAndS3Deletes`, `TestRestoreReappliesInlineMessageExpunge`, `TestLostLedgerFallbackCannotReleaseHoldOverInlineExpunges`, `TestPhaseAMaddyReturns451WhenReceivingScaledToZero`, forced-crash `--resume` divergence/repair test, OpenBao scoped-policy & offline-escrow drill, `B5` 15 GiB benchmark, B1/B3 confirmation on the migrated UAT data with the 16 → 32 partition threshold of §9 decision 4, UAT RPO=0 rollback drill + Run 22u acceptance pass. |
| **PR 6a/6b: Cleanup & Optional Transaction Mode** *(post-cutover)* | **6a:** Remove legacy `kypost_f_*` runtime code & `MaxSchemasPerConn`; finalize self-hosted SQLite backup-protected upgrade path. **6b:** Mandatory session-state code audit → dual-DSN PgBouncer `transaction` (`max_prepared_statements=256`) + `session` lock pool. | **6a:** Low-risk; **6b:** Daybreak Blue | Full SQLite + PG18 CI matrix; session-state audit checklist + `scale-5k` load run at ~48 KyPost backends. |

**PR 5 cutover checklist** (wiring PRs 1–3 leave unreachable behind `ErrSharedLayout`):
- `ErrSharedLayout` is lifted for multi-tenant servers (`app.serveSharedLayout`, PR 5a-4). The auth snapshot, native admission and the store openers already follow the recorded layout (PR 5a-2): the layout is asked of the database, and the tenant is found from the path or owner an opener has anyway, in the write-once bindings (`dbbackend.Tenant`, `OwnerTenant`).
- Confirm the replica fingerprint then requires `rls-scope.key`: `app.replicaSignerFiles` follows `dbbackend.SharedLayoutSeen()`, which the layout check sets (`TestProvisionIsIdempotentAndHardened`, `TestReplicaFingerprintTakesTheScopeKeyOncePresent`).
- Every store of the old layout is at its newest schema before the move, and before any old upgrade step is removed. KyPost upgrades a store only when it opens it, and it opens only those of active accounts, so stores of disabled accounts can be behind. Open every store once, disabled accounts included, or show with a count that none is left; the move's own check refuses to start otherwise. The same pass empties the User-Agent texts that are still stored.
- The ingress, sending and feedback entries of `deadcode.allow` leave with their areas. (`scopes.mail_source` is set when the mailbox is prepared, PR 5a-2.)
- `sharedWake` is wired (PR 5a-3): the first poll tick on the shared layout starts it with `Poller.passShared`. Size `KYPOST_WAKE_WORKERS` from the measured pass time by the rule in §3.2 before the cutover.
- Provisioning creates the fixed schemas on an empty database and runs a changed fixed-store DDL again (`dbbackend.ProvisionFixed`). The runtime role may do neither, so store opens on `shared_v2` skip the DDL and refuse a database this release was not provisioned for (`dbbackend.ServeSharedLayout`, `kypost_catalog.releases`; the cutover has to call it), and the rollout must run provisioning before the new pods start.
- Before choosing where provisioning runs (a Job, a start step or the operator command): `sharedv2.Provision`'s advisory lock serializes one database only, while the roles in `01_roles.sql` are cluster-wide, so two provisions of different databases on one cluster at once fail with `tuple concurrently updated (XX000)`. The transaction rolls back whole; a small PR before this one adds a bounded retry of the whole transaction on exactly that error.
- *(done, PR 5a-4: the roles' values are never logged, `log_parameter_max_length = 0`)* A resolver proof stays valid for up to 30 s, so resolver arguments must never be logged. Send them as bound parameters over the extended protocol, and check the cell's Postgres configuration: `log_statement`, `auto_explain`, error context and `pg_stat_statements` constants. If that cannot be guaranteed, bind the proof to the backend PID or the transaction, or add a nonce.
- Every caller of `admitOpenMailboxShared` passes a hint whose (issuer, subject) came from a verified OIDC callback or session, never from client input, with a test. (PR 5a-2: the one caller, `AdmitOpenMailbox`, takes both from the stored account, and admission compares them with the authority again.)
- The proof expiry is checked against `statement_timestamp()` (PR 5a-4), so an open transaction keeps no old proof alive.
- *(done, PR 5b)* An erasure on this layout ends the access and stops receiving in the web server; the daemon then gets KyIdentity's signed order and erases mail, address ledger and objects as `kypost_purge` (`api.Eraser`), and the web server finishes with the rest and the final check. Differences from §4.2: the independent S3 ledger of erasures is not built, because a restore reads every erasure from KyIdentity again; `backups_expired` follows from the date alone, not from a look at the oldest backup. The daemon records `s3_objects_deleted` an hour after the web server finished and then looks at the bucket daily until `backups_expired`, for uploads that were under way. A shared mailbox that ever passed on goes with its organization only, never with a member.
- `fence-restored-database` knows this layout (PR 5a-4) and needs a superuser's URL there.
- Orphaned body objects and expunged rows (PR 5a-3): the hourly pass visits only the mailboxes its queries find; a full `sweepBodies` every 24 h lists every mailbox's objects, so an object whose row never committed, or an expunged inline row past retention, waits up to a day longer than today.

### 7.2 Concrete Benchmark & Test Plan (Validating All Modeled Targets)

| ID | Benchmark / Test | Environment & Dataset | Measured Targets to Validate |
|---|---|---|---|
| **B1** | **Backend RSS, Connection Stability & Verifier Cost** | PG18 + PgBouncer (`server_lifetime=3600`, 16 and 104 conns, `track_functions = 'all'`), 10,000 mailboxes, 100k mixed requests across all tenants. | `RssAnon` plateaus **≤ 14 MiB** (cap 18 MiB), total 104-conn RAM **≤ 1.5 GiB**, fork rate **< 0.05/s**; `pg_stat_user_functions` proves verifier call ratio **`1.0` per `SELECT`/`INSERT`/`DELETE`**, **`≤ 2.0` per `UPDATE`** (never `O(rows)`), and measures actual `self_time / calls` latency (target **< 50 µs** p95) + delta vs. non-RLS baseline. |
| **B2** | **Prepared-Plan & Generic-Plan Partition Pruning** | PG18 via real `pgxpool`, `kypost` `NOBYPASSRLS`, capability RLS active; `force_custom_plan`, `force_generic_plan`, and 10+ `auto` execs. | `Subplans Removed = 31` on the 3 mail tables (15 on `processed`, and on all 4 in a database set up with 16); active-week pruning on `decisions`; 0 `Seq Scan` across hot queries & all 8 `sys_*` functions; prepared hit rate **> 99%**. |
| **B3** | **Max-Cell Growth & Partition Count (16 vs. 32)** | CCX33 PG18 (`shared_buffers=8GB`) seeded to **25,000 mailboxes / 50M `messages` rows** (largest intended cell). | Measure actual `messages` + index GB, `pgstatindex` B-tree height (3 vs 4), p95/p99 `List`/`SetFlags`/`Append`/`Changes`, HOT update ratio, autovacuum cycle time; decide 16 vs 32 hash partitions empirically. |
| **B4** | **Burst Provisioning & Idle Call Rate** | 1,000-account concurrent directory-sync burst + 10 min idle observation over 1,000+ mailboxes. | `PrepareAccount` **< 2 ms p95 / < 50 ms p99**, **0 `uncertain`** timeouts; idle DB calls **< 10/s**. |
| **B5** | **Representative Data-Volume Migration & Crash-Resume** | Staging CCX33 with **1,000 legacy orgs / 2,000 `kypost_f_*` schemas / 2M messages / ~15 GiB** (incl. 20k+ message whale mailboxes). | Measure wall time (target < 10 min copy/verify), bounded final ACL/metadata check duration (≤ 15 s), worker peak RAM (bounded by 1,000-row chunks), WAL GB generated, `SIGKILL` mid-table `--resume` compare/repair accuracy, tampered-row verifier rejection, and bounded `~30 s–2 min` RPO=0 pre-traffic rollback drill. |

---

## 8. Cross-Suite Hosted Database Survey & Follow-Ups

Every sibling hosted application was inspected on disk (`/home/yoshi/git/busnes.app/*`). **None of the six sibling apps use per-user or per-tenant schemas** — all six already use a single shared schema keyed by `org_id`/`tenant_id` (or Vaultwarden's UUID-keyed tables). Follow-ups below belong to **their own independent repo PRs, reviews, and release gates** (not coupled to KyPost PRs 1–5):

| App (Repo) | Current Layout | Per-Tenant Schema Hazard? | Run 21u / Efficacy Follow-Ups (Own Repo Gates) |
|---|---|---|---|
| **KyIdentity** (`KyIdentity-server`) | Single shared PG schema (`org_id`-keyed). | **No.** | Verify 26 MiB/backend RSS (475 MiB / 18 conns in Run 21u) stabilizes after `#140` `server_lifetime=300`; atomic pool saturation > 40 sign-ins/s; cross-zone pod RTT; residual global writer lock on `alerts`/logout-delivery. |
| **KyNotes** (`kynotes-server`) | Single shared PG schema (`org_id`-keyed). | **No.** | **Run 21u HA bug:** returned **72× HTTP 401 instead of 503** on DB failover (signing users out); audit remaining `pgdialect` writer lock gate (`0x4b79_4e6f_0001`); tune admission queue & monitor `SweepOrphanObjects`. |
| **KyDrive** (`KyDrive-server`) | Single shared PG schema (`org_id`-keyed). | **No.** | **Run 21u HA bug:** returned **67× HTTP 401 instead of 503** on DB failover; PG pool defaults to `SERIALIZABLE` (`perf/scale-5k-users` moving vault writes to `READ COMMITTED`); replace cell-wide upload-completion lock with per-org/upload lock. |
| **KyCalendar** (`KyCalendar`) | Single shared PG schema (`org_id`-keyed; returned 503 cleanly). | **No.** | Move feed sealing outside per-org advisory lock (`C1/H2`); audit dual-org invitation lock ordering; retain session-mode pin (or dual-DSN split) for `Serialized`/`WithLock`. |
| **KyMessages** (`KyMessages-Native`) | Single shared PG schema (`org_id`-keyed + `LISTEN/NOTIFY`). | **No.** | **Run 21u HA bug:** returned **81× HTTP 401 instead of 503** on DB failover; process-wide `syncMu` + `sso_generation(1)` contention on directory bursts; dedicated `LISTEN/NOTIFY` session conn per pod. |
| **KyVault** (`ky-vault-backend`) | Single shared PG schema (Diesel; supports `DATABASE_LISTEN_URL`). | **No.** | Excluded from Run 21u — qualify under authenticated load before launch; `DATABASE_MAX_CONNS = 2` in `standard` likely low under concurrent syncs. |
| **Cluster HA** (`ky-kubernetes` Patroni) | Cell Patroni cluster (`heuc1-db-*`). | N/A | **Run 21u HA blocker:** Patroni rewind role lacked `CONNECT` on `postgres`, blocking sync standby rejoin after OOM failover. Apply & verify `cell/db-a/patroni-rewind-grants.sql` on every cell. |

---

## 9. Owner Decisions (20 Dec 2026)

All decisions recorded and approved by the owner on 2026-12-20 16:20Z:

1. **Self-hosted SQLite parity (new installs vs. existing installs) — Decided: Accepted (Recommended).**
   New self-hosted SQLite installs ship directly on the `shared_v2` logical schema (`org_id = 'local'`), while existing self-hosted SQLite installs migrate via an explicit, backup-protected one-time upgrade command (taking a verified pre-upgrade snapshot before converting), avoiding a dual-query legacy SQLite adapter.
2. **Role separation & capability-bound RLS (`kypost_owner` / `kypost_sysfn` / `kypost` `NOBYPASSRLS`, plus workload roles `kypost_receiving` / `kypost_purge`) — Decided: Accepted (Recommended).**
   Split DB roles and provision the `kypost_rls` HMAC capability signing key so runtime `kypost` connections cannot read another tenant even via direct `SET LOCAL` GUC forgery, with only the 9 hardened `SECURITY DEFINER` system/purge functions (extending the approved separation to isolate `kypost_receiving` ingress and `kypost_purge` signed purge execution from runtime `kypost`).
3. **Hosted S3 `ObjectThreshold` (measurement-driven selection) — Decided: Accepted (Recommended).**
   Make `KYPOST_BODY_OBJECT_THRESHOLD` env-configurable with `64 KiB` as the working hosted target, and lock the final launch default from PR 4's measured object-size distribution and Hetzner 750 req/s + 64 KiB billing-floor cost benchmark.
4. **Launch partitioning count & late/malformed `decisions` timestamp policy — Decided: Accepted (Recommended).**
   Ship day-one hash/range partitioning with 16 vs. 32 hash partitions chosen from PR 2/B3's 25k-mailbox CCX33 benchmark, and enforce a 30-day `inserted_at` sweep on `decisions_default` so late or malformed timestamps cannot outlive the 30-day rolling log retention rule.
   **Owner decision (2026-12-21):** no benchmark server will be provisioned, so the dedicated B3 CCX33 run does not happen. Launch ships 16-way hash partitions, and PR 5's UAT migration rehearsal confirms B1 and B3 on the migrated UAT data instead. Before the production data copy, switch `messages`, `message_bodies` and `changes` to 32 partitions (re-provisioning the still-empty production `shared_v2` schemas) if, with the rehearsal's measurements scaled linearly to the 25,000-mailbox cell, any of these holds: a `messages` partition's primary key or `messages_folder_live` would reach B-tree height 4 (`pgstatindex` `tree_level` ≥ 3); one `messages` partition (heap + indexes) would exceed 2 GiB; one autovacuum pass of a `messages` partition takes more than 5 minutes; or p99 `List`/`SetFlags`/`Append`/`Changes` exceeds 50 ms under the rehearsal load. A B1 failure is a cutover blocker in its own right, not a partition-count signal.
   **Result (2026-12-30): switched to 32.** Measured on PostgreSQL 18.7 with one full-size `messages` partition, scaled to 25,000 mailboxes with 50 million messages: heap + indexes are 3.33 GiB with 16 partitions (limit 2 GiB, passed) and 1.69 GiB with 32 (kept); `tree_level` is 3 with both (limit passed with both; an estimated 100+ partitions would be needed, so it is no reason to go higher); one autovacuum pass takes 159 s with 16 and 179 s with 32 (limit 5 min, kept). p99 was not usable, because the machine was busy, and stays open. A newly set-up database gets 32 partitions for `messages`, `message_bodies` and `changes`; `processed` stays at 16. A database already set up with 16 keeps them: provisioning takes one complete set of 16 or 32, the same for all three tables, never moves rows, and refuses anything else.
5. **PgBouncer transaction-mode dual-DSN timing & audit gate (PR 6b) — Decided: Accepted (Recommended).**
   Ship PgBouncer `pool_mode = transaction` (`KYPOST_DATABASE_URL` + `KYPOST_DATABASE_SESSION_URL`) after PRs 1–5 cutover and UAT Run 22u, gated on a completed full session-state code audit (`SET`, temp tables, `LISTEN`, `pg_advisory_lock`, `PREPARE`, cursors).
6. **Pre-launch gate & expanded acceptance criteria — Decided: Yes, gate launch.**
   Gate hosted Krotri launch on PRs 1–5 passing: (a) UAT 1,001-org migration (within the 20-min hard Phase A ceiling) + Run 22u SLO, (b) `B5` 15 GiB data-volume benchmark + forced-crash partial-migration `--resume` compare/repair test, (c) bounded `~30 s–2 min` RPO = 0 pre-traffic rollback drill + `TestPhaseAMaddyReturns451WhenReceivingScaledToZero` + explicit post-cutover RPO disclosure, and (d) S3 deletion & post-restore erasure reconciliation proof (`TestRestoreReappliesPostSnapshotErasuresAndS3Deletes`).
7. **Parallelizing sibling Run 21u fixes under independent gates — Decided: Accepted (Recommended).**
   Kick off parallel follow-up work for KyNotes/KyDrive/KyMessages `401 → 503` on DB failover and `patroni-rewind-grants.sql` cell verification, with each repo keeping its own independent review, CI, and release gates (decoupled from KyPost PRs 1–5).
8. **Erasure-ledger key custody (`ledger_aead_key`, `cell_ledger_signing_key`, `ledger_hmac_key`) — Decided: Small self-run vault (OpenBao) (Recommended).**
   Run **OpenBao** (open-source Vault fork) on the ops host or a separate small server outside the cell so keys never touch the cell DB or its S3 storage accounts; runtime pods and the restore-reconciliation recovery job authenticate via separate scoped OpenBao policies; and the owner holds an offline escrow copy (stood up as a prerequisite ops PR ahead of or alongside PR 5).
