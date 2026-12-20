# sharedv2

## Purpose

Provisions PR 1 of the KyPost database redesign ([spec](../../../../docs/superpowers/specs/2026-12-20-kypost-db-redesign.md) §7.1) on a PostgreSQL 18 database: the five-role split, the `kypost_mail` / `kypost_user_state` / `kypost_rls` schemas, capability-bound FORCE RLS, the nine audited SECURITY DEFINER functions and the privilege hardening of today's fixed schemas. No runtime path reaches it; the operator command `kypost-server shared-v2 provision|check` (`internal/app/sharedv2.go`) is the only caller.

## Ownership

- `sharedv2.go`: `Provision` (superuser connection, PG ≥ 18, one transaction under an advisory lock; applies `sql/*.sql` in name order, loads the keys, records `kypost_state.meta storage_layout = 'shared_v2'`), `ParsePurgeKeys` and `Check` (the runtime-role containment probe, run through `dbbackend.ScopedTx`).
- `sql/01_roles.sql` … `sql/09_ownership.sql`: idempotent DDL. Every run must converge, so files use `IF NOT EXISTS` / `CREATE OR REPLACE` and `09` re-normalizes ownership and grants last.

## Local Contracts

- Provisioning refuses a database holding any `kypost_f_*` schema (the legacy per-user layout); the data migration and cutover are later PRs.
- The fixed schemas (`kypost_state`, `_ingress`, `_cloudflare`, `_native_authority`, `_volumes`, `_tenancy`) must already exist, created by the stores' own DDL. `08_fixed.sql` classifies every one of their tables and fails on an unclassified table, or on a classified table missing from a schema that is present, so a new fixed table forces a classification here.
- SECURITY DEFINER functions are owned by `kypost_sysfn`, pin `search_path = pg_catalog`, schema-qualify every relation and function, and have EXECUTE revoked from PUBLIC. They return no message bodies, subjects or other PII. `kypost` may execute the verifiers and #1–#6; only `kypost_purge` may execute #7–#9.
- Capability verification (`02_rls.sql`) must stay byte-compatible with `dbbackend.capabilityInput`. Any failure verifies to `(NULL, NULL)` and never raises.
- Purge orders are Ed25519-signed JSON (`{"v":"kypost-purge-order/1",cell,org_id,subject,members[{kind,issuer,id}],nonce,issued_at}`) verified in PL/pgSQL (`06_ed25519.sql`) against `kypost_rls.purge_verify_keys`. Nonces are single-use; `issued_at` must fall within −5 min / +60 s. `subject` is `""` for a whole-org purge, else the purged KyIdentity subject (itself a `subject` member). Every member must be bound to the order's org and subject by rows already in the database (`mailbox` → `kypost_mail.mailboxes`, `user` → a `kypost_user_state.scopes` user scope, and in a member purge an account whose `kypost_volumes.accounts` (issuer, subject) is the purged subject; a user without one is refused, `subject` → `kypost_tenancy.subject_orgs`; any other kind is refused), and the order must name every non-purged mailbox, scope and (org purge) subject the scope owns. A member authorizes only the resource of its own kind, because a user's primary mailbox shares the user's ID: `sys_purge_mailbox` and the mailboxes status trigger need `kind = 'mailbox'`; `sys_purge_scope` and the scopes status trigger need the scope's own `scope_kind`. A primary mailbox therefore needs an explicit `mailbox` member beside its `user` member. An unsigned legacy `org_purges` row is adopted by a fully checked signed order for the same `(org_id, subject)`: the hash is set once (`forbid_purge_regression` allows only NULL → hash), its `started_at` and `step` are kept, and only when every legacy member snapshot row is in the order; otherwise the order is refused as already recorded.
- Go code outside this package must not name `kypost_mail.` or `kypost_user_state.` until the PR 2/3 stores land (`TestNoSharedSchemaLiteralsOutsideSharedV2`).

## Work Guidance

- PL/pgSQL variable names must not collide with keywords (`by`, `out`). `GREATEST`/`LEAST` are syntax and cannot be schema-qualified.
- Roles are cluster-wide. Tests share a cluster with the other packages, so they never drop the five roles.

## Verification

- `KYPOST_TEST_DATABASE_URL=… go test -race ./internal/dbbackend/sharedv2/` (PostgreSQL 18, superuser, trust auth as in CI). It covers provisioning idempotency and hardening, the `ErrSharedLayout` fence, key rotation, cross-tenant and GUC forgery, expiry held past and in-flight windows, role-timeout ordering, parent-DELETE denial with the authorized purge path, purge-authorization forgery and replay, RFC 8032 Ed25519 vectors, other-tenant ingress and fixed-table denial, and prepared-plan partition pruning. The literal lint test also runs on SQLite.
