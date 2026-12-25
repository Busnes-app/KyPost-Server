# Volume documents

## Purpose

File and PostgreSQL document I/O for the multi-host design. Store packages retain their serialization and validation.

## Ownership

`Vol`, file/table implementations, bounded CAS retries, startup mounts, directory accounting, platform-marker moves and authenticated SQLite snapshot reads. Database creation belongs to `../volumes/`; identity resolution and startup selection belong to `../app/documents.go`.

## Local Contracts

- An empty dependency set delegates to the existing `Vol.Write` path, preserving its CAS retries and error classes (including the unchanged API 503/413 regressions). Nonempty dependency validation remains table-only.
- `Document.WriteWithReferences` validates same-volume/same-owner paths and checks deduplicated reference rows in the existing writer transaction, after the account guard and before key creation/sealing. Missing references return ErrStale and commit no body/key. Ordinary file writes keep their prior behavior. `RemoveIfUnchanged` compares the target incarnation and its owner's guard-document revision in one conditional delete; mismatch retries the whole decision, never only the delete. Contacts own photo-reference parsing; this seam remains format-agnostic.

- `Lock` is the cross-store lock seam: the mount's `FenceFunc` for a path under a `MountFenced` root, else the original flock for its `LockMode`. A plain `Mount` (offline capsule staging, older tests) keeps flocks. The `Fence*` names live here so `config` can name the settings fence; `state` validates and orders them. `WithLockDeadline` / `LockDeadline` carry an optional shared lock-acquisition deadline across `vol.Lock` (returning `ErrLockWait` in flock mode) and `state.HoldFences` / `nest` (returning `state.ErrFenceWait` via PostgreSQL `lock_timeout`), checking both `ctx.Err()` and the deadline before and after acquisition so expired waits never enter the fenced write.
- Ordinary installs resolve to files. Preserve each caller's directory modes, atomic file bytes and inter-process locks. Table mode is multi, or the explicit `volume_stores=postgres` state record; only startup installs mounts.
- A `Document` keeps its observed revision; its store mutex or attempt-local owner serializes its use. A mutation retries its complete read/check/change/write through `Update` or `Retry`, never just its final write. Callbacks may run five times and must not perform external side effects. `ErrBusy`/`ErrStale` are HTTP 503 at the API boundary; `ErrTooLarge` is HTTP 413 without retry.
- `ObserveModified` reads a table timestamp and its revision together for guarded reclamation. File callers hold the writer lock through removal.
- `TableRevision` is a version check only. Load changed bodies through the normal validated read; credential checks keep `Version` and its full read.
- A missing table row clears cached content. Authentication, decode and storage failures propagate; they never mean an empty document.
- Every derived body is sealed with its org key and root/path/user/org associated data. Resolve mailbox and pickup owners from retained ledger/record data. Platform rows are plaintext. Keys are wrapped under provisioned `documents.key`; the seam never creates that master file.
- `Document.ChangeOwner` reseals every document under a directory for another account of the same org, also when the former owner's account is gone; with `check` it only reads. Only the shared-mailbox hand-over (`api/shared_mailbox_handover.go`) uses it.
- Table writes accept at most 64 MiB of plaintext (owner, 2026-11-23); file writes retain existing limits. MH8 must refuse oversized source files before publishing a migration. Ciphertext overhead is additional.
- Directory admission and the new row share one writer transaction. For table writes, `WriteWithDirectoryAdmission` calls the external reservation only after a successful insert and before commit. A refusal rolls back the insert. Stale attempts and replacements never reserve. Derived `Table.write` and `Table.Remove` scope their PostgreSQL writer transaction per owner (`pgdialect.VolOwner` under the shared schema gate), serializing same-owner writes, photo directory limits, and reference publication without cross-user blocking; platform documents (`own == ""`), `RemoveIfUnchanged`, and purge retain the global exclusive schema writer. `Table.Read` joins `documents` and `doc_keys` in one query for user paths and caches unwrapped data keys keyed by exact `wrapped` ciphertext bytes. Marker moves compare the checked source revision in that transaction; only platform bodies may move without resealing. File callers sync the directory after a rename.
- Runtime tables require PostgreSQL. `NewSnapshotTable` is exclusively for private, stopped SQLite capsule staging. Live derived writes lock their retained account `FOR KEY SHARE` in the document transaction before creating a body or key, and compare its org with the trusted resolver. A missing/mismatched account refuses the write. Purge deletes accounts first; startup remains gated on later MH phases.

- `OrgKey` returns an org's data key from the table mounted on a root, for MH11 bodies. It creates a missing key only under the owner guard: the issuer/subject's `accounts` row locked `FOR KEY SHARE` in the creating transaction must carry that org (`TestOrgKeyOwnerGuard`).
- `Object` (MH11, multi only) is the third `Vol`: message bodies in S3 through ky-primitives `s3`, keys `<app>/cells/<cell>/bodies/<org>/<mailbox>/<object>`, `<app>` being the per-app prefix (`KYPOST_S3_PREFIX`, default `kypost`, `ValidAppPrefix`: one segment, no slash, no `..`). It refuses a key outside its cells (`ErrCell`) or of another shape or app prefix (`ErrPath`) before any request, so a purge never reaches another app's keys in a shared bucket (`TestObjectPurgeLeavesAnotherAppsObjectsInASharedBucket`). Write is a plain PUT at revision 0 only (any other revision `ErrWriteOnce`): correctness never rests on the store refusing an existing key, because Hetzner ignores `If-None-Match` on a versioned bucket. Callers write fresh `NewObjectID` keys, the database row or receipt decides "already stored", and the mailbox checks each read against the row's size and SHA-256. `Probe` needs a versioned bucket: put, read back, a plain delete leaving a delete marker over the kept version, and a missing read; an unversioned bucket is `ErrUnversioned`. Bodies are sealed under the org's data key with the full key as associated data; probes under `<app>/cells/<cell>/probe/` and the restore marks `<app>/restore/<database name>/<mark>` are not. The marks belong to a database, whatever cells are served (`internal/app/restore_mark.go` owns their rules). Each is a key of its own, only the same mark is ever written again, and the highest counts, so a write that arrives late lowers nothing (`TestALateRestoreMarkLowersNothing`); writing one removes the lower ones. `SealField`/`OpenField` seal a short row field (a keyless message's subject) under the same org key, bound to its path under a separate label; they send nothing. `Remove` sends a plain `DeleteObject`; `RemoveAll` uses the client's prefix-validated current listing one page at a time and uses `Remove` for each key. Only the bucket lifecycle expires versions, including probes. Never log keys or credentials; errors carry neither.

## Work Guidance

Use the existing seam for a document adapter. Keep wire parsing and product policy in its owning store.

## Verification

- `TestPublicationRequiresUnchangedGroupRevision` checks that `WriteGuarded` refuses concurrent insertion and replacement of the observed sibling document, even without photo references.

- `TestReferencePublicationAndCleanupShareWriterTransaction` blocks publication in an actual UPDATE trigger after dependency validation and before commit, observes cleanup waiting on the same schema writer key, then requires stale cleanup refusal. A Go overlay disabling only DELETE auto-wrap must fail it. Publication uses `Table.write` BeginTx and cleanup uses the normal driver's auto-wrapped DELETE; keep both paths on the shared transaction writer key. NewTable refuses the separate accounts row-writer driver.

- `TestDocumentReferencesAndGuardedRemoval` covers shared references, missing/foreign-owner dependencies, stale reference snapshots, deletion/recreation and unchanged body on refusal. `TestMissingReferenceCreatesNoBodyOrOrgKey` proves failed dependency validation creates neither ciphertext nor a wrapped data key. Contacts/API tests exercise the actual photo sweep and publication paths; sealed table restore retains the reference and its bytes.

`Object` tests need `KY_TEST_S3_*` (the MinIO fixture, `scripts/ci-start-s3.sh`: `KY_TEST_S3_BUCKET` versioned, `KY_TEST_S3_PLAIN_BUCKET` not) and skip without it (fail, with `CI` set). `objecttest.Fake` is an in-memory bucket that ignores `If-None-Match`, versioned or not, like Hetzner's; `TestObjectProbeNeedsVersioningNotConditionalWrites` runs on it anywhere. `go test -race -p 2 -count=1 ./internal/vol` exercises files and, with `KYPOST_TEST_DATABASE_URL`, CAS/ABA, copied-ciphertext refusal, concurrent key creation, photo accounting/admission, marker moves and the table cap. API `TestCrossOrgMatrixTableDocuments` and `TestDocumentContentionAnswers503WithoutCreatingContact` exercise the boundary through handlers.

## Child DOX Index

None.
