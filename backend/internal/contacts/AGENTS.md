# Contacts

## Purpose

Hosted books replace frozen legacy rows with an encrypted snapshot and a visible index of keyed address tags and optional public primary packets. `Store.Seal` checks the observed revision and photo references before replacing the document. Never persist plaintext through a hosted or already sealed store. Sweeps retain encrypted photo references, protect unreferenced encrypted uploads for 30 minutes and refuse stale deletion. Build photo cleanup paths only from the account volume listing. Client references only filter that listing. Explicit rollback bypasses the grace period only for named encrypted uploads and retains the same reference and revision checks. File sweeps hold the photo directory writer lock while checking modification times and deleting orphans. Hosted List and GetSelf return no records even before migration. Only Snapshot and the member photo path need the legacy data.

`Store.SealNative` must check for unmigrated contacts under the same document lock as the revision check. Only webmail may replace legacy rows. For a first native save the API holds the empty group document through publication. Table writes check its observed revision in the same transaction. `TestSealReplacesLegacyOnlyAfterCompleteUpload` covers the native refusal.

Single-tenant installations retain per-user contact records, mobile revision cursors and tombstones.

Also provides server-side deduplication (`dedupe.go`, `Store.Dedupe`): because
web CRUD and mobile sync each assign their own UIDs,
the same person arrives multiple times. `Dedupe` merges live contacts that
share a normalized email/phone (or a name, when a contact is otherwise empty)
into their oldest member and tombstones the losers, so the merge propagates
through the existing sync model. Merge provenance is carried in two
server-side-only fields: the survivor's `MergedUIDs` and each loser
tombstone's `MergedInto`.

Also provides `Store.Search(query, limit)`: a case-insensitive substring
search over `FormattedName`/`GivenName`/`FamilyName`/emails, ranked by match
quality and truncated to `limit`, backing the compose-autocomplete
`GET /api/contacts/search` endpoint.

## Ownership

All code under `backend/internal/contacts/`. Consumed by `api/` (web CRUD
handlers, the mobile sync endpoints) **and by `processor/`**
(`poller.go`; `autocrypt_harvest.go`, which writes contact key material from
inbound mail; and `presort.go`, which treats non-`DiscoveryCreated` contacts as
known senders, so that flag is load-bearing for mail sorting and
`applyUpsertLocked` carries it forward like `PhotoRef`: most writers never send
it, and only a tombstone clears it). Both processes therefore mutate this store, which is why anything
derived from it must be invalidated by a mechanism the daemon can reach — see
`PGPKeyGeneration` below.

## Local Contracts

- Every table-mode persistence checks all live photo references in the document writer transaction. A reference must be a safe server-owned filename with a present photo row for this owner; missing bytes refuse the contact mutation. This shared sink covers JSON upload, import/sync and other contact writers. Table `SweepPhotos(ctx)` snapshots references, conditionally removes each observed photo only while that contact-document revision still matches, retries the whole snapshot on CAS conflict, and checks cancellation between operations. A pending upload swept before publication cannot commit a broken reference. Ordinary file persistence and the existing API file sweep stay unchanged. MH8 must validate missing/unsafe historical photo references before migration; preserve data and refuse rather than omit them.

- Storage is selected through `vol.OpenDocument` at construction. File mode retains the file behavior below; table mode reloads the row and CAS-retries the complete mutation. Keep new writers on that seam, including key-generation and privacy updates. Shared contracts: [../vol/AGENTS.md](../vol/AGENTS.md).

- `Store` is instantiated per user directory (`contacts.New(userStateDir)`),
  mirroring `state.Store` — one file, `contacts.json`, sibling to `state.db`
  in `$STATE_DIR/users/<userID>/`.
- Every read and mutation re-reads `contacts.json` from disk first
  (`refreshFromDiskLocked`), then writes atomically via
  `fsutil.AtomicWriteFile` — required because the API and daemon processes
  share no memory (see root `backend/AGENTS.md`), and here it is not
  hypothetical: both actually write, the daemon through the Autocrypt harvest.
- **Every reader returns that re-read's error**: `List`, `Get`, `GetSelf`,
  `Search`, `ChangedSince` and `PGPKeyGeneration`. This store decides which key
  a message is encrypted to and whose signature counts as verified, so a stale
  answer is not a degraded answer — it is the removed key still working. New
  readers follow suit; a reader that cannot fail is a reader that fails open.
  See root `backend/AGENTS.md` for the repo-wide rule and the three fail-closed
  shapes callers may use.
- `Contact.Rev` is bumped by `Store.Upsert`/`Store.Delete` on every mutation;
  `Contact.ETag()` derives `"rev-<Rev>"` from it — there is no separately
  stored ETag field.
- Deletes tombstone (`Contact.Deleted = true`, PII fields cleared) rather than
  removing the record, so `ChangedSince` can report deletions to sync
  clients. Tombstones are permanently purged by `Store.GC` after
  `defaultTombstoneRetention` (30 days); `ChangedSince` returns `tooOld=true`
  when a caller's cursor predates the GC watermark, signaling "your delta may
  be missing deletions — discard the cursor and re-fetch a full snapshot".
  **`GC` only purges because something calls it** — `api.Server.StartContactsTombstoneSweeper`,
  wired in `app.startBackgroundSweepers` beside its ten siblings. It had no
  caller anywhere in the repo, tests included, so every deletion left a
  permanent residue (the tombstone keeps its client-chosen `UID`) and a sync
  client that added and removed entries grew the file without bound.
- **`MaxContactsPerUser` (10,000) bounds live contacts**, checked in
  `applyUpsertLocked` so every writer inherits it. Every sibling per-user store
  has a total cap and this one had none — `maxContactsSyncChanges` bounds one
  REQUEST, not the store. The cap bounds GROWTH, not editing: an existing
  contact (and a tombstone being revived) stays writable at the cap, or a full
  address book becomes read-only and the user cannot delete their way out.
  Tombstones do not count, so a deletion frees headroom immediately.
- **`PGPKeyGeneration` returns `(int64, error)` and changes whenever key
  material or the ADDRESS SET changes**, bumped in `applyUpsertLocked`/`applyDeleteLocked` via
  `bumpPGPKeyGenIfBindingChanged`. It exists so consumers can invalidate
  anything derived from this store — see `mailcache`'s `ContactKeyGen`. Two
  properties are load-bearing: it must move when addresses narrow (that changes
  what a key is an anchor for, without changing its bytes), and it must NOT
  move for unrelated edits like a rename, or every signed message re-fetches
  its body on every contact edit.
- **`applyUpsertLocked` stores only the public part of any key** (`publicPGPKey`),
  then carries provenance, then pins — in that order. Carrying after pinning made
  every resend of an existing key look like explicit provenance, dropping
  source/verified and silently re-pinning a key its pin disputed. "Same key" for
  carrying means same fingerprint, since the sink re-armors. `New` runs
  `stripPrivatePGPKeys`, an idempotent migration for keys stored before the sink
  stripped them (logs a count only).
- **A contact holds at most one v4 and one v6 key** (`PGPKey`, the original
  slot, and `PGPKeyV6*`), each with its own pin, source and confirmation;
  `splitV6Slot` in the sink routes them before carry and pin. A v6 key written
  to `PGPKey` over a stored v4 key moves to the v6 slot (an addition, never a
  key change; it replaces an echoed v6 slot, and Autocrypt-sourced writes never
  move); a v4 key written over a lone v6 `PGPKey` moves that v6 key, pin and
  confirmation to the v6 slot; a write that omits the slot keeps it; a write with no `PGPKey`
  clears both. Old records read unchanged. The slot is part of `pgpBindingOf`,
  `ConfirmPGPKey`, dedupe's key move and the private-key strip
  (`v6slot_test.go`).
- `PGPKeyVerified` becomes true only through `ConfirmPGPKey` (fingerprint must
  equal the pin, and the key must still match it) or a writer's explicit
  provenance. `keepUnconfirmedAutocrypt` remembers a removed unconfirmed
  Autocrypt key's fingerprint (`PGPKeyRemovedAutocrypt`), so pasting the same
  key back stays Autocrypt and unconfirmed (`TestConfirmPGPKeyAndRemovedAutocryptKey`).
- Conflict/concurrency policy (e.g. mobile-sync
  last-write-wins) is decided by callers in `api/`, not by `Store` itself —
  `Store.Upsert`/`Store.Delete` always apply the write unconditionally. Read
  the current record first if a conflict check is needed.

## Work Guidance

- Keep this package free of HTTP/vCard concerns — those live in
  `api/contacts_handlers.go` and `api/vcard.go`, which translate to/from
  `Contact`.
- Any new sync-relevant field must participate in `Contact.tombstone()`'s
  clear-list if it carries PII, so deletes don't leak stale data. Exception:
  `MergedInto` is deliberately preserved through `tombstone()` (it is non-PII
  and set by `Dedupe` right after tombstoning the loser).
- Dedupe stays pure data logic here (matching/merge in `dedupe.go`, applied by
  `Store.Dedupe`); the HTTP surface (`POST /api/contacts/dedupe`) lives in
  `api/contacts_handlers.go`.

## Verification

- PostgreSQL `TestTablePhotoSweepRetainsConcurrentlyReferencedPhoto` pauses cleanup after its reference snapshot, commits another handle's new reference, then proves cleanup keeps the photo and reclaims the actual orphan. `TestTableContactRefusesPhotoRemovedBeforeReferenceCommit` checks byte-identical contact state on failed publication; cancellation preserves orphan bytes. API photo/quota/isolation tests and the sealed table capsule test cover the consuming paths.

- `go vet ./internal/contacts/...` must pass.
- Unit tests should cover: readers refusing to answer from memory while
  `contacts.json` is unreadable (`apply_batch_test.go`, and
  `api/store_fail_closed_test.go` for the caller side),
  create/update/delete, tombstone field-clearing,
  `ChangedSince` cursor semantics (including `tooOld` after GC), GC
  actually removing old tombstones while preserving live contacts, and dedupe
  (email/phone normalization, group selection incl. the name guard, merge
  policy, provenance fields, and idempotency).

## Child DOX Index

No child AGENTS.md files.
