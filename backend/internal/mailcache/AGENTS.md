# Mail cache

## Purpose

Per-user, per-mailbox metadata cache for `GET /api/inbox`: UIDs, flags,
envelope headers, and (only via the daemon's opportunistic warm path) a
message's body — so a polling client doesn't force a live IMAP fetch on
every call, and the classic (no-`since`) response can usually be served with
one `UID SEARCH` and no fetch once the background poller has warmed it.

## Ownership

All code under `backend/internal/mailcache/`. Consumed by both `api/`
(`handleInbox`'s cache-first classic path and `since`-based delta path) and
`processor/` (the 90s poller's opportunistic warm-on-tick call) — unlike
`contacts`, which only `api/` touches today.

## Local Contracts

- Storage is selected through `vol.OpenDocument` at construction. File mode retains the file behavior below; table mode reloads the row and CAS-retries the complete mutation. Keep new writers on that seam, including key-generation and privacy updates. `Sync` waits a short random time between its tries, holding neither `s.mu` nor a connection; lost at every try it is `vol.ErrBusy`, which `GET /api/inbox` answers with 503 and `Retry-After`. Shared contracts: [../vol/AGENTS.md](../vol/AGENTS.md).

- `sourceIdentity` survives every cache write. API/daemon preflight and bind before consuming mail IDs; a different native namespace or mode is refused. Legacy windows cannot adopt native sources. This cache is not migration authority: state admission must also succeed. Native HTTP ignores unscoped cursors and returns fresh full snapshots until durable scoped deltas are qualified.

- Native API/daemon admission also calls `BindMessageReferencePrefix` after source binding (or `BindSource` to check/bind source and prefix in one pass, skipping locks and writes when unchanged). Under the shared file lock, a changed prefix discards all rebuildable windows before use; persist the prefix across every write and preserve source/body-omission policy. Numeric mailbox/UID keys and Sent privacy rules stay unchanged. This prevents fresh wire IDs from laundering old cached bodies/PGP verdicts after rollback. Generation rotation requires stopped workers; older writers and mixed-root live rollback remain unsupported.

- Incoming-encryption opt-in calls `OmitBodies`: durably clear `Body` and `PGPProtectedSubject` across mailboxes and suppress both at the shared persistence sink, including writers in another process. This policy stays enabled after opt-out. `Remove` tombstones replaced plaintext UIDs so clients see removal through delta sync.

- `Store` is instantiated per user directory (`mailcache.New(userStateDir)`),
  mirroring `state.Store`/`contacts.Store` — one file, `mailcache.json`,
  sibling to `state.db`/`contacts.json` in
  `$STATE_DIR/users/<userID>/`.
- Every read and mutation re-reads `mailcache.json` from disk first
  (`refreshFromDiskLocked`), then writes atomically via
  `fsutil.AtomicWriteFile` — required because `api` and `processor` run as
  separate processes sharing no memory (see root `backend/AGENTS.md`), and
  here it's not hypothetical: both actually call into this package. Every
  writer holds `fsutil.LockFile(s.path())` across that cycle; `s.mu` only
  covers this process.
- The re-read skips the JSON decode when the document's hash equals `Store.sum`, that of the
  document memory was decoded from (and in table mode skips reading/decrypting the
  body when `Document.TableRevision` matches the last loaded revision). The bytes
  themselves are not kept.
  `persistLocked` clears `loaded` and `docRev` before writing, so a mutation whose
  write fails is decoded away on the next read. A new mutation path must end in
  `persistLocked`; `Sync` skips `persistLocked` when nothing in a base window
  changed.
- **The document has a limit (`limits.go`), because every use loads, opens and decodes it
  whole.** `persistLocked` is the one place that keeps it: a text over `MaxText`, then the
  largest texts of all folders until they are within `MaxTexts` (counted as JSON,
  `EncodedSize`), become `Entry.BodyLarge` with their `Preview`; the message stays.
  A subject, sender, address list or a message's keywords together over `maxField` are stored
  as a mark with their hash (`long.go`); compare them only with `same`, `sameKeywords` or
  `Entry.From`. A new field of `Entry` whose length a sender or mail server decides needs the
  same. `Sync` fills them again
  from the live list, so its rows are whole; other readers check `Entry.Shortened` first.
  Should the document still be over `maxDocument`, rows beyond the newest `keptRows` go, then
  the least recently used windows (`encodeLocked`); one window with `keptRows` always fits.
  `readDiskLocked` reads with the same limit (`Document.ReadWithin`): a larger document, from
  before the limits or from an older server beside this one, is never loaded but treated as
  lost, and the next write replaces it. Only `omitBodies` outlives it: a file says it in its
  first bytes, so it must stay before `mailboxes` in `mailCacheFile`; a sealed document can't,
  so its replacement keeps no texts (`TestReplacedDocumentKeepsTextsOff`). A marked entry is warm (`Entry.Warm`), so lists don't
  read it again; whoever needs the text reads the mailbox. A message that can't be
  parsed has a mark of its own, `Entry.Unparsed`, set by the API: it is warm too, and as it says
  nothing of the text it is also kept in Sent, with `OmitBodies` and across a flag change
  (`TestUnparsedMarkIsKept`). A preview is a piece of the text:
  wherever no text may be kept (encrypted, Sent, sealed, `OmitBodies`, limit windows) there
  is no mark and no preview either (`TestNoPreviewWhereNoTextIsKept`). `mailcache.Preview`
  makes every list preview and leaves the key of a one-time link out. All this is about
  storing: "never stored" is not "never sent to its owner". An app that asks for a list with
  texts gets these texts and previews too, read from the mailbox, since some take the text
  from nowhere else.
- **`Snapshot` returns that re-read's error.** Entries carry warm bodies and
  cached signature verdicts, so a window served after a failed re-read is a
  stale body and a badge this process cannot check, presented as current.
- A `Store` holds one independent window per mailbox key (`map[string]*mailboxWindow`)
  — a user can poll several folders, each with its own cursor. `Sync` callers at a
  non-default limit use `WindowKey(mailbox, limit)` (NUL-separated), so limits do not
  reset each other (native snapshots keep the base window). At most `maxLimitWindows` (3)
  limit windows per mailbox, LRU by `LastUsed`; a cursor at or below a window's `Base` resets.
  Limit windows never persist bodies (`persistLocked` strips them); `withBaseWarmth` lends the
  base window's body/classification to returned entries (sender/time guarded), and the API warms
  the base window;
  `Remove` and `warmBody`'s Sent check strip the suffix. A new
  window starts at a random `windowEpoch` (2^40..2^52, kept as `Base`) and a `since` above
  `Seq` or at/below `Base` sets `Reset` (full window), so a cursor from another, evicted or
  lost window is never trusted.
- A departure below the oldest live UID of a full window is retained as
  `Removal{AgedOut: true}` and returned in `SyncResult.AgedOut`, never `Removed`.
  `HasMore` is set when a full window's oldest entry is new to the caller.
- **Not a permanent store, unlike `contacts`.** A window represents "the
  current top-N view," which churns by nature. `Sync` (the live-IMAP-backed
  path) replaces the window's contents wholesale each call; there is no
  tombstone list and no GC pass — see `Store.Sync`'s doc comment for the one
  accepted correctness gap this implies (a second concurrent poller with an
  older cursor can miss a `Removed` notification if it wasn't the caller
  that drove the window-changing `Sync` call). Mitigation is client-side:
  periodically pass `since=0` to force a full resync, not a server-side
  retention mechanism.
- `Entry.Rev` vs `Entry.FirstRev`: `Rev` bumps on every metadata change;
  `FirstRev` is set once, at creation, and never changes. `SyncResult`
  classifies an entry as `New` (client needs the body) vs `Updated`
  (client already has this UID, flag/label-only) by comparing `FirstRev`
  to the caller's `since`, not `Rev` — an entry whose flags changed twice
  is still just "Updated" to a caller who saw it before either change.
- `Entry.Body` is **only** ever written by `Store.Upsert` (the poller's warm
  path), which also takes it away when the message turns out to be encrypted, and cleared by
  `Store.ForgetContent`: a list that finds another message under a UID forgets what was kept
  of the earlier one's content, and the next list reads it as new. `Store.Sync` never sets or clears it — `imapadapter.ListOverviews`
  deliberately never fetches bodies, so `Sync` has nothing to write there;
  it only carries forward whatever `Body` (or `BodyLarge` and `Preview`) an entry already had.
- **`PGPBodyOmitted` is the one empty `Body` that is warm** (a classified,
  encrypted message with no decrypt error: the server holds no plaintext by
  design). `Snapshot` counts it warm, and the API's cursor path
  (`serveInbox` `needBodies`) does not re-fetch it, so a since=0 snapshot,
  which is every native read, costs no body fetch for mail already classified.
- **A cached PGP signature verdict is only valid while the address book that
  produced it is unchanged.** An entry carries `PGPVerdictSchemaVersion` (the
  rules it was computed under) and `ContactKeyGen` (`contacts.Store.PGPKeyGeneration`
  at the time). `dropStaleVerdicts` clears the first on load;
  `SyncContactKeyGeneration` clears the second, called from the inbox read path,
  where it is one integer comparison in the common case. **When the generation
  cannot be confirmed at all** — the contacts store will not open or will not
  read — `handleInbox` calls `InvalidatePGPVerdicts` and serves the window with
  no verdicts rather than with the ones it could not check. That is what makes
  invalidation cover ALL eleven contact writers rather than the three handlers
  that called an invalidation helper — three of them are the daemon's Autocrypt
  writes, in a process with no `*http.Request`, so no handler-level hook could
  ever have reached them. Dropping a verdict costs one body re-fetch; keeping a
  stale one shows a green "signature verified" badge for a trust basis the user
  has already removed.
- **`Upsert`'s existing-UID branch must copy every field that travels WITH a
  verdict**, not just the verdict itself. It copied the PGP flags and not
  `PGPVerdictSchemaVersion`, so an entry created by the poller and then warmed
  by the API — the production ordering — held a fresh verdict with a zero
  stamp, which `dropStaleVerdicts` discarded on the very next load along with
  the warm body. A new verdict-scoped field goes in that branch or it is
  silently dropped for every message the poller saw first.
- **Asymmetric coverage by design:** the poller only ever calls `Upsert` for
  the `"INBOX"` key (it never polls other folders). Non-INBOX mailboxes are
  warmed lazily, the same way INBOX gets warmed for a brand-new user: the
  first `Snapshot` miss in `handleInbox` goes on through `Sync`, which reads the
  missing texts and calls `Upsert` itself. This is expected, not a bug.
- **`Upsert` never removes, so the classic path reconciles before serving.**
  `handleInbox`'s `reconcileWarmInbox` asks the IMAP client for the newest
  `maxInboxLimit` UIDs (`ListUIDs`, an optional method only `APIClient` has;
  native mail is always on the cursor path). Only when a served UID is missing
  above the server's oldest listed UID does it fetch envelopes and `Sync` the
  base window at `maxInboxLimit`, carrying the woken pins so unchanged entries
  keep their `Rev`. A probe failure serves the window as it is.

## Work Guidance

- Keep this package free of HTTP/IMAP concerns — `Overview` is a plain
  struct so this package never imports `adapters/imap`; translation from
  `*goimap.Email` happens in `adapters/imap`, translation to the wire
  `inboxEmail` JSON shape happens in `api/server.go`.
- If a new field needs to participate in cache-vs-live diffing, add it to
  both `overviewMetaEqual` and `entryMetaEqual` (mailcache.go) — they must
  stay in sync or `Sync`/`Upsert` will silently stop detecting that field's
  changes.

## Verification

- `go vet ./internal/mailcache/...` must pass.
- Unit tests should cover: new-message detection, flag-change detection,
  window-fallout removal, cursor monotonicity, the multi-poller
  `since`-filtering case (a lower `since` caller still sees changes bumped
  by a different caller's intervening `Sync`), limit-change window reset,
  aged-out vs removed, `HasMore`, foreign-cursor `Reset`, per-limit windows,
  persistence round-trip, independent per-mailbox windows, `Upsert`'s
  no-removal-inference and window-cap trimming, and `Snapshot`'s
  `fullyWarmed` boundary conditions.

## Child DOX Index

No child AGENTS.md files.
