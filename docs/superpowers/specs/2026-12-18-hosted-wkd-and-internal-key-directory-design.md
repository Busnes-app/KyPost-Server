# Opt-in hosted WKD and an internal cross-org key directory, design

Date: 2026-12-18. Status: draft for review, revision 3. Revision 2 clarified hash guessability, the
withdrawal guarantee, org-wide lookup limits, audit contents, snapshot handling, key changes and
the custom-domain prerequisite. Revision 3 records the owner's answers to questions 1 to 6 (§6),
states the real cross-org harvesting bound, bounds the lifetime of the withdrawal mask and stores
it as keyed MACs, and notes that KyIdentity-server PR #471 has merged. Design only: nothing here
is built. Every
new behaviour sits behind a flag that is off by default, and single-tenant installs keep their
current behaviour byte for byte.

Owner decisions this design implements (18 Dec):

1. **Public WKD, opt-in.** Serve Web Key Directory for `krotrimail.com` and for verified customer
   custom domains, but only for users who opt in. An address whose owner has not opted in must
   look exactly like one that does not exist.
2. **Internal cross-org WKD.** Krotri users in *different* orgs can look up each other's keys,
   without email addresses ever being shown publicly. The lookup is authenticated (a signed-in
   Krotri user or app), exact-address only, and not enumerable.

Cited sources. KyPost line numbers are at `origin/main` `1affb480`. Other repositories are at
their default branch as of 18 Dec.

- **RES**: `backend/internal/api/pgp_resolver.go`, the discovery ladder.
- **PQC**: `backend/internal/api/pgp_pqc.go`, same-org PQ discovery.
- **FETCH**: `backend/internal/api/pgp_wkd.go`, the WKD client.
- **PUB**: `backend/internal/api/pgp_wkd_publish.go`, WKD claims and serving.
- **RL**: `backend/internal/api/wkd_ratelimit.go`.
- **SET**: `backend/internal/pgpdiscovery/settings.go`.
- **TEN**: `docs/superpowers/specs/2026-11-20-tenancy-design.md`.
- **SMX**: `docs/superpowers/specs/2026-12-16-shared-mx-design.md`.
- **CD**: KyIdentity-server `docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md`.
- **SD**: KyIdentity-server `docs/SUITE-DIRECTORY.md`.
- **KT**: ky-transparency `README.md` and ky-primitives
  `docs/superpowers/specs/2026-11-29-key-transparency-design.md`.
- **BILL**: zentri-billing `docs/specs/2026-11-29-billing-design.md`.
- **K8S**: ky-kubernetes `docs/DEPLOYMENT-STATE.md` and `cell/apps/render.py`.

## Summary

- **One store, two ways to read it.** KyIdentity gets a **key directory**: one row per opted-in
  address, holding the address's published public certificates and two scope flags, `public`
  and `internal`. Only the owning cell's KyPost writes a row, and only for an address it has
  proven belongs to that user. KyIdentity was chosen because it already maps domain → org →
  cell for the whole install and is already trusted to sign anyone in (SD "Why this adds no
  trust").
- **Public WKD** is served by every cell's KyPost from an in-memory **public snapshot**: the
  `public` rows, keyed by `(domain, hu)`, pulled from KyIdentity as a paged feed. A request is
  one map lookup. A miss, whether the address does not exist, is held after deletion, or belongs
  to someone who has not opted in, gets the same 404 from the same code path in the same time.
  The feed is keyed by `hu` and carries no separate address, `sub` or `org_id`. The certificates
  do name the address as a User ID, because WKD clients require one, so every cell's snapshot holds
  the addresses of **public** opt-ins. Those addresses are exactly what the user chose to publish
  to the internet. Internal-only addresses are never in the feed.
- **Internal lookups** are a single exact-address query, from the caller's cell KyPost to
  KyIdentity, made on behalf of a signed-in user. KyIdentity rate limits it per user and per
  org, install-wide. `internal` rows are never in any feed, so no cell holds a list of them.
- **The resolver** gets a new rung, between the pinned contact and public WKD, for addresses on
  Krotri domains. It is TOFU, like WKD, and a changed key is refused, like WKD.
- **Revocations reach existing pins.** Directory answers, internal and public, carry revoked
  certificates beside the current ones. In multi mode the resolver re-checks a pinned key for a
  revocation on a fixed schedule, even when the pin is still usable, and compose blocks
  encryption to a revoked pin (§3 "Revocation re-check of pinned keys"). KyIdentity keeps each
  signed revocation, by fingerprint, for as long as the revoked key could still be usable. Opting
  out, deleting the row and erasing the account do not remove it (§3 "Revocation store").
- **Public WKD is guessable, by design.** `hu` is an unsalted hash of the local part, so anyone
  who guesses a common address can fetch its key, and the key names the address. Opting in to
  public WKD means publishing the address to anyone who guesses it. The opt-in screen says so in
  plain words (§2 "What a public opt-in publishes").
- **Withdrawal has a stated bound.** The owning cell stops serving at once. Every other cell stops
  within 10 minutes, even when the owning cell or KyIdentity is unreachable, because a cell that
  cannot reach KyIdentity loses its rows (fail closed). Downstream HTTP caches add at most 5
  minutes (§1 "Withdrawal guarantee").
- **Key transparency is not used yet.** KyIdentity or the owning cell can substitute a key for a
  first-time correspondent. That is the same as today's WKD. The owner accepted it as a named
  launch risk (§6, Q5): key changes are never applied silently, and the internal tier stays TOFU
  and labelled unverified until KT proofs ship.

## What exists today

| Piece | Where | What it does now |
|---|---|---|
| Discovery ladder | RES:13-37 (tiers), RES:210-294 (`resolve`) | Pinned contact key (silent) → WKD (auto-trusted, pinned when `StoreDiscoveredKeys`) → keyserver (`keyserver_confirm`: the user must confirm) → none. A pinned fingerprint that differs from the discovered one is `key_changed` and refused (RES:268-291, `pickWKD` RES:163-208). |
| Same-org PQ discovery | PQC:139-161 (`resolveRecipient`), PQC:169-225 (`internalPQIndexFor`), PQC:268-307 (`localPQRecipient`) | Runs **after** the contact/WKD ladder, only when the sender can use v6. It scans the org's accounts, gated on `u.OrgID == sender.OrgID` and `orgAdmit` (PQC:184), and uses only proven addresses (`provenAddresses`, PQC:227-266). An address two accounts prove is refused. The answer is `tierContactVerified`. It is not opt-in. |
| Autocrypt harvest | `backend/internal/processor/autocrypt_harvest.go:61` (`harvestPinAutocryptKey`), `:192-205` (gate), `:271` (`harvestAutocrypt`) | Pins keys from DKIM-covered Autocrypt headers when `StoreDiscoveredKeys` is on and the address is not suppressed. |
| WKD fetch | FETCH:130-149 (advanced then direct URL), FETCH:167-220, FETCH:226-265 (up to 8 certificates, each through `validateDiscoveredKey` FETCH:48-74) | SSRF-safe client, 1 MiB cap, HTTPS only. |
| WKD publish | PUB:40-174, `backend/internal/wkdpublish/` (`verify.go:12-17`: TXT `_kypost-wkd.<domain>` = `kypost-wkd-verify=<token>`), recheck every 12 h in `backend/internal/processor/wkd_recheck.go:11,27` | A **platform** admin claims a domain (`server.go:1093-1096`, `withPlatformAdmin`) and proves it with a TXT record. TEN:211 classes `wkd-domains.json` as platform data, "WKD on platform domains, staff-run". |
| WKD serving | PUB:188-230 (`handleWKD`, `GET /.well-known/openpgpkey/` at `server.go:1102`, public), PUB:256-323 (`lookupPublishedKey`), PUB:334-376 (`publishableAddressesAt`) | Advanced and direct paths. The domain must hold a verified claim. Then it scans **every user** for one whose DKIM-proven send-as alias hashes to `hu`; two claimants serve nothing. Serves the v4 key, plus v6 when `PublishWKDV6`. Hit: `Cache-Control: max-age=3600`, `Access-Control-Allow-Origin: *`. Miss: `http.NotFound`. Policy: 200, empty body. No submission address. Serving lives in PUB; `pgp_wkd.go` is the client. |
| Rate limit | RL:24-46, `server.go:577` | Per client IP (IPv6 per /64): burst 30, 1/s. The key is the raw IP string in memory (`lockoutKeyForIP`, `server_request_context.go:153`), not an `iphash` keyed hash. |
| Opt-in setting | SET:15-25, SET:39, SET:60; `PUT /api/pgp/discovery/settings` at `server.go:1089` | `PublishWKD` is **on by default** (an opt-out), `PublishWKDV6` off. `pgp_stepup.go:30` names that default as the reason key installation needs a step-up. |
| Hosted routes | K8S `docs/DEPLOYMENT-STATE.md:36` | `openpgpkey.*` routes exist only for the old self-hosted domains (`busnes.app`, `kypost.org`, `urlxl.com`). No cell serves WKD for `krotrimail.com`. |
| Cell TLS | K8S `cell/apps/render.py:106,177` (`domain`, `tls_secret`), `docs/CELL-NETWORK.md:393-401` | One Let's Encrypt wildcard per cell domain, renewed by lego (DNS-01) on a workstation and pushed. |
| Cell access log | K8S `cell/apps/render.py:41,1569-1571` | Traefik logs 400-599 responses, drops `RequestPath` and `ClientUsername`, **keeps `ClientHost`** (raw client IP). Every WKD miss is a 404, so today it would be logged with the client's IP. |
| Domain → org → cell | SD:251-276 (`GET /api/suite/v1/org-domains`), CD; KyIdentity-server PR #471, merged to `master` on 18 Dec as `44b67a13` (a random opaque `_kcdx.<domain>` ownership token, the verified domain → org → cell table and an all-cells export with ETag) | KyIdentity owns custom-domain binding and proof. KyPost filters by `KY_CELLS`. The #471 export is merged but not yet confirmed live in production, which the custom-domain release gate (§2) still requires. |
| Key transparency | KT | The log supports `kymessages.master`, `kymessages.devices`, `kynotes.identity`, `kydrive.user-key`. No KyPost PGP kind, no production witnesses. |
| Address hold | BILL:312-314; `docs/NATIVE_ADDRESSING_V2.md:139` | Tenant purge uses KyPost's address tombstones, which keep an address from being reassigned for at least 13 months. KyPost's ledger never reuses generations. |

Three facts drive the design:

- **The default is backwards.** `PublishWKD` is an opt-out today (SET:39). Owner decision 1 needs
  opt-in in hosted mode.
- **Native hosted addresses are not publishable today.** `publishableAddressesAt` reads only
  DKIM-proven send-as aliases (PUB:356-373). A native `@krotrimail.com` mailbox address is proven
  through `nativeMailAssignment` (PQC:228-247), not send-as. Hosted publication must use
  `provenAddresses`.
- **Serving today leaks existence.** An unverified domain returns at once, while a verified one
  scans every user (PUB:266-296). For a matched user who has not published, it reads their settings
  file before answering (PUB:300-302). That is a timing difference between "has not opted in" and
  "does not exist", on an endpoint anyone can call. The scan is also O(users) per request,
  which a multi-tenant cell cannot afford.

## 1. Opt-in model

### Who opts in

- **The user, and only the user**, opts each scope in: `public` (WKD on the internet) and
  `internal` (the cross-org directory). They are two separate switches. Public implies nothing about
  internal, and the reverse.
- **The org admin may forbid**, never force. An org policy `key_directory` takes `allowed`,
  `internal_only` or `forbidden`. Tightening it removes every affected row (the same path as a
  user opting out). An admin cannot opt a user in, because owner decision 1 makes publication the
  user's choice. (Question 7.)
- **Opting in requires a step-up** (`requirePGPStepUp`, the standard `pgp_stepup.go` sets for
  installing a published key), because publication is durable and reveals that the address
  exists. Opting out never requires one: a hijacked session can only make the user less visible.

### Defaults

- **Hosted (multi-tenant): both scopes off, in new fields.** Hosted publication never reads the
  legacy `PublishWKD`. Today `PublishWKD` defaults on (SET:39, SET:60), and any
  `PUT /api/pgp/discovery/settings` can persist that default as an explicit `true`, so it says
  nothing about consent.
  - Two new fields, `HostedPublishPublic` and `HostedPublishInternal`, carry the opt-ins. Each is
    absent (off) by default.
  - They are set only by a new route, `PUT /api/pgp/directory/opt-in`. The general settings route
    ignores them on write.
  - That route asks for a step-up only when a field turns **on**. Turning a field off needs only
    the session, so a user whose step-up has lapsed can still withdraw.
  - Each stored opt-in records when it was made and the version of the confirmation text the
    user saw (§2 "What a public opt-in publishes"), so a restored or migrated file cannot invent
    one. The route refuses an opt-in that does not name the current text version.
  - Turning the feature flag on publishes no one. An account with legacy `PublishWKD: true` has
    no directory row, and gets the WKD miss, until it opts in through the new route.
  - In multi mode the settings UI shows the new switches, not `PublishWKD`.
- **Single-tenant: unchanged.** `PublishWKD` stays default-on, and serving stays on the current
  `wkdpublish` path, so self-hosted output is byte-identical (golden test). Flipping the
  self-hosted default is a separate decision. (Question 8.)
- `PublishWKDV6` keeps its meaning: whether the v6 certificate is appended to the public
  answer. The internal scope always carries v6 when the user has one, because only Krotri clients
  read it.

### Opting out

- **Order: remove, then report.** The settings write first adds the user's `(domain, hu)` pairs
  to the cell's **local withdrawal mask** (below), then deletes the user's key-directory rows at
  KyIdentity, and only then answers success. If KyIdentity cannot be reached, the local flag is
  still turned off, a `key_directory_pending` record is queued, and the answer says
  `"pending": true`. The UI shows the bound from "Withdrawal guarantee", not an open-ended
  "pending".
- **Revisions stop resurrection.** Every write carries the user's `directory_revision`, a counter
  bumped by every opt-in, opt-out, key change and address change. KyIdentity refuses a `PUT` whose
  revision is lower than or equal to the stored one, including a tombstone's. A delayed retry of an
  old opt-in can never re-publish after an opt-out.
  - **Tombstones last as long as the subject.** A delete leaves `{address, sub, revision}`, which
    is kept until that `sub` is erased (`user.erased`, org deletion). It is never purged on a timer,
    so no retry window, however long, can outlive it.
  - **Erasure is safe without the tombstone.** Every `PUT` must name an active `sub` that owns the
    address, so an erased `sub` can never write again. KyPost drops a deleted account's pending
    queue with the account.
  - **Reuse starts clean.** If the address is reassigned after the 13-month hold, the new owner's
    first write is a fresh step-up opt-in under a new `sub`. It does not depend on the old floor.
  - Only the cell that homes the org can write a row at all ("Write API"), so no other cell can
    push a row's revision floor up and lock the owner out.
  - **A restore withdraws every publication, fail closed.** A backup taken before an opt-out
    still holds the opt-in. An opt-out queued while KyIdentity was down may exist only in the
    lost state. Neither KyIdentity's revisions nor tombstones can tell the cell which of its
    restored opt-ins are still wanted.
    - Any restore or promotion of the cell's state (a backup restore, or `docs/CELL-RECOVERY.md`
      step 3) bumps a restore generation in the install record.
    - On the first start with a new generation, before the writer runs, the cell deletes every one
      of its directory rows with one cell-bound `DELETE /api/suite/v1/key-directory?all=1`. That
      call refuses rows homed in other cells, and so cannot touch them.
    - It also marks every local `HostedPublish*` opt-in `needs_reconfirm`. Renewal and reconcile
      skip such opt-ins.
    - A user publishes again only through a fresh step-up opt-in. It learns KyIdentity's floor
      through the stale-write answer ("Write API") and writes once above it.
    - Until the delete-all succeeds, the writer and the cell heartbeat stay off, so the cell's
      rows stop being served within the 5-minute cell lease ("Withdrawal guarantee") even if
      KyIdentity never hears from the cell again, and expire outright within the 48-hour lease.
    - The cost: after a restore, every opted-in user is asked to confirm again. (Question 17.)
- **Row leases clean up what a cell forgot.** Every row has `expires_at`, 48 hours after its last
  write or renewal. This is a garbage-collection backstop; the withdrawal bound comes from the
  cell lease below.
  - The owning cell renews each live row once a day with
    `POST /api/suite/v1/key-directory/renew` `{address, revision}`. A renewal only moves
    `expires_at`, only for a row whose stored revision equals the given one, and goes through the
    same cell binding as a write. It never changes content, so it cannot resurrect anything, and
    it needs no revision bump.
  - One missed daily renewal does not expire a healthy row.
  - A row past `expires_at` is withheld from the feed and from lookups at once, before any sweep
    deletes it. Its deletion leaves the same tombstone `{address, sub, revision}` as a delete, so
    an expiry never lowers the revision floor.
  - The owning cell never renews a row it has withdrawn, because its local state no longer holds
    the row as opted in. If the deletion has not yet reached KyIdentity, a renewal would fail
    anyway: the cell's local revision has moved past the stored one, which a renewal must name.
  - A row the owning cell has lost track of, for example after a restore or a dead cell, is
    deleted within 48 hours. It stops being served much sooner, under the cell lease below.
- **Opting out is not revocation.** Correspondents who already pinned the key keep it. The UI
  says so, and points to key revocation for that case.

### Withdrawal guarantee

Withdrawal means an opt-out, an account deletion, an org policy tightening, a suspension or a
domain lapse. The guarantee is stated separately for Krotri's origins and for caches downstream of
them, and it does not depend on KyIdentity being reachable.

**Origin (every Krotri cell, public WKD and internal lookups):**

| Situation | Owning cell | Other cells, public WKD | Internal lookups |
|---|---|---|---|
| Normal | Before the opt-out answers | ≤ 2 min (60 s feed poll plus one page) | Before the opt-out answers |
| Owning cell cannot reach KyIdentity | Before the opt-out answers (local mask) | ≤ 6 min (5 min cell lease, then one poll) | ≤ 5 min (cell lease) |
| KyIdentity down for every cell | Before the opt-out answers (local mask) | ≤ 10 min (freshness gate) | No lookups are answered at all |
| Cell restored from backup | Nothing served until the restore delete-all succeeds | ≤ 6 min (no heartbeat, then one poll) | ≤ 5 min |

**The guarantee (§6, Q2): no Krotri origin serves a withdrawn key more than 10 minutes after
the withdrawal returns.** The mechanisms, all fail closed:

- **Local withdrawal mask.** The owning cell keeps a set of withdrawn `(domain, hu)` pairs, and its
  own public WKD answers the miss for them at once. Public names are pooled across the region's
  cells, so the mask covers only requests that reach the owning cell; the other rows of this table
  cover the rest.
  - **Stored as keyed MACs, never as `hu`.** `hu` is an unsalted hash of a guessable local part, so
    a file of raw `hu` values is an offline-guessable list of addresses, and here a list of people
    who chose to withdraw. Each entry is instead `HMAC-SHA-256(K, domain ‖ 0x00 ‖ hu)` under a
    per-cell secret `K`, plus `K`'s ID, the withdrawal's revision and the time of the withdrawal.
    It holds no address, `hu`, `sub` or account ID. `K` is 32 random bytes in the cell's secret
    store (a Kubernetes Secret, PR 5). It is never written to the state volume or a state backup, so
    a copy of the mask file alone cannot be tested against guesses. The in-memory set holds the
    same MACs.
  - **Checked on every request.** The public handler computes the MAC for every request, hit or
    miss, before it consults the snapshot. The mask adds the same cost to every answer and no
    timing difference, and it needs no I/O.
  - **Persisted before success.** The cell writes and syncs the mask file before the opt-out
    answers, and a restart reloads it before the first answer (§2 "Public snapshot").
  - **Leaves on confirmation.** An entry is removed once a complete feed load shows the pair
    `removed` at a revision at or above the withdrawal's, or `live` at a revision above it (the
    user opted in again with a step-up).
  - **Hard maximum age: 50 hours** after the withdrawal, confirmed or not. That is the 48-hour row
    lease plus 2 hours, which covers a renewal still in flight at the withdrawal, clock skew
    between the cell and KyIdentity, and the expiry sweep.
  - **Why removal cannot re-enable a withdrawn key.** Once an entry is gone, the owning cell can
    answer the pair only from its snapshot. The snapshot serves only from a complete feed load
    under 10 minutes old (freshness gate), so a stale snapshot serves nothing. The only question
    is whether KyIdentity's feed can still carry the withdrawn row as `live` at or below the
    withdrawal's revision. It cannot:
    - *Removed on confirmation.* The feed has already shown the removal at the withdrawal's
      revision or later. A row can come back only through a write above that revision. KyIdentity
      accepts one only from a fresh step-up opt-in ("Write API"), which is a new publication, not
      the withdrawn one.
    - *Removed at 50 hours, unconfirmed.* The cell never renews a withdrawn row ("Row leases"), so
      the row's last renewal came before the withdrawal, and its `expires_at` is no later than 48
      hours after it. By 50 hours the lease has expired. KyIdentity withholds a row past
      `expires_at` before its sweep runs, and the expiry leaves a tombstone at the row's revision,
      so the old row cannot be replayed.
    - The cell checks this when an entry reaches its age limit. If the snapshot still shows the
      pair `live` at or below the withdrawal's revision, only a KyIdentity fault can explain it.
      The cell raises a staff alert and removes the entry anyway, because a faulty KyIdentity could
      re-publish the row through every other cell regardless. A test covers the invariant.
  - **Erasure.** Entries carry no account ID or `sub`, so a member's or an org's deletion has
    nothing to look up. Deletion does not drop entries early, because that would reopen the
    owning cell's own path before the withdrawal is confirmed. Every entry leaves within the
    50-hour bound and is unreadable without `K` until then.
  - **A missing key fails closed, outside a restore.** The Secret holds a key ring: the active
    `K` and its ID, plus every older `K` still named by an entry. New entries use the active `K`.
    If the cell cannot load the `K` an entry names, and the cell has not been restored (below), it
    serves no public WKD answer until that entry is 50 hours old, and raises a health alert.
  - **A restore** brings back an older mask file. That is safe, because a restore withdraws every
    publication before the cell serves (§1 "Opting out"). Entries older than 50 hours are dropped
    on load.
  - **A restore drops entries whose `K` is gone.** `K` is kept out of backups, so a restore onto
    a cluster without the cell's Secret brings back a mask file whose keys no longer exist.
    Keeping such entries would hold the cell's public WKD dark for up to 50 hours. The mask file
    records the restore generation it was written under. On load under a newer generation:
    - entries whose `K` the cell can load are kept, and age out as usual;
    - entries whose `K` is missing are dropped, with a health event that gives their count and no
      other content; a missing `K` then raises no alert and darkens nothing;
    - the cell still serves no public WKD answer until the restore-generation delete-all has
      succeeded and a complete feed load that began after it has finished.

    Dropping is safe because the restore itself already does what the entries did. The delete-all
    removed every row homed in this cell, and every local opt-in is `needs_reconfirm`. So the first snapshot the cell may serve holds none of
    this cell's earlier publications, withdrawn or not. A row can return only through a fresh
    step-up opt-in after the restore, and a withdrawal after that is masked under the new `K`.
    The other cells were never covered by this cell's mask; they rely on the feed and the cell
    lease as before. If the Secret is lost outside a restore, staff can choose the same recovery
    by running the restore procedure (`docs/CELL-RECOVERY.md`), which bumps the generation, or wait
    out the 50 hours.
  - **Rotating `K`** (runbook, added to `docs/CELL-RECOVERY.md` in PR 2; the Secret's shape is
    PR 5):
    1. Generate 32 random bytes and a new key ID. Add them to the cell's Secret as the active key,
       keeping every older key in the ring. Never write a key to the state volume, a backup, a
       ticket or a log.
    2. Restart KyPost. New entries use the new key; existing entries keep naming their old key.
       The key cannot be swapped under existing entries, because the cell holds no `hu` to
       re-MAC them with.
    3. Wait until the cell's health endpoint reports no entry naming the old key ID (it reports,
       per key ID, the count of entries and the age of the newest one, and nothing else). That
       is at most 50 hours after step 2.
    4. Remove the old key from the Secret and restart KyPost.
    - Removing a key too early makes the cell fail closed: public WKD goes dark and a health
      alert fires. Put the key back to recover, or wait out the 50 hours.
    - If `K` is exposed, rotate at once. Rotation protects new entries only: entries under the
      exposed key stay guessable until they age out, at most 50 hours later, so staff treat the
      exposure as an exposure of the withdrawals made in the 50 hours before it.
- **Cell lease (the fail-closed rule).** Each cell's directory-writer credential sends
  `POST /api/suite/v1/key-directory/heartbeat` every 60 s. When a cell's lease is older than 5
  minutes, KyIdentity treats every row of every org homed in that cell as withdrawn: it emits them
  as removals in the public feed and answers internal lookups for them with the miss. They return
  when the heartbeat resumes, with no write needed. So an owning cell that cannot reach
  KyIdentity, and therefore cannot deliver an opt-out, loses its users' publication within 5
  minutes instead of 48 hours.
  - **The heartbeat keeps flowing while deletions are pending, and carries them.** Every
    heartbeat carries all of the cell's pending deletions, `{sub, address, revision}` each, in
    pages of at most 500, the last page marked final. KyIdentity extends the lease only on a final
    page, once every pending deletion of that round has reached it. A cell does not stop its
    heartbeat because a deletion is pending or refused; only the restore rule in "Opting out"
    holds it back.
  - **A delivered deletion withdraws its row even when it cannot be applied.** For each deletion
    in a heartbeat, KyIdentity applies the delete ("Write API"). If it cannot, and the row at that
    address is homed in one of the credential's cells, it sets the row's `state` to `withheld`
    in the same transaction: it leaves the feed as a removal at the next poll and answers lookups
    with the miss, like a deleted row, and is never renewed again, so it expires within 48 hours
    at the latest. Only a fresh step-up opt-in's `PUT` above its revision makes it `live` again. A deletion that names a row homed in another cell withholds nothing, because
    that row was never this cell's to publish. The heartbeat answer lists each deletion as
    `applied` or `refused` with an error kind, and the cell keeps only the refused ones pending.
  - **A deletion KyIdentity keeps refusing alerts; it never blacks out the cell.** The cell keeps
    sending it in every heartbeat, which keeps its row withheld. If it is still refused after 15
    minutes, the cell raises a staff health alert with the cell ID, the count and the error kinds,
    and no address. The cell's local mask keeps its own path closed, and every other row of the
    cell stays served. The cell drops the deletion when the withdrawal's mask entry leaves (on
    confirmation, or at 50 hours): by then the row's lease has expired and KyIdentity withholds it
    without any further help. The alert stays until staff clear it.
  - The only failures that let the cell lease lapse are the ones it exists for: no heartbeat
    reaches KyIdentity (a network fault, a dead or revoked cell, a restore still pending), or
    KyIdentity cannot record a page (it is failing itself).
- **Freshness gate.** A cell answers public WKD from a snapshot only while its last complete feed
  load is under 10 minutes old (§2 "Public snapshot"). When KyIdentity is down for everyone, every
  cell's snapshot goes dark within 10 minutes of KyIdentity's last answer, which is no later than
  the opt-out.
- **Emergency halt.** Staff can set the feed to answer `{"halt": true}`. A cell that reads it
  drops its snapshot at once, so every cell stops serving within one poll (60 s). Turning
  `key_directory.enabled` off does the same within the 10-minute freshness gate, and a cell's own
  `KYPOST_HOSTED_WKD=false` stops that cell at once.

The cost of failing closed: a network fault between one cell and KyIdentity longer than 5 minutes
hides that cell's users' keys, install-wide, until it heals. Pinned keys at correspondents are
unaffected, and new lookups fall back to the keyserver or the plaintext pickup path.

**Downstream caches and CDN:**

- Public answers, hit or miss, carry exactly `Cache-Control: public, max-age=300, must-revalidate`
  and nothing else: no `s-maxage`, no `stale-while-revalidate`, no `stale-if-error`, no `Expires`,
  no `ETag` or `Last-Modified`. A cache that honours HTTP holds a withdrawn answer for at most 5
  minutes after the origin stops. **End to end, the bound is 15 minutes.**
- **No CDN sits in front of Krotri's WKD names** (rejected in §2 "Routing"). If one is ever added,
  the PR that adds it must (a) configure the CDN to honour the origin's `Cache-Control` with no
  edge TTL override or serve-stale feature, and (b) have the owning cell purge both advanced-method
  URLs for the `(domain, hu)`, with and without the `l=` query, as part of the withdrawal, before
  the opt-out answers. A failed purge keeps the opt-out `"pending"` and is retried.
- **A customer's own proxy is detected, not trusted.** If a customer proxies `openpgpkey.<domain>`
  through their own CDN, the name no longer CNAMEs to Krotri. The DNS check (§2) then marks WKD
  inactive and the domain's rows leave the feed, so the bound above still holds at Krotri's
  origin, and the customer's own cache is theirs.
- **Outside every bound:** copies a correspondent's client already fetched and pinned, and caches
  that ignore HTTP. The opt-out screen says so.

**What the user sees.** The opt-out confirmation says: "Krotri stops serving your key on all its
servers within 10 minutes. Copies cached on the internet expire within 15 minutes. People who
already saved your key keep it; to stop them using it, revoke the key." When the opt-out is
`"pending"`, the same text stands, because the bound holds without KyIdentity.
### Account deletion, tombstones and the address hold

- **Deletion removes rows first.** KyPost's account removal (`revokeUserCredentials` and the
  native mailbox purge) deletes the user's rows before anything else, with the same revision
  rule.
- **KyIdentity drops rows on its own, as a backstop.** It deletes a row on `user.erased`, on
  org deletion, on loss of org membership, and when a custom domain leaves `verified` (`lapsed`,
  `releasing`, `removed`, SD:272-276). A lapsed domain stops publishing at once, even though it
  still receives mail for 7 days.
- **The 13-month hold.** A tombstoned address (BILL:312-314) has no row and so answers exactly
  like an address that never existed. If an address is ever reassigned after the hold, the new
  owner starts opted out. Their certificate has a new fingerprint, so any correspondent who pinned
  the old owner's key gets `key_changed` rather than silently encrypting to the new owner.
- **Suspended orgs and accounts** publish nothing while suspended. The row is removed, not hidden,
  and re-written on reinstatement only if the user's switch is still on.

## 2. Public WKD

### What a public opt-in publishes

- **`hu` is guessable, and the owner accepted that (§6, Q1).** WKD's `hu` is the z-base-32 encoding of
  the SHA-1 of the lowercased local part (FETCH:24-43). It has no salt and no secret, because any
  WKD client must be able to compute it from the address. Anyone with a list of likely local parts
  (`info`, `sales`, `j.smith`, `jane.smith`) can compute each `hu` and ask. A hit returns the
  certificate, and the certificate names the full address as a User ID.
- **So a public opt-in publishes the address, and its key, to anyone who guesses or already knows
  the address.** Rate limits slow a dictionary sweep; they cannot stop a guess at one likely
  address. That is a property of public WKD everywhere, not something this design can remove.
  The internal scope does not have this property: it is never served to the internet.
- **The opt-in confirmation screen must say it in plain words**, before the step-up, in a
  versioned text the opt-in route records (§1 "Defaults"). Required content, wording to be
  finalised in PR 6:

  > Anyone on the internet who knows or guesses your address can download your public key, and
  > the key shows your address. Addresses like firstname.lastname@ or info@ are easy to guess, so
  > turning this on makes your address discoverable by anyone who tries it. Turning it off later
  > stops Krotri serving it within 10 minutes, but copies people have already downloaded stay
  > with them.

  The screen has no pre-ticked box, and the switch cannot be turned on from any other screen or
  route.

### Method

- **`krotrimail.com`: advanced method only.** `openpgpkey.krotrimail.com` exists in DNS and is
  served by the cells. The apex `krotrimail.com` serves no `/.well-known/openpgpkey/`. Per
  draft-koch-openpgp-webkey-service, a client uses the direct method only when the `openpgpkey`
  subdomain does not exist, so the apex is never asked. This keeps WKD off the marketing site and
  its host.
- **Custom domains: advanced method only.** We cannot serve the customer's apex. The customer
  adds `openpgpkey.<domain>` (below). If they also run a direct-method WKD on their own web host,
  the advanced method wins in every client we test, and the UI warns about the conflict.

### What the customer adds to DNS

Added once per binding, beside the CD records:

| Name | Type | Value | Purpose |
|---|---|---|---|
| `openpgpkey.<domain>` | CNAME | `wkd.<region>.krotrimail.com.` | Routes WKD to the region's cells |
| `_acme-challenge.openpgpkey.<domain>` | CNAME | `<binding-id>.acme.krotrimail.com.` | Delegates certificate issuance to Krotri (DNS-01) |

- **No new ownership proof.** WKD for a domain needs the KyIdentity binding to be `verified` (CD's
  `_krotri-domain` proof, or the `_kcdx` token from KyIdentity PR #471, merged 18 Dec). The platform-admin
  `_kypost-wkd` TXT claim stays for single-tenant only.
- **Both CNAMEs are checked server-side, not only in the UI.** KyIdentity checks both records
  with its existing CD DNS checker and stores `wkd_dns` (`ok`, `missing` or `conflict`) and when
  it was last checked, on the binding. A stale or foreign target is a *Conflict*, matching CD's
  CNAME delegation checks. The UI shows that state; it does not decide it.

### Custom domains: release gate and fail-closed state

- **Release gate (§6, Q6).** Custom-domain WKD, public and internal, ships only once KyIdentity-server
  PR #471's all-cells export (the `_kcdx` proof and the verified domain → org → cell table) is
  live, complete and fresh in production. #471 merged to KyIdentity-server `master` on 18 Dec as
  `44b67a13`, so the remaining condition is the production export. Until it holds, only
  `krotrimail.com` and other shared Krotri domains are served, and the write API refuses any
  custom-domain address. `krotrimail.com` launches first.
- **Activation order.** A custom domain's rows enter the public feed, and its certificate is
  requested, only when all of these hold: the binding is `verified` in the domain table, it maps
  to exactly one org and that org to exactly one cell, and `wkd_dns` is `ok` for both CNAMEs. A
  user may opt in before then; the row is stored but not served, and the UI says "waiting for
  DNS".
- **Fail closed on missing, stale or ambiguous state.** Each consumer treats any of these as "not
  a Krotri domain":
  - the domain is absent from the table, or its state is anything but `verified`;
  - the domain maps to more than one org or cell, or the org's `home_region` does not match;
  - the consumer's copy of the export is incomplete (a page failed, the ETag changed mid-way) or
    older than 15 minutes.

  Consequences: KyIdentity refuses a `PUT` or renewal for such an address with the same 404 as an
  unknown address; the public feed emits its rows as removals; KyPost's writer refuses the `PUT`
  or renewal before sending it; and the resolver skips the internal tier for it, so the address
  is never sent to KyIdentity. Deletes are exempt on both sides: KyPost still sends them and
  KyIdentity still applies them (§3 "Write API"), so a stale table can never hold a withdrawal
  back.
- **Prompt removal.** When verification lapses (`lapsed`, `releasing`, `removed`, SD:272-276) or
  `wkd_dns` leaves `ok` on two consecutive checks, KyIdentity withdraws the domain's rows in the
  same transaction, so they leave the feed at the next poll (≤ 60 s) and the guarantee in §1
  "Withdrawal guarantee" applies. Certificate renewal for `openpgpkey.<domain>` stops at the same
  moment.

### TLS for `openpgpkey.<domain>`

- **Recommended: DNS-01 through the delegated `_acme-challenge` CNAME.** The existing lego
  workstation flow (`docs/CELL-NETWORK.md:393-401`) answers the challenge in Krotri's own
  `acme.krotrimail.com` zone, issues a certificate for exactly `openpgpkey.<domain>`, and pushes it
  to the region's cells, the way it pushes the wildcard. Issuance does not depend on the CNAME to
  the cells already serving. Delegation is the same pattern the owner chose for DKIM on 4 Dec
  (CD "TXT → CNAME delegation").
- **Issued only for bound, verified, WKD-enabled domains**, read from the domain table, so an
  attacker cannot make us request certificates for names they point at us.
- **Alternative: HTTP-01 on demand in Traefik.** Fewer customer records, but issuance then runs
  inside every cell, and every cell needs ACME rate-limit handling. (Question 10.)
- `openpgpkey.krotrimail.com` and `wkd.<region>.krotrimail.com` are covered by a Krotri
  certificate issued the same way as the cell wildcard.

### Routing to the right cell

- **Every cell can answer any public WKD request**, because the public snapshot is install-wide.
  `wkd.<region>.krotrimail.com` and `openpgpkey.krotrimail.com` are pooled names over the region's
  cells' Traefik, exactly as `mx.eu.krotrimail.com` pools the MX hosts (SMX "Summary").
- **The ingress needs no lookup.** Routing by `hu` would need a table in the ingress. The
  snapshot moves that table into KyPost, where the miss behaviour can be made uniform.
- **Rejected: forward each hit to the owning cell.** That adds a cross-cell hop per request and a
  hop-time difference between kinds of miss, and the key bytes are public anyway.
- **Rejected: static objects in object storage behind a CDN.** It is simple and uniform, but the
  CDN logs raw IPs and has no per-client limit, so it breaks both hosted rules below.
- **Residency.** A public key published by an EU user can be served by a cell in another region.
  It is public data the user chose to publish. (Question 11.)

### Identical answers for "not opted in" and "does not exist"

- **One code path.** In multi mode, `handleWKD` parses the path exactly as today (PUB:188-219),
  looks up `(domain, hu)` in the in-memory snapshot, and answers. It does no disk read, no per-user
  work, no settings read and no domain check outside the snapshot. The `l=` query parameter is
  ignored and never logged.
- **Every miss is byte-identical:** 404, `Content-Type: text/plain; charset=utf-8`, body
  `not found\n`, `Cache-Control: public, max-age=300, must-revalidate`,
  `Access-Control-Allow-Origin: *`. That
  covers an unknown domain, a known domain with an unknown `hu`, an address that has not opted in,
  a tombstoned address, a suspended user, and an expired lease.
- **Hits:** 200, `Content-Type: application/octet-stream`, binary certificates (v4, then v6 when
  `PublishWKDV6`), `Cache-Control: public, max-age=300, must-revalidate` (down from 3600, to
  bound withdrawal; no `stale-*` extension, §1 "Withdrawal guarantee"), CORS `*`.
- **Revoked keys ride along.** After the current certificates, a hit appends the row's
  `public_revocations`: each revoked certificate with its revocation signature, as concatenated
  binary key blocks. The WKD draft allows a server to return revoked keys beside the current one
  in this form, so any WKD client, Krotri's or not, can learn the revocation. A certificate with
  a revoked subkey that is still current already carries the revocation in the current
  certificates, so it is not appended a second time. At most 8 revoked certificates are
  appended, newest first ("Revocation store"). A row whose user
  revoked a key without a replacement still answers 200, with only the revoked certificate. Once
  the row is gone, the answer is the identical miss, whatever revocations KyIdentity retains. A
  revoked certificate is never chosen as an encryption key: `wkdCertificates` already drops
  certificates that are not usable (FETCH:226-265), and the revocation is read separately (§3
  "Revocation re-check of pinned keys").
- **Timing class:** a hash-map lookup on a value of bounded size, plus a write of at most the
  answer size. A test asserts the handler makes no call that can block (store, file, network) in
  multi mode.
- The snapshot's handling, freshness gate and stale bound are in "Public snapshot" below.

### Public snapshot

- **Memory only.** The snapshot is a map in the KyPost process. It is never written to disk, to
  the cell's state volume, to a backup, or to a cache file, and no debug or admin route lists
  it. The feed is fetched into memory and parsed there.
- **Restart starts dark.** A restarted process has no snapshot, and answers every public WKD
  request with the miss until its first **complete** load (every page from `since=0` up to the
  feed's current head) succeeds. It also reloads the local withdrawal mask (§1) before the first
  answer. There is no warm start from an earlier copy.
- **Dumps.** The cell runs with core dumps off (`RLIMIT_CORE` 0 in the KyPost container, PR 5),
  and heap profiles are not enabled in hosted builds. If a memory image is taken anyway (a crash
  dump, a node snapshot, a forensic capture), it is handled as containing published addresses:
  the same access and retention as the cell's logs, deleted when the incident closes.
- **Incident.** Staff can halt every cell's snapshot within 60 s through the feed's `halt`
  answer, or one cell at once through `KYPOST_HOSTED_WKD=false` (§1 "Withdrawal guarantee").
  Either leaves every public answer the miss, which reveals nothing.
- **Freshness gate on every serving path.** The gate lives in the snapshot's own lookup function,
  not in a handler: `snapshot.Lookup(domain, hu)` returns a miss whenever the last complete load
  is 10 minutes old or more, and the map is not reachable any other way. The advanced path, the
  direct path (should it ever be enabled), and any later route that serves directory data all go
  through it. A test calls every registered route that serves WKD data with a stale snapshot and
  expects the miss, so a new route that reads the map directly fails it.
- **Stale-publication guarantee.** No cell ever serves a public answer from feed state that is 10
  minutes old or more. Each poll is every 60 s; a cell whose polls fail goes dark at 10 minutes
  and raises a health alert. A partial load (a page failed, the ETag changed mid-way) does not
  count as complete and does not reset the clock.
- **Why 10 minutes and not the 48-hour lease.** Serving the last good snapshot up to the lease
  would keep a withdrawn key public for up to 48 hours whenever the feed is down. The cost is
  that a KyIdentity outage longer than 10 minutes hides every hosted public WKD key,
  install-wide; pinned keys are unaffected, and new lookups fall back to the keyserver or the
  plaintext pickup path. KyIdentity runs replicated, and its deploys stay under that window.

### Rate limits and logging

- **Per client:** keep RL's bucket (burst 30, 1/s, per IP or IPv6 /64). In multi mode, key it by
  the server's `iphash` keyed hash of `lockoutKeyForIP` (`hashIP`, `server.go:1301-1306`), never the raw
  address. The map lives in memory only.
- **Per cell:** a global cap on misses (proposed 200/s) answers 429 above it, so a botnet's
  dictionary sweep costs the cell CPU it can afford. A 429 is identical for every path.
- **No raw IP anywhere persistent.** KyPost logs nothing per WKD request. Traefik's access log
  keeps `ClientHost` (K8S `render.py:1569-1571`), so the ingress PR drops `ClientHost` and
  `ClientAddr` from the cell access log (or from the WKD routers, if the owner wants the rest kept).
  `RequestHost` stays, which names the customer domain but no address.
- Everything else about logs, on both KyPost and KyIdentity, is in §3 "Audit and logs".

### Policy file, submission address, cache

- `/.well-known/openpgpkey/<domain>/policy`: 200, empty body (as today, PUB:232-237),
  `Cache-Control: public, max-age=300, must-revalidate`, the same as every other public answer
  ("Downstream caches and CDN") and the same for every domain, known or not.
- **No submission address.** `submission-address` answers the miss 404. Keys are published only
  through the user's own opt-in in KyPost, never by mail (no Web Key Service).

## 3. Internal cross-org key directory

### KyIdentity's key directory (storage)

One table, `key_directory`:

| Column | Note |
|---|---|
| `address` | Normalized (lowercase ASCII, already canonical per CD's ASCII address policy). Unique. |
| `domain`, `hu` | For the public feed. `hu` = WKD hash of the local part (FETCH:24-43). |
| `org_id`, `sub` | Owner. `home_region` is read from the org, never stored twice. |
| `public`, `internal` | Scope flags. A row with both false is deleted. |
| `public_certs` | What public WKD serves: the v4 certificate, plus v6 only when `PublishWKDV6` is on. Empty when `public` is false. |
| `internal_certs` | What internal lookups return: v4, plus v6 whenever the user has one. Empty when `internal` is false. |
| `fingerprints` | For conflict checks and KT later. Never copied into an audit row or a log. |
| `revocations` | Not stored in the row. Revocations live in the separate `key_revocations` store, below, which row deletion does not touch. |
| `revision`, `expires_at` | See "Opting out". |
| `state` | `live`, `conflict`, or `withheld` (a delivered deletion could not be applied; answers as a deleted row and is never renewed, §1 "Cell lease"). |

- **Write API (KyPost only):** `PUT /api/suite/v1/key-directory` and
  `DELETE /api/suite/v1/key-directory` with `{sub, address, public, internal, public_certs, internal_certs, revocations, revision}`.
  `404` on a single-tenant install.
- **Writes are bound to the owning cell.** The shared `kypost` client credential (SD:251-256)
  cannot write.
  - KyIdentity issues each cell deployment its own **directory-writer credential**, bound to that
    deployment's `KY_CELLS`.
  - A write, including a delete, is accepted only when the org's `home_region` is one of that
    credential's cells. Orgs never move between cells, so exactly one deployment can ever write a
    given org's rows.
  - Every other write is refused with the same 404 as an unknown address, changes nothing, and
    raises a staff alert.
  - **Deletes are idempotent.** A delete is bound by its `sub`: the `sub`'s org must be homed in
    one of the credential's cells, or the delete gets the 404 above. Within that binding, a delete
    whose address holds no `live` or `withheld` row for that `sub` (no row, a tombstone, a row
    past `expires_at`, a row KyIdentity already removed on a domain lapse, suspension or conflict,
    or a row held by another `sub`) answers success and changes nothing beyond raising the
    tombstone's revision to the delete's, if higher. A delete naming a `sub` KyIdentity has
    already erased, or whose org it has deleted, also answers success: KyIdentity removed those
    rows itself. `DELETE ...?all=1` is idempotent the same way.
  - **Deletes ignore the domain table.** The refusal for a missing, stale or ambiguous domain
    table (§2 "Custom domains: release gate and fail-closed state") applies to `PUT` and renewals
    only. A delete, a heartbeat-carried deletion and `DELETE ...?all=1` are applied whatever the
    table says, because removing a row never needs the domain to be a Krotri domain.
  - Revision ordering applies only among the owning cell's writes, so no other cell can raise a
    revision floor.
  - **Stale writes return the floor.** A `PUT` at or below the stored revision (row or
    tombstone), or a delete at or below the revision of a `live` or `withheld` row, is refused with
    `409 {"stored_revision": n}`. A delete that finds nothing to remove is the idempotent success
    above, not a 409. A renewal is the exception: it is
    accepted only when it names a revision equal to the stored row's, and any other renewal is
    refused with the same `409`. The answer goes only to the
    owning cell's credential, so it reveals nothing to anyone else. `DELETE ...?all=1` answers
    `{"max_revision": n}` over the rows and tombstones it covers, and the cell raises its local
    counters to at least that.
  - **Only a fresh user action may retry a `PUT` above the floor.** A write caused by an action the user
    just took with a step-up (an opt-in, or a key change while opted in) sets its revision to
    `n + 1` and retries once. A queued retry, a renewal or a reconcile never does. On a 409 it drops
    the write and adopts KyIdentity's state locally, which for a tombstone clears the opt-in. So a
    stale opt-in can never climb over a newer opt-out.
  - **A delete may always climb.** A delete refused with `409` means the row holds a write at or
    above the delete's revision. If the cell's local state still holds that address withdrawn,
    the cell sets the delete's revision to `n + 1` and retries; a delete can only remove, so
    climbing can never re-publish. If the local state holds the address opted in again (a newer
    step-up opt-in overtook the delete), the cell drops the delete.
  - **Cell heartbeat.** The same credential sends `POST /api/suite/v1/key-directory/heartbeat`
    every 60 s, carrying all pending deletions, and keeps sending it while deletions are pending
    or refused. A delivered deletion that cannot be applied leaves its row `withheld`. A cell
    whose heartbeat is 5 minutes old has all its orgs' rows withheld from the feed and from
    lookups until it resumes (§1 "Withdrawal guarantee", "Cell lease").
  - Staff can revoke a credential. Revoking it stops that cell's heartbeat, writes and lookups at
    once, so its rows stop being served within 5 minutes and expire within 48 hours.
  - The routes stay 404 until per-cell credentials exist, so the feature flag cannot be turned on
    with the shared credential.
- **KyIdentity's checks on a `PUT`:** `sub` is active and a member of an org that is not suspended,
  and the org's policy allows the scope. The address is either `sub`'s mailbox address on a shared
  Krotri domain, or on a custom domain bound `verified` to `sub`'s org. Each certificate parses,
  is currently usable, and carries `address` as a User ID (the same rule as `validateDiscoveredKey`,
  FETCH:48-74). Each entry in `revocations` parses, carries `address` as a User ID, and carries
  one of two signatures; anything else is refused:
  - a **key revocation** (signature type 0x20) on its primary key, verifying against that primary
    key; or
  - a **subkey revocation** (signature type 0x28) on one of its encryption-capable subkeys, made
    by and verifying against that certificate's own primary key. The primary key is not revoked.
    The entry is the certificate with the subkey revocation merged in, so a reader can verify it
    against a primary key it already holds.
- **KyPost's check on write:** the address is in `provenAddresses(sub's account)` (PQC:227-266)
  and claimed by exactly one account. That is the same "two claimants serve nothing" rule as
  PUB:274-296 and PQC:205-209.
- **Conflict.** A write for an address held by another `sub` sets the row to `conflict`. A
  conflict row answers as a miss on every read and raises a staff alert. It never takes the
  newer writer's key.
- **Public feed:** `GET /api/suite/v1/key-directory/public?since=&cursor=&limit=` pages
  `{domain, hu, public_certs, public_revocations, revision, expires_at}` for `public` rows in
  `live` state (`public_revocations` is the revoked certificates for the row's address tagged
  `public`, from "Revocation store", newest first, at most 8), plus
  `{domain, hu, revision, removed: true}` deletions. Same pattern and ETag as `org-domains`. It
  carries no separate `address`, `sub` or `org_id`. The certificates' User IDs name the address,
  which the user published. Cells keep the result in memory only.

### Revocation store

A correspondent can hold a usable pin long after the publisher stops publishing, so a revocation
must outlive the directory row. KyIdentity keeps revocations in their own table,
`key_revocations`, keyed by the revoked key's primary fingerprint, not by address. (This
supersedes the earlier 90-day, removed-with-the-row rule; §6 "Superseded for safety".)

| Column | Note |
|---|---|
| `fingerprint` | Primary fingerprint of the revoked key. With `subkey_fingerprint`, unique. |
| `subkey_fingerprint` | The revoked encryption subkey, for a subkey revocation; empty for a key revocation. |
| `bare` | The revocation alone: the primary key packet and its key revocation signature (0x20), or the primary key packet, the revoked subkey packet and its subkey revocation signature (0x28). No User ID packet, so no address. The re-check returns only this. |
| `cert` | The full revoked certificate, with its User IDs, as written. Used only to append to WKD hits and internal lookups while a matching row exists (below). Cleared on erasure. |
| `address`, `sub`, `org_id`, `scopes` | Who wrote it, for which address, and the scopes the key was served in. Cleared on erasure. Never an index for any read once the row is gone. |
| `retain_until` | When the revoked key can no longer be usable anywhere (below). Empty means kept indefinitely. |

- **Who writes.** The owning cell, through the "Write API" binding, whenever a user revokes a key
  or an encryption subkey whose certificate names one of their proven addresses, whether or not
  they are opted in now. A user who opted out and then finds the key compromised can still reach
  correspondents who pinned it. KyIdentity applies the signature and User ID checks of "Write
  API", and needs no live row.
- **Retention follows the key's own lifetime.** `retain_until` is the latest expiry KyIdentity has
  seen for the revoked key (the primary key for a key revocation, the subkey bounded by its
  primary for a subkey revocation), in the revoked certificate or in any certificate of the row
  when the revocation was written, plus 30 days for correspondents whose clocks run behind. A key
  with no expiry is kept indefinitely. A later write for the same fingerprint only ever raises
  `retain_until`. A daily sweep deletes records past it; at that point no published certificate
  for the key can be usable.
- **A revoked key is never published again.** KyIdentity refuses a `PUT` whose certificates
  include a primary fingerprint with a retained key revocation. For a retained subkey revocation,
  it merges the revocation into any later certificate for that primary, so it cannot be dropped by
  re-publishing an older copy. Every expiry Krotri ever served for the key therefore falls inside
  the retention.
- **Row deletion does not touch it.** Opt-out, account deletion, org deletion, loss of membership,
  domain lapse, suspension, conflict, lease expiry and the restore delete-all
  (`DELETE ...?all=1`) remove rows, never `key_revocations`.
- **Address-keyed answers stop with the row.** While a `live` row exists, public WKD hits and
  internal lookups append the `cert` of revocations whose `address` is the row's, whose `sub` is
  the live row's `sub` (the same owner), and whose `scopes` match, newest first, at most 8, which
  keeps the answer size bounded. A revocation retained from an earlier owner of a reassigned
  address (after its hold period) is never appended to the new owner's answers; it stays
  readable only through the fingerprint re-check. With no row they
  answer the same miss as ever (§2 "Identical answers"), so retention reveals nothing to anyone
  who asks by address.
- **Only the fingerprint re-check reads it after that** (§3 "Revocation re-check of pinned
  keys"). It answers only fingerprints the caller already holds, with `bare` only.
- **Erasure.** On `user.erased`, and for every member on org deletion, KyIdentity clears `cert`,
  `address`, `sub`, `org_id` and `scopes`, and keeps `fingerprint`, `subkey_fingerprint`, `bare`
  and `retain_until`. What remains names no person or address. It is a public key and its signed
  revocation, readable only by someone who already holds that key, and it protects the erased
  user's correspondents from a key that may be compromised. Erasure removes every other trace as
  today, and the revision tombstone with the `sub` (§1 "Opting out"). (Answered: §6 "Superseded for safety".)

### Lookup endpoint

Client → caller's cell KyPost:

`POST /api/pgp/directory/lookup` `{"address": "bob@example.com"}`

- **Auth:** `withMailAuth`, and the request must come from a paired device of the account
  (`deviceAuthFromRequest`, `device_auth.go:116`) or a browser session with a completed step-up
  in the last 12 hours. MCP agent tokens are refused. (Question 12.)
- **The rule lives in the resolver, not only on this route.** The new tier runs inside the
  shared resolver, so every route that builds a `keyResolver` could reach it. Today those routes
  are `pgp_keyserver.go:167`, `pgp_resolve_handler.go:94` (`POST /api/pgp/recipients/resolve`,
  ordinary session) and `server_mail_send.go:850`.
  - `keyResolver` gets an `internalLookup` field, which defaults to false. One helper sets it from
    the request's authentication: a paired device, or a session step-up in the last 12 hours, and
    never an MCP token.
  - Every one of those call sites builds its resolver through that helper.
  - Daemon paths, such as scheduled sends and retries, have no request, so they never query the
    directory. They use only what the user's client already pinned, after the revocation re-check
    of those pins (§3 "Revocation re-check of pinned keys"), which is not a lookup.
  - The tier refuses to run, with no KyIdentity call, whenever `internalLookup` is false.
- **One exact address.** It is canonicalized with `parseDeliveryRecipients`, as for every
  discovery path (`backend/AGENTS.md:196`). There is no list, prefix, wildcard, `q`, or batch over
  one address.
- **Address, not `hu`.** For an internal lookup, `hu` gives no privacy: the client always has the
  full address, and `hu` without the domain is ambiguous.

KyPost → KyIdentity:

`POST /api/suite/v1/key-directory/lookup` `{"sub": "<caller>", "address": "…"}`

- **Bound to the caller's cell.** The lookup uses the same per-cell credential as writes (see
  "Write API"). The shared `kypost` credential has no access to the directory.
  - KyIdentity refuses a lookup whose `sub` belongs to an org homed outside that credential's
    cells. The refusal happens before any directory read or budget charge, and answers the same
    404 as a disabled route.
  - A compromised cell can therefore spend only its own users' budgets.
- KyIdentity rate limits on `sub` and on `sub`'s org (below). It answers
  `{"certs": "…", "revocations": "…"}` (the row's `internal_certs`, and the revoked certificates
  for its address tagged `internal`, from "Revocation store", or `null` when there are none) for
  an `internal` row in `live` state whose org is not the caller's own, and
  `{"certs": null, "revocations": null}` for everything else.

**One shape for every miss.** No key, not opted in, `public` only, conflict, tombstone,
suspended, unknown address, and the caller's own org (same-org stays on PQC) all return the same
200 `{"certs": null, "revocations": null}`, after the same single indexed read. KyPost passes it on as
`{"found": false}`. The caller's own org is a miss so that this route cannot become a second,
weaker same-org path.

### Who may query

- **A signed-in Krotri user** who meets "Eligibility" below, on a paired device as above, for
  their own compose or contact view.
- **Apps on a user's behalf:** only KyPost, as the `kypost` client, always naming the user's
  `sub`. Other suite apps (KyMessages, KyDrive) get no access in this design. Adding one later
  means adding its client to the lookup allowlist, with the same `sub` rule. (Question 13.)
- **Staff accounts and the single-tenant `default` org** get no access.

### Eligibility

Checked by KyIdentity before any directory read or budget charge. An ineligible caller gets
`403 {"reason": "not_eligible"}`, which says nothing about the address asked for. KyPost shows
"not available for your account yet" and makes no further calls that day.

- The caller's org is on a paid plan: not a trial, not in a grace or unpaid state (BILL), and not
  suspended.
- The org was created at least 14 days ago, and the caller's account at least 7 days ago.
- The caller is an active member, not a guest or service account.
- The org's lookups are not suspended (below).

### Rate limits

Enforced in KyIdentity, so a budget is the same however many cells or replicas a caller hits.
Shared across replicas, as SD:16-17's per-client limit already is. Every lookup stays one exact
address; there is no batch form, and none of these budgets can be spent on more than one address
per call. Numbers approved by the owner (§6, Q3):

| Key | Burst | Daily ceiling | Why |
|---|---|---|---|
| Per `sub`, all lookups | 20 | 200 | Covers composing to many new external-org colleagues in a day. |
| Per `sub`, misses | 10 | 50 | Enumeration is mostly misses; real users mostly hit, because they write to addresses they were given. |
| Per org, all lookups | 100 | `min(200 × ⌈√m⌉, 5,000)` | Grows with the square root of eligible members `m`, so pooling members buys little. |
| Per org, misses | 50 | `min(50 × ⌈√m⌉, 1,000)` | The harvesting bound. Hard cap 1,000 misses a day for any org. |

Examples for the org miss ceiling: 1 member → 50, 25 → 250, 100 → 500, 400 and more → 1,000. A
bare `10 × members` would have given a 10,000-member org 100,000 misses a day; this gives it 1,000.
`m` counts only eligible members, so a burst of new accounts adds nothing for 7 days.

**What these ceilings bound, in plain numbers.** The owner accepted these ceilings (§6, Q3).

- **Misses.** An eligible org can confirm that up to **1,000 addresses a day** are not in the
  internal directory. A miss does not say whether the address does not exist or has not opted in;
  both answer the same. The throttle normally stops an org at half that, the soft limit
  ("Abuse case: org-wide harvesting"), but 1,000 is the hard cap that always holds.
- **Hits.** Hits are lookups, so an org learns the keys of at most `min(200 × ⌈√m⌉, 5,000)`
  internally opted-in addresses a day. That lookup ceiling, not the miss ceiling, is the true
  harvesting bound for addresses that exist.
- **One account** confirms at most 50 misses and learns at most 200 addresses a day. Several
  accounts in one org together are held to the org ceilings, not to 50 each.
- **A day** is a rolling 24 hours, for every ceiling here.

**Coordinated accounts in one org:**

- **Misses count per org as well as per user.** Every lookup is charged to the caller's `sub` and
  to its org, and the org bucket is the binding one. Rotating lookups across accounts, or deleting
  and re-creating accounts, buys no budget beyond the org ceiling.
- **New accounts are not eligible** for their first 7 days, and do not count towards `m` until
  then, so adding accounts raises neither the caller count nor the ceiling at once.
- **Spreading across orgs costs more.** Each further org needs a paid plan and 14 days before its
  first lookup (Eligibility).
- **Ops sees per-org miss rates.** The staff console shows each org's daily lookups, misses and
  miss ratio, read from the per-org counters in "Audit and logs". No address is behind those
  numbers.

- **Over the limit:** KyPost gets 429 and shows "try again later". The limit is not a miss, so
  the caller can tell they were limited, which reveals nothing about any address.

### Abuse case: org-wide harvesting

**Threat.** An org, or someone controlling many accounts in one org, pools its members' budgets to
harvest which addresses at other orgs have opted in, and their keys. Per-user limits alone do not
stop this; the org ceilings, eligibility and the response below do.

**Response to sustained probing**, evaluated by KyIdentity per org over rolling windows, on
counters only (no address is kept, see "Audit and logs"):

1. **Throttle.** Triggered when, in 24 hours, the org spends more than half its miss ceiling (the
   **soft limit**, `min(25 × ⌈√m⌉, 500)` misses), or its miss ratio is above 60% across at least
   50 lookups. Krotri ops get a warning alert naming the `org_id` and the counts. From that moment,
   for 24 hours, each of the org's callers is held to one lookup a minute, and the org's ceilings
   are halved: at most `min(25 × ⌈√m⌉, 500)` misses and `min(100 × ⌈√m⌉, 2,500)` lookups.
   - **So the throttle sets a lower soft limit before the hard cap.** Misses are counted over a
     rolling 24 hours, and the org has already passed half its miss ceiling, so it gets no further
     misses until its count falls back under the halved ceiling. In normal operation an org's
     misses stop at the soft limit: 500 a day for the largest orgs.
   - **The hard cap of 1,000 misses is the bound the design guarantees.** It holds whatever the
     throttle does, for example once ops lift a throttle or if a burst of concurrent lookups
     overshoots the trigger. The threat model states this bound, not the soft limit.
   - Staying under the soft limit avoids the throttle and its alert, but the counters still show
     the org to ops.
2. **Suspend.** Triggered when the org hits its miss ceiling on 2 days in any 7, one `sub` hits its
   miss ceiling on 3 days in any 7, or a throttle recurs within 7 days of the last one. Every
   lookup from the org then gets `403 {"reason": "suspended"}`, and Krotri ops are paged. The
   org's admins see a notice in the admin UI that cross-org lookups are suspended, pending review.
   The org's own published rows are unaffected.
3. **Review and escalation.** Only Krotri ops can lift a suspension, after review. Ops may (a)
   lift it, (b) keep it and revoke the org's eligibility for cross-org lookups, which needs a
   second staff approval to restore, or (c) escalate to account action under the terms of service
   (suspending the offending accounts or the org). Every step is a platform audit row.
4. **A cell, not an org.** If one cell's lookups as a whole exceed 5 times its 7-day daily median,
   ops get an alert, since that pattern points at a compromised cell rather than one org. Staff
   can revoke that cell's directory credential (§3 "Write API"), which stops its lookups at once.

The response never needs to know which addresses were looked up, and does not record them.

### Crossing cells, and the trust boundary

```
client ──► caller cell KyPost ──► KyIdentity key_directory ◄── owning cell KyPost (writes)
                (device auth)      (rate limit, scope, org)       (proven address, opt-in)
```

- **No cell talks to another cell.** The owning cell writes, KyIdentity stores, and the caller's
  cell reads.
- **What the design trusts:**
  - the owning cell's KyPost, to write only proven addresses and the user's own published
    certificates;
  - KyIdentity, to store them faithfully and answer only exact, authorized, rate-limited lookups;
  - the caller's cell, to authenticate the user and re-validate the answer.
- **What it must never allow:**
  - an answer that distinguishes "not opted in" from "does not exist";
  - any read that lists, prefixes or batches addresses;
  - an `internal` row in any feed or cell snapshot;
  - a key for an address the writer has not proven;
  - a stale write that re-publishes after opt-out;
  - a write from a cell that does not home the org;
  - an address in a persistent log.
- **Writes stay inside the owning cell.** Each cell writes with its own directory-writer
  credential, and KyIdentity refuses a write for any org homed outside that credential's cells. A
  compromised cell can therefore substitute keys only for its own orgs' users, which it can
  already do today through its own WKD and mail. It cannot touch another cell's rows or their
  revisions. Lookups use the same per-cell credential and may name only a `sub` homed in that
  cell, so a compromised cell cannot borrow other cells' users' lookup budgets.

### Key transparency

- **Not now.** The KT log has no KyPost kind and no production witnesses (KT "Status").
- **Gap, accepted by the owner as a named launch risk (§6, Q5):** KyIdentity, or a
  compromised owning cell, can substitute a key for a first-time correspondent. TOFU limits that
  to correspondents with no pin. The same holds for public WKD today, and for every WKD on the
  internet. Until KT inclusion proofs ship and clients verify them, the `internal` tier stays TOFU
  and is labelled unverified everywhere it is shown.
- **Closing it:** add a `kypost.pgp` KT kind keyed by address. The owning cell submits each
  published certificate set. KyPost clients that verify KT (the native apps first) refuse an
  internal answer without a cosigned inclusion proof that matches. Public WKD clients outside
  Krotri cannot verify KT, so this protects only the internal path.

### Key changes and revocations: never silent

Today a pin that disagrees with a discovered key is `key_changed` and refused (RES:268-291). This
design keeps that and adds what the user sees. The `key_changed` refusal and its review apply to
`internal` and `wkd` answers alike. The empty-slot rule below does not: it is stricter for
`internal`.

- **First contact.** A key pinned from an `internal` answer is shown as "From the Krotri
  directory, not verified", with its fingerprint, in the contact view and on the compose
  recipient chip. It never displays as `verified` until the user compares fingerprints and marks
  it so (the existing manual verification).
- **No silent repin, and no silent added key.** An `internal` answer may pin only a contact with
  no pin at all. For a contact that already has a pin, a different fingerprint in a slot that is
  pinned is `key_changed`, and a key in an empty slot beside an existing pin (a new v6 beside a
  pinned v4) is shown as "new key added" and is not used until the user accepts it. (Today's WKD
  rule that may fill an empty slot automatically is unchanged for `wkd`, as decided in §6, Q5.)
- **What `key_changed` looks like.** Compose shows a blocking notice on that recipient:
  "<address>'s key changed since you last wrote. Encryption to them is paused until you review
  it." Review shows the old and new fingerprints and the source of each, and offers "Use the new
  key" (an explicit action, recorded in the contact's key history) or "Keep the old key". The
  message is not sent to that recipient, encrypted or plain, until the user chooses.
- **Revocations.** When a user revokes a key, or one of its encryption subkeys, whose certificate
  names one of their proven addresses, the owning cell writes the certificate carrying the signed
  revocation to KyIdentity's revocation store, opted in or not ("Write API" lists the two
  accepted signatures). KyIdentity keeps it for as long as the key could be usable, through
  opt-out, row deletion and erasure ("Revocation store"). The re-check below returns it by
  fingerprint. While the row exists, internal lookups return it too and public WKD appends it to
  the hit (§2 "Identical answers"). A correspondent whose pin is that primary fingerprint learns
  it on the next re-check, however long they have gone without composing, even though the pin is
  still usable locally ("Revocation re-check of pinned keys" below).
  - **Subkey revocations need no primary revocation.** A user who revokes a compromised
    encryption subkey and keeps the primary key publishes that subkey revocation the same way. If
    the certificate still has another valid encryption subkey, it stays in the row's current
    certificates with the revocation merged in, as well as in the revocation store. If it has
    none left, it is no longer usable and leaves the current certificates, as a revoked key would.
  - A revocation is accepted only if it is signed by the pinned primary key itself. KyPost
    verifies that against the key it holds, not against anything KyIdentity says, and merges only
    the revocation signature into the stored key: never a new subkey, User ID or binding. A
    subkey revocation counts only for a subkey already in the stored pin; one for any other
    subkey changes nothing.
    - **Key revocation:** the pin is marked `revoked`.
    - **Subkey revocation, another valid encryption subkey left:** the revoked subkey is never
      encrypted to again. Compose encrypts to another encryption subkey of the same pinned
      primary key, chosen only from subkeys already in the stored pin that are bound by the
      primary, unrevoked and unexpired, with the usual newest-valid-subkey rule. The pin stays
      usable and needs no review, because the primary key and its owner's binding have not
      changed. The contact view and the compose chip note "<address> revoked one of their
      encryption subkeys", with the subkey's fingerprint, and the contact's key history records it.
    - **Subkey revocation, no valid encryption subkey left:** the pin is marked `revoked`, as for a
      key revocation. A replacement subkey reaches the pin only through the `key_changed` review
      below, never through the re-check.
  - **Compose blocks a revoked pin.** The recipient chip shows "<address> revoked this key", with
    the fingerprint. The message is not sent to that recipient, encrypted or plain, until the
    user acts, exactly as for `key_changed`. Review offers "Remove the revoked key" and, when a
    replacement was found, the `key_changed` review above; the replacement is never adopted
    automatically.
  - **Opting out keeps revocations.** Opting out removes the row but not the revocation store,
    so Krotri correspondents who pinned a revoked key keep being told after the opt-out. Outside
    WKD clients learn a revocation only from the public answer, which becomes the identical miss
    at opt-out. The opt-out screen says so, and no longer asks the user to stay opted in. This
    replaces the earlier rule that opting out removed revocations (§6 "Superseded for safety").
- **A key that simply disappears** (the user opted out, or the cell lease lapsed) changes nothing
  at correspondents: the pin stays, and a miss is never read as a revocation.

### Revocation re-check of pinned keys

Today a usable pinned key wins at once and no lookup runs (RES:210-226), so a correspondent never
hears of a revocation. In multi mode, the resolver therefore re-checks every pinned key, whatever
its source (`verified`, `wkd`, `internal`, `keyserver_confirm`, manual), before it uses the pin.
Single-tenant installs keep today's ladder, as the golden test requires.

- **What runs, by address:**
  - **Krotri addresses** (a shared Krotri domain, or a custom domain in the fresh all-cells table,
    the same rule as step 3 of the ladder, including the caller's own org), **and every pin ever
    re-checked as one**: one KyIdentity call,
    `POST /api/suite/v1/key-directory/revocations` `{"sub": "<caller>",
    "fingerprints": ["<pinned v4>", "<pinned v6>"]}`. It answers `{"revocations": "…"}` holding
    only the `bare` revocations from "Revocation store" whose primary fingerprint is one of those
    named, or `{"revocations": null}`. The request carries no address, and the match is on
    fingerprint alone, so the answer does not depend on whether a row exists, its state, an
    opt-out, or the publisher's erasure. No current certificate, User ID, address, other
    revocation or scope flag is ever returned, and an unknown fingerprint, a key that is not
    revoked and a revocation past `retain_until` answer the same `null` after the same single
    indexed read. KyPost takes the fingerprints from the caller's own contact pins, never from a
    request body, and sends at most two.
  - **A pin keeps its directory re-check.** KyPost sets `directory_recheck`, stored beside the pin
    and never cleared, the first time the pin's address counts as a Krotri address. Such a pin is
    re-checked through KyIdentity even after its custom domain leaves the table (lapse, removal,
    org deletion), where the publisher's revocation stays. If the address is no longer a Krotri
    address, the public WKD fetch below runs as well.
  - **Every other address:** one public WKD fetch using the existing client's bounded, SSRF-safe
    HTTP fetch (FETCH:130-265), only where discovery is enabled and the address is not
    suppressed, the same gates as discovery. The re-check does **not** go through
    `fetchWKDKeys`, which drops revoked certificates and keeps only usable keys: it takes the raw
    response body from the same fetch and parses every certificate in it, revoked ones
    included. The body is read only for key and subkey revocations of the pinned primary
    fingerprints, verified against the pinned key; any other certificate in it is ignored by the
    re-check and changes no pin. An answer holding only the pinned key's revoked certificate
    therefore marks the pin revoked.
  - Keyserver lookups are not used for re-checks.
- **How often.** A re-check runs inside `resolve`, so compose (`POST /api/pgp/recipients/resolve`),
  send and keyserver resolve all share it. It runs only when the contact's
  `revocation_checked_at`, stored beside the pin, is older than:
  - **1 hour** for the KyIdentity call, since it is cheap and stays inside Krotri;
  - **24 hours** for the public WKD fetch.

  A pin left unused for months is re-checked at its next use, and the store still holds any
  revocation of a key that could be usable then, so the time since the last compose never decides
  whether a revocation is seen.

  Send re-uses a compose-time result inside the window, so a message normally costs one re-check
  per pinned recipient, at compose. Daemon paths (scheduled sends, retries) run the re-check too:
  it needs no step-up, because it can only return revocations of keys the account already pinned.
- **Failure keeps the pin.** A timeout, error or 429 leaves the pin usable, does not advance
  `revocation_checked_at`, and is retried at the next compose. A miss is never a revocation. Each
  call uses discovery's existing timeout.
- **Budgets.** Re-checks are not lookups:
  - The KyIdentity re-check route has its own buckets, per `sub` (burst 50, 1,000 a day) and per
    org (`min(1,000 × ⌈√m⌉, 20,000)` a day), in the same shared limiter table. It never charges
    the lookup or miss budgets in "Rate limits", including when it returns `null`.
  - It needs the per-cell credential and the `sub` rule of "Lookup endpoint", but not
    "Eligibility", and it stays open while an org's lookups are throttled or suspended, so a
    probing org's members still learn of revocations.
  - It cannot be used to enumerate: it takes no address, the answer names only keys the caller
    already holds by fingerprint, and `null` is the same for "unknown fingerprint", "not revoked"
    and "past retention".
  - The public WKD re-check uses the existing WKD client's limits, at most once a day per
    pinned address per account.
- **Privacy.** A re-check reveals that the user still writes to that address. For Krotri
  addresses it goes only to KyIdentity, over the per-cell credential, hourly at most; KyIdentity
  already learns which Krotri addresses a user looks up, and the logging rules in "Audit and
  logs" apply unchanged. For other addresses, the recipient's WKD host sees a fetch of `hu` from
  the cell's egress address, not the user's device, at most once a day: the same exposure as the
  first WKD lookup, which the user already accepted by enabling discovery.
- **Retention reveals nothing new.** Every read by address (public WKD, internal lookup) answers
  from the live row only, and is the identical miss once the row is gone. The only read of a
  retained revocation is this authenticated, fingerprint-scoped call, which returns a signature
  over a key the caller already holds and no User ID. Learning that a key you hold was revoked is
  what its owner published the revocation for. After erasure the record names no person or
  address ("Revocation store").
- **Clients that encrypt on the device** call the resolve route for each recipient before
  encrypting, as compose already does, so the `revoked` result blocks them too (PR 6).

### Resolver ladder changes

New order in `resolveRecipient` and `keyResolver.resolve` (RES:227-294, PQC:141-161):

1. **Pinned contact key** (`verified`): no lookup runs, but in multi mode the pin first passes
   the revocation re-check when its last check is outside the window ("Revocation re-check of
   pinned keys"). A pin marked `revoked` returns the new tier `revoked`, `Usable: false`, and
   discovery for that recipient runs only to offer a replacement through the `key_changed`
   review, never to use it.
2. **Same-org PQ** (`internalPQIndexFor`): in multi mode only, moved ahead of WKD for same-org
   addresses. When the sender can use v6, a same-org recipient with a PQ key is resolved before
   any public lookup. Otherwise, as today, the recipient may still reach public WKD: step 3 skips
   own-org addresses, and same-org discovery stays v6-only (PQC:141-161). Single-tenant installs keep
   today's order (contact → WKD → keyserver, then same-org PQ, PQC:141-161), so the resolver
   golden test holds. The behaviour is otherwise unchanged.
3. **Cross-org internal directory**, new tier `internal`. It runs only when:
   - the resolver's `internalLookup` is true (the device or step-up rule under "Lookup endpoint");
   - discovery is enabled;
   - the address is not suppressed;
   - the address is on a Krotri domain, meaning a shared Krotri domain, or a custom domain in the
     all-cells domain table (KyIdentity PR #471's export), and that table is fresh
     (see "Custom domains: release gate and fail-closed state");
   - the address is not in the sender's own org.

   KyPost never sends an outside address to KyIdentity. The answer passes `wkdCertificates` like
   a WKD answer, but the pick is `pickInternal`, a variant of `pickWKD`. Both hold each slot to
   its own pin and refuse a disputed pin as `key_changed`. They differ on an empty slot beside an
   existing pin (a new v6 beside a pinned v4): `pickWKD` fills it, as today, while `pickInternal`
   refuses to fill it and returns the key as a pending "new key added" for the user to review
   ("Key changes and revocations: never silent"). Until the user accepts it, the key is not
   pinned and not used. A contact with no pin at all is TOFU-pinned as source `internal`,
   unverified. v6 is chosen when the sender can use it, as for WKD (RES:276-283).
4. **Public WKD**: unchanged. For a Krotri-domain address it runs only when step 3 missed. Most
   such addresses will have no public row, so the step costs one fetch, which is cheap and needs
   no special case.
5. **Keyserver** (`keyserver_confirm`): unchanged.

- **Trust tier:** `internal` ranks with `wkd`. It is auto-used and TOFU, never `verified`: it is
  authenticated by Krotri's infrastructure, not by the user's own eyes.
- **Key change:** an `internal` answer whose fingerprint differs from a pin is `key_changed` and
  refused, as today, and shown as in "Key changes and revocations: never silent". A user who
  rotates keys gets `key_changed` warnings at their correspondents, which is the intended TOFU
  signal.

### Audit and logs

These rules cover every place a directory request can leave a trace, on both KyPost and KyIdentity.
They apply the hosted logging rule (`backend/AGENTS.md:24`: no address, no raw IP) and KyIdentity's
audit rules (`docs/AUDIT-AND-ALERTS.md`). If the install-wide logging privacy plan sets a shorter
retention, it wins (§6, Q4).

**Identifiers an audit row may hold:** the pseudonymous `sub` (KyIdentity's opaque user ID), the
`org_id`, the cell ID, the action, the scope flags, the revision, a count of certificates, and
counter values with their window. **Never:** an address (looked up or published), a domain's
local part, `hu`, a fingerprint, a certificate, an IP address or its hash, a user agent, or a
device ID. Lookups never produce a row that names what was looked up.

| Surface | KyPost | KyIdentity |
|---|---|---|
| **Gateway (Traefik access log)** | WKD routers and `/api/pgp/directory/lookup` log no `ClientHost`, `ClientAddr` or `RequestPath` (§2). Only 4xx/5xx are logged; kubelet rotation caps them at 20 MiB per container (K8S `docs/CELL-NETWORK.md:965-970`). | `/api/suite/v1/key-directory/*` is cell-to-KyIdentity only; its router logs no client address or path either. Bodies (which carry addresses) are never logged, as for every route. |
| **App logs** | No per-request line for WKD, lookups or writes. Errors log `error_kind` only, never the address, `hu` or `sub`. The `vocabulary_test.go` and AST log-privacy tests cover the new code. | No per-lookup line. Errors carry `error_kind` and, for write errors, `org_id` and the cell ID. No address, `hu` or `sub` in the process log. |
| **Audit rows** | None; KyPost has no audit log for this. | One row per directory write (opt-in, opt-out, key change, revocation, conflict, domain withdrawal) in the org's audit log, with the identifiers above. Threshold and suspension events are platform rows (below). |
| **Metrics** | Counters by outcome (`hit`, `miss`, `limited`, `stale`), and re-check counters (`clear`, `revoked`, `failed`, `limited`), with no `sub`, `org_id`, domain or address label. | Counters by outcome and by stage (`throttled`, `suspended`), with no label beyond the cell ID. |
| **Tracing** | Neither service has tracing today. Any later tracing must record the route template (`/.well-known/openpgpkey/{domain}/hu/{hu}` with neither value filled in, `/api/pgp/directory/lookup`) and must not record the address, `hu`, query string, `sub` or IP as span attributes. A test asserts it when tracing lands. | Same rule. |
| **Rate-limit state** | WKD per-client buckets are keyed by the `iphash` keyed hash, in memory only, never persisted or logged. | Lookup and re-check buckets are keyed by `sub` and `org_id` in the shared limiter table (SD:16-17). Each row carries only the key, the count and the window, and is deleted when its window ends (at most 7 days, for the probing windows). |

**Who can read audit rows.** Directory-write rows live in the org's own audit log, readable by that
org's administrators and auditors (AUDIT-AND-ALERTS.md:29-30) and by no one else. Threshold,
throttle, suspension and cell-anomaly events are **platform** audit rows and alerts, readable only
by Krotri ops staff, and carry `org_id`, the stage and the counters; a `sub` appears only when the
trigger was that one `sub`'s own budget. Org admins see that lookups are suspended, not which
member caused it.

**Retention.** Audit rows follow KyIdentity's configured audit retention cutoff and its existing
housekeeping (AUDIT-AND-ALERTS.md:30-32). They are also deleted with the subject: a member's
erasure removes every row naming their `sub`, and org deletion removes the org's whole log
(AUDIT-AND-ALERTS.md:32-37). Platform rows naming an `org_id` are deleted with the org. Container
logs are bounded by kubelet rotation, as above.

**Aggregation for threshold events.** KyIdentity keeps per-`sub` and per-org counters (lookups,
misses, limited) per day, never the addresses behind them. The probing response reads only those
counters. One audit row is written when a stage is entered, not one per rejected lookup, and it
records the counters that triggered it.

## 4. Threat model

| Threat | Defence | Residual |
|---|---|---|
| **Guessing a public address** by computing `hu` for likely local parts | Opt-in only, per-client and per-cell limits, hashed IP keys, plain-words warning at opt-in | **Accepted property of public WKD.** Anyone who guesses an opted-in address gets the address and its key. Limits slow a sweep but cannot stop one good guess. |
| **Enumerating the internal directory** | Exact address only, no batch, `sub`-bound budgets in KyIdentity, misses counted separately | One account confirms at most 50 misses and learns at most 200 opted-in addresses a day. An insider with several accounts in one org is held to the org ceilings in the next row, not to 50 a day. |
| **Org-wide harvesting** (an org pools or rotates members' budgets) | Org-wide counting of every lookup and miss, so rotating accounts buys nothing; sublinear org ceilings with hard caps; eligibility (paid, org ≥ 14 days, account ≥ 7 days, new accounts not counted for 7 days); per-org miss rates visible to ops; throttle at the soft limit, then suspend with an ops page, review and revocation path | **Accepted by the owner (§6, Q3).** An eligible org can confirm up to 1,000 addresses a day as not in the directory (nonexistent or not opted in), and learn the keys of at most `min(200 × ⌈√m⌉, 5,000)` opted-in addresses a day. In normal operation the throttle stops misses at the soft limit, `min(25 × ⌈√m⌉, 500)` a day, and alerts ops; 1,000 is the bound that holds whatever the throttle does. The org is watched by counters and stands to lose lookups and its accounts. |
| **Existence oracle** (status, body, headers, timing) | One code path and one answer for every miss. The public path makes no blocking call. The internal path does one indexed read for hit and miss. Tests compare bytes and assert no I/O. | Network jitter swamps the hit/miss difference, and a hit reveals the key anyway. |
| **Cross-org privacy** | `internal` rows are never in a feed. Lookups are by named `sub`. Own-org answers a miss. The org policy can forbid. | KyIdentity learns which Krotri addresses a user looks up. It already knows the directory. No log keeps it. |
| **Key substitution** by a hostile writer | KyPost proves the address. KyIdentity checks the UID. Writes are bound to the cell that homes the org (per-cell credential). Conflict serves nothing. TOFU pins, labelled unverified. No silent repin or added key. | **Named launch risk, accepted by the owner (§6, Q5).** A compromised KyIdentity, or the owning cell for its own orgs, can serve a wrong key to a first-time correspondent until KT. |
| **Revoked key still pinned** at a correspondent | Revoked certificates, and certificates carrying an encryption-subkey revocation by their primary key, served beside current ones in internal answers and public WKD; re-check of every pin in multi mode (1 hour through KyIdentity, 24 hours through outside WKD), on its own budget; revocations kept by fingerprint until the key's own expiry (indefinitely without one), through opt-out, row deletion and erasure; a revoked key never re-published; revocation verified against the pinned key; compose blocks a revoked pin | A correspondent keeps encrypting to a revoked key for up to one window, longer while the re-check fails (a failure never blocks mail). Outside WKD clients (not Krotri) see a revocation only while the public row exists. A copy whose expiry someone holding the compromised key extended outside Krotri can outlive the retention. Single-tenant installs do not re-check. |
| **Withdrawal** (opt-out, deletion, lapse) | Local mask (keyed MACs, never `hu`; 50-hour maximum age), remove before success, monotonic revision, lease expiry leaves a tombstone, 5-minute cell lease, 10-minute freshness gate, `max-age=300, must-revalidate` with no `stale-*`, purge if a CDN is ever added | Origins stop within 10 minutes and honest caches within 15, whatever is down. A lookup in flight can return the key once. Pinned copies and caches that ignore HTTP stay. |
| **Stale or ambiguous custom-domain state** | Release gate on KyIdentity PR #471's export (merged; live, complete and fresh in production still required); fail closed on a missing, stale (> 15 min), incomplete or ambiguous table; activation only with both CNAMEs; withdrawal on lapse | A domain whose DNS breaks stops publishing; that is the intended failure. |
| **DoS** | Public: in-memory answers, per-client and per-cell caps, no fan-out. Internal: KyIdentity limits before any read. | A large botnet can push the public path to its 429 cap. Mail is unaffected. |
| **Hosted logging rule and audit PII** | No per-request logs on either service. Audit rows carry `sub`, `org_id` and counters only. `iphash` limiter keys. Traefik `ClientHost`, `ClientAddr` and `RequestPath` dropped. Snapshot in memory only, no core dumps. | A memory image taken during an incident holds published certificates; it is handled as log data. |
| **Tombstones and reuse** | Rows deleted on removal, erase, domain lapse and suspension. 13-month hold. New owners start opted out, and a new key triggers `key_changed`. | None known. |
| **Hijacked session opts a user in** | Step-up to opt in | A hijacker who also has the step-up credential can publish. That is the same bar as key replacement. |
| **Certificate requests for names pointed at us** | Issue only for bound, verified, WKD-enabled domains | None known. |

## 5. Rollout

Flags, all off by default:

- KyPost: `KYPOST_HOSTED_WKD` serves public WKD from the snapshot in multi mode.
  `KYPOST_KEY_DIRECTORY` turns on writes and the internal lookup. Both are refused in single mode.
- KyIdentity: the staff setting `key_directory.enabled`. Off means the write, feed and lookup
  routes all answer 404.

### PRs per repository

| # | Repo | PR | Depends on |
|---|---|---|---|
| 1 | KyIdentity-server | Per-cell directory-writer credentials bound to `KY_CELLS`, `key_directory` table, write, heartbeat (cell lease, carrying pending deletions, `withheld` rows for deletions it cannot apply), idempotent deletes exempt from the domain-table refusal, public feed (with `halt`) and lookup routes, eligibility, per-`sub` and sublinear per-org limits, throttle and suspension with ops alerts, server-side `wkd_dns` check, fail-closed custom-domain state, the `key_revocations` store (key revocations, and encryption-subkey revocations by the primary key, each signature and the UID checked on write, accepted with or without a live row, kept until the key's expiry plus 30 days or indefinitely, untouched by row deletion and the restore delete-all, stripped to `bare` on erasure, a revoked fingerprint refused on later writes; at most 8 returned beside `certs` in lookups and as `public_revocations` in the feed while the row is live), the fingerprint-only `revocations` re-check route returning `bare` only with its own per-`sub` and per-org buckets (never charged to lookup or miss budgets, open while lookups are throttled or suspended), cleanup on erase, org deletion, domain state and suspension, org policy, audit rows with the allowed identifiers only | KyIdentity PR #471 (domain → org → cell table and export), merged 18 Dec as `44b67a13`; its production export gates custom domains only |
| 2 | KyPost-Server | Hosted opt-in fields `HostedPublishPublic` and `HostedPublishInternal`, set only by `PUT /api/pgp/directory/opt-in` (step-up to turn on, none to turn off, consent text version recorded) (legacy `PublishWKD` ignored in multi mode), org policy read, `provenAddresses` for publication, writer with revision, persisted local withdrawal mask (keyed MACs under the cell's mask-key ring, removal on feed confirmation, 50-hour maximum age, fail closed on a missing key, entries under a lost key dropped after a restore, the `K` rotation runbook in `docs/CELL-RECOVERY.md`), heartbeat that keeps flowing and carries pending deletions, a delete that climbs above the floor, the 15-minute alert for a refused deletion, pending retry and daily reconcile, deletion hooks, writing a revoked certificate to the revocation store when a user revokes a key or one of its encryption subkeys that names a proven address, opted in or not, `iphash` limiter keys | 1 |
| 3 | KyPost-Server | Public snapshot (memory only, complete-load rule, 10-minute freshness gate inside `snapshot.Lookup`, `halt`), multi-mode `handleWKD` from the snapshot, local mask (built in PR 2) applied, identical misses, `public_revocations` appended to hits, exact cache directives, per-cell miss cap | 1 (feed with `public_revocations`), 2 (the mask) |
| 4 | KyPost-Server | `POST /api/pgp/directory/lookup`, the `internal` tier, ladder reorder, contact source `internal`, `pickInternal` (no silent repin or added key), the revocation re-check of every pin (KyIdentity route by fingerprint for Krotri addresses and `directory_recheck` pins, WKD revocation parse for others, `revocation_checked_at` windows, daemon paths included), the blocking `revoked` tier, encryption-subkey revocations (merge only the signature, use another valid subkey already in the pin, `revoked` when none is left), fail-closed domain-table freshness | 1 (lookup and re-check routes), 2 (revocations written) |
| 5 | ky-kubernetes | `openpgpkey.krotrimail.com` and `wkd.<region>.krotrimail.com` routes, certificate push for custom `openpgpkey.<domain>` names, delegated `acme.krotrimail.com` zone, the per-cell withdrawal-mask key ring as a Secret kept out of state backups, drop `ClientHost`/`ClientAddr`/`RequestPath` from the WKD and lookup routers, `RLIMIT_CORE` 0 for KyPost, no CDN on WKD names | 3 |
| 6 | KyPost-Server frontend and native clients | Two switches in Settings › Encryption, the versioned opt-in confirmation (guessable, durable, not revocation), the opt-out bound text, the "waiting for DNS" state, the unverified label, the `key_changed`, "new key added" and revoked-key reviews, the blocking revoked chip in compose, the revoked-subkey note, the opt-out note that revocations stay with Krotri correspondents but leave public WKD, native clients calling resolve before encrypting on the device | 2, 4 |
| 7 | KyIdentity-server web | The org policy control and the "lookups suspended" notice in the admin UI; the staff review and lift controls, and the per-org daily lookup, miss and miss-ratio view | 1 |

Custom-domain serving and writes stay off in every PR until the release gate in §2 "Custom
domains: release gate and fail-closed state" is met; `krotrimail.com` can launch first.

PRs 2 to 4 stay separate so each can be reviewed on its own. Each is branched from `main`, not
stacked, and opens only after the PRs it depends on in the table have merged: PR 3 applies the
mask that PR 2 persists, so it follows PR 2.

### Test plan

- **Golden:** single-tenant WKD answers, settings defaults and resolver order are byte-identical
  before and after (PR 2, 3, 4).
- **Indistinguishability (PR 3):** for each miss kind (unknown domain, unknown `hu`, not opted in,
  `internal` only, tombstoned, suspended, expired lease, conflict, stale snapshot), the full
  response (status, every header, body) equals a reference miss. A fake store that fails the test
  on any call proves the multi-mode handler does no I/O. Mutation: re-add a settings read on the
  miss path, and the test fails.
- **Same for internal (PR 1, 4):** every miss kind yields identical KyIdentity and KyPost bodies.
  The own-org address is a miss. A batch, prefix or `q` parameter is refused. A `public`-only row
  never answers an internal lookup, and an `internal` row never appears in the feed.
- **Opt-out (PR 1, 2):**
  - removal before success;
  - a lower-revision write after a delete is refused (mutation: drop the check, and the test
    fails);
  - opt in, back up, opt out (once normally, once during a KyIdentity outage so the opt-out is only pending), restore the pre-opt-out backup, reconcile, advance past 48 hours: public and internal lookups stay empty until a fresh step-up opt-in, and no renewal happens for a `needs_reconfirm` opt-in (mutation: skip the restore-generation delete-all, and the test fails);
  - tombstones: a queued pre-opt-out write replayed months later is refused while the `sub` exists. After the `sub` is erased, a replay naming it is refused as inactive, and the tombstone's removal re-publishes nothing (mutation: purge tombstones on a timer, and the replay test fails);
  - a lease expires 48 hours after its last renewal. A renewal at the stored revision extends it without changing content, and a renewal at any other revision is refused;
  - deletion, erase, org deletion, domain lapse and suspension each remove the row.
- **Scopes stay separate (PR 1, 2, 3):** a user opted into both scopes with `PublishWKDV6` off gets a public WKD answer and feed entry with no v6 certificate, while internal lookups return v6. Flipping `internal` to `public` does the same. Turning a scope off with no step-up succeeds, and turning one on without a step-up is refused.
- **No inherited consent (PR 2, 3):** seed accounts with legacy `PublishWKD: true` (absent and explicit), then turn both flags on. No directory row is written, and WKD answers the miss. `PUT /api/pgp/discovery/settings` with the new fields in its body changes nothing. Only a step-up opt-in creates the row. Mutation: read `PublishWKD` in the hosted writer, and the test fails.
- **Cell binding (PR 1):** in a two-cell test, a write, renewal, delete or lookup from cell A naming an address or `sub` whose org is homed in cell B is refused before any directory read or budget charge. A high-revision write from A changes nothing, and lookups and the public feed stay the same. Cell B's next write still succeeds. The shared `kypost` credential cannot write. After a restore, cell B's fresh step-up opt-in gets the 409 floor and succeeds on its one retry, while a queued pre-restore opt-in retry that gets a 409 is dropped and clears the local opt-in. Mutation: drop the `home_region` check, and the test fails.
- **Ownership (PR 1, 2):** a send-as alias that is not DKIM-proven, an IMAP username, a second
  claimant, a certificate without the UID, and a custom domain not `verified` for the org are each
  refused.
- **Limits (PR 1, 3):** per-`sub`, per-miss and per-org buckets are shared across two KyIdentity
  replicas (SQLite and PostgreSQL). The WKD limiter key is the keyed hash, never the raw IP.
- **Resolver (PR 4):**
  - `POST /api/pgp/recipients/resolve`, mail send and keyserver resolve, called with an ordinary
    session and no recent step-up (and with an MCP token), make **no** KyIdentity lookup call for an
    internal-only cross-org address with no pin. With a paired device they make exactly one. A fake KyIdentity
    counts the calls. Mutation: default `internalLookup` to true, and the test fails;
  - the ladder order in multi mode, and a single-tenant install with two local accounts and a WKD-published recipient resolving exactly as today (golden);
  - an outside domain never reaches KyIdentity;
  - an `internal` answer that disputes a pin is `key_changed`;
  - the v6 choice;
  - a suppressed address does no lookup.
- **Withdrawal bound (PR 1, 2, 3):** with a fake clock and fake KyIdentity:
  - the owning cell answers the miss before the opt-out route returns, including across a
    restart with the opt-out still pending (mutation: drop the persisted mask, and the test
    fails);
  - with the owning cell cut off from KyIdentity, another cell answers the miss within 6 minutes
    and internal lookups miss within 5 (mutation: let KyIdentity extend a lease without a
    heartbeat, and the test fails);
  - with KyIdentity down, every cell answers the miss at 10 minutes and not before 10 minutes
    minus one poll;
  - deletes are idempotent: deleting an absent, tombstoned, expired or already-removed row, or
    one for an erased `sub`, answers success, and so does a second `DELETE ...?all=1`;
  - with the domain table missing, stale or mapping the domain to two orgs, a delete and a
    heartbeat-carried deletion for that domain are still applied, while a `PUT` is refused;
  - a delete refused with `409` while the address is still withdrawn locally retries at `n + 1`
    and succeeds; one overtaken by a newer step-up opt-in is dropped and the opt-in stays;
  - a deletion KyIdentity refuses for any other reason keeps the heartbeat flowing: the named row
    is `withheld` (a removal in the feed at the next poll, a miss for lookups), every other row of
    the cell stays served, and the cell raises one health alert after 15 minutes with no address
    in it (mutation: stop the heartbeat while a deletion is refused, and the other rows go dark,
    failing the test);
  - a heartbeat round that has not delivered every pending deletion (a page lost before the
    final one) does not extend the lease;
  - a `halt` feed answer empties the snapshot at the next poll;
  - the mask file holds only MACs: a schema test fails on any field beyond the MAC, key ID,
    revision and time, and a grep of the file for the test `hu` values and addresses finds none;
  - an entry leaves on a feed removal at or above its revision, and not on one below it;
  - an unconfirmed entry is dropped at 50 hours, and the owning cell still misses, with a fresh
    snapshot (the expired lease is withheld) and with a stale one (mutation: let a withdrawn row
    be renewed, and the test fails);
  - outside a restore, a mask file naming a key the cell cannot load keeps public WKD dark until
    its newest entry is 50 hours old;
  - restore a cell onto a cluster without its mask-key Secret: the entries under the lost key are
    dropped on load, public WKD stays dark until the restore delete-all succeeds and a complete
    feed load after it finishes, and then serves, long before 50 hours; no row the cell published
    before the restore is served (mutation: drop the entries without waiting for the delete-all,
    and a withdrawn row is served, failing the test);
  - the rotation runbook: after a rotation, new entries name the new key, the old key stays
    needed until its last entry leaves, and removing it early darkens public WKD with an alert;
  - deleting the account or org leaves no entry that names it, and its entries still leave by
    50 hours.
- **Cache directives (PR 3):** every public answer, hit, miss, policy and 429, carries exactly the
  `Cache-Control` value in §1, and no `stale-*`, `s-maxage`, `Expires`, `ETag` or `Last-Modified`.
- **Snapshot (PR 3):** a restarted process misses until a complete load; a partial load does not
  reset the freshness clock; every route that serves WKD data misses on a stale snapshot
  (mutation: read the map from the handler, and the test fails); nothing under the state
  directory changes while the snapshot loads.
- **Harvesting (PR 1):** the per-org ceilings follow the formula, including the hard cap; an
  ineligible caller (trial org, org younger than 14 days, account younger than 7 days) is refused
  before any read or budget charge; the throttle and suspend stages trigger at their thresholds,
  raise one alert each, and lift only by staff action; a batch body is refused;
  - rotating lookups across many accounts of one org stops at the org ceiling, not at
    accounts × 50 (mutation: charge misses only to the `sub`, and the test fails);
  - once the throttle starts, the org gets no further miss until its rolling 24-hour count falls
    under the halved ceiling, and its total never passes 1,000 misses in any 24 hours, even with concurrent lookups at the trigger;
  - a new account counts towards neither the callers nor `m` until it is 7 days old.
- **Custom domains (PR 1, 4):** with the domain table missing, older than 15 minutes, incomplete,
  or mapping a domain to two orgs, a write is refused, the domain's rows leave the feed, and the
  resolver sends nothing to KyIdentity; a binding without both CNAMEs `ok` is stored but not
  served; a lapse removes the rows at the next poll.
- **Key changes (PR 4, 6):** an `internal` answer never changes a pin or fills an empty slot
  beside a pin without a user action (a new v6 beside a pinned v4 comes back from
  `pickInternal` as a pending "new key added", while the same `wkd` answer through `pickWKD`
  still fills the slot; mutation: call `pickWKD` on the internal path, and the test fails); a
  revocation signed by the pinned key marks it `revoked`, and one signed by any other key is
  ignored; a miss never clears a pin.
- **Revoked pins (PR 1, 3, 4, 6):** with a fake clock, a fake KyIdentity and a fake WKD server:
  - pin a usable key for a Krotri address and, separately, for an outside address; publish its
    signed revocation (through the directory row, and on the outside WKD server); advance past the
    window; compose blocks encryption to that pin, sends nothing to that recipient, encrypted or
    plain, and shows it as revoked (mutation: return the usable pin before the re-check, and the
    test fails). Repeat through mail send and a scheduled send;
  - an address with a retained revocation is reassigned after its hold period and the new owner
    opts in: the new owner's public WKD and internal answers contain no certificate of the
    previous owner, while the previous owner's correspondents' fingerprint re-check still returns
    the revocation (mutation: drop the `sub` match, and the test fails);
  - the outside WKD server serves **only** the pinned key's revoked certificate (no usable key):
    after the window the re-check still marks the pin revoked and compose blocks (mutation:
    route the re-check through `fetchWKDKeys`, which drops revoked certificates, and the test
    fails);
  - inside the window no re-check call is made; outside it exactly one is made per pinned
    recipient;
  - a re-check that times out, errors or gets 429 leaves the pin usable and does not advance
    `revocation_checked_at`;
  - re-checks that answer `null`, hundreds of them, change neither the lookup nor the miss
    counters (mutation: charge them to the miss bucket, and the test fails), and still run while
    the org's lookups are suspended;
  - the re-check answer never contains a current certificate, or a revocation for a fingerprint
    not named, and its `null` is byte-identical for an unknown fingerprint, a key that is not
    revoked and a revocation past retention;
  - a public WKD hit for a row with a revoked key carries the current certificates followed by the
    revoked one, and `gpg --import` of that body shows the old key revoked;
  - **encryption-subkey revocation:** publish a certificate that keeps its primary key but carries
    a signed revocation of one encryption subkey, made by the primary. KyIdentity accepts it (and
    refuses the same revocation signed by any other key). A correspondent who pinned that primary
    key, at its next re-check past the window, never encrypts to the revoked subkey again. With a
    second valid encryption subkey already in the pin, compose encrypts to that subkey with no
    review and shows the subkey note; with none, the pin is `revoked` and compose blocks as for a
    key revocation. A revocation of a subkey that is not in the pin changes nothing, and the
    re-check never adds a subkey to a pin (mutation: require a key revocation on the primary in
    KyIdentity's write check, and the publish is refused, failing the test);
  - **revocations outlive inactivity, opt-out and erasure (PR 1, 4):** pin a key for a Krotri
    address, revoke it, then advance 91 days without composing and resolve the recipient:
    encryption stays blocked (mutation: delete revocations 90 days after writing, and the test
    fails). Repeat with the publisher opting out after the revocation, with the row deleted by
    account deletion, by a domain lapse and by the restore delete-all, and with the publisher's
    `sub` erased: each still blocks. After erasure the stored record holds no address, User ID,
    `sub` or `org_id`, and the re-check answer holds no User ID packet. Repeat once with the
    revocation written after the opt-out. For a custom-domain address, delete the org so the
    domain leaves the table: the `directory_recheck` pin still re-checks through KyIdentity and
    blocks (mutation: choose the route by the current domain table only, and the test fails);
  - **retention bound:** a key with an expiry is answered until that expiry plus 30 days and
    `null` after; a key with no expiry is never swept; a `PUT` of a certificate whose primary
    fingerprint has a retained key revocation is refused;
  - after the opt-out, public WKD and internal lookups for that address answer the byte-identical
    miss while the revocation is still retained (mutation: append retained revocations with no
    live row, and the test fails);
  - a single-tenant install makes no re-check (golden).
- **Logs and audit:** the existing `vocabulary_test.go` and AST log-privacy tests cover the new
  code. A new test greps every log line, metric label and audit row emitted during the suites
  above, on both services, for the test addresses, their `hu`, fingerprints and client IPs. An
  audit-row schema test allows only the identifiers listed in §3 "Audit and logs".
- **End to end on heuc1 (staging):**
  - opt in, fetch with `gpg --locate-keys --auto-key-locate clear,wkd` from outside, opt out, and
    see the miss within 6 minutes; repeat with the cell's route to KyIdentity blocked, and see the
    miss on every cell within 10 minutes;
  - a second org on the cell looks up the first, and gets a miss before opt-in and a hit after;
  - that second org pins the key, the first user revokes it while opted in, and the second
    org's compose shows the recipient as revoked and blocks encryption within an hour;
  - a custom staging domain with both CNAMEs gets a certificate and serves.

## 6. Decisions (owner, 18 Dec 2026)

The owner answered questions 1 to 6 on 18 Dec 2026, each exactly as recommended. The rest of this
spec cites them as "§6, Q1" and so on.

1. **Hash guessability: accepted.** A public WKD opt-in publishes the address and its key to
   anyone who guesses the address, because `hu` is an unsalted hash of the local part. This is an
   accepted property of public WKD. The conditions: the opt-in confirmation says so in the plain
   words of §2 "What a public opt-in publishes", the version of that text is recorded with each
   opt-in, and the internal scope is offered as the non-public alternative.
2. **Withdrawal: 10 minutes at origins, 15 with caches, fail closed, no CDN.** The owning cell
   stops at once. Every Krotri origin stops within 10 minutes whatever is down (5-minute cell
   lease, 10-minute freshness gate). Honest HTTP caches stop within 15 minutes
   (`max-age=300, must-revalidate`, no `stale-*`). No CDN sits on WKD names, and a purge is
   mandatory if one is ever added. A link fault over 5 minutes hiding a cell's keys is an accepted
   cost. Users are shown the 10- and 15-minute bounds, not the 48-hour lease.
3. **Budgets and eligibility: as written in §3.** Per `sub`, 200 lookups and 50 misses a day. Per
   org, `min(200 × ⌈√m⌉, 5,000)` lookups and `min(50 × ⌈√m⌉, 1,000)` misses a day over eligible
   members `m`. Eligible only for paid, non-suspended orgs at least 14 days old and accounts at
   least 7 days old. Throttle, then suspend with an ops page, lifted only by Krotri ops after
   review, with eligibility revocation and account action as escalations. Lookups stay
   exact-address and non-batch. This accepts the ceiling stated in §3 "Rate limits": an eligible
   org can confirm up to 1,000 addresses a day as not in the directory, and learn the keys of at
   most `min(200 × ⌈√m⌉, 5,000)` opted-in addresses a day.
4. **Audit rows: `sub` and `org_id` only.** Never an address, `hu`, fingerprint or IP.
   Directory-write rows go in the org's audit log, readable by its admins and auditors. Probing
   and suspension events are platform rows for Krotri ops only. Retention is KyIdentity's
   configured audit cutoff, with deletion on member erasure and org deletion. If the install-wide
   logging privacy plan sets a shorter period, that period applies.
5. **First-contact substitution: launch with it as a named risk.** Public WKD carries the same
   risk today. The `internal` tier stays TOFU and labelled unverified. It never repins or adds a
   key silently, and key changes and revocations get the reviews in §3. The `kypost.pgp` KT kind is
   scheduled, so KT-verifying clients refuse unproven answers once it ships. `wkd`'s automatic
   empty-slot fill stays as it is for now.
6. **Custom-domain WKD: gated on KyIdentity-server PR #471's export.** No custom-domain write,
   feed entry, certificate or internal lookup until the export is live, complete and fresh in
   production. Missing, stale (over 15 minutes), incomplete or ambiguous state is treated as "not
   a Krotri domain". Activation needs a `verified` binding and both CNAMEs, and a lapse withdraws
   at the next poll. `krotrimail.com` launches first, without waiting for it. (#471 merged on 18
   Dec as `44b67a13`; the production export is what remains.)

### Superseded for safety (owner, 18 Dec 2026)

Revision 3 accepted that opting out removed a user's revocations, and that a user revoking a
compromised key should stay opted in for 90 days, with revocations kept 90 days in any case. A
correspondent who had not composed for 90 days, or whose publisher had opted out, could then
re-check, find nothing and keep encrypting to a revoked key. That rule is superseded for safety:
revocations are kept by fingerprint for as long as the key could be usable, through opt-out, row
deletion and erasure, and are read after the row is gone only by the fingerprint-scoped re-check
(§3 "Revocation store"). The opt-out screen no longer asks the user to stay opted in. The owner
confirmed this replacement on 18 Dec 2026, including keeping the bare revocation (key packet and
signed revocation only, no address, User ID, `sub` or `org_id`) after `user.erased` until the
key's expiry plus 30 days, or indefinitely without one (formerly question 18).

## 7. Open questions for the owner

Questions 7 to 17 remain open; question 18 was answered on 18 Dec (§6 "Superseded for safety"). Numbering continues from §6 so that references elsewhere in this
spec stay stable.

7. **Org admin role.** May an org admin only forbid publication (the recommendation), or also
   opt members in?
8. **Self-hosted default.** Keep `PublishWKD` on by default for single-tenant installs (the
   recommendation, which keeps self-hosted output byte-identical), or flip it to opt-in
   everywhere?
9. **Defaults.** Both hosted scopes off by default. This design follows the 18 Dec decision;
   please confirm that it applies to the internal scope too. (Recommended: yes.)
10. **Custom-domain TLS.** Delegated DNS-01 (a second customer CNAME, the recommendation) or
    HTTP-01 on demand in each cell (one CNAME)?
11. **Residency.** May a public key published by a user in one region be served by cells in
    another region? Every cell's snapshot holds the published certificates, including the address
    in their User IDs. (The recommendation is yes: it is data the user published. The alternative is
    region-scoped snapshots and a regional `openpgpkey` name per region, which `krotrimail.com`
    cannot have.)
12. **Who counts as verified.** Paired device, or browser session with a step-up in the last 12
    hours? Should browser-only users get internal lookups at all? (Recommended: both, as
    specified.)
13. **Other apps.** Should KyMessages or KyDrive be allowed internal lookups on a user's behalf
    later, or is it KyPost only? (Recommended: KyPost only for now.)
14. **Per-cell credentials.** This design requires KyIdentity to issue each cell deployment its own
    directory-writer credential (PR 1). The directory stays off until it exists. Should the same
    per-cell credential later replace the shared `kypost` credential on other suite write routes
    too? (Recommended: yes, as separate work.)
15. **Same-org discovery.** Same-org PQ discovery is not opt-in today (PQC:169-225). Should it
    stay automatic inside an org, or follow the `internal` switch? (Recommended: stay automatic.)
16. **Address hold.** The 13-month hold is recorded only in billing (BILL:312-314). Should KyPost
    and KyIdentity record it as their own invariant? This design relies on the hold and on
    KyPost never reusing an address. (Recommended: yes.)
17. **Re-confirm after a restore.** A cell restore withdraws every hosted publication until each
    user opts in again (fail closed, "Opting out"). Is that acceptable, or should restores be rare
    enough that a softer rule is worth its risk? (Recommended: accept it.)
18. **Revocations after erasure.** Answered by the owner on 18 Dec 2026: keep the bare revocation
    (§6 "Superseded for safety").
