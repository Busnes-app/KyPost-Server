# Opt-in hosted WKD and an internal cross-org key directory, design

Date: 2026-12-18. Status: draft for council review. Design only: nothing here is built. Every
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
- **Key transparency is not used yet.** KyIdentity or the owning cell can substitute a key. That
  is the same as today's WKD, and it is listed as a gap with the step that closes it.

## What exists today

| Piece | Where | What it does now |
|---|---|---|
| Discovery ladder | RES:13-37 (tiers), RES:210-294 (`resolve`) | Pinned contact key (silent) → WKD (auto-trusted, pinned when `StoreDiscoveredKeys`) → keyserver (`keyserver_confirm`: the user must confirm) → none. A pinned fingerprint that differs from the discovered one is `key_changed` and refused (RES:268-291, `pickWKD` RES:163-208). |
| Same-org PQ discovery | PQC:139-161 (`resolveRecipient`), PQC:169-225 (`internalPQIndexFor`), PQC:268-307 (`localPQRecipient`) | Runs **after** the contact/WKD ladder, only when the sender can use v6. It scans the org's accounts, gated on `u.OrgID == sender.OrgID` and `orgAdmit` (PQC:184), and uses only proven addresses (`provenAddresses`, PQC:227-266). An address two accounts prove is refused. The answer is `tierContactVerified`. It is not opt-in. |
| Autocrypt harvest | `backend/internal/processor/autocrypt_harvest.go:61` (`harvestPinAutocryptKey`), `:192-205` (gate), `:271` (`harvestAutocrypt`) | Pins keys from DKIM-covered Autocrypt headers when `StoreDiscoveredKeys` is on and the address is not suppressed. (The brief placed this in `internal/contacts`; it lives in `internal/processor`.) |
| WKD fetch | FETCH:130-149 (advanced then direct URL), FETCH:167-220, FETCH:226-265 (up to 8 certificates, each through `validateDiscoveredKey` FETCH:48-74) | SSRF-safe client, 1 MiB cap, HTTPS only. |
| WKD publish | PUB:40-174, `backend/internal/wkdpublish/` (`verify.go:12-17`: TXT `_kypost-wkd.<domain>` = `kypost-wkd-verify=<token>`), recheck every 12 h in `backend/internal/processor/wkd_recheck.go:11,27` | A **platform** admin claims a domain (`server.go:1093-1096`, `withPlatformAdmin`) and proves it with a TXT record. TEN:211 classes `wkd-domains.json` as platform data, "WKD on platform domains, staff-run". |
| WKD serving | PUB:188-230 (`handleWKD`, `GET /.well-known/openpgpkey/` at `server.go:1102`, public), PUB:256-323 (`lookupPublishedKey`), PUB:334-376 (`publishableAddressesAt`) | Advanced and direct paths. The domain must hold a verified claim. Then it scans **every user** for one whose DKIM-proven send-as alias hashes to `hu`; two claimants serve nothing. Serves the v4 key, plus v6 when `PublishWKDV6`. Hit: `Cache-Control: max-age=3600`, `Access-Control-Allow-Origin: *`. Miss: `http.NotFound`. Policy: 200, empty body. No submission address. (The brief placed serving in `pgp_wkd.go`; that file is the client.) |
| Rate limit | RL:24-46, `server.go:577` | Per client IP (IPv6 per /64): burst 30, 1/s. The key is the raw IP string in memory (`lockoutKeyForIP`, `server_request_context.go:153`), not an `iphash` keyed hash. |
| Opt-in setting | SET:15-25, SET:39, SET:60; `PUT /api/pgp/discovery/settings` at `server.go:1089` | `PublishWKD` is **on by default** (an opt-out), `PublishWKDV6` off. `pgp_stepup.go:30` names that default as the reason key installation needs a step-up. |
| Hosted routes | K8S `docs/DEPLOYMENT-STATE.md:36` | `openpgpkey.*` routes exist only for the old self-hosted domains (`busnes.app`, `kypost.org`, `urlxl.com`). No cell serves WKD for `krotrimail.com`. |
| Cell TLS | K8S `cell/apps/render.py:106,177` (`domain`, `tls_secret`), `docs/CELL-NETWORK.md:393-401` | One Let's Encrypt wildcard per cell domain, renewed by lego (DNS-01) on a workstation and pushed. |
| Cell access log | K8S `cell/apps/render.py:41,1569-1571` | Traefik logs 400-599 responses, drops `RequestPath` and `ClientUsername`, **keeps `ClientHost`** (raw client IP). Every WKD miss is a 404, so today it would be logged with the client's IP. |
| Domain → org → cell | SD:251-276 (`GET /api/suite/v1/org-domains`), CD; in flight: worker brookweed (board `kyidentity-domain-cell-table`), a random opaque `_kcdx.<domain>` ownership token and an all-cells export with ETag | KyIdentity owns custom-domain binding and proof. KyPost filters by `KY_CELLS`. |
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
  user's choice. (Question 1.)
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
  - Each stored opt-in records when it was made, so a restored or migrated file cannot invent one.
  - Turning the feature flag on publishes no one. An account with legacy `PublishWKD: true` has
    no directory row, and gets the WKD miss, until it opts in through the new route.
  - In multi mode the settings UI shows the new switches, not `PublishWKD`.
- **Single-tenant: unchanged.** `PublishWKD` stays default-on, and serving stays on the current
  `wkdpublish` path, so self-hosted output is byte-identical (golden test). Flipping the
  self-hosted default is a separate decision. (Question 2.)
- `PublishWKDV6` keeps its meaning: whether the v6 certificate is appended to the public
  answer. The internal scope always carries v6 when the user has one, because only Krotri clients
  read it.

### Opting out

- **Order: remove, then report.** The settings write deletes the user's key-directory rows at
  KyIdentity **before** it answers success. If KyIdentity cannot be reached, the local flag is
  still turned off, a `key_directory_pending` record is queued, and the answer says
  `"pending": true`. The UI tells the user that removal is still pending.
- **Revisions stop resurrection.** Every write carries the user's `directory_revision`, a counter
  bumped by every opt-in, opt-out, key change and address change. KyIdentity refuses a write whose
  revision is lower than or equal to the stored one, including a tombstone's. A delayed retry of an
  old opt-in can never re-publish after an opt-out.
  - **Tombstones last as long as the subject.** A delete leaves `{address, sub, revision}`, which
    is kept until that `sub` is erased (`user.erased`, org deletion). It is never purged on a timer,
    so no retry window, however long, can outlive it.
  - **Erasure is safe without the tombstone.** Every write must name an active `sub` that owns the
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
    - Until the delete-all succeeds, the writer stays off, so nothing is renewed and every row
      expires within the 48-hour lease even if KyIdentity stays unreachable.
    - The cost: after a restore, every opted-in user is asked to confirm again. (Question 13.)
- **Leases bound the worst case.** Every row has `expires_at`, 48 hours after its last write or
  renewal.
  - The owning cell renews each live row once a day with
    `POST /api/suite/v1/key-directory/renew` `{address, revision}`. A renewal only moves
    `expires_at`, only for a row whose stored revision equals the given one, and goes through the
    same cell binding as a write. It never changes content, so it cannot resurrect anything, and
    it needs no revision bump.
  - One missed daily renewal does not expire a healthy row.
  - A row the owning cell has lost track of, for example after a restore or a dead cell, stops
    being served within 48 hours.
- **Propagation, normal case:** the row is gone from KyIdentity at once and from internal lookups
  at once. Public snapshots poll every 60 s. Public answers carry `max-age=300`. Worst case for a
  public cache: about 6 minutes. With KyIdentity down, removal waits for the pending retry, bounded
  by the 48-hour lease.
- **Opting out is not revocation.** Correspondents who already pinned the key keep it. The UI
  says so, and points to key revocation for that case.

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
  `_krotri-domain` proof, or brookweed's `_kcdx` token once it lands). The platform-admin
  `_kypost-wkd` TXT claim stays for single-tenant only.
- **The UI checks both CNAMEs** and shows WKD as active only when both resolve to the exact
  targets. A stale or foreign target is a *Conflict*, matching CD's CNAME delegation checks.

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
  inside every cell, and every cell needs ACME rate-limit handling. (Question 4.)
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
  It is public data the user chose to publish. (Question 5.)

### Identical answers for "not opted in" and "does not exist"

- **One code path.** In multi mode, `handleWKD` parses the path exactly as today (PUB:188-219),
  looks up `(domain, hu)` in the in-memory snapshot, and answers. It does no disk read, no per-user
  work, no settings read and no domain check outside the snapshot. The `l=` query parameter is
  ignored and never logged.
- **Every miss is byte-identical:** 404, `Content-Type: text/plain; charset=utf-8`, body
  `not found\n`, `Cache-Control: public, max-age=300`, `Access-Control-Allow-Origin: *`. That
  covers an unknown domain, a known domain with an unknown `hu`, an address that has not opted in,
  a tombstoned address, a suspended user, and an expired lease.
- **Hits:** 200, `Content-Type: application/octet-stream`, binary certificates (v4, then v6 when
  `PublishWKDV6`), `Cache-Control: public, max-age=300` (down from 3600, to bound opt-out
  propagation), CORS `*`.
- **Timing class:** a hash-map lookup on a value of bounded size, plus a write of at most the
  answer size. A test asserts the handler makes no call that can block (store, file, network) in
  multi mode.
- **The snapshot is unknown until loaded.** Until the first feed load succeeds, or when the last
  successful load is older than 10 minutes, every request gets the miss answer and a health alert
  fires. Serving a stale snapshot past that would serve opted-out keys.
  - **Why 10 minutes and not the 48-hour lease:** during a KyIdentity outage, a user's opt-out is
    queued at their own cell and cannot reach any other cell's snapshot. Dropping stale snapshots
    is the only way every cell honours it within minutes. Serving the last good snapshot up to the
    lease would keep a withdrawn key public for up to 48 hours.
  - **The cost:** a KyIdentity outage longer than 10 minutes hides every hosted WKD key,
    install-wide. Correspondents' pinned keys and the internal directory's own retries are
    unaffected. New WKD lookups miss and fall back to the keyserver or to the plaintext pickup
    path. KyIdentity runs replicated, and its deploys stay under that window.
  - Choosing availability instead is Question 14.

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

### Policy file, submission address, cache

- `/.well-known/openpgpkey/<domain>/policy`: 200, empty body (as today, PUB:232-237),
  `Cache-Control: public, max-age=86400`, the same for every domain, known or not.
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
| `fingerprints` | For audit and KT later. |
| `revision`, `expires_at` | See "Opting out". |
| `state` | `live` or `conflict`. |

- **Write API (KyPost only):** `PUT /api/suite/v1/key-directory` and
  `DELETE /api/suite/v1/key-directory` with `{sub, address, public, internal, public_certs, internal_certs, revision}`.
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
  - Revision ordering applies only among the owning cell's writes, so no other cell can raise a
    revision floor.
  - **Stale writes return the floor.** A write, delete or renewal at or below the stored revision
    (row or tombstone) is refused with `409 {"stored_revision": n}`. The answer goes only to the
    owning cell's credential, so it reveals nothing to anyone else. `DELETE ...?all=1` answers
    `{"max_revision": n}` over the rows and tombstones it covers, and the cell raises its local
    counters to at least that.
  - **Only a fresh user action may retry above the floor.** A write caused by an action the user
    just took with a step-up (an opt-in, or a key change while opted in) sets its revision to
    `n + 1` and retries once. A queued retry, a renewal or a reconcile never does. On a 409 it drops
    the write and adopts KyIdentity's state locally, which for a tombstone clears the opt-in. So a
    stale opt-in can never climb over a newer opt-out.
  - Staff can revoke a credential. Revoking it holds that cell's rows: they stay served until
    their leases expire, and no new writes are accepted.
  - The routes stay 404 until per-cell credentials exist, so the feature flag cannot be turned on
    with the shared credential.
- **KyIdentity's checks on write:** `sub` is active and a member of an org that is not suspended,
  and the org's policy allows the scope. The address is either `sub`'s mailbox address on a shared
  Krotri domain, or on a custom domain bound `verified` to `sub`'s org. Each certificate parses,
  is currently usable, and carries `address` as a User ID (the same rule as `validateDiscoveredKey`,
  FETCH:48-74).
- **KyPost's check on write:** the address is in `provenAddresses(sub's account)` (PQC:227-266)
  and claimed by exactly one account. That is the same "two claimants serve nothing" rule as
  PUB:274-296 and PQC:205-209.
- **Conflict.** A write for an address held by another `sub` sets the row to `conflict`. A
  conflict row answers as a miss on every read and raises a staff alert. It never takes the
  newer writer's key.
- **Public feed:** `GET /api/suite/v1/key-directory/public?since=&cursor=&limit=` pages
  `{domain, hu, public_certs, revision, expires_at}` for `public` rows in `live` state, plus
  `{domain, hu, revision, removed: true}` deletions. Same pattern and ETag as `org-domains`. It
  carries no separate `address`, `sub` or `org_id`. The certificates' User IDs name the address,
  which the user published. Cells keep the result in memory only.

### Lookup endpoint

Client → caller's cell KyPost:

`POST /api/pgp/directory/lookup` `{"address": "bob@example.com"}`

- **Auth:** `withMailAuth`, and the request must come from a paired device of the account
  (`deviceAuthFromRequest`, `device_auth.go:116`) or a browser session with a completed step-up
  in the last 12 hours. MCP agent tokens are refused. (Question 6.)
- **The rule lives in the resolver, not only on this route.** The new tier runs inside the
  shared resolver, so every route that builds a `keyResolver` could reach it. Today those routes
  are `pgp_keyserver.go:167`, `pgp_resolve_handler.go:94` (`POST /api/pgp/recipients/resolve`,
  ordinary session) and `server_mail_send.go:850`.
  - `keyResolver` gets an `internalLookup` field, which defaults to false. One helper sets it from
    the request's authentication: a paired device, or a session step-up in the last 12 hours, and
    never an MCP token.
  - Every one of those call sites builds its resolver through that helper.
  - Daemon paths, such as scheduled sends and retries, have no request, so they never query the
    directory. They use only what the user's client already pinned.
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
- KyIdentity rate limits on `sub` and on `sub`'s org (below). It answers `{"certs": "…"}` (the row's `internal_certs`) for an
  `internal` row in `live` state whose org is not the caller's own, and `{"certs": null}` for
  everything else.

**One shape for every miss.** No key, not opted in, `public` only, conflict, tombstone,
suspended, unknown address, and the caller's own org (same-org stays on PQC) all return the same
200 `{"certs": null}`, after the same single indexed read. KyPost passes it on as
`{"found": false}`. The caller's own org is a miss so that this route cannot become a second,
weaker same-org path.

### Who may query

- **A signed-in Krotri user** in a hosted org that is not suspended, on a paired device as above,
  for their own compose or contact view.
- **Apps on a user's behalf:** only KyPost, as the `kypost` client, always naming the user's
  `sub`. Other suite apps (KyMessages, KyDrive) get no access in this design. Adding one later
  means adding its client to the lookup allowlist, with the same `sub` rule. (Question 7.)
- **Staff accounts and the single-tenant `default` org** get no access.

### Rate limits

Enforced in KyIdentity, so a user's budget is the same however many cells or replicas they hit.
Shared across replicas, as SD:16-17's per-client limit already is. Proposed numbers (Question 8):

| Key | Burst | Sustained | Why |
|---|---|---|---|
| Per `sub`, all lookups | 50 | 200 / day | Covers composing to many new external-org colleagues in a day. |
| Per `sub`, misses | 20 | 50 / day | Enumeration is mostly misses; real users mostly hit, because they write to addresses they were given. |
| Per org, misses | 200 | 10 × members / day | Stops a large org from pooling member budgets for a sweep. |

- **Over the limit:** KyPost gets 429 and shows "try again later". The limit is not a miss, so the
  caller can tell they were limited, which reveals nothing about any address.
- **A sweep is impractical.** Fifty misses a day per user, and ten per member per org, against a
  space of every possible local part.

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
- **Gap:** KyIdentity, or a compromised owning cell, can substitute a key for a first-time
  correspondent. TOFU limits that to correspondents with no pin. The same holds for public WKD
  today, and for every WKD on the internet.
- **Closing it:** add a `kypost.pgp` KT kind keyed by address. The owning cell submits each
  published certificate set. KyPost clients that verify KT (the native apps first) refuse an
  internal answer without a cosigned inclusion proof that matches. Public WKD clients outside
  Krotri cannot verify KT, so this protects only the internal path. (Question 10.)

### Resolver ladder changes

New order in `resolveRecipient` and `keyResolver.resolve` (RES:227-294, PQC:141-161):

1. **Pinned contact key** (`verified`): unchanged. No lookup runs.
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
     all-cells domain table (brookweed's export);
   - the address is not in the sender's own org.

   KyPost never sends an outside address to KyIdentity. The answer passes `wkdCertificates` and
   `pickWKD` exactly like a WKD answer: TOFU-pinned as source `internal`, unverified, and refused
   as `key_changed` when a pin disputes it. v6 is chosen when the sender can use it, as for WKD
   (RES:276-283).
4. **Public WKD**: unchanged. For a Krotri-domain address it runs only when step 3 missed. Most
   such addresses will have no public row, so the step costs one fetch, which is cheap and needs
   no special case.
5. **Keyserver** (`keyserver_confirm`): unchanged.

- **Trust tier:** `internal` ranks with `wkd`. It is auto-used and TOFU, never `verified`: it is
  authenticated by Krotri's infrastructure, not by the user's own eyes.
- **Key change:** an `internal` answer whose fingerprint differs from a pin is `key_changed` and
  refused, as today. A user who rotates keys gets `key_changed` warnings at their correspondents,
  which is the intended TOFU signal.

### Audit and logs

- **KyPost:** no per-lookup log line. It counts metrics by outcome (`hit`, `miss`, `limited`) and
  carries no address, `hu` or `sub`. An address never appears in logs (the `backend/AGENTS.md:24`
  rule, already applied to WKD errors).
- **KyIdentity:** lookups are not audited per call, matching `GET /api/suite/people` (SD:66-67).
  It writes one audit row per directory *write* (opt-in, opt-out, key change, conflict) in the
  org's audit log, carrying `sub` and the fingerprints, never the address. Rate-limit rejections
  increment a counter per `sub`. Crossing a threshold writes one audit row carrying the `sub`, so
  staff can see an enumeration attempt without anyone logging what was looked up.

## 4. Threat model

| Threat | Defence | Residual |
|---|---|---|
| **Enumerating public WKD** by dictionary over `hu` | Opt-in only, per-client and per-cell limits, hashed IP keys | WKD is guessable by design for opted-in users. Users are told at opt-in. |
| **Enumerating the internal directory** | Exact address only, `sub`-bound and org-bound budgets in KyIdentity, misses counted separately, threshold audit | A patient insider learns about 50 addresses a day, and only that they opted in internally. |
| **Existence oracle** (status, body, headers, timing) | One code path and one answer for every miss. The public path makes no blocking call. The internal path does one indexed read for hit and miss. Tests compare bytes and assert no I/O. | Network jitter swamps the hit/miss difference, and a hit reveals the key anyway. |
| **Cross-org privacy** | `internal` rows are never in a feed. Lookups are by named `sub`. Own-org answers a miss. The org policy can forbid. | KyIdentity learns which Krotri addresses a user looks up. It already knows the directory. No log keeps it. |
| **Key substitution** by a hostile writer | KyPost proves the address. KyIdentity checks the UID. Writes are bound to the cell that homes the org (per-cell credential). Conflict serves nothing. TOFU pins. | A compromised KyIdentity, or the owning cell for its own orgs, can serve a wrong key to a first-time correspondent until KT (gap above). |
| **Opt-out races** | Remove before success, monotonic revision, 48-hour lease renewed daily, 60 s feed, 300 s cache | A lookup in flight during opt-out can still return the key once. Pinned copies stay with correspondents. |
| **DoS** | Public: in-memory answers, per-client and per-cell caps, no fan-out. Internal: KyIdentity limits before any read. | A large botnet can push the public path to its 429 cap. Mail is unaffected. |
| **Hosted logging rule** | No per-request KyPost logs. `iphash` limiter keys. Traefik `ClientHost` dropped. | None known. |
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
| 1 | KyIdentity-server | Per-cell directory-writer credentials bound to `KY_CELLS`, `key_directory` table, write, public feed and lookup routes, limits, cleanup on erase, org deletion, domain state and suspension, org policy, audit | brookweed's domain table |
| 2 | KyPost-Server | Hosted opt-in fields `HostedPublishPublic` and `HostedPublishInternal`, set only by `PUT /api/pgp/directory/opt-in` (step-up to turn on, none to turn off) (legacy `PublishWKD` ignored in multi mode), org policy read, `provenAddresses` for publication, writer with revision, pending retry and daily reconcile, deletion hooks, `iphash` limiter keys | 1 |
| 3 | KyPost-Server | Public snapshot (feed poller, 10-minute staleness gate) and multi-mode `handleWKD` from the snapshot, identical misses, per-cell miss cap | 1 (independent of 2) |
| 4 | KyPost-Server | `POST /api/pgp/directory/lookup`, the `internal` tier, ladder reorder, contact source `internal` | 1, 2 |
| 5 | ky-kubernetes | `openpgpkey.krotrimail.com` and `wkd.<region>.krotrimail.com` routes, certificate push for custom `openpgpkey.<domain>` names, delegated `acme.krotrimail.com` zone, drop `ClientHost`/`ClientAddr` from the access log | 3 |
| 6 | KyPost-Server frontend and native clients | Two switches in Settings › Encryption, the opt-in explainer (guessable, durable, not revocation), the pending state, the domain DNS checks in custom-domain setup | 2 |
| 7 | KyIdentity-server web | The org policy control in the admin UI | 1 |

PRs 2 to 4 stay separate because they can be reviewed independently. Each is branched from
`main`, not stacked, except where the table says it depends on another PR's merged contract.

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
    session and no recent step-up (and with an MCP token), make **no** KyIdentity call for an
    internal-only cross-org address. With a paired device they make exactly one. A fake KyIdentity
    counts the calls. Mutation: default `internalLookup` to true, and the test fails;
  - the ladder order in multi mode, and a single-tenant install with two local accounts and a WKD-published recipient resolving exactly as today (golden);
  - an outside domain never reaches KyIdentity;
  - an `internal` answer that disputes a pin is `key_changed`;
  - the v6 choice;
  - a suppressed address does no lookup.
- **Logs:** the existing `vocabulary_test.go` and AST log-privacy tests cover the new code. A new
  test greps every log line emitted during the suites above for the test addresses and their
  `hu`.
- **End to end on heuc1 (staging):**
  - opt in, fetch with `gpg --locate-keys --auto-key-locate clear,wkd` from outside, opt out, and
    see the miss within 6 minutes;
  - a second org on the cell looks up the first, and gets a miss before opt-in and a hit after;
  - a custom staging domain with both CNAMEs gets a certificate and serves.

## 6. Open questions for the owner

1. **Org admin role.** May an org admin only forbid publication (the recommendation), or also
   opt members in?
2. **Self-hosted default.** Keep `PublishWKD` on by default for single-tenant installs (the
   recommendation, which keeps self-hosted output byte-identical), or flip it to opt-in
   everywhere?
3. **Defaults.** Both hosted scopes off by default. This design follows the 18 Dec decision;
   please confirm that it applies to the internal scope too.
4. **Custom-domain TLS.** Delegated DNS-01 (a second customer CNAME, the recommendation) or
   HTTP-01 on demand in each cell (one CNAME)?
5. **Residency.** May a public key published by a user in one region be served by cells in
   another region? Every cell's snapshot holds the published certificates, including the address
   in their User IDs. (The recommendation is yes: it is data the user published. The alternative is
   region-scoped snapshots and a regional `openpgpkey` name per region, which `krotrimail.com`
   cannot have.)
6. **Who counts as verified.** Paired device, or browser session with a step-up in the last 12
   hours? Should browser-only users get internal lookups at all?
7. **Other apps.** Should KyMessages or KyDrive be allowed internal lookups on a user's behalf
   later, or is it KyPost only?
8. **Rate limits.** The per-`sub`, per-miss and per-org numbers in the table above.
9. **Per-cell credentials.** This design requires KyIdentity to issue each cell deployment its own directory-writer credential (PR 1). The directory stays off until it exists. Should the same per-cell credential later replace the shared `kypost` credential on other suite write routes too?
10. **Key transparency.** Is it acceptable to launch the internal directory without KT (the gap
    above), or must the `kypost.pgp` KT kind ship first?
11. **Same-org discovery.** Same-org PQ discovery is not opt-in today (PQC:169-225). Should it
    stay automatic inside an org, or follow the `internal` switch?
12. **Address hold.** The 13-month hold is recorded only in billing (BILL:312-314). Should KyPost
    and KyIdentity record it as their own invariant? This design relies on the hold and on
    KyPost never reusing an address.
13. **Re-confirm after a restore.** A cell restore withdraws every hosted publication until each user opts in again (fail closed, "Opting out"). Is that acceptable, or should restores be rare enough that a softer rule is worth its risk?
14. **Stale public snapshot.** When the KyIdentity feed is unreachable, should cells stop serving public WKD after 10 minutes (the recommendation: an opt-out queued during the outage is honoured within minutes), or keep serving the last good snapshot for longer (WKD keeps working through a long outage, but a withdrawn key stays public until the feed returns)?
