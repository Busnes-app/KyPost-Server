# Hosted Native Mail by Default (No IMAP Path, Same-Cell Local Delivery, Staging DNS & Render)

- **Status:** Plan (2026-12-08, launch blocker). File:line references are as of the SHAs below, written before PR 1 landed.
  - **PR 1, #847** (Section 1, multi mode requires native mail): merged as `b8b9263e`.
  - **PR 2, #848** (Section 2, same-cell local delivery): merged as `44d5e32a`. Its `deliverLocal`, not Section 2, is the authority on lock order: it re-checks the recipient under its own locks before importing.
  - **Sequencing:** until PR 2 and the Section 5 render change (ky-kubernetes #67) are both on a cell with `kypost_mx: null` (such as fsn1), every send there fails with `ErrDomainRelay` (503). The Section 4 staging test waits for both. **Deploy order:** the render change (`KYPOST_NATIVE_MAIL=true`) must reach a multi cell before any KyPost image built after `b8b9263e`, or KyPost refuses to start there.
- **Repos:** `Busnes-app/KyPost-Server` (`origin/main` @ `9f6ef6e3`), `Busnes-app/ky-kubernetes` (`origin/master` @ `492220e`)
- **Related specs:** [Tenancy design](2026-11-20-tenancy-design.md) (K2, K6, paid-before-external-send, Quotas), [Hosted receiving tier](2026-11-21-hosted-receiving-tier-design.md), [Multi-host replicas](2026-11-22-multi-host-replicas-design.md)

## Problem statement

During the owner's staging test on `fsn1` (`https://mail.staging.krotri.app`), opening hosted Mail as `yoshitest2@krotrimail.com` rendered the self-hosted IMAP setup form (`Host / Port 993 / Username / Password / SMTP`) instead of a pre-configured native `@krotrimail.com` mailbox. Five concrete gaps caused this:

1. **Multi-tenant startup allows `KYPOST_NATIVE_MAIL=false` and the UI still renders IMAP setup** (violating tenancy decisions K2 and K6, `docs/superpowers/specs/2026-11-20-tenancy-design.md:84,88`):
   - `backend/internal/config/hosted.go:44-55`, `backend/internal/config/config.go:239-247`, `backend/internal/app/app.go:154-164`, and `backend/internal/app/replica.go:203-215` permit `KYPOST_TENANCY=multi` to start or accept replica config with `KYPOST_NATIVE_MAIL=false`.
   - When `KYPOST_NATIVE_MAIL=false`, `backend/internal/api/sync_handlers.go:226-229` bypasses native allocation and creates a non-native account via `provisionDirectoryUser`.
   - `backend/internal/api/server.go:772-773` leaves `GET|PUT /api/mail-defaults` enabled in multi mode; `backend/internal/api/server_imap_config.go:23-90,147-163` relies only on route wrapping (`server.go:883-886`) without handler-level guards; and `backend/internal/api/pgp_bootstrap.go:162,191` falls back to `imap-config.json` when an account has no native assignment.
   - `frontend/src/pages/EncryptionSetupPage.tsx:93-102` renders `<EmailServer />` whenever `suggestedUserIDs.length === 0`.
   - `frontend/src/settings/sections/EmailServer.tsx:21-50` swallows the `404` from `GET /api/imap/config` (`.catch(() => undefined)`) and still renders the full IMAP/SMTP form.
   - `frontend/src/pages/settings/MailPanel.tsx:38` ("Email settings"), `frontend/src/pages/admin/ServerPanel.tsx:55` ("Default Mail Server"), and `frontend/src/admin/sections/Users.tsx:387-394,425-431` ("Mailbox" / `<AssignMailbox />`) expose external IMAP setup unconditionally.
2. **No same-cell Krotri-to-Krotri local delivery path without an SMTP relay or public MX:**
   - `backend/internal/sso/native_outbound.go:184-190` unconditionally requires `config/native-relay.json` bound to the issuer and sending the `From` domain (`mailmsg.ErrDomainRelay`, HTTP 503).
   - `backend/internal/sso/native_outbound.go:558-573` supports only external SMTP (`Mode == "direct"` public-IP MX dialing via `backend/internal/mailmsg/direct_mx.go:74-137`, or authenticated implicit-TLS SMTP relay via `backend/internal/mailmsg/domain_relay.go:149-160`).
   - Paid-before-external-send (`backend/internal/sso/native_outbound.go:364-394`, `backend/internal/sso/native_domain.go:94-109`) exempts `InternalSendDomains()` from the unpaid `403` and cell external budget, but still sends over SMTP.
3. **Live `_kypost-mail.<domain>` DNS TXT proof is required on every allocation, receive, and send:**
   - `backend/internal/sso/native_domain.go:142-144,457-538`, `backend/internal/sso/native_allocate.go:72-75`, `backend/internal/sso/native_outbound.go:113`, and `backend/internal/app/receiving.go:796` perform live `net.DefaultResolver.LookupTXT` checks and fail closed without an exact `kypost-mail-verify=<64-hex>` match.
4. **Non-native accounts created while `KYPOST_NATIVE_MAIL=false` are never converted:**
   - `backend/internal/api/native_provisioning_worker.go:75-78` skips existing accounts with empty `NativeMailboxIssuer`/`NativeMailboxSource`.
   - `backend/internal/users/users.go:1514-1516` (`PublishPreparedSSOUser`) returns `ErrSSOSubTaken` for an existing account with the same `(issuer, subject)`.
   - `backend/internal/api/sso_handlers.go:841-844` refuses OIDC sign-in for unallocated native accounts instead of provisioning on login.
5. **`ky-kubernetes` couples `KYPOST_NATIVE_MAIL=true` to dedicated 14 GiB public-IP MX nodes (`kypost_mx`):**
   - `ky-kubernetes/cell/apps/render.py:447` defaults `KYPOST_NATIVE_MAIL` to `"false"`.
   - `ky-kubernetes/cell/apps/render.py:536-556` turns on `KYPOST_NATIVE_MAIL`, `KYPOST_NATIVE_RECEIVING`, `KYPOST_RECEIVING_RSPAMD`, and `Deployment/kypost-receiving` only when `c["kypost_mx"]` is non-null.
   - `ky-kubernetes/cell/apps/render.py:210-238` (`check_mx`) requires dedicated non-app nodes with global public IPv4 addresses and a pinned `kypost-maddy` image (`render.py:1290`), and adding 2x `kypost-receiving` pods (pool 4 each) requires raising PgBouncer's `kypost` pool from 52 to 60 (`ky-kubernetes/scripts/check-cell-db-sizing.py:16-18,71-74`).

---

## 1. Hosted cell native-mail enforcement (no IMAP path ever)

### Backend startup & replica gates
- **`backend/internal/config/config.go` (`CheckEnv`, lines 239-247):** When `mode == TenancyMulti` (after the `!MultiTenantBuild` release gate so release builds keep returning `ErrMultiTenancyUnavailable` as asserted by `scripts/check-release-image.sh:38`), parse `NativeMailEnabled()`. Refuse startup with `"KYPOST_TENANCY=multi requires KYPOST_NATIVE_MAIL=true"` whenever `KYPOST_NATIVE_MAIL` is unset, `false`, or invalid. `CheckEnv` runs only on the server path (`backend/internal/app/app.go:134`), after `receiving` (`app.go:80`) and `migrate-native` (`app.go:107`) have already returned, so MX hosts never reach it. Landed in #847 (see Status).
- **`backend/internal/config/hosted.go` (`HostedCommand`, lines 44-55):** For server invocations (`len(args) == 0 || strings.HasPrefix(args[0], "-")`) and `accept-replica-config`, refuse unless `NativeMailEnabled()` is `true`. Leave `receiving` and `migrate-native` exempt because stateless MX hosts (`docker-compose.mx.yml:21-29`) run `receiving` commands without `KYPOST_NATIVE_MAIL`.
- **`backend/internal/app/app.go` (`Run`, lines 154-164):** Belt-and-suspenders check immediately after `config.NativeMailEnabled()`: refuse when `tmode == config.TenancyMulti && !nativeMail`.
- **`backend/internal/app/replica.go` (`runAcceptReplicaConfig`, lines 203-215):** Refuse accepting shared replica config with `KYPOST_NATIVE_MAIL != true` when `KYPOST_TENANCY=multi`.
- **Single-tenant invariance:** When `KYPOST_TENANCY` is unset or `single`, `KYPOST_NATIVE_MAIL` remains opt-in and single-tenant installs stay byte-for-byte unchanged.

### Backend API & runtime IMAP refusal (K6)
- **`backend/internal/api/server.go:772-773`:** Wrap `GET /api/mail-defaults` with `s.withAuth(s.offInMulti(s.handleMailDefaults))` and change `PUT /api/mail-defaults` from `withPlatformAdmin` to `s.withRefusedAdmin(s.handleMailDefaults)` (404 in multi mode; customer non-admin still gets 403 on PUT per `tenancy_staff.go:30-34`).
- **`backend/internal/api/server_imap_config.go:23-90,147-163`:** Keep `s.offInMulti` on `/api/imap/config` and `/api/imap/test` (`server.go:883-886`) AND add a direct `if s.multiTenant() { http.NotFound(w, r); return }` guard at the top of `handleIMAPConfig`, `handleIMAPTest`, and `handleMailDefaults` so no direct caller or route refactor can expose them.
- **`backend/internal/api/pgp_bootstrap.go:151-203`:** In `suggestedKeyUserIDs` and `accountAddresses`, return early when `s.multiTenant()` is true without falling back to `mailmsg.ReadIMAPConfigPayload`.
- **`backend/internal/api/native_mail_runtime.go:55-66`:** In `outboundMailConfig`, refuse immediately with `errNativeRelayUnavailable` when `s.multiTenant()` is true, even if a legacy account row lacks `NativeMailboxSource`.
- **`backend/internal/api/server_auth_session.go:896-924` (`handleMe`):** Emit `"nativeOnly": true` on `GET /api/auth/me` when `s.multiTenant()` is true (omitted in single-tenant mode).
- **Note on IMAP import:** `POST /api/import/imap*` (`server.go:871-873`) is the user's one-time mail migration tool *into* a native mailbox (not external-IMAP mail hosting) and stays enabled.

### Frontend IMAP removal in hosted / native-only mode
- **`frontend/src/auth.tsx`:** Add `nativeOnly?: boolean` to `AuthState`.
- **`frontend/src/pages/EncryptionSetupPage.tsx:93-102`:** When `nativeOnly` is true and `suggestedUserIDs.length === 0`, never render `<EmailServer />`; render a status notice explaining that the account's hosted mailbox address is still being provisioned (reload in a moment or contact support).
- **`frontend/src/pages/settings/MailPanel.tsx:33-38`:** When `nativeOnly` is true, omit the `{ id: "email-server", label: "Email settings" }` tab and drop "Your mail server" from the lede.
- **`frontend/src/settings/sections/EmailServer.tsx:21-50,111-205`:** Defense in depth: when `nativeOnly` is true OR `GET /api/imap/config` returns `HttpError` 404, never render the IMAP/SMTP form or Test/Save/Delete controls; show a read-only notice that the mailbox is managed automatically.
- **`frontend/src/pages/admin/ServerPanel.tsx:55` & `frontend/src/admin/sections/MailDefaults.tsx`:** Omit the "Default Mail Server" tab in `nativeOnly` mode; in `MailDefaults`, refuse to render the form when `nativeOnly` is true or `GET /api/mail-defaults` returns 404.
- **`frontend/src/admin/sections/Users.tsx:387-394,425-431`:** Hide the per-user "Mailbox" button (`<AssignMailbox />`, backed by K6-refused `/api/users/{id}/imap-config`) when `nativeOnly` is true.

---

## 2. Same-cell native-to-native local delivery (no SMTP)

### Goal
Allow any native account in a cell to send mail to any active native address in the **same cell** (primary address, admin alias, `+tag` plus address, or active masked address on an established domain in `native-domains.json`) **without** requiring `config/native-relay.json`, an external SMTP relay, or public MX reachability, while preserving every security, encryption, quota, and billing invariant.

### Outbox & transport design (`backend/internal/sso/native_outbound.go`, `backend/internal/mailbox/outbox.go`)
1. **Per-delivery local marker (`mailbox.OutboundDelivery`):**
   - Add `Local bool` (`json:",omitempty"`) to `mailbox.OutboundDelivery` (`backend/internal/mailbox/outbox.go:74-77`). Existing serialized jobs omit it and behave identically.
   - Define a fixed 36-character sentinel generation `LocalDeliveryGeneration = "00000000-0000-0000-0000-000000000000"` so pure-local jobs satisfy `outboundID(job.RelayGeneration)` (`outbox.go:104`) without requiring `native-relay.json`.
   - Use `cryptutil.LoadOrCreateKey(s.keyPath())` for `native-relay.key` (already a required `provisionedKeys` entry in table mode at `backend/internal/app/documents.go:230`, and created lazily in single mode).
2. **Recipient classification at enqueue (`NativeOutbound.queue`, `native_outbound.go:297-360`):**
   - `checkExternal` (`native_outbound.go:308,364-394`) runs **first** on the complete recipient list:
     - Unpaid hosted orgs (`external_send: "none"`) are still refused `403 external_send_blocked` if **any** recipient is outside `s.Domains.InternalSendDomains()`.
     - Unpaid hosted orgs sending exclusively to established Krotri domains (`krotrimail.com`) pass `checkExternal`, incur zero external cell budget (`spendCellBudget` skips when `len(external) == 0`), and still pass `admitHostedJob` (ordinary per-account/per-org quotas: 20/hr, 100/day) and `CheckSafety` (`outboundscan`).
   - Under `withAuthority`'s shared `native-domains` + `sso-lifecycle` fences, inspect each recipient `rcpt`:
     - If `AddressDomain(rcpt)` is an **established** domain in `current.Domains` AND `r.Address(rcpt)` (or `r.Address(PlusBase(rcpt))`) resolves to a mailbox record owned by `current.Issuer` in this cell's ledger: classify `rcpt` as **local** (`Local: true`), split into its own single-recipient `OutboundDelivery`.
     - Otherwise (external domain, OR an established domain whose address is not in this cell's ledger — e.g. another cell in a multi-cell deployment): classify as **remote** (`Local: false`).
   - **Relay requirement:**
     - If **all** deliveries are `Local: true`: `native-relay.json` is **not required**. Set `job.RelayGeneration = LocalDeliveryGeneration`. 
     - If **any** delivery is `Local: false`: require `native-relay.json` bound to `current.Issuer` with `relay.Sends(fromDomain)` exactly as today (`native_outbound.go:184-190`), and use `relay.Generation`.
     - **Either case:** `job.Independent` is true when the job has a remote slot and `relay.Mode == "direct"`, or has a local slot and more than one delivery (`native_outbound.go:404`), so one full or blocked recipient never blocks another.
     - If an address on an established domain is **not** in this cell's ledger AND no relay is configured, enqueue fails cleanly with `mailmsg.ErrDomainRelay` (cannot route off-cell without an outbound relay).
3. **Lock-free handoff in `NativeOutbound.deliver` (`native_outbound.go:558-624`):**
   - `deliver()` runs **after** `withAuthority` has released all sender locks (domain, settings, directory, users, sender mailbox). Therefore, local delivery into the recipient's mailbox **cannot deadlock**, including on self-send (`alice@krotrimail.com` -> `alice@krotrimail.com`).
   - When `c.delivery.Local` is true, `deliver()` calls `s.deliverLocal(ctx, c, raw)` instead of SMTP (`deliverDirect` / `DeliverID`), and skips SES config-set stamping and `recordSESMessage`.
   - `deliverLocal` order, as built in #848 (`backend/internal/sso/native_local_delivery.go`). Locks are taken in canonical order (`domain -> settings -> directory -> users -> recipient mailbox`). Sorting runs before any fence, and the org pool is charged last, just before import:
     1. **Restore hold:** `RequireNativeRestoreReleased(s.StateRoot)`.
     2. **Fresh recipient domain DNS proof:** `s.Domains.VerifyDomain(ctx, rcptDomain)` before taking locks (DNS failure -> retryable 451; domain removed/retired -> permanent 550).
     3. **Pre-seal sorting (before any fence or pool charge):**
        - Call `mailbox.Sort(ctx, recipientOwner, raw)` outside the authority fences and pass `mailbox.WithVerdicts(ctx, verdicts)` when a sorter is installed (matches `app/receiving.go:1380-1396`).
     4. **Recipient address & mailbox admission (under shared domain -> settings -> directory -> users fences):**
        - Re-verify `rcptDomain` is established in `current.Domains` and matches `proof`, and `settings.Enabled && settings.IssuerURL == current.Issuer`.
        - Resolve `x, tagged` via `r.Address(rcpt)` / `r.Address(PlusBase(rcpt))`; require `x.State == "active"`, `x.Mailbox != ""`, and `life.admitNativeMailbox(...)` succeeds (user active, non-admin, issuer/subject/storage valid, mailbox active). Any inactive/disabled/reserved/missing address or disabled mailbox -> permanent **550** (never falls back to SMTP).
        - Check `config.LoadUserSettings(config.UserSettingsPath(s.ConfigDir, recipientUserID)).RefusesAddress(x.Address, tagged, now)` (paused/expired masked address or refused `+` tag) -> permanent **550**.
        - Validate message size against `recipientAssignment.Limits.MessageBytes` (too large -> permanent **552**) and `mailbox.ImportValid(raw, recipientAssignment.Limits.MessageBytes)` (invalid MIME -> permanent **550**).
     5. **Personal & org sender blocks (`ingress.Store.BlockedMailboxes`):**
        - Store lookup: in multi-tenant Postgres mode check the catalog (`dbbackend.Exists` on `ingress.db`, as `receiving.go` does), never the replica-local `receiving` directory, which is ephemeral. A store that exists but cannot be opened or read gives a retryable **451** and no import. Skip the check only when the store was never created anywhere.
        - If `LocalBlocks` (backed by existing `ingress.db`, if initialized) reports that the recipient or recipient's org has blocked `c.from` / `raw`: record the drop and return `nil` (accepted) before any pool charge, without importing into the recipient's mailbox, matching `receiving.go:1094-1105` so blocked senders learn nothing.
     6. **Recipient org receiving gate, cell check, and org storage pool (`tenancy.Gate.ReceiveLocal`):**
        - In multi-tenant mode (`s.Orgs` implements the receiving gate):
          - Look up recipient org (`tenancy.SubjectOrg`), attach `dbbackend.WithOrg(ctx, recipientOrg)` so S3 object storage and org-scoped DB reads target the **recipient's** org.
          - Staff org bypasses cache and pool; otherwise require `recipientOrg != ""` and `tenancy.LookupOrg`:
            - Cell check: if `Cells` is set and recipient org's `HomeRegion` is not in `Cells` -> permanent **550**.
            - `o.Receiving()`: `ReceiveUnknown` (`deletion_scheduled`, `deleted`) -> permanent **550** (owner decision: mail during scheduled deletion gets 550 and is lost); `ReceiveDefer` (`suspended`, `disabled`, stale cache) -> retryable **451**.
            - Org storage pool: `tenancy.ReserveMail(ctx, db, []tenancy.MailReservation{{Org: recipientOrg, Bytes: int64(len(raw)), Limit: o.Quotas.StorageBytes}}, now)`: `PoolMailTemporary` (3-day grace window past cap) -> retryable **452**; `PoolMailRefuse` (hard stop) -> permanent **552**; `PoolMailAllow` -> continue.
     7. **Atomic import with E2EE incoming encryption & per-mailbox quota (`recipientBox.Import`):**
        - Reserve gateway identifier `"native-local"` in `backend/internal/tenancy/gateways.go:25` (`ReservedGateways`) so no external MX pin can ever spoof local delivery receipts.
        - Call `recipientBox.Import(ctx, mailbox.Receipt{Gateway: "native-local", Delivery: c.id + ":" + strconv.Itoa(c.sequence), Sender: c.from, Recipients: []mailbox.Recipient{{Address: x.Address, Generation: x.Generation}}, Folder: "INBOX"}, bytes.NewReader(raw))`.
        - Inside `mailbox.Store.append` (`backend/internal/mailbox/store.go:443-560`), this automatically:
          - Runs `s.sealIncoming(ctx, raw)` -> `processor.IncomingSeal` (`app/app.go:289`), encrypting plaintext mail to the recipient's PGP key (and shared mailbox members) while holding the incoming key lock through commit; preserves already-encrypted client PGP payloads; for keyless multi-tenant accounts sets `atRest = true` (`store.go:457`) sealing body to S3 and subject under the recipient org's key; fails closed on `mailbox.ErrNoSeal` (451) or `mailbox.ErrSealTooLarge` (permanent 552, never stores plaintext).
          - Enforces recipient's per-mailbox quota (`Usage.Fits`, `store.go:499-501`, `ErrCapacity` -> retryable 452) and single-tenant disk reserve.
          - Commits `(gateway="native-local", delivery="<jobID>:<seq>", envelope, digest, message_id)` atomically in `receipts` so crash replays are idempotent and never duplicate mail.
        - The idempotent receipt check runs before the org pool charge, and a failed import calls the reservation's `release()`, so a retry is never charged twice.
     8. **Sender outbox finalization:**
        - Back in `deliver()`, `CompleteOutbound` marks slot `c.sequence` `accepted` (on `nil`), `retryable` (on 4xx `*textproto.Error`), or `failed` (on 5xx `*textproto.Error`), and `FileOutboundSent` files the sender's `Sent` copy once accepted.

---

## 3. Staging path for `_kypost-mail.<domain>` DNS TXT proof

### Why no DNS bypass flag
Every allocation (`backend/internal/sso/native_allocate.go:72-75`), receive (`backend/internal/app/receiving.go:796`), and send (`backend/internal/sso/native_outbound.go:113`) calls `NativeDomainStore.VerifyDomain` (`backend/internal/sso/native_domain.go:457-538`) via live `net.DefaultResolver.LookupTXT` (`native_domain.go:142-144`). Adding a runtime bypass flag to hosted builds would weaken the domain-ownership trust boundary. Instead, staging should publish a real DNS TXT record — which has **zero effect** on `krotrimail.com` MX routing (`mxext{1..4}.mailbox.org`).

### Exact DNS record the owner must add (Option A: production apex `krotrimail.com` — not recommended)

> **Warning:** the staging issuer would hold KyPost's ownership proof for the production mail domain, so staging could allocate any `@krotrimail.com` local part and any relay set up there would be authorised to send as it. Prefer Option B below. If Option A is used, removing the staging TXT value before production launch is a required step.
1. **Prerequisite on `fsn1` (after rollout of native-mail-on):** Clear the stale Dec 1 native documents bound to `https://id.staging.zentri.test` (`config/native-domains.json`, `config/native-domain.json`, `config/native-relay.json`, see Section 4), then call `PUT /api/admin/mail-domain` with `{"domain": "krotrimail.com"}` (using a staff admin session). KyPost generates and returns the 64-hex verification token `<TOKEN>`.
2. **Exact public DNS record to publish in the `krotrimail.com` zone:**

| Field | Exact value |
|---|---|
| **Type** | `TXT` |
| **Name (FQDN)** | `_kypost-mail.krotrimail.com.` (relative label `_kypost-mail` in zone `krotrimail.com`) |
| **Value** | `kypost-mail-verify=<64-hex-token-from-kypost>` |
| **TTL** | `300` |

3. **Do NOT touch:** `krotrimail.com` `MX`, `SPF`, `DKIM`, or `DMARC` records. Publishing `_kypost-mail.krotrimail.com` TXT proves domain ownership to KyPost without altering internet mail delivery for `krotrimail.com`.
4. **Verify & align KyIdentity:**
   - Call `POST /api/admin/mail-domains/krotrimail.com/verify` (confirms live DNS TXT and marks `krotrimail.com` `established: true`).
   - Confirm `krotrimail.com` is in KyIdentity's `PUT /api/admin/suite-settings/email-domains` (read by `sso/native_allocate.go:64-70,169-185` via `GET /api/suite/email-domains`).

### Default (Option B: isolated staging subdomain; owner chose this on 8 Dec)
If the owner prefers not to put a staging token on the apex `krotrimail.com` zone, configure `staging.krotrimail.com` as the staging suite email domain in both KyIdentity and KyPost and publish:
- **Type:** `TXT`
- **Name (FQDN):** `_kypost-mail.staging.krotrimail.com.`
- **Value:** `kypost-mail-verify=<64-hex-token-from-kypost>`
- **TTL:** `300`

*Each production mail domain carries only the production issuer's token. Before production launch, query `_kypost-mail.krotrimail.com` from a public resolver and confirm it returns only that token; if Option A was used for staging, remove the staging value first. Option B needs no such cleanup.*

---

## 4. Handling non-native accounts created before native mail was enabled

### Why automatic in-place conversion is intentionally refused
- `backend/internal/api/native_provisioning_worker.go:75-78` explicitly skips existing accounts where `NativeMailboxIssuer == "" && NativeMailboxSource == ""` so single-tenant IMAP accounts and administrators are never silently converted.
- `backend/internal/users/users.go:1514-1516` (`PublishPreparedSSOUser`) returns `ErrSSOSubTaken` if an account already exists for `(issuer, subject)`.
- In multi-tenant mode, `kypost_tenancy.user_orgs` and `users.User.OrgID` are write-once (`docs/superpowers/specs/2026-11-20-tenancy-design.md:85`), and a non-native account has no prepared `kypost_native_authority.accounts` row, no `kypost_native_authority.addresses` row, and no mailbox schema.
- Once PR 1 (#847) lands (multi mode refuses `KYPOST_NATIVE_MAIL=false`), **no new multi-tenant deployment can ever create a non-native account again**.

### Staging procedure for `fsn1` (Option B, owner's choice)
With `kypost` and `kypost-daemon` scaled to `0` (replicas stopped, matching `accept-replica-config`):
1. **Clear stale Dec 1 native config docs** bound to the retired issuer `https://id.staging.zentri.test` (which otherwise block `PUT /api/admin/mail-domain` with `409 ErrNativeDomain`, `backend/internal/sso/native_domain.go:404-406`, `backend/internal/api/native_domain_handlers.go:56-62,138-145`):
   - Delete `config/native-domains.json`, `config/native-domain.json`, and `config/native-relay.json` from `kypost_volumes.documents`.
2. **Accept the native-mail config and start:** run `kypost-server accept-replica-config` (rendered `--accept-job kypost`) with `KYPOST_NATIVE_MAIL=true` (ky-kubernetes #67). Then start `kypost` and `kypost-daemon` on an image that contains #848.
3. **The staging mail domain:** add `staging.krotrimail.com` to KyIdentity's suite email domains (`PUT /api/admin/suite-settings/email-domains`). Configure it in KyPost (`PUT /api/admin/mail-domain`) to get the token. The owner publishes `_kypost-mail.staging.krotrimail.com` TXT (Section 3, Option B). Then verify with `POST /api/admin/mail-domains/staging.krotrimail.com/verify`. **Never** verify the apex `krotrimail.com` on staging.
4. **Staging sign-ups:** set staging billing's `ZB_TRIAL_MAIL_DOMAIN=staging.krotrimail.com`, so a normal staging sign-up creates `name@staging.krotrimail.com`. The customer never picks a domain. Within a minute, `StartNativeProvisioning` (`backend/internal/api/native_provisioning_worker.go:143-178`) allocates the native mailbox.
5. **`yoshitest2@krotrimail.com`** is on the apex, so staging never provisions it. Leave it, or delete it in KyIdentity.

**Option A only (not chosen):** verify the apex instead in step 3, and reset the old account before step 2:
  - **Reset the non-native staging account `yoshitest2@krotrimail.com`** (`id = 0b392295-b322-42e1-982b-a41b7a9e9aff`, `subject = 77464843-577a-4862-86b5-d21b016c3e17`):
     - Pre-check (read-only): confirm `kypost_native_authority.accounts` and `kypost_native_authority.addresses` have **0 rows** for this subject, and `kypost_volumes.accounts` holds only the non-native row (`native_mailbox_source = ''`).
     - Delete the stale non-native rows for `0b392295-b322-42e1-982b-a41b7a9e9aff` from `kypost_volumes.accounts`, `kypost_tenancy.user_orgs`, `kypost_volumes.documents` (`path LIKE 'users/0b392295-b322-42e1-982b-a41b7a9e9aff/%'`), and any sessions in `kypost_state.sessions` for that user ID.
     - **Keep** `kypost_native_authority.directory` (which already holds `revision = 2`, `active = 1`, `emails` with `type: "mailbox"` = `yoshitest2@krotrimail.com`) and `kypost_tenancy.subject_orgs` (`org_id = 90c158cc-4789-4227-a4cf-3f87eda5c879`) untouched.

---

## 5. `ky-kubernetes` render change (native on without MX nodes; receiving optional)

### Current coupling
- `ky-kubernetes/cell/apps/render.py:447`: sets `"KYPOST_NATIVE_MAIL": "false"` by default even though line 447 also sets `"KYPOST_TENANCY": "multi"`.
- `ky-kubernetes/cell/apps/render.py:536-539`: sets `KYPOST_NATIVE_MAIL`, `KYPOST_NATIVE_RECEIVING`, and `KYPOST_RECEIVING_RSPAMD` to `"true"` only inside `if c["kypost_mx"]:`.
- `ky-kubernetes/cell/apps/render.py:546-556,210-238,1290,1298-1307`: `c["kypost_mx"]` additionally mandates 1–4 dedicated non-app MX nodes with global IPv4 addresses, a pinned `kypost-maddy` image, 2x `kypost-receiving` pods (+8 DB sessions, requiring PgBouncer `kypost` pool `52 -> 60` per `scripts/check-cell-db-sizing.py:16-18,71-74`), and `--receiving-init`.

### Required change in `ky-kubernetes`
1. **`cell/apps/render.py:447`:** Change `"KYPOST_NATIVE_MAIL": "false"` to `"KYPOST_NATIVE_MAIL": "true"` unconditionally in `specs["kypost"]["env"]` (which `specs["kypost-daemon"]` inherits at line 544). Every multi-tenant hosted cell now runs native mail by default, matching K2 and KyPost's new startup enforcement.
2. **`cell/apps/render.py:536-539`:** Keep external SMTP receiving optional when `c["kypost_mx"]` is `null`:
   ```python
   if c["kypost_mx"]:
       # Shared replica settings for external SMTP receiving (stop-all accept).
       specs["kypost"]["env"].update({"KYPOST_NATIVE_RECEIVING": "true",
                                      "KYPOST_RECEIVING_RSPAMD": "true"})
   ```
   When `kypost_mx` is `null` (such as `cell/apps/cells/fsn1.json:31`):
   - `kypost` and `kypost-daemon` run with `KYPOST_TENANCY=multi` and `KYPOST_NATIVE_MAIL=true`.
   - `KYPOST_NATIVE_RECEIVING` remains unset/`false`, `kypost-receiving` and `kypost-mx-*` are not rendered, no `kypost-maddy` image pin or dedicated 14 GiB MX nodes are needed, and PgBouncer stays at 52 sessions (`48 API + 4 daemon`).
   - Same-cell `@krotrimail.com` -> `@krotrimail.com` mail works immediately via Section 2's local delivery.
   - When a cell later adds `kypost_mx` for internet SMTP receiving (and raises PgBouncer's `kypost` pool to 60), `KYPOST_NATIVE_RECEIVING=true`, `KYPOST_RECEIVING_RSPAMD=true`, `kypost-receiving`, and `kypost-mx-*` turn on automatically as before.
3. **Tests in `ky-kubernetes`:** Update render assertions to verify `KYPOST_NATIVE_MAIL == "true"` even when `kypost_mx` is `null`, while `KYPOST_NATIVE_RECEIVING` and `kypost-receiving` stay off unless `kypost_mx` is set.

---

## 6. Delivery sequence & verification gates

| PR | Repo | Scope | Key proof / revert-fail tests |
|---|---|---|---|
| **Plan PR** (draft) | `KyPost-Server` | This spec (`docs/superpowers/specs/2026-12-08-hosted-native-by-default.md`) | File:line audit against `origin/main` & `ky-kubernetes` `origin/master` |
| **PR 1** (merged `b8b9263e`) | `KyPost-Server` | Multi mode refuses startup / `accept-replica-config` without `KYPOST_NATIVE_MAIL=true`; K6 refusal on `/api/mail-defaults` + handler guards on `/api/imap/*` + no IMAP fallback in `pgp_bootstrap.go` / `outboundMailConfig`; `/api/auth/me` `nativeOnly: true`; frontend hides/blocks `EmailServer`, `MailDefaults`, `AssignMailbox`, and `/setup/encryption` IMAP form | Go unit/API tests (SQLite + Postgres) and Vitest tests that fail when each guard is reverted; `kyhosted`/`kye2e`/release build checks |
| **PR 2** (merged `44d5e32a`) | `KyPost-Server` | Same-cell native-to-native local delivery in `NativeOutbound` without `native-relay.json`, respecting E2EE incoming seal, per-mailbox & org storage quotas, paid-before-external-send, org receiving gate/cells, plus/masked addresses, sender blocks, and idempotent `"native-local"` receipts | Go unit/integration tests (SQLite + Postgres) covering pure-local without relay, unpaid trial allowed locally / blocked externally, mixed local+external, E2EE sealing + keyless at-rest sealing, quota/org-pool 452/552, deleted-org 550, blocked sender drop, self-send deadlock check, and revert-fail verification |
| **Render PR** (separate repo; **deploy blocker now that PR 1 is merged**: apply it before rolling any post-`b8b9263e` KyPost image to a multi cell, or the cell refuses to start) | `ky-kubernetes` | Set `KYPOST_NATIVE_MAIL="true"` unconditionally at `cell/apps/render.py:447`; keep `KYPOST_NATIVE_RECEIVING` / `kypost-receiving` / `kypost-mx` gated on `c["kypost_mx"]` | `render.py` + `check-cell-db-sizing.py` checks on `fsn1.json` |
