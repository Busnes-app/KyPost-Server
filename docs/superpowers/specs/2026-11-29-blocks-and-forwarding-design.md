# KyPost: sender blocks and automatic forwarding

2026-11-29 · Approved by the owner, 29 Nov 2026. This document does not enable a feature or change a launch gate.

## Starting point

Checked against KyPost `main` at `5b25e431`:

- The install-wide sender list is `ingress.SenderStore`: `ingress/blocks.go` defines its manual and automatic
  policy; single mode uses a file, multi mode uses `tenancy.db`'s `sender_blocks`. The routes in
  `backend/internal/api/server.go` under `/api/admin/receiving/blocks` are platform-admin only. The Cloudflare
  continuous Worker's signed `blockedSenders` table has a 5,000-entry ceiling. Neither list is a user
  preference.
- `backend/internal/rules` and `/api/rules` support `keyword`, `unkeyword`, `move`, `read`, `archive`, `spam`,
  `delete`, and `stop`. There is no redirect. The current **Forward** button opens a compose window for one
  message; this proposal does not change it.
- [Edge sealing](2026-11-29-edge-seal-design.md) (#780/#781) seals hosted mail in
  `receivingRuntime.commitAccept` before the ingress commit. Owner-key ciphertext is imported as-is; keyless
  mail uses org-key protection. Do not move sealing later, decrypt a stored owner copy, or change shared-mailbox
  key fan-out to implement forwarding. Hosted acceptance scans when configured; it does not yet run the complete
  edge rules/Junk/classifier path. That path is a forwarding prerequisite, not a property of current main.
- [SES feedback](2026-11-28-ses-feedback-design.md) (#778/#779) records per-account suppressions and
  account/org/cell pauses. KP-2 (#785, `backend/internal/sendadmit`) admits ordinary sends and out-of-office
  replies through one path; hosted members have a ceiling of 20 messages per rolling hour and 100 recipients per
  rolling day under org caps. A forwarding budget is independent of that ledger, not independent of reputation
  controls.
- [Tenancy](2026-11-20-tenancy-design.md) keys people by verified issuer and subject and binds each org to its
  home cell. Today's `withOrgAdmin` means **staff selecting an org**, not customer org administration. Do not
  reinterpret it or widen the platform console.

## Sender blocks

The message reader offers **Block address…** and **Block domain…** from the parsed sender, with the exact
address/domain in the confirmation. Settings → Mail → Blocked senders lists the caller's entries and supports
add and remove. Blocking is prospective, not an action on the message already open. On arrival KyPost silently
deletes the blocked recipient's delivery: no Inbox, Junk, Trash, push, auto-reply, forward, or delivery-status
notification. `250` means the receiver settled that recipient's obligation, not that it filed a copy. Existing
install-wide SMTP/Worker rejection, automatic evidence, and unblock behavior are unchanged. Unblocking admits
newly accepted mail immediately; a replay never resurrects a previously settled delivery. The UI explains that a
different block or spam control can still apply. No recovery window. Show an account-wide 30-day count in daily
buckets, including zero; no sender, subject, message ID, or address history in these buckets.

Check the trusted envelope `MAIL FROM` **or** the parsed top-level RFC 5322 `From`, not `Reply-To`, `Sender`, an
asserted `Return-Path`, or nested MIME. Match exact address or exact domain (no implicit subdomains, wildcards,
or suffix matches). Use the existing sender normalizer as the baseline: ASCII case fold, preserve non-ASCII
local parts byte-for-byte, validate and normalize domain input to canonical IDNA A-labels. Reject controls and
invalid list entries; never cut a sender address at `+`. Null envelope has no address match; a missing or
malformed From adds no match, but does not bypass a matching envelope. On valid multi-address From, any parsed
address can match; duplicate/ambiguous From fields cannot authorize forwarding. Present these as address
matches, not proof of identity. Matching needs only bounded header parsing, never body decryption.

The three levels are deny-only. Install checks run as today; then the recipient's own org and personal list
apply to that recipient's frozen obligation only. No allow override. Group primary, plus, masked and assigned
aliases by their frozen mailbox, and apply personal blocks across all of the person's owned personal mailboxes,
including additional ones. A shared mailbox address belongs to the team for this purpose: personal blocks do not
delete somebody else's copy or alter its encrypted fan-out; org and install blocks still apply. Manual personal
and org entries do not feed install-wide automatic evidence. Proposed caps: 500 personal and 2,000 org entries,
unique by `(scope, kind, canonical value)`, no eviction and no automatic expiry in v1. Users see only their list
and count. Customer org admins see their org list, not member lists or their counts. Platform admins see the
install list; no new staff access to member settings or a global list of org blocks.

For direct native SMTP, decide per mailbox after frozen route validation and before committing or reserving
mailbox storage for a blocked recipient. The DATA transaction commits a metadata-only terminal disposition for
blocked obligations alongside the other recipients' normal obligations. Reuse replay fencing; do not write a
copy, key grant, or quota charge for a blocked recipient, and do not change other recipients' delivery,
quarantine or sender-facing answers. A policy read failure is not an empty list: defer unsettled mail through
the existing retry path. At continuous Cloudflare pickup, use the authenticated frozen envelope and commit the
same disposition before deleting the digest-matched provider object; do not put tenant preferences in the Worker
table. Cloudflare already holds captured bytes until pickup and verified deletion; this is not a promise to
erase provider backups. Validate ownership before deletion; unresolved quarantine is not assigned by a block or
forwarded. A quarantine release rechecks blocks against the admitted owner and cannot create a forward. These
rules do not touch mail already accepted into a mailbox or write to an upstream IMAP provider.

## Forwarding and consent

Settings → Mail → Forwarding lets a mailbox owner verify up to three destinations. **Forward all incoming mail**
is off by default; when enabled it uses one confirmed destination and **Keep a copy in KyPost** defaults on. A
`redirect` action references a confirmed destination ID from the same account, not a new address or a
message-supplied value. It adds at most one other destination per arrival; if both select the same destination
send once. A matching redirect always keeps a local copy, even with forward-all set to no-copy and both actions
selecting the same target; decide that before deduplication. Sieve only accepts and emits the RFC 3894 `redirect
:copy` form, resolving its literal to a current owned destination on save (no bare redirect or `:list`).
Preserve normal rule order and `stop`; at most the first matching redirect applies. A final Junk/spam or delete
disposition vetoes all forwarding. **Run rules now**, IMAP polling, imports, restore, Sent, quarantine release,
and previously accepted messages never redirect. Manual run skips redirect, reports it as arrival-only, and
still runs the safe actions. Existing clients can continue to edit unrelated rules without silently dropping or
enabling a redirect they cannot display.

Verification and activation are distinct:

1. An active browser session with CSRF and fresh, exact-action password/MFA or KySignOn step-up requests one
   literal destination. Parse a single canonical SMTP mailbox, not a display name, address list, URI or
   control-bearing string. Refuse currently owned source addresses and aliases, including plus resolution. Exact
   duplicates cannot mint a new challenge. Rate-limit requests and resends by member, org, cell and a keyed
   destination tag; start at three confirmation messages per member and per destination per 24 hours, with
   separate bounded org/cell ceilings. Use fixed copy and an operator-owned support link; no requester-written
   text, message content, or provider address-probing results.
2. Send a random 256-bit, 30-minute, single-use HTTPS link to that destination. Use the configured public
   origin, not request headers; store only a hash of the token with its cell, org, owner, destination and
   revision. A neutral GET cannot consume the token (mail scanners follow links); use a fragment, remove it from
   browser history on load, and require an explicit same-origin POST from a no-store, no-referrer page without
   third-party resources. Invalid, expired, superseded, already-used, foreign-cell and no-longer-admitted
   challenges get the same response and no account data. Verify and consume atomically using database time;
   confirmation proves destination access, not the source user's identity or permission to send. A resend
   invalidates the prior challenge.
3. The source user sees **Verified, not forwarding**. Enabling a forward or adding/changing an effective
   redirect requires another exact-action step-up, current policy, and explicit acknowledgement of the warning
   below. Neither confirmation nor an org admin can enable forwarding for a member. Removal/disable revokes
   pending attempts; a replacement destination requires a new challenge and consent. Notify the owner through an
   authenticated security activity notice that isn't itself forwarded. Show the effective status and destination
   in Settings, including why policy or transport prevents activation.

## Org policy and authority

| Org policy | Effective behavior |
| --- | --- |
| Off | No verification mail, activation, or payload egress. Existing configurations remain visible as disabled. |
| Own domains only | Only an established, exclusively org-controlled domain with current proof. For KyPost-managed domains also require an active same-org destination in the authoritative ledger. A shared platform/relay domain is not proof of org ownership. |
| Allow external | May verify and forward to an address outside the org, subject to the same user consent, limits and receiving/transport qualification. A mailbox in another org is an external recipient, not an API authorization hop or a way to inspect that org. |

Recommend **Off** for Personal, Couple and Family at provisioning, with a verified org admin able to opt in to
external forwarding. This avoids an unexpected export channel for a compromised account; it does not let one
household member enroll another's mail. **Business external forwarding is off by owner decision**; recommend
**Off** rather than own domains only at provisioning, with the latter the first opt-up for a managed migration.
Even internal destinations can carry sensitive mail into a separate retention system. Missing, invalid, or stale
policy is never permissive. Single tenant: disabled until the operator qualifies a receiving/relay profile and
explicitly permits forwarding; all users still start off. KyPost consumes explicit org policy, not a billing
plan name.

Customer org mutations require current signed KyIdentity org-admin authority for the caller's stored org, a
served home cell and exact-action step-up. If no current KyIdentity role contract can supply this, keep customer
org routes off until it can. `X-Ky-Org`, a local role string, JWT fields not admitted by that contract, and
staff org selection on a customer endpoint are not substitutes. Staff may disable an unqualified cell transport,
not grant consent. Tightening policy, retiring a domain, suspending/deleting the org or member, revoking an
address, or restoring a backup must not revive old authority: compare current consent, rule and policy revisions
and frozen mailbox/source generation at acceptance and at every attempt. Pin each KyPost-managed destination to
the verified recipient and address-assignment generation, including in Allow external mode; a reassignment
requires re-verification and renewed consent. Refresh proof of externally managed destinations every 90 days;
mailbox control can change undetectably between checks. A blocked recipient or revoked setting cannot start a
new send after its mutation commits. Serialize the final check and durable begin-attempt against revoking writes
across replicas using the same authority fences, including when ingress and control rows live in different
stores. A read or lease is not authorization; the durable transition is the in-flight cutoff. Use bounded
per-org work and do not hold a database transaction over SMTP. An attempt already authorized and in flight
cannot be recalled. Loosening policy or restoring an account does not silently rearm a disabled configuration or
replay pending work. Audit actor, scope, opaque destination ID, before/after mode or revision, time and outcome
for create, resend, confirm, activate, change, disable, suppression and policy change. Members see their own
events; org admins see their own org's policy/forward change events, not target addresses or message data. Keep
90 days, subject to earlier scoped erasure. No tokens, raw destination or sender addresses, correspondence, or
SMTP diagnostic text in these events or logs.

## Receiving-to-relay contract

1. **Decide before sealing.** For newly accepted, authorized native personal deliveries, take the per-mailbox
   decision while the raw MIME is in memory at the receiving edge (local consuming process in single mode).
   Blocks first; then trusted scan and the complete pre-seal Junk/phishing/rule disposition; then consent and
   policy. Only a definitive clean result is forwardable. A missing scanner, indeterminate verdict, malformed
   MIME, Rspamd spam/suspect action, phishing/Junk result, quarantine or unproven source keeps the original on
   its existing local path and sends nothing. Do not derive a clean verdict from sender-written headers or from
   an SMTP scan that merely did not reject. Forwarding cannot enable the classifier or change its data
   destinations. Do not decrypt sender-encrypted OpenPGP or S/MIME; skip recognized encrypted mail in v1.
2. **Commit first; send second.** Produce at most one recipient-specific outbound payload per verified target
   before sealing the original. Copy the received visible message, not the local envelope or another recipient's
   headers. Store only an authenticated, purpose-bound encrypted forwarding payload, separately from the normal
   owner/keyless copy, with a cell-managed forwarding key unavailable to the database and backups by themselves.
   Bind ciphertext to `(cell, org, owner, mailbox, gateway, delivery, destination, consent revision)`. Put the
   job and original sealed receipt obligation in the same ingress accept transaction; no provider call before
   commit or inside a receive fence. Key errors, size or queue exhaustion, and denials create no forward; keep
   the original. Original copies and their key grants are unchanged for everyone else. Retain no raw outbound
   MIME in a database, WAL, object store, spool/temp file, mailbox Sent folder, telemetry or crash dump.
   Single-mode ingress retains its existing spool behavior; this feature adds no new raw spool there.
3. **Deliver or keep.** Default keep-copy filing works normally. In no-copy mode retain a quota-charged sealed
   original until all selected forwards have definitive relay acceptance and current mailbox authority still
   permits settling the receipt. Then settle without a mailbox message. If an attempt is suppressed, rejected,
   expired, canceled, or SMTP acceptance is uncertain, file the original locally (subject to normal
   quarantine/erasure rules), even with keep-copy off. A confirmed relay acceptance isn't proof of remote Inbox
   delivery; if a later DSN arrives after the original was discarded, surface failure status only and explain
   this limitation before enablement. A later mailbox/route conflict may quarantine the local copy;
   authorization requires the obligation not to be quarantined at the start of egress. Never create a job on a
   release. Keep one stable job ID per `(gateway, delivery, mailbox, destination)` and a leased one-worker
   claim. On crash after an attempt could have reached SMTP DATA, do not retry blindly: treat it as uncertain
   and keep the original. Purge outbound payload at terminal disposition. Never make an optional forwarding
   failure a DATA failure for another mailbox/org.

**What leaves the encryption promise.** Ordinary incoming SMTP content is visible to the receiving edge before
KyPost seals it. If you opt in, the forwarding worker can read the temporary outbound copy, and the relay,
receiving mail service and anyone with access to that destination may read its headers, body and attachments.
TLS in transit and the temporary queue's encryption at rest are not end-to-end encryption. A retained KyPost
copy still follows its normal sealing policy; the worker gets no mailbox decryption key. Non-opted-in,
historical and shared-mailbox mail does not acquire a worker-readable copy. Warn next to both forward and
redirect enablement: **“KyPost will send matching incoming mail, including attachments, to [address] before
encrypting your KyPost copy. The other mail service can read it. This does not forward old mail. If you turn off
‘Keep a copy’, mail accepted by the relay might not be recoverable in KyPost.”** Default off for native and E2EE
accounts, with no preselected consent or setup prompt. Turning forwarding off does not recall mail already sent.
Do not change incoming-encryption defaults.

## SMTP, loops and budgets

- Rewrite **only the SMTP envelope sender** with authenticated, expiring SRS under a KyPost-controlled per-cell
  return domain; one SMTP recipient per attempt. Use SRS validation for bounded, service-handled DSNs and never
  reflect them to the original sender. Do not redirect null-sender bounces, auto-generated mail or forwarding
  confirmation messages. Preserve original signed MIME and DKIM signatures; never rewrite From, Subject, Date or
  Message-ID, add a footer, or expose hidden envelope recipients. If a necessary privacy/trace header change
  would invalidate a previously valid signature, skip the forward and keep the original. SRS fixes forwarder
  SPF, not original From alignment under DMARC. ARC (RFC 8617) is a later, separately qualified option to carry
  trusted ingress authentication; it doesn't repair DKIM or guarantee a receiver's decision. Do not assert ARC
  trust from incoming headers.
- Require a tested SMTP path with TLS, SRS return handling, no second provider rewrite, verified DKIM
  preservation at the destination, and feedback attribution. Do not assume today's SES mode meets it: SES can
  rewrite Date/Message-ID and use its own return path. An unqualified path, including one whose provider
  rewrites signed headers, is **off**, not a DKIM-breaking or unmonitored fallback. Extend the hosted provider
  path only if it can meet this wire contract and feed the same abuse controls. Tests use recipient-observed
  bytes and provider feedback on the real, approved qualification relay, not just the submitted MIME.
- Reject same-mailbox routes and look for the current source/destination in bounded `Delivered-To` trace values.
  Stamp a KyPost `X-Loop` trace with authenticated source and hop data, without including private mailbox
  addresses; verify KyPost markers before trusting a count. Stop on repeat or at three automatic hops. Raw trace
  can only suppress forwarding, never suppress ordinary local delivery or grant permission. Other systems may
  strip all trace headers, so no guarantee of detecting every external loop; stable job identity and bounded
  budgets limit repeated new arrivals.
- Count one recipient per provider attempt, including retries, in a distinct forwarding ledger: initial ceilings
  of **10/hour and 50/rolling day per member**, **60/hour and 300/day per org**, and **300/hour and 1,500/day
  per cell/install**. Operators may lower ceilings; org entitlement keys may only lower the hosted org cap.
  Charge all scopes together on database time with an idempotent attempt key; don't debit KP-2, accept transfers
  from it, or rely on process-local counters. At most 8 queued jobs / 50 MiB per member, 40 / 250 MiB per org,
  and 200 / 1 GiB per cell/install; bounded fair dispatch, 15-minute TTL, at most three attempts and retries
  only after definitive pre-DATA failure. Count queued bytes against receiving capacity and the responsible
  org's storage budget, without charging another org's fallback copy. Over-budget mail stays local.
- Check account suppression plus account/org/cell breakers before queueing and immediately before each attempt,
  including confirmation messages. Pauses cancel forwarding jobs to local delivery, not delayed releases of old
  content. Attribute relay feedback to the forwarding member and org and the actual destination only; no
  guessing from the incoming sender or copying events across cells. Reuse authenticated per-cell SNS, durable
  message-ID mapping and suppression with the existing complaint thresholds; distinguish forwarding in metrics
  and count it in shared reputation rates. If feedback/authority is unavailable or a relay's acceptance is
  uncertain, fail closed for forwarding, not for normal recipient delivery. Do not change the existing breaker
  thresholds or SNS topic boundaries.

## Proposed API and storage

| Surface | Contract |
| --- | --- |
| `GET, POST /api/mail/blocks`; `DELETE /api/mail/blocks/{id}` | Browser session, own scope only, CSRF and exact-action step-up on writes. POST takes `{kind, value}`; GET returns the entries and daily count. A foreign ID is indistinguishable from a missing ID. |
| `GET, POST /api/org/mail/blocks`; `DELETE /api/org/mail/blocks/{id}` | Customer org admin; same shapes without the personal count. Scope comes from admitted identity, never a request-selected org. |
| `GET, PUT /api/org/mail/forwarding-policy`; `GET /api/org/mail/forwarding-audit` | Customer org admin; policy PUT takes `{mode, revision}` and step-up. Page the scoped audit, max 100 events per page. |
| `GET, PUT /api/mail/forwarding`; `POST /api/mail/forwarding/destinations`; `POST /api/mail/forwarding/destinations/{id}/resend`; `DELETE /api/mail/forwarding/destinations/{id}` | Browser session, own scope, CSRF and exact-action step-up on writes. GET returns effective policy, selected destination, keep-copy setting, per-destination state and recent outcomes; PUT takes `{destinationId, enabled, keepCopy, revision, consentVersion}`. Do not echo a verification token. |
| `GET /forwarding/confirm`; `POST /api/forwarding/confirm` | Neutral confirmation page and origin-checked, rate-limited token redemption. POST body only; no URL token on the server. This public route confers no session or source authority. Return the same invalid-link response for all invalid tokens. |
| `/api/rules` and `/api/rules/{id}/sieve` | Extend the existing validators at JSON, Sieve, and runtime boundaries. JSON stores `{type: "redirect", value: "<destinationId>"}`. Protect effective redirect reach, not just the action field: require a guard on the whole ruleset revision and fresh step-up/consent for any edit, deletion, enablement or reorder that could change which mail reaches a redirect (including changing a preceding `stop`). Refuse the change unless its impact is proven unchanged or the client supports the guard. |

Use new versioned SQLite/PostgreSQL migrations only. Scope every customer row and lookup by the established
cell/org/account keys (immutable local user ID resolved from issuer/subject); in single mode use the existing
install and account scopes. Do not backfill grants. Bound request sizes, reject unknown fields on new writes,
use conditional revisions on configuration writes, and return a scoped conflict or limit code without an
eviction. Use existing account/tenancy stores for control data and the ingress transaction for receiving
outcomes:

- `mail_blocks`, `mail_block_days`: separate scoped block rows and per-user counters. Count with the durable
  terminal disposition, or derive from the receipt ledger before pruning; replay must never increment twice.
  Keep only opaque delivery ID/digest and scoped terminal state for replay, no new blocked-sender history.
  Expire counter buckets after 30 days; respect existing replay-retention rules.
- `forward_destinations`, `forward_settings`, `org_forward_policy`, `forward_audit`: scope user addresses like
  existing send-as settings; keep verification state and hash with the destination revision, expiring the hash
  on confirm/resend/timeout. Confirmation mail is generated transiently after challenge commit; an interrupted
  send requires a rate-limited resend, not durable plaintext token storage. Record control mutations and their
  audit atomically. Policy transitions invalidate effective grants, not the user's ability to inspect or delete
  them.
- `ingress_dispositions`, `forward_jobs`, `forward_attempts`: terminal local outcome, ciphertext obligation and
  separate attempt ledger, respectively. Indexed by scope and arrival/expiry; uniqueness protects delivery
  replay and per-attempt debit. Keep non-content attempt results at most 30 days, payload at most 15 minutes and
  remove it as soon as terminal. A bounded sweep finalizes expired obligations to local delivery. Reject
  cross-scope ciphertext at open; do not let job IDs address content through HTTP. Include the new rows in
  scoped export/erase as applicable (settings and records, not token hashes or job payloads). A restored install
  discards pending verification and forwarding jobs, retains the sealed local fallback if still authorized, and
  requires fresh consent before resuming. Disabling the feature drains jobs to local fallback; do not roll back
  to a binary unaware of new pending dispositions before that drain is verified.

## Build gates and acceptance tests

Ship sender blocks first. Web message actions, Settings, and authenticated customer org management ship before
native-client controls; Android, Mac and Linux follow separately. Qualify native Maddy and the hosted edge per
profile; continuous Cloudflare forwarding needs the equivalent authoritative clean verdict and provider/deletion
evidence before it is offered. For Cloudflare, require authenticated provider capture after the effective grant
took effect, not merely pickup afterwards; if capture ordering cannot be proven, keep the mail local. For direct
ingress, require DATA to begin under the effective grant. Never use the supplied `Date` header for either check.
The one-message Cloudflare pilot and external IMAP are not automatic forwarding sources; external IMAP has no
authoritative ingress envelope for these blocks. Retain all existing receiving profiles. Keep forwarding
disabled wherever any prerequisite is absent, with an explicit reason in Settings. The build updates API,
encryption/privacy claims, operator guidance and the tenancy contract when the behavior actually ships.

The following are **required future tests**, not current evidence. For each security gate, run the positive
control and a negative control with that gate disabled; the latter must make the assertion fail. Run the
relevant real-artifact suites with race detection on SQLite and PostgreSQL, including a two-replica hosted run.
Use actual receiving, sealed storage and SMTP capture rather than only handler mocks.

| Test | Must prove |
| --- | --- |
| `TestSenderBlockCanonicalOrigins` | Envelope/From OR semantics; malformed/duplicate/hostile headers, null sender, Unicode/local-part, exact domain vs. lookalike/subdomain and plus-address cases. Matching doesn't read a body or decrypt anything. |
| `TestSenderBlockFrozenRecipients` | A blocked recipient's primary, aliases and extra mailboxes are settled without a payload, alert, reply, quota or later release; an unaffected recipient and shared mailbox keep their normal copies. Exercise same-org, other-org and other-cell recipients, exact replays, unblock, policy-read failure, and ownership change. An existing install rule still behaves exactly as before. |
| `TestSenderBlockCloudflareSettlement` | Real Worker capture/pickup checks frozen owner and digest; crash after local commit retries deletion without redelivery or duplicate counting. A mismatch remains quarantined and does not forward. No private list in the table. |
| `TestCrossOrgMatrix` / `TestMailPolicyCredentials` | Enumerate every ID-bearing path, body and header, list/audit visibility, plus new auth route declarations. Compare own success, same-org other member, foreign org on the same suite domain, foreign cell, and missing: foreign objects answer as missing with unchanged foreign storage/audit. Compare member, verified customer org admin, staff with a selected org, and platform admin. Reject wrong-org, revoked, suspended, export-only and stale claims; session-only routes refuse device, CardDAV, agent and peer credentials; verify CSRF and exact-action step-up including rule and Sieve updates. |
| `TestForwardConfirmAndConsent` | GET/prefetch doesn't consume; explicit POST consumes once across replicas; expiry, resend, ownership and cell changes invalidate; possession or verification alone can't activate. Fixed-origin page leaks no token in HTTP/logs/referrers; spoofed origins, control-bearing inputs, and rate-limit races cannot send unsolicited bulk challenges. |
| `TestForwardPolicyAtAttempt` | Every mode, including absent/stale/off, exclusive-domain retirement and shared-domain negative case. Revocation/disable/blocks, rule edit, narrower policy, deletion and source or verified-target reassignment before begin-attempt prevent egress, including between a replica's initial read and its attempted durable transition. Expired destination proof prevents egress. An authorized in-flight attempt is explicitly accounted for; restore/loosening creates none. Audit failure refuses control mutation; read views and records never disclose foreign settings, addresses or secrets. |
| `TestForwardOnlyCleanNewMail` | Positive clean delivery versus Junk, spam, phishing, scanner absent/unknown, sender-injected verdict, quarantined/released, history/manual-run/import, auto replies and sender-encrypted MIME. Prove redirect validation/round trip, guard a reorder or edit of a preceding `stop`, and assert keep-copy wins even when deduping a redirect against forward-all. Exercise older clients and pre-consent provider capture with post-consent pickup. |
| `TestForwardEdgeCiphertextAndFanout` | Scan real database files, pinned PostgreSQL WAL and dumps, object store, backups, and output logs for an attachment/subject marker. Only an opted-in job can be opened by its scoped worker; swapped cell/org/owner bindings fail. A different recipient's owner seal, member grants and hidden envelope remain unchanged. Test key failure and the byte-identical forwarding-off path. |
| `TestForwardCommitRecovery` | Crash before/after accept commit, competing replicas, replay, known pre-DATA retry and uncertain post-DATA response. No precommit or duplicate handoff; no-copy files local on non-acceptance/uncertainty; success discards local only once. Prove bounded expiry, purge, rollback drain, fallback quota and no restored outbound jobs. |
| `TestForwardRelayWire` | Actual recipient verifies the original DKIM, receives one recipient-specific message without private envelope metadata, and sees SRS on the SMTP envelope. Test malformed/expired SRS, null sender, DSN handling with no backscatter, provider header rewriting and DKIM oversigning skip, trusted/untrusted trace, repeated mailbox and hop cap. |
| `TestForwardBudgetAndFeedback` | Two replicas and a database-time boundary prove member/org/cell atomic charges and queue isolation. KP-2 spend is unchanged. Real provider acceptance and feedback map only to the right sender scope and destination; verify suppression and account/org/cell pauses both before queueing and between retries, and prove bad or foreign feedback cannot leak data or authorize egress. |
| `TestForwardingWarningAndControls` | Web browser tests assert both opt-in warnings, explicit consent/defaults, disable, stale-result/session changes, scoped counts, and a truthful status if qualification is missing or forwarding falls back to keeping mail. |

## Owner questions

1. **Where should silent deletion apply first?** Recommend native Maddy, hosted edge and continuous Cloudflare
   pickup; exclude external IMAP and the one-message pilot. Approve exact domain matching, caps of 500
   member/2,000 org entries, and 30-day counts rather than an address-level deletion history.
2. **Who governs shared mailboxes?** Recommend install/org blocks only on shared addresses and no forwarding in
   v1. A personal preference should not delete or export the shared team's mail.
3. **Which orgs may opt in?** Recommend Off at provisioning for every plan, including Business. Let verified
   customer org admins opt into own domains first or explicitly allow external; don't use the staff console as a
   substitute for customer authority.
4. **What may be forwarded without a local copy?** Recommend one global destination, keep-copy on by default,
   copy-only conditional redirects, and local fallback unless all required attempts have definitive relay
   acceptance. Keep recognized sender-encrypted mail out of v1; never decrypt old sealed mail to implement it.
5. **What transport and launch threshold should be approved?** Recommend no hosted forwarding until a relay
   proves SRS, recipient-observed DKIM, and per-cell feedback without weakening the current SES controls. Start
   with the proposed forwarding ceilings, keep ARC out of v1, and qualify Cloudflare separately rather than
   substituting a weaker spam gate.

### Owner answers — 29 Nov 2026

1. Apply silent deletion to native Maddy, the hosted edge and continuous Cloudflare pickup, not external IMAP
   or the one-message pilot. Match exact domains, cap lists at 500 entries per member and 2,000 per org, and
   retain 30 days of counts without address history.
2. Apply only installation and org blocks to shared mailboxes. Do not forward from shared mailboxes in v1.
3. Provision forwarding Off on every plan, including Business. A verified customer org admin can explicitly
   permit forwarding to the org's own domains or permit external destinations. External stays off until opted in.
4. Use one global destination and keep a copy by default. Rule-based redirects always keep a copy. File the
   local copy unless the relay definitively accepted the forward. Do not forward sender-encrypted mail in v1,
   and never decrypt old sealed mail to forward it.
5. Keep hosted forwarding disabled until a relay proves SRS, DKIM that recipients can verify, and per-cell
   feedback. Start with the specified budgets, leave ARC out of v1, and qualify Cloudflare separately. A
   qualified self-hosted installation may use forwarding.
