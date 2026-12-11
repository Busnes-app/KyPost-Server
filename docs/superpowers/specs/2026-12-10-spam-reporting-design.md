# KyPost: spam reporting in and out

2026-12-10 · Approved by the owner, 11 Dec 2026; Daybreak round-1 technical fixes applied, 7 design decisions pending owner confirmation before round-2 re-review. This document does not enable a feature or change a launch gate.

## What the owner asked for

1. Complaint intake from Microsoft, Yahoo and Gmail.
2. The **Mark as Spam** button feeds the same complaint system.
3. Mark as Spam blocks the sender for that user. The user may also report the message to the sender's
   provider; it is sent only with their approval.
4. Outside a narrow allowlist, a domain with too many blocked addresses is blocked for the cell, and the
   domain is reported to central spam filters.

Owner decisions, 10 Dec 2026:

- **Outside reports:** the user consents per message. The checkbox is off by default and there is no staff step.
- **Spamhaus:** the cell domain block is automatic; the Spamhaus submission waits for one staff click. *(Under review in D3 after Daybreak H6.)*
- **Gmail `Feedback-ID`:** one value per cell and mail stream, never per org or per account.

## Starting point

Checked against KyPost `main` at `5865ed83`:

- **Direct delivery** stamps a DKIM-signed `X-KyPost-Delivery-ID` on each recipient's copy. It uses
  `b+<id>@<feedbackDomain>` as MAIL FROM when `feedbackDomain` is set ([DIRECT_DELIVERY](../../DIRECT_DELIVERY.md#authenticated-delivery-reports)).
- **`POST /api/feedback/direct`** already turns a DKIM-verified DSN or ARF from an enrolled reporter into a
  bounce or complaint in the shared ledger. The ledger drives suppressions and the account, org and cell
  pauses. `directfeedback/report.go` accepts `message/rfc822` and `text/rfc822-headers` originals, caps
  `KYPOST_DIRECT_REPORTERS` at 32 exact-domain rules, and caps report size at 256 KiB.
- **Not built:** the collector that receives report mail and posts it there, and any provider enrollment.
- **Mark as Spam** (`ReadPage.tsx`, inbox action `spam`) only moves the message to Junk. It records nothing
  and blocks nothing.
- **Personal blocks** (`/api/mail/blocks`) silently discard future mail and need a fresh password or MFA
  confirmation. Staff cannot see a member's list.
- **Filter rules** (`rules/model.go`, `rules_handlers.go`) match raw `From` headers (not authenticated
  identity) and are capped at 100 rules per user.
- **Automatic sender blocks** (`ingress.SenderStore`) are fed only by scanner reject verdicts:
  - an address counts only with SPF pass plus strictly aligned DKIM (`ingress.Authentication.Identity()`);
  - a domain is blocked only if the cell never accepted clean mail from it.

  User reports can't reuse the domain rule as written: the spam a user reports was accepted, so every reported
  domain would fail it.
- **Hosted mail** is sealed at the edge, one separately sealed copy per bound mailbox, while keeping routing
  metadata (`From`, `To`, `Cc`, `Date`) outside the encrypted body
  ([edge seal](2026-11-29-edge-seal-design.md#rules-junk-and-the-classifier)). After that, the server cannot
  read a stored message body.

## 1. Receipt stamp

The edge drops every incoming `X-KyPost-Receipt` header (including folded copies) on arrival, then stamps one
server-owned header **per sealed mailbox copy** while constructing each owner/mailbox copy before sealing:

```
X-KyPost-Receipt: v=1; kid=<key-id>; t=<arrival unix>; ip=<peer IP or empty>; s=<authenticated sender or empty>; r=<frozen envelope recipient>; mg=<mailbox/address gen>; cell=<source cell route or empty>; did=<verified delivery ID or empty>; h=<sha256 of pre-receipt raw MIME>; len=<byte length>; n=<96-bit nonce>; m=<MAC>
```

- **Per-copy stamping.** Because one SMTP transaction can fan out to owners in different orgs, a distinct
  receipt (with a fresh nonce and that copy's frozen bindings) is minted for each bound mailbox copy right
  before sealing it.
- **Authenticated sender (`s`).** Set only when `ingress.Authentication.Identity()` holds (envelope sender
  equals the single `From` address, SPF passes, and DKIM `d=` exactly equals that address's domain).
  Otherwise empty.
- **Delivery and content binding.**
  - `h` and `len` are the SHA-256 digest and exact byte length of the pre-receipt raw MIME (after stripping
    any incoming `X-KyPost-Receipt` copies, before prepending the stamped receipt). Any later ARF or
    Krotri-sender action recomputes `h` and `len` over the client-supplied original bytes (with the receipt
    header stripped) and refuses mismatches.
  - `r` is the frozen envelope recipient from `bind`, and `mg` is the frozen mailbox and address generation.
  - `did` and `cell` are populated only when the message arrived with a valid `X-KyPost-Delivery-ID` signed
    by a Krotri cell's DKIM domain (never copied from an unsigned or forwarded message).
- **MAC and key versioning.** `m` is an HMAC-SHA256 over a canonical, length-delimited encoding of the
  receiving cell ID, owner account ID, mailbox ID, and every field before `m` (including `v` and `kid`),
  under a per-cell receipt key held only by the cell's receiving tier and API. Keys are versioned by `kid`
  and previous verification keys are retained for exactly the 30-day receipt window.
- **Age limit.** The API rejects receipts older than 30 days (compared against database time, using `t`).
  Evidence attribution always uses the receipt's arrival time `t`, never the submission time.
- **Privacy.** The receipt lives inside the sealed message copy and adds **no new plaintext sender field**
  to mailbox storage (edge-seal continues to store only the existing `From`/`To`/`Cc`/`Date` routing
  metadata).

**Why:** when a user presses Mark as Spam, the client returns this stamp (and, when needed for ARF or
Krotri verification, the unsealed pre-receipt MIME). The server proves that this account/mailbox received
these exact bytes from this authenticated sender (and, if Krotri, this delivery ID for this frozen
recipient) at that IP and time, without storing per-message sender tables. A forged, edited, expired,
replayed, content-swapped or forwarded stamp, or one from another account/mailbox, does not verify. Each
`(cell, account, nonce)` counts once.

**Shared mailboxes.** Reporting authority for a shared mailbox belongs only to the mailbox owner or an
explicitly authorized member of that mailbox, verified at report time against current membership and bound
to the acting account's identity and rate limits.

## 2. Mark as Spam

Pressing Mark as Spam on a **single message** opens a small dialog:

- **Move to Junk.** Always happens, as it does today.
- **Send future mail from `<address>` to Junk.** On by default when `s` is set. Hidden when it is empty,
  because an unauthenticated `From` may be spoofed, and junking it could junk the real person's mail.
- **Also report to `<provider>`** (§4). Off by default. Shown only when the stamp verifies, the sender is
  outside Krotri, and an abuse destination is resolvable.

**Batch "Spam" (`ReadPage.tsx`).** Selecting multiple messages and clicking Spam stays **move-to-Junk
only** — no hidden sender Junk entries and no batch outside reporting — so per-message consent holds
strictly.

### Authenticated-sender Junk list (not generic `From` rules)

The "future mail" entry is stored in a **dedicated authenticated-sender Junk store** per member, evaluated
at the receiving edge exclusively against `ingress.Authentication.Identity()`. It is **not** represented as
a generic `rules` `From` rule (which matches spoofed unauthenticated `From` headers and is capped at 100):

- **No step-up.** Moving future mail to Junk is reversible, so it needs no password prompt. A stolen session
  can do no worse than move mail to Junk.
- **Independent 500-entry cap.** 500 entries per member, independent of the 100-entry generic filter-rules
  limit, displayed alongside personal discard blocks in the member's block list UI.
- **Discard stays separate.** The existing **Block address…** (discard, with step-up confirmation) is
  unchanged.

### Durable report-intent state machine

`POST /api/mail/spam-reports` accepts `{messageRef, receipt, junkFuture, reportOutside, rawMessage?}` (with
`rawMessage` required only when `reportOutside` is true, and validated against the receipt's `h` and `len`).
Each account may record 50 reports per day; any over that are moved to Junk and recorded nowhere else.

Because moving the message, writing the authenticated-sender Junk entry, consuming the nonce, recording
ledger/domain evidence, and dispatching an outside ARF span independent stores, the endpoint executes
through a **durable report-intent state machine** keyed by `(cell, account, nonce)`:

1. **Commit intent first.** In one transaction, verify the receipt (signature, `kid`, 30-day DB-time age,
   account/mailbox authority, and MIME digest if `rawMessage` is supplied), atomically consume `(cell,
   account, nonce)`, freeze the user's consent flags and paid/aged org eligibility snapshot, and persist
   the intent row (`pending`). Replays with the same nonce return the recorded state idempotently.
2. **Apply idempotent effects.** Move to Junk, upsert the authenticated-sender Junk entry (if requested),
   record the Krotri complaint or cell-domain evidence, and execute the outside ARF send (if consented and
   not canceled), recording each step's outcome on the intent row.
3. **"Not spam" cancellation fence.** Marking the message Not Spam moves it back to Inbox, removes the
   authenticated-sender Junk entry, flips the intent row to `canceled` (preventing any not-yet-started
   external ARF send), and withdraws any unconsumed local domain-block evidence. Already-sent external ARFs
   are irreversible. *(Whether Krotri-sender ledger complaints are also irreversible or transactionally
   retractable is open in **D7** below.)*

### Krotri senders

If the verified receipt carries a non-empty `did` and `cell` (meaning `X-KyPost-Delivery-ID` was signed by
a Krotri cell's DKIM domain at receipt time), the report is routed to the source cell's complaint path
(dependent on the cross-cell routing contract in **D1**):

- The source cell verifies that the live attribution record exists **and** that its frozen delivery
  recipient equals the receipt's frozen recipient `r` (preventing a forwarded message from suppressing
  another recipient or charging the original sender).
- The report becomes a `complaint` in the shared ledger with a new **`complaint_principal`** field:
  - First-party reports set `complaint_principal` to a stable per-cell HMAC of the reporting account ID, and
    breaker evaluation counts `COUNT(DISTINCT complaint_principal)` rather than `COUNT(DISTINCT address)`, so
    one account reporting mail delivered to multiple aliases counts as one complainant and can never trip
    the two-complainant gate alone.
  - The frozen recipient address `r` remains separate for `ses_suppressions`.
  - External provider reports retain address-based principals because the external account is unknown.
- The existing account, org and cell thresholds apply. No outside report and no external domain count
  happens, because the problem is ours to handle.

**Build check:** confirm that Krotri-to-Krotri delivery on the same cell, and between cells, stamps the
DKIM-signed `X-KyPost-Delivery-ID`. If it doesn't, stamp it there.

## 3. Complaint intake

### Cell routing for `feedbackDomain` *(pending owner decision **D1**)*

Each hosted cell has its own PostgreSQL, keys, and `globalStore`, so a single unrouted `fbl@fb.krotrimail.com`
and opaque `b+<48-hex>@fb.krotrimail.com` cannot identify the source cell without violating cell isolation.
See **D1** below (recommended: per-cell subdomains `<cell-code>.fb.krotrimail.com`, e.g.
`a.fb.krotrimail.com` for `eu-central-1`).

### Microsoft and Yahoo: per message, automatic

- **Second DKIM signature.** Every direct message gets a second DKIM signature with `d=<cell-feedbackDomain>`,
  the platform feedback domain, alongside the customer's. Yahoo CFL and Gmail Postmaster key on the signing
  domain, so one platform enrollment covers every custom customer domain with no customer DNS changes.
- **Intake route.** The cell's receiving tier treats mail to `fbl@<cell-feedbackDomain>` and
  `b+*@<cell-feedbackDomain>` as reports, not mailbox mail. It passes the raw bytes in-process to the
  existing `directfeedback` processor (checking outer DKIM, report format, delivery ID, and frozen recipient
  enrollment). Unknown cell routes fail closed without searching other cells. `POST /api/feedback/direct`
  stays for out-of-band collectors.
- **Reporter rules and report size bounds.** `KYPOST_DIRECT_REPORTERS` is populated strictly from verified
  enrollment artifacts — exact provider reporting mailboxes and recipient domains, never open-ended wildcard
  "variants". Note that `directfeedback.ParseReporters` currently caps rules at 32 and `MaxReport` caps
  reports at 256 KiB. Do not raise either cap speculatively; measure actual enrolled domain counts and real
  captured JMRP/CFL report sizes first, and explicitly define whether oversized provider ARFs are rejected
  (with metrics) or safely reduced only if outer DKIM covers the verified report.
- **Microsoft's June 2026 JMRP format.** Expected to be header-only ARF with the sender redacted while
  keeping X-headers (`text/rfc822-headers` is already accepted by `directfeedback`). Treat this as
  **unproven** until verified against a real captured JMRP report.

### Gmail: aggregate only

Gmail sends no per-message complaints, so this is a monitoring signal, not a suppression source.

- **Header.** Every direct message carries `Feedback-ID: <stream>:<cell>:kypost:krotri`, where `<stream>` is
  `user` or `system`. It contains no org or account.
- **Daily poll (official Postmaster Tools v2 API).** A daily job queries Google's official Postmaster Tools
  v2 API (`domains.domainStats.query`) for each verified platform feedback domain using
  `aggregation_key_type=ALL_DKIM` (required because the platform feedback domain is a second DKIM signer,
  not the visible `From` domain; the default `FROM_HEADER` would miss it).
  - Read overall spam rate and Feedback-ID complaint rate.
  - Treat missing or privacy-suppressed intervals as **unknown**, never zero.
  - Above 0.1% raises a staff alert; above 0.3% pages.
- **No automatic pause.** An aggregate number can't name an account, so pausing on it would pause innocent
  senders.

### Microsoft SNDS IP status

The same daily job reads the SNDS IP Status API (OAuth) for the cell's sending IPs. A yellow or red status
raises an alert.

## 4. Reporting to the sender's provider

Only when the user ticks the per-message checkbox. There is no automatic path.

- **Verified bytes.** The client sends the unsealed original message together with the receipt stamp. The
  server recomputes SHA-256 and length over the pre-receipt bytes and refuses unless they match the receipt's
  `h` and `len`, preventing fabricated MIME attachment.
- **ARF payload and redaction *(pending owner decision **D6**)*:**
  - Build an RFC 5965 ARF (`Feedback-Type: abuse`) with `Source-IP` and `Arrival-Date` from the verified
    stamp and `Reported-Domain` set to the authenticated sender's domain.
  - Strip privacy-sensitive and internal headers wholesale (`X-KyPost-*`, Krotri's own `Received` lines,
    `Delivered-To`, `X-Original-To`, `Return-Path`, `List-Unsubscribe*`) and redact the frozen delivered
    recipient `r` from the receipt plus the account's aliases in remaining headers.
  - **D6** decides whether the attached original is header-only (`text/rfc822-headers`, dropping the body
    entirely — recommended) or full `message/rfc822` with explicit informed-disclosure copy.
- **Destination (RDAP SSRF contract).** Resolve the abuse contact for the stamp's peer IP via RDAP:
  - Pin HTTPS IANA RDAP bootstrap endpoints (never HTTP).
  - Refuse HTTP redirects and arbitrary response-provided links; forbid or strictly cap referrals (max 1
    bootstrap-to-RIR hop to an allowlisted RIR host).
  - Bound response size, read timeout, total lookup deadline, and entity recursion depth.
  - Validate resolved IPs are public at dial time through `netguard` (defeating DNS rebinding).
  - Accept only syntactically valid abuse-role mailboxes; negative-cache lookup failures and cache hits for
    24 hours.
  - If there is no peer IP (Cloudflare profile) or no valid contact, nothing is sent and the dialog states
    that before confirmation.
- **Dedicated platform-report transport (not customer `DomainRelay`).** Sending from
  `abuse-reports@<cell-feedbackDomain>` cannot use customer `DomainRelay` (which refuses domains outside
  configured customer sending domains). P4 introduces a dedicated automated-report sender using the platform
  feedback domain's DKIM key (introduced in **P3**), with:
  - null SMTP envelope sender `<>` (preventing backscatter/loops),
  - `Auto-Submitted: auto-generated`,
  - loop suppression (never reporting Krotri's own domains or feedback domains),
  - completely separate from the user's account and sending quota.
- **Budgets, eligibility and overflow *(pending owner decisions **D4** and **D5**)*:**
  - 10 outside reports per account per day (approved baseline).
  - **D4** decides over-budget cell cap behavior: refuse with HTTP `429` + `Retry-After` and zero server-side
    message storage (recommended, preserving edge-seal's "no plaintext on disk") vs a bounded, expiring,
    purpose-bound encrypted queue.
  - **D5** decides additional Sybil-resistance ceilings: paid+aged org eligibility, per-org daily cap,
    per-abuse-contact cap regardless of sender domain, and per-source-IP/ASN cap.

## 5. Cell domain blocks

### Evidence

Each verified, non-Krotri report with a non-empty `s` adds one evidence row to the cell's receiving store:
`HMAC(sender address)`, `HMAC(org)`, `domain`, `day` (derived from the receipt's arrival time `t`, never
submission time), plus the frozen paid/aged eligibility flag recorded at report acceptance time (so a trial
org's report never becomes countable later). Rows expire after 30 days.

- **Key-epoch stability.** Evidence HMACs use a dedicated stable evidence-key epoch (or explicit epoch
  normalization across rotation) so rotating the receipt MAC key (`kid`) never splits one sender or org into
  two distinct identities.
- **Denominator integrity.** The edge tracks receiving orgs per authenticated sender domain as an
  `HMAC(org)` set with explicit saturation tracking. If the receiving-org denominator or paid/aged
  eligibility feed is incomplete, saturated, or unavailable, the domain-block trigger **fails closed**
  (disables automatic blocking for that domain rather than letting eviction inflate the ratio).

### Trigger *(pending owner decision **D2**)*

A domain is blocked for the cell when all of these hold within 30 days:

1. **Not allowlisted.** Not on the reviewed repo allowlist (major shared mailbox providers plus the cell's
   own and customers' verified domains).
2. **Threshold & Sybil resistance.** The 11 Dec starting values (`5` distinct authenticated sender addresses,
   `3` distinct paid orgs ≥7 days old, `25%` of receiving orgs) are vulnerable to a 3-paid-org Sybil attack
   against small legitimate senders (Daybreak H5). See **D2** below for options.

### Block

The block goes into the existing `SenderStore`:

- `source: automatic`, `reason: spam`, with a new evidence kind `user-reports`;
- the same cooldown ladder (1 hour, 24 hours, 7 days), the same half-list ceiling, and the same rule that
  manual blocks win;
- the same 30-day re-block suppression after a staff unblock.

Admin → Server → Sender blocks shows the counts behind each block.

### Spamhaus *(pending owner decision **D3**)*

Daybreak H6 flagged that a staff queue containing only anonymous counts gives staff no verifiable evidence
before accusing an external domain to Spamhaus. See **D3** below (recommended: drop Spamhaus submission from
this spec and keep signals local; alternative: require user-consented redacted header-only samples).

## Phases

Each phase is one PR, and each is useful on its own.

| # | PR | Depends on |
|---|---|---|
| P1 | Per-copy receipt stamp at the edge (canonical MAC, `kid`, content digest, frozen bindings), plus strip-on-receive | — |
| P2 | Mark as Spam dialog (single-message; batch move-only), `/api/mail/spam-reports` intent state machine, authenticated-sender Junk store, Krotri-sender complaints with `complaint_principal` | P1, P3 (for cross-cell routing if D1 uses cell routing) |
| P3 | Platform feedback domain (`<cell-code>.fb.krotrimail.com` pending D1), second DKIM signature, `Feedback-ID`, report intake route | — |
| P4 | Consent-gated outside ARF reports, RDAP SSRF-hardened resolver, dedicated platform-report sender | P1, P2, P3 |
| P5 | Cell domain evidence (epoch-stable, fail-closed denominator), block trigger, (Spamhaus queue only if D3 keeps it) | P1, P2 |
| P6 | Postmaster Tools v2 (`ALL_DKIM`) and SNDS daily poll, with alerts | P3 |

Clients: the web client ships with P2 and P4. KyPost for Android, Mac, Linux and iOS add the same dialog
against the same API afterwards, one PR per client.

## Owner and operator tasks

None of these can be done by agents.

- **Microsoft.** Enroll each cell's dedicated sending IP(s) in SNDS and JMRP once the IP is live.
- **Yahoo.** Enroll the feedback domain(s) in Yahoo CFL.
- **Google.**
  - Verify the feedback domain(s) and `krotrimail.com` in Postmaster Tools.
  - Approve one Google Cloud service account with read-only Postmaster access. That is a new cloud resource,
    so it needs explicit approval.
- **Spamhaus.** Only needed if D3 keeps Spamhaus submission.
- **Allowlist.** Review the allowlist before P5 merges.

## Acceptance tests

- **Stamp.**
  - A forged, edited, expired (>30 days DB time), content-swapped, forwarded, or replayed
    `X-KyPost-Receipt`, or one from another account/mailbox, is refused.
  - An incoming copy of the header never survives receipt.
  - Multi-recipient fan-out stamps distinct receipts per bound mailbox copy.
  - Receipt key rotation (`kid`) validates prior-window receipts without double-counting evidence.
- **Mark as Spam.**
  - An unauthenticated sender gets Junk only: no authenticated-sender Junk entry and no evidence row.
  - A spoofed unauthenticated `From` matching a junked authenticated sender is NOT matched by the
    authenticated-sender Junk store.
  - Batch Spam moves to Junk only and never triggers outside reports or sender Junk entries.
  - Crash/retry mid-request replays idempotently via `(cell, account, nonce)`; "Not spam" fences any
    not-yet-started external ARF.
- **Krotri senders.**
  - A Krotri-to-Krotri report verifies `r` against the frozen delivery recipient (a forwarded copy fails),
    records one ledger complaint keyed by `complaint_principal`, and adds `r` to the sender's suppression
    list.
  - One account reporting mail sent to two of its aliases counts as **one** complainant, never tripping the
    two-complainant pause gate.
- **Intake.**
  - Unknown cell routes fail closed without probing other cells.
  - A real JMRP report and a real Yahoo CFL report, captured after enrollment, resolve to the right
    delivery. These are provider facts, so they stay **unproven** until real reports exist.
- **Outside report.**
  - Recomputed pre-receipt SHA-256 mismatch is refused.
  - Never sent without the per-message checkbox.
  - RDAP malicious redirect, referral loop, oversized body, and DNS-rebinding fixtures are refused.
  - Dedicated platform-report sender uses null envelope sender `<>`, `Auto-Submitted: auto-generated`, and
    loop suppression.
  - Per-account, per-org, per-contact and cell budgets hold.
  - Redaction / header-only checks match the D6 decision.
- **Domain trigger.**
  - Fails closed for allowlisted domains, trial orgs (including after later upgrade), insufficient orgs,
    under-ratio domains, and saturated/unavailable denominators or eligibility feeds.
  - Resists a targeted multi-org / multi-stream Sybil test per the D2 decision.
  - A staff unblock suppresses re-blocking for 30 days.
- **Spamhaus.** Tested per D3 (omitted if removed; consented header-only sample requirement + audit line if
  kept).

## Open questions

1. **`feedbackDomain` for hosted.** Proposed: `fb.krotrimail.com`. The MX for it must reach the receiving tier
   that runs the intake route.
2. **Thresholds.** The numbers in §5 (5 addresses, 3 orgs, 25%) and §4 (10 reports per day) are starting values.
   They need owner approval or adjustment.

### Owner answers — 11 Dec 2026

Approved as written: the §4 and §5 starting thresholds (5 addresses, 3 paid orgs, 25% of receiving orgs, 10
outside reports per account per day) and `fb.krotrimail.com` as the hosted `feedbackDomain`.

## Daybreak council open decisions — 11 Dec 2026

Daybreak round 1 (`0a6fd0db`) found 2 Critical, 9 High, 7 Medium, and 1 Low issues. The 12 purely technical
findings (`C2, H1, H2, H3, H7, M1, M2, M3, M5, M6, M7, L1`) are folded into the sections above. The 7 items
below touch owner product/policy decisions and wait for confirmation before Daybreak round 2 and any build
PRs start:

1. **D1 (C1 — Multi-cell feedback routing):**
   - **Option A (Recommended):** Per-cell feedback subdomains `<cell-code>.fb.krotrimail.com` (using the
     existing prefix-free cell codes, e.g. `a.fb.krotrimail.com` for `eu-central-1`). Each cell signs
     `d=<cell-code>.fb.krotrimail.com`, sends `b+<id>@<cell-code>.fb.krotrimail.com`, and receives
     `fbl@<cell-code>.fb.krotrimail.com` directly at its own MX. Complete cell isolation; clean Yahoo CFL
     and JMRP separation.
   - **Option B:** Keep one `d=fb.krotrimail.com`, encode the cell code into `b+<cell-code>.<id>`,
     `fbl+<cell-code>`, and `X-KyPost-Delivery-ID`, and forward from a shared intake hop over RX R3 pinned
     cell mTLS.
2. **D2 (H5 — Cell domain-block Sybil resistance):**
   - **Option A (Recommended):** Keep automatic cell domain blocks, but strengthen the §5 trigger to: at
     least **10** distinct paid orgs (≥30 days old, completed first payment, distinct risk-cleared payment
     instrument), at least **10** total receiving orgs in the 30-day window (preventing 100%-capture of
     niche senders), ≥25% of receiving orgs, and ≥5 distinct authenticated sender addresses; fail closed if
     eligibility or denominator data is incomplete/saturated.
   - **Option B:** Keep `5 addresses / 3 paid orgs / 25%`, but make user-report cell domain blocks
     **staff-confirmed** instead of automatic.
3. **D3 (H6 — Spamhaus staff-click evidence):**
   - **Option A (Recommended):** Drop Spamhaus submission from this spec and keep user-report signals local
     to cell blocks (preserving zero-plaintext staff privacy and avoiding blind public accusations).
   - **Option B:** Keep the Spamhaus queue, but require explicit user consent to attach redacted,
     authenticated header-only samples (`text/rfc822-headers` + DKIM/SPF provenance) and refuse submission
     until staff has inspected at least N consented samples.
4. **D4 (H4 — Over-budget outside ARF reports):**
   - **Option A (Recommended):** Refuse over-budget outside reports with HTTP `429` + `Retry-After` (Move to
     Junk and personal Junk entry still succeed; client retries later). Zero server-side queue, keeping the
     "not stored" edge-seal guarantee.
   - **Option B:** Add a bounded, expiring, purpose-bound encrypted queue (same key discipline as forwarding)
     and remove the "not stored" claim.
5. **D5 (H8 — Outside ARF eligibility & Sybil caps):**
   - **Option A (Recommended):** Keep 10/account/day, and require paid + aged org eligibility for outside
     ARF reporting plus a per-org daily cap (e.g. 25/day), a global per-abuse-contact cap regardless of
     sender domain (e.g. ≤10/hour per contact per cell in addition to 1/hour per contact per sender domain),
     and a per-source-IP/ASN cap.
   - **Option B:** Allow trial accounts to send outside ARF reports under tighter caps (e.g. 2/org/day).
6. **D6 (M4 — Outside ARF payload & redaction):**
   - **Option A (Recommended):** Send **header-only ARF (`text/rfc822-headers`)** with privacy-sensitive
     headers stripped and the frozen delivered recipient redacted, dropping the body completely (so the
     "no reporter address" guarantee is true).
   - **Option B:** Send full `message/rfc822` with header redaction only, drop the "no reporter address"
     acceptance claim, and update the dialog to explicit informed disclosure that the full body, quoted text,
     and personalized links are sent unredacted.
7. **D7 (H9 — "Not spam" withdrawal for Krotri-sender complaints):**
   - **Option A (Recommended):** Make Krotri-sender ledger complaints irreversible by the user (same as sent
     external ARFs; only staff lifts complaint suppressions/pauses, matching `ses_feedback.go`), and state
     this clearly in the UI. "Not spam" undoes Move to Junk, the authenticated-sender Junk entry, any
     unstarted external ARF, and unconsumed local domain evidence.
   - **Option B:** Add a transactional complaint-retraction record keyed by `(cell, account, nonce)` that
     removes that user's suppression and excludes the retracted complaint from future breaker evaluations
     (without auto-unpausing an already-tripped pause).
