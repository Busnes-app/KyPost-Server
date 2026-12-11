# KyPost: spam reporting in and out

2026-12-10 · Approved by the owner (11 Dec 2026, including Daybreak round-1 decisions D1–D7). This document does not enable a feature or change a launch gate.

## What the owner asked for

1. Complaint intake from Microsoft, Yahoo and Gmail.
2. The **Mark as Spam** button feeds the same complaint system.
3. Mark as Spam blocks the sender for that user. The user may also report the message to the sender's
   provider; it is sent only with their approval.
4. Outside a narrow allowlist, a domain with too many reported addresses enters a staff review queue for a
   cell domain block and (with consented evidence) Spamhaus submission.

Owner decisions:

- **10 Dec 2026:**
  - **Outside reports:** per-message user consent; checkbox off by default; no staff step.
  - **Gmail `Feedback-ID`:** one value per cell and mail stream, never per org or per account.
- **11 Dec 2026 (initial + Daybreak round-1 decisions D1–D7):**
  - **D1 (Multi-cell feedback routing):** per-cell subdomains `<cell-code>.fb.krotrimail.com` (using the
    existing prefix-free cell codes, e.g., `a.fb.krotrimail.com` for `eu-central-1`).
  - **D2 (Cell domain blocks):** keep the `5 addresses / 3 paid orgs (≥7 days old, completed first payment) /
    25% of receiving orgs` threshold, and make user-report cell domain blocks **staff-confirmed** (not
    automatic).
  - **D3 (Spamhaus & staff-review evidence):** keep Spamhaus submission, gated on **explicit per-message
    user consent** to share redacted, authenticated header-only samples (`text/rfc822-headers` + DKIM/SPF
    provenance) stored AEAD-encrypted at rest and purged on disposition/expiry.
  - **D4 (Over-budget outside ARF reports):** refuse with HTTP `429` + `Retry-After` and zero server-side
    ARF queue (preserving "not stored" for outside reports).
  - **D5 (Outside ARF eligibility & Sybil caps):** keep `10/account/day` and require paid + aged org
    eligibility plus per-org, global per-abuse-contact, per-IP/ASN, and hard cell-wide ceilings.
  - **D6 (Outside ARF payload):** send **header-only ARF (`text/rfc822-headers`)** with privacy-sensitive
    headers stripped and recipient headers replaced wholesale; drop the body completely.
  - **D7 ("Not spam" withdrawal):** Krotri-sender ledger complaints are irreversible by the user (matching
    `ses_feedback.go` and sent external ARFs); "Not spam" undoes Move to Junk, the authenticated-sender Junk
    entry, any unstarted external ARF, unconsumed local domain evidence, and any consented staff-review
    header sample from that report.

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
  - a domain is blocked only if the cell never accepted clean mail from it;
  - `SenderBlock.valid()` accepts `source: "manual"` (`level: 0`) or `source: "automatic"` (`level >= 1`).
- **Hosted mail** is sealed at the edge, one separately sealed copy per bound mailbox, while keeping routing
  metadata (`From`, `To`, `Cc`, `Date`) outside the encrypted body
  ([edge seal](2026-11-29-edge-seal-design.md#rules-junk-and-the-classifier)). After that, the server cannot
  read a stored message body.

## 1. Receipt stamp

The edge drops every incoming `X-KyPost-Receipt` header (including folded copies) on arrival, then stamps one
server-owned header **per sealed mailbox copy** while constructing each owner/mailbox copy before sealing:

```
X-KyPost-Receipt: v=1; kid=<key-id>; t=<arrival unix>; ip=<peer IP or empty>; s=<authenticated sender or empty>; r=<frozen envelope recipient>; mg=<mailbox/address gen>; cell=<source cell code or empty>; did=<verified delivery ID or empty>; h=<sha256 of pre-receipt raw MIME>; len=<byte length>; n=<96-bit nonce>; m=<MAC>
```

- **Per-copy stamping.** Because one SMTP transaction can fan out to owners in different orgs, a distinct
  receipt (with a fresh nonce and that copy's frozen bindings) is minted for each bound mailbox copy right
  before sealing it.
- **Authenticated sender (`s`).** Set only when `ingress.Authentication.Identity()` holds (envelope sender
  equals the single `From` address, SPF passes, and DKIM `d=` exactly equals that address's domain).
  Otherwise empty.
- **Delivery and content binding.**
  - `h` and `len` are the SHA-256 digest and exact byte length of the pre-receipt raw MIME (after stripping
    any incoming `X-KyPost-Receipt` copies, before prepending the stamped receipt). Any later ARF,
    staff-review header sample, or Krotri-sender action recomputes `h` and `len` over the client-supplied
    unsealed pre-receipt MIME (with the receipt header stripped) and refuses mismatches.
  - `r` is the frozen envelope recipient from `bind`, and `mg` is the frozen mailbox and address generation.
  - `cell` and `did` are populated only when the incoming message carries a valid `X-KyPost-Delivery-ID`
    covered by a verified DKIM signature from a configured Krotri cell feedback domain
    (`d=<cell-code>.fb.krotrimail.com`), authenticating the source cell cryptographically at receipt time
    (never copied from an unsigned or forwarded message).
- **MAC and key versioning.** `m` is an HMAC-SHA256 over a canonical, length-delimited encoding of the
  receiving cell ID, owner account ID, mailbox ID, and every field before `m` (including `v` and `kid`),
  under a per-cell receipt key held only by the cell's receiving tier and API. Keys are versioned by `kid`
  and previous verification keys are retained for exactly the 30-day receipt window.
- **Age limit.** The API rejects receipts older than 30 days (compared against database time, using `t`).
  Evidence attribution always uses the receipt's arrival time `t`, never the submission time.
- **Privacy.** The receipt lives inside the sealed message copy and adds **no new plaintext sender field**
  to mailbox storage (edge-seal continues to store only the existing `From`/`To`/`Cc`/`Date` routing
  metadata).

**Why:** when a user presses Mark as Spam, the client returns this stamp (and, when needed for an outside
ARF or consented staff header sample, the unsealed pre-receipt MIME). The server proves that this
account/mailbox received these exact bytes from this authenticated sender (and, if Krotri, this delivery ID
for this frozen recipient) at that IP and time, without storing per-message sender tables. A forged, edited,
expired, content-swapped or forwarded stamp, or one from another account/mailbox, does not verify. Each
`(cell, account, nonce)` counts once.

**Shared mailboxes.** Reporting authority for a shared mailbox belongs only to the mailbox owner or an
explicitly authorized member of that mailbox, verified at report time against current membership and bound
to the acting account's identity and rate limits.

## 2. Mark as Spam

Pressing Mark as Spam on a **single message** opens a small dialog:

- **Move to Junk.** Always happens, as it does today.
- **Send future mail from `<address>` to Junk.** On by default when `s` is set. Hidden when it is empty,
  because an unauthenticated `From` may be spoofed, and junking it could junk the real person's mail.
- **Also report headers to `<provider>`** (§4). Off by default. Shown only when the stamp verifies, the
  sender is outside Krotri, the org meets paid+aged eligibility, and an abuse destination is resolvable.
  Explains that redacted email headers only (no message body) will be sent and cannot be recalled once sent.
- **Share redacted headers with Krotri staff for domain/Spamhaus review** (§5). Off by default. Shown only
  when the stamp verifies with a non-empty `s`, the sender is outside Krotri, and the domain is not
  allowlisted. Explains that redacted email headers only (no message body) are stored encrypted for up to
  30 days for staff abuse review and deleted if you mark the message Not Spam or when staff closes the item.

When reporting a Krotri-originated message, the dialog notes that the internal complaint to Krotri's sender
reputation ledger cannot be undone by marking the message Not Spam later (only staff can lift complaint
suppressions/pauses).

**Batch "Spam" (`ReadPage.tsx`).** Selecting multiple messages and clicking Spam stays **move-to-Junk
only** — no hidden sender Junk entries, no batch outside reporting, and no batch staff sample sharing — so
per-message consent holds strictly.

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

`POST /api/mail/spam-reports` accepts `{messageRef, receipt, junkFuture, reportOutside, shareHeadersForReview, rawMessage?}`
(with `rawMessage` required if and only if `reportOutside` or `shareHeadersForReview` is true, and validated
against the receipt's `h` and `len`). Each account may record 50 reports per day; any over that are moved to
Junk and recorded nowhere else.

Because moving the message, writing the authenticated-sender Junk entry, consuming the nonce, recording
ledger/domain evidence, storing an optional encrypted header sample, and dispatching an outside ARF span
independent stores, the endpoint executes through a **durable report-intent state machine** keyed by
`(cell, account, nonce)`:

1. **Commit intent first.** In one transaction, verify the receipt (signature, `kid`, 30-day DB-time age,
   account/mailbox authority, and pre-receipt MIME digest/length when `rawMessage` is supplied), atomically
   consume `(cell, account, nonce)`, freeze the user's consent flags and paid/aged org eligibility snapshot,
   and persist the intent row (`pending`). Replays with the same nonce return the recorded state
   idempotently.
2. **Apply idempotent effects.** Move to Junk, upsert the authenticated-sender Junk entry (if requested),
   record the Krotri complaint or cell-domain evidence, store the encrypted redacted header sample (if
   consented and within per-domain/org sample caps), and execute the outside ARF send synchronously (if
   consented, within budget, and not canceled; refusing over-budget sends with HTTP `429` + `Retry-After`
   while preserving the succeeded Move to Junk / Junk entry). Each step's outcome is recorded on the intent
   row.
3. **"Not spam" cancellation fence.** Marking the message Not Spam moves it back to Inbox, removes the
   authenticated-sender Junk entry, flips the intent row to `canceled` (preventing any not-yet-started
   external ARF send), withdraws any unconsumed local domain-queue evidence, and immediately deletes any
   consented staff-review header sample from that report. Already-sent external ARFs, already-submitted
   Spamhaus reports, and Krotri-sender ledger complaints are **irreversible** by the user (only staff lifts
   complaint suppressions/pauses, matching `ses_feedback.go`).

### Krotri senders

If the verified receipt carries a non-empty `did` and `cell` (meaning `X-KyPost-Delivery-ID` was signed by
a configured Krotri cell feedback domain `d=<cell-code>.fb.krotrimail.com` at receipt time), the report is
routed to the source cell's complaint path (P2 cross-cell routing depends on P3):

- **Same-cell report (`cell == local cell`):** processed in-process against the local cell's `globalStore`.
- **Cross-cell report (`cell != local cell`):** forwarded over the existing RX R3 pinned cell mTLS transport
  to `cell`'s internal complaint endpoint, carrying `(did, frozen recipient r, complaint_principal)`. Unknown
  cell codes fail closed without probing other cells.
- **Frozen-recipient binding.** The source cell verifies that the live attribution record exists **and**
  that its frozen delivery recipient equals the receipt's frozen recipient `r` (preventing a forwarded
  message from suppressing another recipient or charging the original sender).
- **Account-scoped complainant principal.** The report becomes a `complaint` in the shared ledger with a new
  **`complaint_principal`** column on `ses_events`:
  - First-party reports set `complaint_principal` to a stable per-cell HMAC of
    `(reporting_cell, reporting_account_id)`, and breaker evaluation counts
    `COUNT(DISTINCT complaint_principal)` rather than `COUNT(DISTINCT address)`, so one account reporting
    mail delivered to multiple aliases counts as one complainant and can never trip the two-complainant gate
    alone.
  - The frozen recipient address `r` remains separate for `ses_suppressions`.
  - External provider reports retain address-based principals because the external account is unknown.
- The existing account, org and cell thresholds apply. No outside report, no staff header sample, and no
  external domain count happens, because the problem is ours to handle.

**Build check:** confirm that Krotri-to-Krotri delivery on the same cell, and between cells, stamps the
DKIM-signed `X-KyPost-Delivery-ID` and second platform DKIM signature. If it doesn't, stamp them there.

## 3. Complaint intake

### Per-cell feedback subdomains

Hosted cells use **per-cell subdomains** under `fb.krotrimail.com`, keyed by the existing prefix-free region
codes from `multi-host-replicas-design.md` (e.g., `a.fb.krotrimail.com` for `eu-central-1`):

- Each cell owns its own subdomain `<cell-code>.fb.krotrimail.com`, its own DKIM signing keys, and its own
  MX records pointing directly to that cell's receiving tier.
- Bounces go to `b+<48-hex-id>@<cell-code>.fb.krotrimail.com` and FBL complaints (Microsoft JMRP and Yahoo
  CFL) go to `fbl@<cell-code>.fb.krotrimail.com`.
- Every report lands directly on its originating cell with zero cross-cell lookup or broadcast. Unknown
  subdomains or routes fail closed without searching other cells.

### Microsoft and Yahoo: per message, automatic

- **Second DKIM signature.** Every direct message gets a second DKIM signature with
  `d=<cell-code>.fb.krotrimail.com` alongside the customer's. Yahoo CFL and Gmail Postmaster key on the
  signing domain, so one per-cell platform enrollment covers every custom customer domain in that cell with
  no customer DNS changes.
- **Intake route.** The cell's receiving tier treats mail to `fbl@<cell-code>.fb.krotrimail.com` and
  `b+*@<cell-code>.fb.krotrimail.com` as reports, not mailbox mail. It passes the raw bytes in-process to
  the existing `directfeedback` processor (checking outer DKIM, report format, delivery ID, and frozen
  recipient enrollment). `POST /api/feedback/direct` stays for out-of-band collectors.
- **Reporter rules and report size bounds.** `KYPOST_DIRECT_REPORTERS` is populated strictly from verified
  enrollment artifacts — exact provider reporting mailboxes and recipient domains, never open-ended wildcard
  "variants". `directfeedback.ParseReporters` currently caps rules at 32 and `MaxReport` caps reports at
  256 KiB. Do not raise either cap speculatively; measure actual enrolled domain counts and real captured
  JMRP/CFL report sizes first, and explicitly reject oversized provider ARFs with an alert/metric rather
  than weakening outer-DKIM body verification.
- **Microsoft's June 2026 JMRP format.** Expected to be header-only ARF with the sender redacted while
  keeping X-headers (`text/rfc822-headers` is already accepted by `directfeedback`). Treat this as
  **unproven** until verified against a real captured JMRP report.

### Gmail: aggregate only

Gmail sends no per-message complaints, so this is a monitoring signal, not a suppression source.

- **Header.** Every direct message carries `Feedback-ID: <stream>:<cell>:kypost:krotri`, where `<stream>` is
  `user` or `system`. It contains no org or account.
- **Daily poll (official Postmaster Tools v2 API).** A daily job queries Google's official Postmaster Tools
  v2 API (`domains.domainStats.query`) for each verified cell feedback domain using
  `aggregation_key_type=ALL_DKIM` (required because `<cell-code>.fb.krotrimail.com` is a second DKIM signer,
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
  server recomputes SHA-256 and exact byte length over the pre-receipt bytes and refuses unless they match
  the receipt's `h` and `len`, preventing fabricated MIME attachment.
- **Header-only ARF (`text/rfc822-headers`) and strict redaction.**
  - Build an RFC 5965 ARF (`Feedback-Type: abuse`) with `Source-IP` and `Arrival-Date` from the verified
    stamp, `Reported-Domain` set to the authenticated sender's domain, and the original attached as
    **`text/rfc822-headers`** (the message body is dropped completely and never transmitted).
  - Before assembling the header block, the server:
    - strips privacy-sensitive and internal headers wholesale: `X-KyPost-*`, Krotri's own `Received` lines,
      `Delivered-To`, `X-Original-To`, `Envelope-To`, `Original-Recipient`, `Return-Path`, `Resent-*`,
      `List-Unsubscribe`, `List-Unsubscribe-Post`, and local `Authentication-Results`;
    - replaces `To` and `Cc` header values wholesale with `redacted@redacted.invalid` (avoiding leaks from
      deleted aliases, encoded-word headers, or recipient lists);
    - removes `for <...>` recipient clauses from any remaining external `Received` headers;
    - as defense in depth, scrubs the frozen delivered recipient `r` (from the receipt) and all current
      account aliases (including decoded RFC 2047 forms) from any surviving header values.
- **Destination (RDAP SSRF contract).** Resolve the abuse contact for the stamp's peer IP via RDAP:
  - Pin HTTPS IANA RDAP bootstrap endpoints (never HTTP).
  - Refuse HTTP redirects and arbitrary response-provided links; allow at most 1 bootstrap-to-RIR hop to an
    allowlisted RIR HTTPS host and forbid further referrals.
  - Bound response size, read timeout, total lookup deadline, and entity recursion depth.
  - Validate resolved IPs are public at dial time through `netguard` (defeating DNS rebinding).
  - Accept only syntactically valid abuse-role mailboxes; negative-cache lookup failures and cache hits for
    24 hours.
  - If there is no peer IP (Cloudflare profile) or no valid contact, nothing is sent and the dialog states
    that before confirmation.
- **Dedicated platform-report transport (not customer `DomainRelay`).** Sending from
  `abuse-reports@<cell-code>.fb.krotrimail.com` cannot use customer `DomainRelay` (which refuses domains
  outside configured customer sending domains). P4 introduces a dedicated automated-report sender using the
  cell feedback domain's DKIM key (introduced in **P3**), with:
  - null SMTP envelope sender `<>` (preventing backscatter/loops),
  - `Auto-Submitted: auto-generated`,
  - loop suppression (never reporting Krotri's own domains or feedback domains),
  - completely separate from the user's account and sending quota.
- **Eligibility, budgets, and no server-side queue:**
  - **Paid + aged org required.** Only orgs with a completed first payment and at least 7 days old may send
    outside ARF reports (frozen at report acceptance time); trial orgs' reports stay local only.
  - **Per-account cap:** 10 outside reports per account per day.
  - **Per-org cap:** 25 outside reports per org per day.
  - **Per-abuse-contact caps:** at most 1 report per abuse contact per sender domain per hour, AND at most
    10 reports total per abuse contact per hour per cell regardless of sender domain (preventing
    domain-rotation flooding of one abuse desk).
  - **Per-source-IP / ASN caps:** at most 20 reports per source IP per hour and 50 per source ASN per hour
    per cell.
  - **Cell-wide cap and cross-cell scaling:** hard cap of 200 outside reports per hour per cell (operator
    config scales per-cell ceilings down as cell count grows to maintain a bounded platform-wide ceiling).
  - **Refuse over budget (no queue, not stored).** When any budget is exhausted, the outside report is
    refused synchronously with HTTP `429` and `Retry-After` (Move to Junk and authenticated-sender Junk
    still succeed; the user/client may retry later). No ARF message bytes are ever queued or persisted on
    disk, preserving edge-seal's zero-plaintext-in-DB/WAL/backups guarantee. Only counted, hashed budget
    meters are kept.

## 5. Cell domain review queue, staff-confirmed blocks, and Spamhaus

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
  eligibility feed is incomplete, saturated, or unavailable, the queue trigger **fails closed** (disables
  queuing for that domain rather than letting eviction inflate the ratio).

### Consented redacted header-only samples (for staff review)

When a user explicitly ticks the per-message opt-in checkbox *"Share redacted headers with Krotri staff for
domain/Spamhaus review"* (off by default, paid+aged eligibility checked at receipt time for Spamhaus
counting, never batch):

- The server verifies `rawMessage` against the receipt's `h` and `len`, drops the body completely, applies
  the exact same strict header stripping and wholesale `To`/`Cc` redaction defined in §4, and pairs the
  resulting `text/rfc822-headers` block with server-verified receipt provenance (`t`, `ip`, `s`, verified
  DKIM/SPF alignment).
- **Encrypted at rest, bounded, expiring.** Each sample is stored separately from mailbox tables,
  AEAD-encrypted under a cell-managed, purpose-bound sample-review key unavailable to PostgreSQL and backups
  alone (the same key discipline as `blocks-and-forwarding-design.md`), with `(cell, domain, queue_epoch,
  sample_nonce)` as associated data. Plaintext headers never enter PostgreSQL, its WAL, or backups.
- **Bounds & retention.** Maximum 16 KiB per redacted header block, maximum 5 samples retained per domain,
  maximum 1 sample per org per domain. Every sample is hard-purged immediately when:
  - the reporter clicks **Not Spam** on that message,
  - staff approves/dismisses the domain's queue item, or
  - 30 days elapse from arrival time `t`, whichever comes first.

### Staff review queue trigger (never automatic blocking)

A domain enters the cell's staff review queue (and is **never** automatically blocked from user reports)
when all of these hold within 30 days and the domain is not under a 30-day dismissal/unblock suppression:

1. **Not allowlisted.** Not on the reviewed repo allowlist (major shared mailbox providers plus the cell's
   own and customers' verified domains).
2. **At least 5** distinct authenticated sender addresses on the domain are reported.
3. **At least 3** distinct reporting orgs, each with a completed first payment and at least 7 days old (frozen
   at report acceptance time). Trial orgs' reports still move mail and add personal Junk entries, but do not
   count here.
4. **At least 25% of the orgs** that received authenticated mail from the domain in those 30 days reported it,
   with a complete, non-saturated denominator.

### Staff actions (step-up confirmed, audited)

Admin → Server → Sender blocks → Review queue shows the domain, first/last seen, aggregate trigger counts,
and the count of consented header-only samples. Inspecting samples requires staff step-up and writes an audit
event naming the actor, domain, and opaque sample IDs.

- **Confirm cell domain block.** Requires staff step-up, writes an audit event, and inserts a
  `SenderBlock` into the existing `SenderStore` with `source: "manual"`, `level: 0`, `reason: "spam"`,
  `actor: <staff actor>` (with staff-selected expiry or permanent). Queue confirmation requires at least 1
  consented redacted header-only sample to have been inspected (staff with independent out-of-band evidence
  can always use the existing manual Sender Blocks UI directly). Removing a confirmed block suppresses
  re-queuing for 30 days.
- **Submit to Spamhaus.** Requires staff step-up and is enabled **only** when at least **3 consented
  redacted header-only samples from distinct paid orgs** are attached and have been inspected by the
  approving staff actor (never enabled on anonymous counts alone). Submits to the Spamhaus Submission Portal
  API (`/portal/api/v1/submissions/add/domain`, threat type spam), with reason text generated from the counts
  and verified auth summary (never leaking user addresses). Audited with the actor; at most once per domain
  per 30 days; never automatic.
- **Dismiss.** One step-up click dismisses the queue item, immediately deletes all retained header samples
  for that item, and suppresses re-queuing that domain for 30 days (any existing manual block stays
  untouched).

## Phases

Each phase is one PR, and each is useful on its own.

| # | PR | Depends on |
|---|---|---|
| P1 | Per-copy receipt stamp at the edge (canonical MAC, `kid`, content digest, frozen bindings), plus strip-on-receive | — |
| P2 | Mark as Spam dialog (single-message; batch move-only), `/api/mail/spam-reports` intent state machine, authenticated-sender Junk store, Krotri-sender complaints with `complaint_principal` (same-cell and cross-cell over pinned mTLS) | P1, P3 |
| P3 | Per-cell feedback subdomain `<cell-code>.fb.krotrimail.com`, second DKIM signature, `Feedback-ID`, report intake route | — |
| P4 | Consent-gated header-only outside ARF reports (`text/rfc822-headers`), RDAP SSRF-hardened resolver, dedicated platform-report sender, paid+aged & multi-scope budgets (429 over-cap, no queue) | P1, P2, P3 |
| P5 | Cell domain evidence (epoch-stable, fail-closed denominator), encrypted consented header-only sample store, staff review queue, staff-confirmed cell domain blocks, evidence-gated Spamhaus submission | P1, P2 |
| P6 | Postmaster Tools v2 (`ALL_DKIM`) and SNDS daily poll, with alerts | P3 |

Clients: the web client ships with P2, P4, and P5's opt-in checkbox. KyPost for Android, Mac, Linux and iOS
add the same dialog against the same API afterwards, one PR per client.

## Owner and operator tasks

None of these can be done by agents.

- **Microsoft.** Enroll each cell's dedicated sending IP(s) in SNDS and JMRP once the IP is live. JMRP
  target is `fbl@<cell-code>.fb.krotrimail.com`.
- **Yahoo.** Enroll each cell's `<cell-code>.fb.krotrimail.com` in Yahoo CFL.
- **Google.**
  - Verify each cell's `<cell-code>.fb.krotrimail.com` (and `fb.krotrimail.com` / `krotrimail.com`) in
    Postmaster Tools.
  - Approve one Google Cloud service account with read-only Postmaster access. That is a new cloud resource,
    so it needs explicit approval.
- **Spamhaus.** Create a Submission Portal account and API key; it is collected through `request_secret`.
- **Allowlist.** Review the allowlist before P5 merges.

## Acceptance tests

- **Stamp.**
  - A forged, edited, expired (>30 days DB time), content-swapped, forwarded, or replayed
    `X-KyPost-Receipt`, or one from another account/mailbox, is refused.
  - An incoming copy of the header never survives receipt.
  - Multi-recipient fan-out stamps distinct receipts per bound mailbox copy.
  - Receipt key rotation (`kid`) validates prior-window receipts without double-counting evidence.
- **Mark as Spam.**
  - An unauthenticated sender gets Junk only: no authenticated-sender Junk entry, no staff sample, and no
    evidence row.
  - A spoofed unauthenticated `From` matching a junked authenticated sender is NOT matched by the
    authenticated-sender Junk store.
  - Batch Spam moves to Junk only and never triggers outside reports, staff samples, or sender Junk entries.
  - Crash/retry mid-request replays idempotently via `(cell, account, nonce)`; "Not spam" fences any
    not-yet-started external ARF and immediately deletes any consented staff header sample.
- **Krotri senders.**
  - A Krotri-to-Krotri report authenticates source `cell` from the verified `<cell-code>.fb.krotrimail.com`
    DKIM signature, checks `r` against the frozen delivery recipient (a forwarded copy fails), records one
    ledger complaint keyed by `complaint_principal`, and adds `r` to the sender's suppression list.
  - One account reporting mail sent to two of its aliases counts as **one** complainant, never tripping the
    two-complainant pause gate.
  - Unknown cell codes fail closed without probing other cells.
- **Intake.**
  - Reports to `fbl@<cell-code>.fb.krotrimail.com` and `b+*@<cell-code>.fb.krotrimail.com` route directly
    to that cell; unknown routes fail closed.
  - Oversized (>256 KiB until measured) provider ARFs are explicitly rejected with metrics rather than
    weakening outer DKIM verification.
  - A real JMRP report and a real Yahoo CFL report, captured after enrollment, resolve to the right
    delivery. These are provider facts, so they stay **unproven** until real reports exist.
- **Outside report.**
  - Recomputed pre-receipt SHA-256 mismatch is refused.
  - Never sent without the per-message checkbox; refused for trial/unaged orgs.
  - ARF is `text/rfc822-headers` only (no body), with `To`/`Cc` replaced wholesale, sensitive headers
    stripped, external `Received ... for` clauses scrubbed, and frozen `r` + aliases scrubbed (verified even
    for deleted aliases and RFC 2047 encoded headers).
  - RDAP malicious redirect, referral loop, oversized body, and DNS-rebinding fixtures are refused.
  - Dedicated platform-report sender uses null envelope sender `<>`, `Auto-Submitted: auto-generated`, and
    loop suppression.
  - Per-account, per-org, per-contact (both per-sender-domain and global), per-IP/ASN, and cell budgets hold;
    over-budget requests return `429` + `Retry-After` without persisting message bytes.
- **Staff review queue, domain blocks & Spamhaus.**
  - Three paid orgs hitting `5 addresses / 3 orgs / 25%` never create an automatic block; they only create a
    staff review queue item.
  - Fails closed for allowlisted domains, trial orgs (including after later upgrade), fewer than 3 orgs,
    under-ratio domains, and saturated/unavailable denominators or eligibility feeds.
  - Consented header-only samples are stored AEAD-encrypted (verified no plaintext headers in PG/WAL), bounded
    to 16 KiB / 5 per domain / 1 per org, and purged on Not Spam, disposition, or 30-day expiry.
  - Queue block confirmation requires step-up + inspected sample; Spamhaus submission refuses with fewer than
    3 inspected distinct-paid-org samples and never runs automatically. Audit lines are written for sample
    views, block confirmations, dismissals, and Spamhaus submissions.
  - Dismissal or staff unblock suppresses re-queuing for 30 days.

## Open questions (resolved)

1. **`feedbackDomain` for hosted.** Resolved via D1: per-cell subdomains `<cell-code>.fb.krotrimail.com`
   (e.g., `a.fb.krotrimail.com` for `eu-central-1`).
2. **Thresholds & review model.** Resolved via 11 Dec approval + D2–D7: `5 addresses / 3 paid orgs (≥7d) /
   25% of receiving orgs` feeds a **staff-confirmed** review queue (not automatic blocks); Spamhaus requires
   ≥3 consented redacted header-only samples from distinct paid orgs; outside ARFs are header-only, paid+aged
   gated, multi-scope capped, and `429`-refused when over budget (no queue); Krotri complaints are
   irreversible by the user.
