# KyPost: spam reporting in and out

2026-12-10 · Approved by the owner (11 Dec 2026, including Daybreak round-1 decisions D1–D7; Daybreak round-2 fixes folded for round-3 verification). This document does not enable a feature or change a launch gate.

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
    provenance), stored AEAD-encrypted at rest and deleted from live storage on Not Spam / queue closure /
    30-day expiry.
  - **D4 (Over-budget outside ARF reports):** refuse with HTTP `429` + `Retry-After` and zero server-side
    ARF queue (preserving "not stored" for outside reports).
  - **D5 (Outside ARF eligibility & Sybil caps):** keep `10/account/day` and require paid + aged org
    eligibility plus per-org, global per-abuse-contact, per-IP/ASN, and hard cell-wide ceilings.
  - **D6 (Outside ARF payload):** send **header-only ARF (`text/rfc822-headers`)** built from a strict
    positive header allowlist; drop the body and all non-allowlisted headers completely.
  - **D7 ("Not spam" withdrawal):** Krotri-sender ledger complaints are irreversible by the user (matching
    `ses_feedback.go` and sent external ARFs); "Not spam" undoes Move to Junk, removes its reference on the
    authenticated-sender Junk entry, fences any unstarted external ARF, withdraws unconsumed local domain
    evidence, and removes any consented staff-review header sample from that report.

## Starting point

Checked against KyPost `main` at `5865ed83`:

- **Direct delivery** stamps a DKIM-signed `X-KyPost-Delivery-ID` on each recipient's copy. It uses
  `b+<id>@<feedbackDomain>` as MAIL FROM when `feedbackDomain` is set
  ([DIRECT_DELIVERY](../../DIRECT_DELIVERY.md#authenticated-delivery-reports)), and `mailmsg/direct_mx.go`
  resolves recipient MXs once, rejects private/reserved IPs via `netguard.IsPrivateOrReserved`, dials the
  checked public IP directly, bounds SMTP replies via `directSMTPConn`, and never retries after the envelope
  starts.
- **`POST /api/feedback/direct`** already turns a DKIM-verified DSN or ARF from an enrolled reporter into a
  bounce or complaint in the shared ledger. The ledger drives suppressions and the account, org and cell
  pauses. `directfeedback/report.go` accepts `message/rfc822` and `text/rfc822-headers` originals, caps
  `KYPOST_DIRECT_REPORTERS` at 32 exact-domain rules, and caps report size at 256 KiB.
- **RX R3 (`receiving serve --tls`)** authenticates enrolled MX gateways via SPKI pin (`receiving_tls.go:358`)
  and accepts only `bind`, `accept`, `config`, and `held` (`receiving_serve.go:291`). It is **not** a
  cell-to-cell API transport.
- **Not built:** the collector that receives report mail and posts it to `directfeedback`, and any provider
  enrollment.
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
X-KyPost-Receipt: v=1; kid=<key-id>; t=<arrival unix>; ip=<peer IP or empty>; s=<authenticated sender or empty>; r=<frozen envelope recipient>; mg=<mailbox/address gen>; cell=<source cell code or empty>; did=<verified delivery ID or empty>; h=<sha256 of pre-receipt raw MIME>; len=<byte length>; n=<96-bit nonce>; sig=<Ed25519 signature>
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
    staff-review header sample verifies `h` and `len` in a single streaming pass over the client-supplied
    unsealed pre-receipt MIME (with the receipt header stripped) and refuses mismatches.
  - `r` is the frozen envelope recipient from `bind`, and `mg` is the frozen mailbox and address generation.
  - `cell` and `did` are populated only when the incoming message carries a valid `X-KyPost-Delivery-ID`
    covered by a verified DKIM signature from a configured Krotri cell feedback domain
    (`d=<cell-code>.fb.krotrimail.com`), authenticating the source cell cryptographically at receipt time
    (never copied from an unsigned or forwarded message).
- **Asymmetric signing and key separation.** `sig` is an **Ed25519** signature over a canonical,
  length-delimited encoding of the domain separator `"kypost-receipt-v1"`, receiving cell ID, owner account
  ID, mailbox ID, and every field before `sig` (including `v` and `kid`).
  - Only the cell's receiving edge (`receiving serve`) holds the Ed25519 private signing key.
  - Public API replicas hold **only** the Ed25519 public verification keys (current `kid` plus prior keys
    retained for exactly the 30-day receipt window). Compromising an API replica cannot mint receipts.
- **Age limit.** The API rejects receipts older than 30 days (compared against PostgreSQL database time,
  using `t`). Evidence attribution always uses the receipt's arrival time `t`, never the submission time.
- **Privacy.** The receipt lives inside the sealed message copy and adds **no new plaintext sender field**
  to mailbox storage (edge-seal continues to store only the existing `From`/`To`/`Cc`/`Date` routing
  metadata).

**Why:** when a user presses Mark as Spam, the client returns this stamp (and, only when opting into an
outside ARF or consented staff header sample, streams the unsealed pre-receipt MIME). The server proves that
this account/mailbox received these exact bytes from this authenticated sender (and, if Krotri, this delivery
ID for this frozen recipient) at that IP and time, without storing per-message sender tables. A forged,
edited, expired, content-swapped or forwarded stamp, or one from another account/mailbox, does not verify.
Each `(cell, account, nonce)` counts once.

**Shared mailboxes.** Reporting authority for a shared mailbox belongs only to the mailbox owner or an
explicitly authorized member of that mailbox, verified at report time against current membership and bound
to the acting account's identity and rate limits.

## 2. Mark as Spam

Pressing Mark as Spam on a **single message** opens a small dialog:

- **Move to Junk.** Always happens, as it does today.
- **Send future mail from `<address>` to Junk.** On by default when `s` is set. Hidden when it is empty,
  because an unauthenticated `From` may be spoofed, and junking it could junk the real person's mail.
- **Also report headers to `<provider>`** (§4, added in **P4**). Off by default. Shown only when the stamp
  verifies, the sender is outside Krotri, the org meets paid+aged eligibility, and an abuse destination is
  resolvable. Explains that strictly allowlisted redacted email headers only (no subject, no message body)
  will be sent and cannot be recalled once sent.
- **Share redacted headers with Krotri staff for domain/Spamhaus review** (§5, added in **P5**). Off by
  default. Shown only when the stamp verifies with a non-empty `s`, the sender is outside Krotri, the domain
  is not allowlisted, and the org meets **paid+aged eligibility** (frozen at report acceptance time).
  Explains that strictly allowlisted redacted email headers only (no subject, no message body) are stored
  encrypted for up to 30 days for staff abuse review, removed immediately from live staff access if the user
  marks the message Not Spam or when staff closes the item, and cryptographically erased from backups when
  the 30-day sample-review epoch key rotates out.

When reporting a Krotri-originated message, the dialog notes that the internal complaint to Krotri's sender
reputation ledger cannot be undone by marking the message Not Spam later (only staff can lift complaint
suppressions/pauses).

**Batch "Spam" (`ReadPage.tsx`).** Selecting multiple messages and clicking Spam stays **move-to-Junk
only** — no hidden sender Junk entries, no batch outside reporting, and no batch staff sample sharing — so
per-message consent holds strictly.

### Authenticated-sender Junk list (reference-counted, not generic `From` rules)

The "future mail" entry is stored in a **dedicated authenticated-sender Junk store** per member, evaluated
at the receiving edge exclusively against `ingress.Authentication.Identity()`. It is **not** represented as
a generic `rules` `From` rule (which matches spoofed unauthenticated `From` headers and is capped at 100):

- **No step-up.** Moving future mail to Junk is reversible, so it needs no password prompt. A stolen session
  can do no worse than move mail to Junk.
- **Independent 500-entry cap.** 500 distinct sender addresses per member, independent of the 100-entry
  generic filter-rules limit, displayed alongside personal discard blocks in the member's block list UI.
- **Intent-linked reference counting.** Each sender entry tracks its owning active report intents via a
  join table `(member_id, sender_address, intent_id)` (plus an optional `manual` owner if added directly).
  Canceling one report via **Not Spam** deletes only that `intent_id`'s link; the sender Junk entry is
  deleted only when no active intent links remain (unless the user explicitly removes the sender directly in
  their block list UI).
- **Discard stays separate.** The existing **Block address…** (discard, with step-up confirmation) is
  unchanged.

### Endpoint framing, bounded streaming upload, and phase versioning

`POST /api/mail/spam-reports` is versioned cleanly by phase so every phase is independently buildable:

- **P2** accepts JSON `{messageRef, receipt, junkFuture}` only (strict `DisallowUnknownFields`, rejecting
  unsupported `reportOutside` or `shareHeadersForReview` with HTTP `400`).
- **P4** adds `reportOutside` (when `true`, requires `multipart/form-data` with part 1 `meta` JSON and part
  2 `rawMessage` octet stream).
- **P5** adds `shareHeadersForReview` (uses the same `multipart/form-data` stream when `true`).

**Streaming upload bounds (P4/P5):**
- Before reading the `rawMessage` stream, the server parses `meta` (capped at 16 KiB), verifies the receipt's
  Ed25519 signature, `kid`, 30-day DB-time age, account/mailbox authority, paid+aged eligibility, and
  prechecks per-account / sample / budget caps. Invalid or ineligible requests fail immediately without
  reading the body.
- Request stream reading is hard-capped at the signed receipt's exact `len` (never exceeding `MaxMessageBytes`
  = 25 MiB).
- The server reads `rawMessage` in a **single streaming pass** that strips the leading `X-KyPost-Receipt`
  header, feeds the exact pre-receipt bytes into SHA-256 + byte counter, buffers **only** the RFC 5322
  header block (hard-capped at 64 KiB) for allowlist parsing, and discards body bytes as they stream. No
  full-message copy is ever buffered in RAM.
- Enforce per-account (1 concurrent upload) and cell-wide bounded in-flight upload byte semaphores (e.g., 64
  MiB total in-flight stream budget per cell replica).

Each account may record 50 reports per day (counted in PostgreSQL on database time); any over that are moved
to Junk and recorded nowhere else.

### Durable report-intent state machine, transactional CAS, and elected reconciler

Because moving the message, linking the authenticated-sender Junk entry, recording Krotri complaints or
domain evidence, storing an encrypted header sample, and dispatching an outside ARF span multiple stores and
network I/O, the endpoint executes through a **durable report-intent state machine** keyed by
`(cell_id, account_id, nonce)` in PostgreSQL:

1. **Commit intent first.** In one PostgreSQL transaction, verify the receipt (signature, `kid`, 30-day DB
   time, account/mailbox authority, and verified streaming `h`/`len` when a stream was supplied), atomically
   insert the intent row with `intent_status = 'active'`, freeze the user's consent flags and paid/aged org
   eligibility snapshot (evaluated at **report acceptance time**), and initialize each phase-applicable
   effect column (`move_state`, `junk_state`, `krotri_state`, `evidence_state`, `sample_state`, `arf_state`)
   to `pending` or `skipped`. Replays with the same `(cell_id, account_id, nonce)` return the recorded
   intent status idempotently without re-executing effects.
2. **Per-effect transactional claim/CAS.** Every effect transitions only through a conditional PostgreSQL
   CAS guarded by `WHERE intent_status = 'active' AND <effect>_state = 'pending'`:
   - **Idempotent local/internal effects (`move`, `junk`, `krotri`, `evidence`, `sample`):** claimed with a
     bounded lease (`claimed` + `lease_until`). If a worker crashes mid-effect, the cell's elected
     `api-sweepers` reconciler reclaims expired leases and retries until terminal (`done` or `canceled`).
     Sample insertion additionally enforces the closed-epoch/active-intent transaction fence (§5).
   - **Outside SMTP (`arf_state`) is strictly at-most-once:**
     1. Atomically reserve all multi-scope budgets in PostgreSQL (§4) keyed by the intent's attempt ID. If
        any budget is exhausted, mark `arf_state = 'rate_limited'` and return HTTP `429` + `Retry-After`
        (local effects still commit/succeed).
     2. Atomically transition `arf_state` from `pending` → `in_flight` (only while `intent_status = 'active'`)
        **before** opening any network connection.
     3. Execute the single SMTP attempt (§4). On definite `250` → `sent`. On definite pre-envelope failure
        (DNS/connect refused before `MAIL FROM`) → `not_sent` (no automatic retry). On worker crash or
        ambiguous response once the envelope/DATA started, the reconciler transitions expired `in_flight`
        rows to **`unknown`** and **never retries SMTP**. The API and UI surface `sent`, `not_sent`, or
        `unknown` truthfully.
3. **Atomic "Not spam" cancellation fence.** Marking the message Not Spam runs a PostgreSQL transaction that
   locks the intent row, sets `intent_status = 'canceled'`, atomically flips every still-`pending` effect to
   `canceled`, removes this `intent_id`'s link from the authenticated-sender Junk join table (deleting the
   sender entry only if no active intent links remain), withdraws unconsumed local domain evidence, and
   deletes any live consented header sample for this `intent_id`. Any concurrent worker attempting a CAS claim
   after cancellation sees 0 rows updated and stops before mutating state or dialing SMTP. Moves the message
   back to Inbox. Already-`sent` or `unknown` external ARFs, already-submitted Spamhaus reports, and
   Krotri-sender ledger complaints are **irreversible** by the user.

### Krotri senders and dedicated cell-complaint mTLS transport

If the verified receipt carries a non-empty `did` and `cell` (meaning `X-KyPost-Delivery-ID` was signed by
a configured Krotri cell feedback domain `d=<cell-code>.fb.krotrimail.com` at receipt time), the report is
routed to the source cell's complaint path (P2 cross-cell routing depends on P3):

- **Same-cell report (`cell == local cell`):** processed in-process against the local cell's `globalStore`.
- **Cross-cell report (`cell != local cell`) — dedicated least-privilege mTLS transport:**
  - Cross-cell complaints **never** reuse RX R3 MX-gateway pins or `receiving serve` (`receiving_tls.go` /
    `receiving_serve.go`).
  - Define a **separate least-privilege cell-complaint mTLS identity** per cell, registered in a dedicated
    `peer_complaint_pins` table (hybrid PQ-TLS, `SessionTicketsDisabled: true`, fresh SPKI pin lookup per
    connection), calling a dedicated internal endpoint `POST /internal/cell-complaints` on the source cell's
    internal mTLS listener. Unknown cell codes fail closed without probing other cells.
  - The source cell derives `reporting_cell` **exclusively from the authenticated client certificate's SPKI
    pin** (never from a caller-supplied field in the JSON body).
  - The authenticated request carries `{deliveryId, recipient, accountPseudonym}`, where `accountPseudonym`
    is `HMAC(reporting_cell_complaint_secret, reporting_account_id)`.
  - The source cell computes a deterministic event ID bound to `did` (e.g., `krotri:<did>`) so retries/replays
    are idempotent (`ON CONFLICT(id) DO NOTHING`), and derives `complaint_principal` server-side as
    `HMAC(source_cell_key, reporting_cell || ":" || accountPseudonym)`.
- **Frozen-recipient binding.** Both same-cell and cross-cell paths verify that the live attribution record
  exists **and** that its frozen delivery recipient equals the receipt's frozen recipient `r` (preventing a
  forwarded message from suppressing another recipient or charging the original sender).
- **Account-scoped complainant principal.** `ses_events` adds a `complaint_principal` column:
  - First-party reports use `complaint_principal` (derived as above), and breaker evaluation counts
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

- **Verified bytes.** The client streams the unsealed original message together with the receipt stamp (§2).
  The server verifies `h` and `len` over the pre-receipt bytes in a single streaming pass and refuses any
  mismatch, preventing fabricated MIME attachment.
- **Strict positive-allowlist header-only ARF (`text/rfc822-headers`).**
  - Build an RFC 5965 ARF (`Feedback-Type: abuse`) with `Source-IP` and `Arrival-Date` from the verified
    stamp, `Reported-Domain` set to the authenticated sender's domain, and the original attached as
    **`text/rfc822-headers`** (the message body is dropped completely).
  - Rather than a denylist or substring scrubbing (which leaks deleted aliases, `X-Rcpt-To`, `Bcc`,
    `Reply-To`, personalized `Message-ID`, or `Subject`), the header block is **parsed and structurally
    reserialized from a strict positive allowlist ONLY**:
    1. `Date`: parsed and formatted as canonical RFC 5322 date.
    2. `From`: single parsed addr-spec equal to the verified authenticated sender `s` (display name dropped).
    3. `To`: synthesized literal `redacted@redacted.invalid` (never copied from the input message).
    4. `DKIM-Signature`: parsed tag-value list keeping only `{v, a, d, s, c, t, x, h, bh, b}` with strict
       ASCII/token/base64 validation (comments, `i=`, and unknown tags dropped).
    5. External `Received` headers (excluding Krotri's own `Received` lines): parsed structurally to keep
       only `from`, `by`, `via`, `with`, and timestamp — **dropping `for`, `id`, and comments structurally**;
       any `Received` line that fails structural parsing is dropped rather than copied raw.
    6. `Content-Type`: parsed `type/subtype` only (all parameters dropped).
  - **Every other header is dropped wholesale**, including `Subject`, `Message-ID`, `In-Reply-To`,
    `References`, `Cc`, `Bcc`, `Reply-To`, `Return-Path`, `Delivered-To`, `X-Original-To`, `Envelope-To`,
    `Original-Recipient`, `Apparently-To`, `Resent-*`, `List-*`, `Feedback-ID`, and all `X-*` headers.
    This guarantees no current or deleted reporter alias or personalized tracking token survives.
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
- **Dedicated automated-report SMTP sender (SSRF-hardened, reusing `direct_mx.go` invariants).** Sending
  from `abuse-reports@<cell-code>.fb.krotrimail.com` cannot use customer `DomainRelay` (which refuses
  domains outside configured customer sending domains). P4 introduces a dedicated automated-report sender
  using the cell feedback domain's DKIM key (**P3**) with:
  - null SMTP envelope sender `<>`, `Auto-Submitted: auto-generated`, and loop suppression (never reporting
    Krotri's own domains or feedback domains);
  - **complete egress SSRF defense** reusing `mailmsg/direct_mx.go` invariants (`direct_mx.go:72–140`):
    resolve the abuse mailbox's MX once (≤20 MXs, ≤16 IPs/MX), refuse null MX (`"."`) and IP-literal domains,
    reject any MX with any loopback/private/link-local/reserved IP (`netguard.IsPrivateOrReserved`), and
    dial the already-checked public IP directly on **port 25 only** (no proxy, no hostname re-resolution);
  - bounded connect/TLS/command/total timeouts and bounded SMTP reply reader (`directSMTPConn`);
  - **at-most-once delivery:** never fall back to another MX or retry once `MAIL FROM`/`RCPT TO`/`DATA` has
    started or returns an ambiguous response (marking `arf_state = 'unknown'`);
  - **bounded in-flight concurrency:** cell-wide in-flight SMTP semaphore (max 8 active outbound ARF sessions
    cell-wide via PostgreSQL lease / max 4 per replica) so `200/hour` cannot pile up 200 concurrent slow
    connections;
  - completely separate from the user's account and sending quota.
- **Eligibility, atomic shared budgets, and no server-side queue:**
  - **Paid + aged org required.** Only orgs with a completed first payment and at least 7 days old (frozen at
    report acceptance time) may send outside ARF reports; trial orgs' reports stay local only.
  - **Atomic multi-scope PostgreSQL reservation (never process-local).** Following
    `blocks-and-forwarding-design.md:219`, reserve **all** scopes together in one PostgreSQL transaction on
    database time (`now()`) using deterministically ordered meter keys and the intent's stable attempt key
    `(cell_id, account_id, nonce)` before dialing SMTP:
    - Per-account: `10 / rolling day`.
    - Per-org: `25 / rolling day`.
    - Per-abuse-contact + sender domain: `1 / hour`.
    - Per-abuse-contact (global, regardless of sender domain): `10 / hour / cell`.
    - Per-source-IP: `20 / hour / cell`; per-source-ASN: `50 / hour / cell`.
    - Cell-wide hard ceiling: `200 / hour / cell` (operator config lowers per-cell ceilings as cell count
      grows to preserve a bounded platform-wide ceiling).
  - **Fail closed on missing classification.** If abuse-contact resolution or source-ASN lookup is
    unavailable, refuse the outside report (never bypassing contact or ASN meters).
  - **Refuse over budget (no queue, not stored).** When any meter rejects the reservation, transition
    `arf_state = 'rate_limited'` and return HTTP `429` + `Retry-After` (Move to Junk and authenticated-sender
    Junk still succeed; client retries later). Zero ARF message bytes are queued or persisted on disk.

## 5. Cell domain review queue, staff-confirmed blocks, and Spamhaus

### Evidence

Each verified, non-Krotri report with a non-empty `s` adds one evidence row to the cell's receiving store:
`HMAC(sender address)`, `HMAC(org)`, `domain`, `day` (derived from the receipt's arrival time `t`, never
submission time), plus the frozen paid/aged eligibility flag recorded at **report acceptance time** (so a
trial org's report never becomes countable later). Rows expire after 30 days.

- **Key-epoch stability.** Evidence HMACs use a dedicated stable evidence-key epoch (or explicit epoch
  normalization across rotation) so rotating the receipt Ed25519 key (`kid`) never splits one sender or org
  into two distinct identities.
- **Denominator integrity.** The edge tracks receiving orgs per authenticated sender domain as an
  `HMAC(org)` set with explicit saturation tracking. If the receiving-org denominator or paid/aged
  eligibility feed is incomplete, saturated, or unavailable, the queue trigger **fails closed** (disables
  queuing for that domain rather than letting eviction inflate the ratio).

### Consented redacted header-only samples (for staff review)

When a **paid + aged qualifying org** user explicitly ticks the per-message opt-in checkbox *"Share redacted
headers with Krotri staff for domain/Spamhaus review"* (off by default, eligibility frozen at **report
acceptance time**, never batch, hidden for trial/ineligible orgs so ineligible orgs cannot fill sample slots):

- The server verifies the streamed `rawMessage` against `h` and `len`, drops the body completely, builds
  the exact same **strict positive-allowlist `text/rfc822-headers`** block defined in §4, and pairs it with
  server-verified receipt provenance (`t`, `ip`, `s`, verified DKIM/SPF alignment).
- **AEAD encryption with full metadata AAD.** Each sample is stored separately from mailbox tables,
  AEAD-encrypted under a cell-managed, purpose-bound, **30-day epoch-rotated sample-review KEK** unavailable
  to PostgreSQL and PostgreSQL backups alone (same key boundary as `blocks-and-forwarding-design.md:161`).
  - Canonical length-delimited AAD binds **all** authority-bearing fields:
    `("kypost-spam-sample-v1", kek_id, cell_id, domain, queue_epoch, sample_id, intent_id, org_pseudonym, paid_eligible_flag, receipt_content_digest_h, provenance_digest, consent_version)`,
    where `provenance_digest = SHA-256(canonical(t, ip, s, spf_pass, dkim_domains))`.
  - PostgreSQL enforces `UNIQUE(sample_id)`, `UNIQUE(cell_id, intent_id)`,
    `UNIQUE(cell_id, domain, queue_epoch, org_pseudonym)`, and `UNIQUE(sample_nonce)`. Every staff read
    recomputes AAD from the authoritative database columns before decrypting, preventing ciphertext/nonce
    swapping or single-sample cloning across orgs.
- **Bounds, closed-epoch/canceled-intent fence, and honest deletion contract.**
  - Maximum 16 KiB per redacted header block, maximum 5 qualifying samples retained per `(domain,
    queue_epoch)`, maximum 1 sample per qualifying org per `(domain, queue_epoch)`.
  - **Transactional insertion fence:** inserting a sample runs inside a PostgreSQL transaction that locks
    and asserts BOTH `intent.intent_status = 'active'` AND `queue_item.status = 'open'` for that
    `(domain, queue_epoch)`.
  - **Logical deletion + epoch-KEK cryptographic erasure:** live sample rows are deleted immediately from
    PostgreSQL when:
    - the reporter clicks **Not Spam** (which locks and marks `intent_status = 'canceled'` **before**
      deleting the live sample row),
    - staff closes the queue item (which locks and marks `queue_item.status = 'closed'` and advances
      `queue_epoch` **before** deleting all live samples for that epoch), or
    - 30 days elapse from arrival time `t` (swept by `api-sweepers`), whichever comes first.
  - Because deleted PostgreSQL rows persist as ciphertext in WAL/replicas/backups until backup retention
    expires, the spec and UI do **not** claim instant WAL erasure: live staff access ends immediately upon
    deletion, and archived WAL/backup ciphertext becomes cryptographically undecryptable when the 30-day
    sample-review epoch KEK rotates out and is destroyed (at most 60 days).

### Staff review queue trigger (never automatic blocking)

A domain opens (or updates) an `open` queue item at the current `queue_epoch` (and is **never**
automatically blocked from user reports) when all of these hold within 30 days and the domain is not under a
30-day dismissal/unblock suppression:

1. **Not allowlisted.** Not on the reviewed repo allowlist (major shared mailbox providers plus the cell's
   own and customers' verified domains).
2. **At least 5** distinct authenticated sender addresses on the domain are reported.
3. **At least 3** distinct reporting orgs, each with a completed first payment and at least 7 days old (frozen
   at report acceptance time). Trial orgs' reports still move mail and add personal Junk entries, but do not
   count here and cannot occupy sample slots.
4. **At least 25% of the orgs** that received authenticated mail from the domain in those 30 days reported it,
   with a complete, non-saturated denominator.

### Staff actions and separate dispositions (step-up confirmed, audited)

Admin → Server → Sender blocks → Review queue shows the domain, first/last seen, aggregate trigger counts,
and the count of consented qualifying header-only samples. Inspecting samples requires staff step-up and
writes an audit event naming the actor, domain, `queue_epoch`, and opaque `sample_id`s.

Block confirmation and Spamhaus submission are **separate disposition fields** on the open queue item (so
confirming a block does not delete the samples needed for Spamhaus), plus an optional atomic combined
"Confirm block & Submit to Spamhaus" action:

- **Confirm cell domain block.** Requires staff step-up and at least 1 inspected consented qualifying sample
  (staff with independent out-of-band evidence can always use the existing manual Sender Blocks UI directly).
  Writes an audit event, inserts a `SenderBlock` into `SenderStore` with `source: "manual"`, `level: 0`,
  `reason: "spam"`, `actor: <staff actor>` (with staff-selected expiry or permanent), and sets
  `block_disposition = 'confirmed'` **without** deleting samples while `spamhaus_disposition` remains open.
  Removing a confirmed block suppresses re-queuing for 30 days.
- **Submit to Spamhaus.** Requires staff step-up and is enabled **only** when at least **3 consented
  redacted header-only samples from distinct paid+aged orgs** are attached and have been inspected by the
  approving staff actor (never enabled on anonymous counts alone). Submits to the Spamhaus Submission Portal
  API (`/portal/api/v1/submissions/add/domain`, threat type spam), with reason text generated from counts and
  verified auth summary (never leaking user addresses), sets `spamhaus_disposition = 'submitted'`, and
  writes an audit event. At most once per domain per 30 days; never automatic.
- **Close / Dismiss.** Dismissing sets `queue_item.status = 'closed'`, advances `queue_epoch`, suppresses
  re-queuing for 30 days (leaving any existing manual block untouched), and deletes all live sample rows for
  that epoch. When both `block_disposition` and `spamhaus_disposition` reach terminal states (or staff
  clicks **Close item** after confirming only a block), the queue item closes atomically and deletes all
  live sample rows for that epoch.

## Phases

Each phase is one PR, independently buildable and testable, with explicit API/schema additions per phase:

| # | PR | API / Schema Surface Added | Depends on |
|---|---|---|---|
| P1 | Per-copy receipt stamp at the edge (canonical Ed25519 signature, `kid`, content digest, frozen bindings), public verification keys distributed to API, strip-on-receive | Receiving edge stamp + verifier library (no HTTP route yet) | — |
| P2 | Mark as Spam dialog (single-message; batch move-only), `POST /api/mail/spam-reports` (JSON `{messageRef, receipt, junkFuture}` only; rejects unknown/future flags), durable intent CAS machine (`move`, `junk`, `krotri`) + elected `api-sweepers` reconciler, ref-counted authenticated-sender Junk store, Krotri-sender complaints (`complaint_principal` + dedicated `/internal/cell-complaints` mTLS transport) | Intent table, `junk_senders` + intent-link table, `ses_events.complaint_principal`, `peer_complaint_pins` | P1, P3 |
| P3 | Per-cell feedback subdomain `<cell-code>.fb.krotrimail.com`, second DKIM signature, `Feedback-ID`, report intake route | Platform DKIM key + receiving intake route | — |
| P4 | Consent-gated header-only outside ARF reports (`text/rfc822-headers` positive allowlist), streaming multipart upload, RDAP SSRF-hardened resolver, SSRF-hardened dedicated automated-report SMTP sender, atomic PostgreSQL multi-scope budgets (429 over-cap, no queue) | Extends `/api/mail/spam-reports` with `reportOutside` + multipart stream, `arf_state`, shared budget meters, in-flight lease table, UI checkbox | P1, P2, P3 |
| P5 | Cell domain evidence (epoch-stable, fail-closed denominator), AEAD-encrypted consented header-only sample store (full AAD, epoch KEK, closed-epoch fence), staff review queue, separate block & Spamhaus dispositions | Extends `/api/mail/spam-reports` with `shareHeadersForReview`, `evidence_state`, `sample_state`, review queue & sample tables, UI checkbox + staff UI | P1, P2 |
| P6 | Postmaster Tools v2 (`ALL_DKIM`) and SNDS daily poll, with alerts | Daily poller job + staff alerts | P3 |

Clients: the web client ships incrementally with P2, P4, and P5. KyPost for Android, Mac, Linux and iOS add
the same dialog against the same API afterwards, one PR per client.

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
  - API replicas hold only Ed25519 public verification keys (no signing key present in API runtime).
  - An incoming copy of the header never survives receipt.
  - Multi-recipient fan-out stamps distinct receipts per bound mailbox copy.
  - Receipt key rotation (`kid`) validates prior-window receipts without double-counting evidence.
- **Mark as Spam & durable state machine.**
  - An unauthenticated sender gets Junk only: no authenticated-sender Junk entry, no staff sample, and no
    evidence row.
  - A spoofed unauthenticated `From` matching a junked authenticated sender is NOT matched by the
    authenticated-sender Junk store.
  - Reference counting: reporting two messages from the same sender and marking one `Not Spam` keeps the
    authenticated-sender Junk entry active until the second report is also canceled or the user deletes it.
  - Batch Spam moves to Junk only and never triggers outside reports, staff samples, or sender Junk entries.
  - Crash & concurrency tests at every claim / effect / result boundary: elected reconciler finishes stuck
    local effects; `Not Spam` racing a pending effect atomically fences move/sample/SMTP; crash after
    `arf_state = 'in_flight'` marks `unknown` and never sends a duplicate SMTP message.
  - P2 rejects `reportOutside` / `shareHeadersForReview` until P4/P5 land.
- **Krotri senders & cross-cell transport.**
  - Cross-cell complaints use the dedicated `/internal/cell-complaints` mTLS pin registry (an RX R3 MX
    gateway pin is rejected); `reporting_cell` is derived from the peer cert SPKI pin, never the JSON body.
  - Krotri-to-Krotri report checks `r` against the frozen delivery recipient (a forwarded copy fails),
    records one deterministic event keyed by `krotri:<did>`, uses `complaint_principal`, and adds `r` to the
    sender's suppression list.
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
  - Single-pass streaming upload verifies `h`/`len` against the receipt without buffering full bodies;
    oversized/mismatched/ineligible streams fail before reading the body.
  - Never sent without the per-message checkbox; refused for trial/unaged orgs.
  - Strict positive-allowlist `text/rfc822-headers` test confirms `Subject`, `Message-ID`, `Reply-To`,
    `Bcc`, `References`, `X-Rcpt-To`, deleted aliases, RFC 2047 headers, `Received ... for` clauses, and
    body text are completely absent.
  - RDAP malicious redirect, referral loop, oversized body, and DNS-rebinding fixtures are refused.
  - Dedicated automated-report SMTP sender refuses private/loopback/reserved MX targets, uses port 25 only,
    uses null envelope sender `<>`, `Auto-Submitted: auto-generated`, loop suppression, enforces the cell
    in-flight concurrency cap, and never retries after SMTP envelope/DATA ambiguity.
  - Concurrent multi-replica budget tests prove per-account, per-org, per-contact (domain & global),
    per-IP/ASN, and cell caps hold atomically on database time, fail closed on missing ASN/contact, and
    return `429` + `Retry-After` without persisting message bytes.
- **Staff review queue, domain blocks & Spamhaus.**
  - Three paid orgs hitting `5 addresses / 3 orgs / 25%` never create an automatic block; they only create a
    staff review queue item.
  - Fails closed for allowlisted domains, trial orgs (including after later upgrade), fewer than 3 orgs,
    under-ratio domains, and saturated/unavailable denominators or eligibility feeds; trial orgs cannot
    occupy sample slots.
  - Consented header-only samples are stored AEAD-encrypted with full metadata AAD (tampering org/provenance/
    epoch/intent rows fails decryption), bounded to 16 KiB / 5 qualifying per domain / 1 per org, fenced
    against canceled intents and closed epochs, deleted immediately from live tables on Not Spam / closure /
    30-day expiry, and rendered undecryptable in archived WAL/backups upon 30-day epoch KEK rotation.
  - Confirming a cell domain block preserves samples for Spamhaus submission until the queue item is closed;
    Spamhaus submission refuses with fewer than 3 inspected distinct-paid-org samples and never runs
    automatically. Audit lines are written for sample views, block confirmations, dismissals/closures, and
    Spamhaus submissions.
  - Dismissal or staff unblock suppresses re-queuing for 30 days.

## Open questions (resolved)

1. **`feedbackDomain` for hosted.** Resolved via D1: per-cell subdomains `<cell-code>.fb.krotrimail.com`
   (e.g., `a.fb.krotrimail.com` for `eu-central-1`).
2. **Thresholds & review model.** Resolved via 11 Dec approval + D2–D7: `5 addresses / 3 paid orgs (≥7d) /
   25% of receiving orgs` feeds a **staff-confirmed** review queue (not automatic blocks); Spamhaus requires
   ≥3 consented redacted header-only samples from distinct paid orgs; outside ARFs are strictly allowlisted
   header-only, paid+aged gated, atomically multi-scope capped, and `429`-refused when over budget (no
   queue); Krotri complaints are irreversible by the user.
