# KyPost: spam reporting in and out

2026-12-10 · Approved by the owner (11 Dec 2026, including Daybreak round-1 decisions D1–D7; Daybreak rounds 2–13 fixes folded for round-14 verification). This document does not enable a feature or change a launch gate.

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
    user consent** to share minimized, authenticated domain-level header provenance (`text/rfc822-headers`
    + DKIM/SPF summary, no message body, no subject, no sender local part, no reporter address), stored
    AEAD-encrypted at rest and deleted from live storage on Not Spam (once zero active contributors remain) /
    queue closure / 30-day expiry.
  - **D4 (Over-budget outside ARF reports):** refuse with HTTP `429` + `Retry-After` and zero server-side
    ARF queue (preserving "not stored" for outside reports).
  - **D5 (Outside ARF eligibility & Sybil caps):** keep `10/account/day` and require paid + aged org
    eligibility plus per-org, global per-abuse-contact, per-IP/ASN, and hard cell-wide ceilings.
  - **D6 (Outside ARF payload):** send **minimized header-only ARF (`text/rfc822-headers`)** synthesized
    strictly from the edge-signed receipt (no body, no `Subject`, no sender local part, no `DKIM-Signature`
    `b`/`bh`, no raw `Received`, and no recipient headers), with explicit informed disclosure that a sender
    using a unique subdomain, dedicated IP, or unique send hour may still correlate the report to the
    recipient.
  - **D7 ("Not spam" withdrawal):** Krotri-sender ledger complaints are irreversible by the user (matching
    `ses_feedback.go` and sent external ARFs); "Not spam" cancels only the acting user's own report intent
    (moving the message back via a durable cancellation saga when no other shared-mailbox member's intent
    remains active, removing the actor's personal Junk link, fencing not-yet-transferred ARF sends, and
    removing the actor's contributor rows from local domain evidence and consented samples — deleting shared
    evidence/samples only when zero active contributors remain).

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
  cell-to-cell API transport. In hosted mode, `receiving serve` receives peer IP as an assertion from the
  enrolled MX host ([hosted-receiving-tier-design.md](2026-11-21-hosted-receiving-tier-design.md)).
- **Hosted container topology (`docker-compose.hosted.yml`, `docker-compose.replicas.yml`)** currently mounts
  the same `kypost_private` volume and uses the same `KYPOST_DATABASE_URL` role for both API replicas and
  `receiving serve`. P1 therefore explicitly adds a signer-only secret boundary and DB role separation rather
  than assuming the current compose files already isolate them.
- **PostgreSQL transactions** in `pgdialect` run at `READ COMMITTED` (`driver.go:426`); linearizable key
  revocation therefore uses explicit PostgreSQL transaction advisory locks rather than relying on plain
  row reads.
- **Shared mailboxes ([shared-mailbox-fanout-design.md](2026-11-29-shared-mailbox-fanout-design.md))** store
  one fan-out encrypted copy per mailbox owned by one `receipt_owner_account_id` and readable by up to 20
  same-org members listed in `mailbox_members`.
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
server-owned header **per sealed mailbox copy** while constructing each owner/mailbox copy before sealing.

### Canonical wire grammar (unambiguous, delimiter-safe)

Because frozen recipients can contain printable delimiters such as semicolons (`cfreceiving/wire.go:115`),
the header uses a strict, fixed 3-parameter ASCII grammar with unpadded base64url (RFC 4648 §5) values and a
hard 2,048-byte total header limit:

```
X-KyPost-Receipt: v=1; p=<base64url(canonical_payload)>; s=<base64url(64-byte Ed25519 signature)>
```

- The parser requires exact keys `v`, `p`, `s` in strict `[A-Za-z0-9_-]+` syntax and rejects duplicate keys,
  unknown parameters, folded ambiguities, oversized headers (>2,048 bytes), or trailing bytes.
- `canonical_payload` is a canonical length-delimited binary encoding (fixed field order, explicit byte
  lengths, max field caps) of:
  - `kid` (key ID, ≤32 bytes)
  - `cell_recv` (receiving cell code)
  - `receipt_owner_account_id` (mailbox owner account ID from `bind`)
  - `mailbox_id` (bound mailbox ID)
  - `cid` (immutable sealed copy ID binding the receipt to the exact stored mailbox row / `(gateway,
    delivery_id, mailbox_id)`)
  - `t` (arrival Unix timestamp, seconds)
  - `ip` (peer IP or empty)
  - `ip_source` (`local_observed`, `mx_asserted`, or `none`)
  - `sender` (authenticated sender `s` from `ingress.Authentication.Identity()`, or empty)
  - `r` (frozen envelope recipient from `bind`, ≤320 bytes)
  - `mg` (frozen mailbox and address generation)
  - `dkim_domains` (verified DKIM `d=` domains, normalized lowercase ASCII, capped)
  - `spf_pass` (boolean)
  - `cell_src` (verified Krotri source cell code, or empty)
  - `did` (verified 48-hex `X-KyPost-Delivery-ID`, or empty)
  - `h` (32-byte SHA-256 of the exact pre-receipt raw MIME, kept as an immutable audit binding)
  - `len` (uint64 exact byte length of the pre-receipt raw MIME, ≤25 MiB)
  - `n` (96-bit random nonce)
- **Signature.** `s` is the Ed25519 signature over `"kypost-receipt-v1\x00" || canonical_payload`.

### Stamping, binding, and trust boundaries

- **Per-copy stamping.** Because one SMTP transaction can fan out to owners in different orgs, a distinct
  receipt (with a fresh nonce and that copy's frozen bindings including `cid`) is minted for each bound
  mailbox copy right before sealing it. Every message admitted by the receiving MTA (up to its 128 KiB header
  and 25 MiB message caps) receives a stamp regardless of header size.
- **Immutable message binding (`cid`).** Every `POST /api/mail/spam-reports` request verifies that
  `messageRef` resolves to a mailbox row whose stored immutable `copy_id` equals `receipt.cid` and whose
  mailbox equals `receipt.mailbox_id`.
- **Delivery binding.** `cell_src` and `did` are populated only when the incoming message carries a valid
  `X-KyPost-Delivery-ID` covered by a verified DKIM signature from a configured Krotri cell feedback domain
  (`d=<cell-code>.fb.krotrimail.com`), authenticating the source cell cryptographically at receipt time.
- **MX-host TCB for `ip` (`ip_source`).** In hosted multi-cell deployments (`ip_source = mx_asserted`),
  `receiving serve` records the peer IP asserted by the pinned RX R3 MX gateway; signing records provenance,
  not independent proof of the IP. Enrolled MX gateways are explicitly part of the trusted reporting TCB for
  `Source-IP` (updating the threat-model note in `hosted-receiving-tier-design.md`): a compromised MX could
  misreport `Source-IP`, bounded by the cell's per-IP/ASN/contact/org/cell ARF caps and stopped immediately
  by revoking that gateway's RX R3 SPKI pin. Single-container Maddy records `local_observed`; Cloudflare
  pickup records `none` (disabling outside ARF reports).

### Asymmetric key custody, multi-signer fenced rotation, and linearizable revocation

- **Enforced signer/verifier custody boundary (P1 compose & DB changes):**
  - **Separate secret volume:** In `docker-compose.hosted.yml`, Ed25519 receipt private keys live on a
    dedicated signer-only volume (`kypost_receipt_signer`, mode `0700`) mounted **only** into the
    `receiving` containers and **never** mounted into `kypost-server` API replicas. (In single-container
    self-hosted installs, edge and API share one process; custody separation applies to the hosted multi-
    container profile.)
  - **Separate PostgreSQL privilege:** The `receipt_verify_keys` table is writable **only** by the dedicated
    `kypost_receipt_signer` / rotation-controller database role (separate credentials for `receiving` /
    rotation controller vs API replicas). The API replica database role holds `SELECT`-only privilege on
    `receipt_verify_keys`, preventing a compromised API replica from either reading the signing key or
    publishing an attacker-controlled verification key.
- **Key states:** Each row in `receipt_verify_keys` persists `kid`, `public_key`, `state ∈ {'published',
  'active', 'verify_only', 'retired', 'revoked'}`, `published_at`, `activated_at`, and `last_signed_t`.
- **Single rotation controller with multi-signer fencing & acknowledgement:**
  - Every `receiving serve` instance registers a leased heartbeat row in `receipt_signers(signer_id,
    active_kid, lease_until)` and checks the cell's `target_active_kid` before signing (refusing to sign with
    any key other than `target_active_kid`).
  - Rotation runs under a single-controller PostgreSQL advisory lock (`receipt_key_rotation`):
    1. Controller generates the next Ed25519 keypair in `kypost_receipt_signer`, inserts `state =
       'published'` (`activated_at = NULL`) into `receipt_verify_keys`, then sets `state = 'active'`,
       `activated_at = DB now()`, and updates `target_active_kid = new_kid`.
    2. Every live `receiving serve` instance loads `new_kid`, zeroes and drops the old private key from
       memory, and updates its `receipt_signers.active_kid = new_kid` row (any signer whose lease expires
       without acknowledging is fenced out from signing).
    3. Only after **every** live signer row acknowledges `new_kid` (zero active leases remain on `old_kid`)
       does the controller acquire the exclusive key lock (below), delete the old private key file from
       `kypost_receipt_signer`, record `last_signed_t = DB now()`, and transition `old_kid` to `state =
       'verify_only'` (audited). Retain the public key for verification until `last_signed_t + 30 days + 5
       minutes`, then transition to `retired`.
- **Linearizable verification & revocation under `READ COMMITTED` (zero cache, advisory lock fence):**
  - Public API replicas do **not** cache `receipt_verify_keys` across requests.
  - Because `pgdialect` uses `READ COMMITTED` (`driver.go:426`) and the API DB role is `SELECT`-only on
    `receipt_verify_keys` (PostgreSQL `SELECT ... FOR SHARE` requires `UPDATE` privilege), linearization uses
    per-`kid` PostgreSQL transaction advisory locks (`receipt_key_lock_id(kid)`):
    - **Verifier transaction (API `SELECT`-only role):** acquires
      `pg_advisory_xact_lock_shared(receipt_key_lock_id(kid))` FIRST (held until `COMMIT`), then reads
      `receipt_verify_keys` by `kid`, checks signature/state/interval, and commits the intent transaction.
    - **Revocation / state-transition transaction (rotation role):** acquires exclusive
      `pg_advisory_xact_lock(receipt_key_lock_id(kid))` FIRST (waiting for every in-flight verifier that
      observed the old state to commit or roll back, and blocking all new verifiers until revocation commits),
      runs `UPDATE receipt_verify_keys SET state = 'revoked' WHERE kid = $1`, and commits before returning.
  - Once revocation returns, **zero** in-flight or subsequent verifiers can commit an intent under the revoked
    key.
- **Strict per-key interval verification:** The verifier MUST require:
  - `key.state IN ('active', 'verify_only')` (refusing `published`, `retired`, and `revoked` keys);
  - `receipt.t >= key.activated_at - 5 minutes` (no backdated receipts before activation);
  - when `key.state = 'verify_only'`: `receipt.t <= key.last_signed_t + 5 minutes` (a retired key cannot
    validate newly minted timestamps during its 30-day verification tail);
  - global window: `receipt.t >= DB now() - 30 days` and `receipt.t <= DB now() + 5 minutes` (matching
    `direct_feedback.go:119`).
- **Privacy.** The receipt lives inside the sealed message copy (encrypted to the owner's / shared mailbox
  members' keys in multi mode) and adds **no new plaintext sender field** to mailbox storage (edge-seal
  continues to store only the existing `From`/`To`/`Cc`/`Date` routing metadata).

### Shared-mailbox actor vs owner separation

Because a shared mailbox stores one encrypted copy owned by `receipt_owner_account_id` and readable by up to
20 same-org members (`mailbox_members`):

- **Preserve read-only shared-mailbox permissions and require current membership for delegated reporting (while preserving withdrawal of one's own prior report):**
  Because `mailbox_members` grants **read-only** access on `origin/main` (`shared-mailbox-fanout-design.md`),
  report creation (`POST /api/mail/spam-reports`, including deliberate reactivation and `429` retries),
  destination preflight (`POST /api/mail/spam-reports/destination`), and pre-intent cancellation (Case A, when
  no intent exists yet) MUST authorize the authenticated caller (`actor_account_id`) by requiring **either**
  `actor_account_id == receipt.receipt_owner_account_id` (mailbox ownership) **or BOTH** current
  `mailbox_members` membership on `receipt.mailbox_id` **AND** a separately administered active explicit
  write/report capability on `receipt.mailbox_id` (same org, both checked live at request time). Neither
  ordinary read-only `mailbox_members` membership alone **nor** an active write/report capability whose holder
  is no longer a current member of `mailbox_members` ever suffices to create reports, preflight destinations,
  retry `429`, reactivate, or write pre-intent fences: unauthorized callers without an existing intent receive
  `403` across all endpoints (including `POST /api/mail/spam-reports/state`) with **zero** folder move,
  intent, RDAP lookup, meter debit, complaint, ARF, evidence, or sample mutation, and Mark as Spam is hidden in
  the UI for read-only viewers and removed members. **Exception for self-withdrawal after capability revocation
  or membership removal:** if an authenticated `actor_account_id` already owns an existing
  `spam_report_intents` row whose immutable `(mailbox_id, message_id)` matches `messageRef`, Case B **Not
  Spam** withdrawal (and reading that own intent via `POST /api/mail/spam-reports/state` with
  `next_expected_generation: null`) remains permitted even after their write/report capability is revoked or
  their `mailbox_members` membership is removed — removing only that actor's own intent, `rate_limited` ARF,
  evidence contribution, sample contribution, and active message-junk link without moving the shared mailbox
  folder (`undo_move_folder = false`).
- All actor-scoped state — report intent idempotency `(cell_id, actor_account_id, nonce)`, consent flags,
  daily report limits (50/day), outside-ARF budgets (10/day), and cancellation authority — is keyed by
  **`actor_account_id`**, NEVER `receipt_owner_account_id`.
- **`junkFuture` is personal-mailbox only.** Because a shared mailbox has one shared folder copy with no
  per-member folder overlay, `junkFuture` ("Send future mail from `<address>` to Junk") is **hidden in the
  UI and refused (`400 shared_mailbox_junk_future_unsupported`)** for shared-mailbox reports until per-member
  folder overlays exist. That prevents one member's personal Junk setting from silently junking mail for all
  other members (or becoming a no-op) and avoids removed-member ambiguity.
- One member's **Not Spam** cancels only that `actor_account_id`'s own intent and can never cancel another
  member's rate-limited outside ARF, erase another member's active contributor link on a shared
  sample/evidence row (§5), or remove another member's active Junk placement.
- Amplification prevention: external domain evidence (§5) and sample slots (§5) are deduplicated per **org**
  (with contributor join tables so cancellation removes only the canceling actor's contribution), and
  Krotri-sender complaints (§2) deduplicate deterministically by `krotri:<did>`.

## 2. Mark as Spam

Pressing Mark as Spam on a **single message** opens a small dialog:

- **Move to Junk.** Always happens, as it does today.
- **Send future mail from `<address>` to Junk.** Shown **only on personal (non-shared) mailboxes** when
  `sender` is set (on by default there). Hidden when `sender` is empty (unauthenticated `From` may be
  spoofed) and hidden on shared mailboxes (until per-member folder overlays exist).
- **Also report domain provenance to `<provider>`** (§4, added in **P4**). Off by default. Shown only when
  the stamp verifies with a non-empty authenticated `sender`, `ip_source != 'none'`, the sender is outside
  Krotri, the org meets paid+aged eligibility, and the single-flight preflight endpoint (`POST
  /api/mail/spam-reports/destination`, §2) resolves a valid abuse destination.
  - **Explicit correlation disclosure:** *"KyPost removes your address, the sender's local part, the subject,
    the body, and raw headers, sending only the sender's domain, sending IP, and arrival hour. A sender who
    used a unique subdomain, dedicated IP, or unique send time for you may still be able to tell you reported
    the message. Once sent, this report cannot be recalled."*
- **Share redacted domain provenance with Krotri staff for domain/Spamhaus review** (§5, added in **P5**).
  Off by default. Shown only when the stamp verifies with a non-empty `sender`, the sender is outside Krotri,
  the domain is not allowlisted, and the org meets **paid+aged eligibility** (frozen at report acceptance
  time). Explains that minimized domain-level provenance only (sender domain, IP, arrival hour, SPF/DKIM
  pass — no sender local part, no subject, no body, no recipient address) is stored encrypted for up to 30
  days for staff abuse review (readable by staff only if the domain crosses the review threshold), removed
  immediately from live staff access once no active contributor remains or when staff closes the item, and
  cryptographically erased from backups when the 30-day sample-review epoch key rotates out.

When reporting a Krotri-originated message, the dialog notes that the internal complaint to Krotri's sender
reputation ledger cannot be undone by marking the message Not Spam later (only staff can lift complaint
suppressions/pauses).

**Batch "Spam" (`ReadPage.tsx`).** Selecting multiple messages and clicking Spam stays **move-to-Junk
only** — no hidden sender Junk entries, no batch outside reporting, and no batch staff sample sharing — so
per-message consent holds strictly.

**Historical, missing, or expired receipts (move-only fallback).** Messages already stored before P1
deployed (no `X-KyPost-Receipt` header) or older than the 30-day receipt acceptance window (`receipt.t <
now - 30d`, or key retired) still support single-message **Mark as Spam** via a **move-only fallback**:
the dialog hides `junkFuture`, `reportOutside`, and `shareProvenanceForReview`, notes that sender-list and
reporting actions are unavailable for this message, and invokes the existing Move-to-Junk folder endpoint
directly (the same move-only path as batch Spam) with zero DB intent, sender-list, complaint, evidence,
sample, or outside-ARF side effects. `POST /api/mail/spam-reports` itself keeps strict receipt verification
and refuses missing, forged, tampered, cross-binding, revoked, or expired receipts (`422 receipt_expired` /
`400` / `403`) with zero DB mutations and zero mailbox move. On a `422 receipt_expired` response, the client
**never** automatically triggers a Move-to-Junk fallback (so a stalled or canceled request can never silently
move a message back to Junk); instead, it shows a prompt requiring a **fresh explicit user confirmation** to
move the message to Junk via the move-only folder endpoint.

For delegated moves, commit an opaque `shared_junk_moves` token per selected copy under the shared
capability lock after checking both live rights. A missing right returns 403. Bind the token to the
actor, owner, mailbox, message, direction, restore generation and change watermark. Release the
transaction before taking the mailbox writer. Check the per-copy grant and reject intervening
removals, including a replay of an already committed move. Complete by token and generation after
closing the mailbox. The sweeper resumes interrupted work and defers failed moves and reversals
for two minutes, oldest due first.

### Authenticated-sender Junk list (personal mailboxes only, reference-counted)

The "future mail" entry is stored in a **dedicated authenticated-sender Junk store** per member
(`actor_account_id`, evaluated at the receiving edge exclusively on personal mailboxes against
`ingress.Authentication.Identity()`). It is **not** represented as a generic `rules` `From` rule (which
matches spoofed unauthenticated `From` headers and is capped at 100):

- **No step-up.** Moving future mail to Junk is reversible, so it needs no password prompt.
- **Independent 500-entry cap.** 500 distinct sender addresses per member, independent of the 100-entry
  generic filter-rules limit, displayed alongside personal discard blocks in the member's block list UI.
- **Atomic commit & intent-linked reference counting.** Because the Junk entry and its `(member_id,
  sender_address, intent_id)` link are written **inside the single atomic intent-commit transaction** (never
  retried asynchronously by a worker), there is no worker race against direct deletion.
  - Canceling one report via **Not Spam** deletes only that `intent_id`'s link; the sender Junk entry is
    deleted only when zero active links remain.
  - **Direct user deletion** in the block list UI runs one PostgreSQL transaction that deletes all links for
    `(member_id, sender_address)`, marks those intents' `junk_state = 'removed_by_user'`, and deletes the
    sender entry.
- **Discard stays separate.** The existing **Block address…** (discard, with step-up confirmation) is
  unchanged.

### Uniform JSON endpoint (no raw MIME upload) and phase versioning

Because both outside ARFs (§4) and consented staff provenance samples (§5) are synthesized **exclusively**
from the edge-signed `X-KyPost-Receipt` (copying zero raw message bytes), **`POST /api/mail/spam-reports`
never accepts raw MIME uploads**. Every request across all phases is a bounded JSON document (hard-capped at
16 KiB, strict `DisallowUnknownFields`):

- **P2** accepts `{messageRef, receipt, expected_generation, junkFuture}` only (rejecting unknown or future
  flags with HTTP `400`, and rejecting `junkFuture: true` on shared mailboxes with `400
  shared_mailbox_junk_future_unsupported`), plus a lightweight read endpoint `POST /api/mail/spam-reports/state`
  (≤4 KiB JSON `{messageRef, nonce}`, authenticated & authorized on `messageRef.mailbox_id`, matching only
  `(cell_id, actor_account_id, nonce, mailbox_id, message_id)` with zero external network traffic) returning
  `{intent_status, intent_generation, next_expected_generation, arf_state, krotri_state,
  reactivation_remaining}` plus `cancellation_pending: true` only during unfinished Case B withdrawal.
  `next_expected_generation` is the exact `expected_generation` value a client
  must submit next for a caller who holds mailbox ownership or both current `mailbox_members` membership and
  active write/report capability (`0` when neither
  intent nor fence exists; `f` for a pre-intent fence or `cur` for a `canceled` intent; **`cur - 1`** for an
  `active` `rate_limited` intent so another tab or device can cleanly retry the `429`; and `null` when
  `active` and not `rate_limited`). For own-intent-only access after write/report capability revocation or
  removal from `mailbox_members`, **`next_expected_generation` is always `null`** regardless of `intent_status`
  or `arf_state` (never advertising retry or reactivation generations to revoked or removed actors). The UI also hides the
  outside-report checkbox if an outside ARF is already irreversible (`in_flight` / `sent` / `unknown`).
- **P4** adds `reportOutside` (boolean), and `POST /api/mail/spam-reports/destination` accepts `{messageRef,
  receipt, expected_generation}` (with `expected_generation` supplied from `next_expected_generation` returned
  by `POST /api/mail/spam-reports/state`) and returns the same state summary alongside the resolved abuse
  destination.
- **P5** adds `shareProvenanceForReview` (boolean).

Each `actor_account_id` may record 50 reports per day (counted in PostgreSQL on database time); any over
that are moved to Junk and recorded nowhere else. Deliberate reactivation of a previously canceled intent
(`expected_generation == current canceled generation`) is capped at **5 reactivations** per `(cell_id,
actor_account_id, nonce)` (`reactivation_count`), requires fresh explicit consent flags (defaulting OFF in the
UI), debits a fresh slot on the 50/day meter, and never re-sends an already-recorded Krotri complaint or an
already-`in_flight`/`sent`/`unknown` outside ARF.

### Atomic PostgreSQL commit, encrypted cross-cell input capsule, shared-folder state, and cancellation saga

**Core concurrency & data-minimization rule:** All same-cell PostgreSQL mutations (`intent`, personal
`junk`, `evidence` contributor, encrypted `sample` contributor, and same-cell `krotri` complaint) commit in
**one single atomic PostgreSQL transaction** — eliminating local-effect crash/cancellation races and
eliminating any need to persist plaintext receipt fields for local retries. Only cross-store/cross-network
effects run outside that transaction, with explicit durable input/fence contracts:

1. **Single-flight RDAP/ASN lookup gate + single atomic intent/local-effects/budget/capacity PostgreSQL transaction:**
   - **Unified preflight / submit / retry lookup gate (P4):** Both the dialog preflight endpoint
     (`POST /api/mail/spam-reports/destination`, ≤16 KiB JSON `{messageRef, receipt, expected_generation}`,
     where the client supplies `next_expected_generation` obtained from `POST /api/mail/spam-reports/state`)
     and `reportOutside = true` on `POST /api/mail/spam-reports` (initial, reactivation, and `429` retry) pass
     through the **exact same** single-flight, budget-gated RDAP/ASN resolver before any external network
     call:
     1. Parse bounded JSON (≤16 KiB) and run preliminary read-only verification of the Ed25519 receipt
        signature, `key.state IN ('active', 'verify_only')`, per-key `[activated_at - 5m, last_signed_t +
        5m]` and global DB-time window, `cid == messageRef.copy_id`, caller authorization, paid+aged org
        eligibility, non-empty authenticated `receipt.sender`, outside-Krotri origin (`did == ""`),
        `ip_source != 'none'`, generation state across `(spam_report_cancel_fences,
        spam_report_intents)` for `(cell_id, actor_account_id, nonce)`, and daily caps:
        - **Generation check:** Let `cur` be `fenced_generation` (if a pre-intent fence exists),
          `intent_generation` (if an intent exists), or `0` (if neither exists).
          - If a pre-intent fence exists: `expected_generation < cur` short-circuits immediately with
            `{intent_status: "canceled", intent_generation: cur}` and **zero** RDAP/ASN traffic;
            `expected_generation > cur` rejects with `409 generation_mismatch` and zero traffic;
            `expected_generation == cur` requires `undo_move_state = 'done'` (else rejects with `409
            cancellation_cleanup_pending` and zero traffic) before proceeding as a fresh submission
            (`next_generation = cur + 1`).
          - If an `active` intent exists: `expected_generation == cur - 1` AND `arf_state = 'rate_limited'`
            AND `DB now() >= arf_next_eligible_at` proceeds as an authorized `429` retry (exempt from the
            50-report/day admission check while requiring remaining 10-outside-ARF/day allowance); any other
            `expected_generation <= cur - 1` short-circuits immediately returning the recorded state with zero
            RDAP/ASN traffic; `expected_generation >= cur` rejects with `409 generation_mismatch`.
          - If a `canceled` intent exists: `expected_generation < cur` short-circuits returning the recorded
            `canceled` state with zero traffic; `expected_generation > cur` rejects with `409
            generation_mismatch`; `expected_generation == cur` is a deliberate reactivation (`next_generation =
            cur + 1`): reject with `409 cancellation_cleanup_pending` and zero traffic if `undo_move_state !=
            'done'`, reject with `429 reactivation_limit_reached` and zero traffic if `reactivation_count >=
            5`, skip RDAP/ASN with zero external traffic if `arf_state IN ('in_flight', 'sent', 'unknown')`
            (already irreversible — proceed to Transaction 1 for local reactivation only), and otherwise apply
            the normal 50-report/day and 10-outside-ARF/day checks.
          - If neither fence nor intent exists (`cur = 0`): reject `expected_generation != 0` with `409
            generation_mismatch` and zero traffic; `expected_generation == 0` checks both 50 reports/day and
            10 outside ARFs/day (`next_generation = 1`).
        Invalid, unauthorized, stale/canceled, or mismatched-generation requests fail or short-circuit
        immediately with **zero** RDAP or ASN network traffic and zero state changes. On dialog preflight
        (`POST /api/mail/spam-reports/destination`) or `429` retry, ineligible or over-cap requests also stop
        here with zero network traffic; on a new submit or deliberate reactivation (`POST
        /api/mail/spam-reports` with `reportOutside = true`), if the receipt and `expected_generation` are
        valid and authorized but the preliminary read-only check sees 50 reports/day reached, 10 outside
        ARFs/day reached, empty `receipt.sender` (unauthenticated mail), Krotri-originated mail (`did != ""`),
        `ip_source = 'none'`, or paid+aged org ineligibility, skip RDAP/ASN with **zero**
        network traffic and proceed directly into Transaction 1 so the authoritative transactional mapping
        below decides the exact outcome (either move-only on 50/day, or local effects + Move to Junk with
        `arf_state = 'not_sent'` / `'rate_limited'`).
     2. Read the PostgreSQL-backed 24-hour cache `rdap_asn_cache(cell_id, ip, contact, asn, negative,
        expires_at)`. On a live hit (`expires_at > DB now()`), use the cached result immediately with zero
        network traffic.
     3. On a cache miss, record monotonic **`lookupStart := time.Now()` before opening the claim
        transaction**, then execute one PostgreSQL transaction that atomically: (a) checks and charges
        DB-backed lookup budgets (per-account `20/rolling day`, per-org `50/rolling day`, per-cell
        `300/hour` on DB time), AND (b) acquires a short durable single-flight lookup claim keyed by both
        `(cell_id, ip)` (`rdap_lookup_claims(cell_id, ip, claim_token, lease_until = clock_timestamp() + 20s)`)
        and per-nonce deduplication `(cell_id, actor_account_id, nonce)` so concurrent requests for the same
        IP or same nonce can **never** fan out simultaneous external lookups. Concurrent callers that do not
        win the claim (or exhaust lookup budgets) issue **zero** external traffic: preflight and `429` retry
        return `429 Retry-After` (or join the cached row once written), while an initial submit proceeds into
        Transaction 1 with local effects + Move to Junk committed normally and `arf_state = 'rate_limited'`
        (`429` + `Retry-After`).
     4. Only the claim owner executes the bounded RDAP/ASN lookup: immediately derive absolute monotonic
        **`lookupHardDeadline := lookupStart.Add(15 * time.Second)`** (leaving ≥5s safety margin strictly
        inside the 20s `clock_timestamp()` lease), arm `context.WithDeadline(ctx, lookupHardDeadline)`, and
        **refuse all network I/O if fewer than 3 seconds remain before `lookupHardDeadline`**. On completion,
        publish the positive or negative entry into `rdap_asn_cache` AND release both the `(cell_id, ip)` and
        per-nonce claims in **one PostgreSQL transaction fenced by `WHERE claim_token = $1 AND lease_until >
        clock_timestamp()`** (if the claim expired, publish nothing and roll back). On preflight, a failed or
        negative lookup fails closed without touching Transaction 1; on initial submit, **never abort local
        Mark as Spam effects** — proceed into Transaction 1 so Move to Junk and local effects commit normally,
        recording `arf_state = 'not_sent'` (`arf_reason = 'destination_unavailable'`) on a negative/permanent
        resolution failure or `arf_state = 'rate_limited'` (`429` + `Retry-After`) on a transient lookup
        timeout/error (debiting **zero** 7-scope ARF meters and acquiring **zero** `arf_inflight_leases`).
   - When `reportOutside = true` and RDAP/ASN succeeded, non-blockingly try-acquire 1 of the replica's **4
     local in-flight ARF SMTP slots** (released via `defer` if Transaction 1 does not enter `in_flight` or
     when SMTP finishes).
   - Capture monotonic `txStart := time.Now()` **before** opening Transaction 1 (used below to anchor the
     absolute SMTP deadline strictly inside the 90-second `clock_timestamp()` DB lease).
   - Then, inside **one PostgreSQL transaction**, acquire locks in strict ascending order (`1 → 8`) shared by
     every writer to prevent deadlocks:
   1. **Reacquire linearizable key lock, serialize per-nonce fence, & revalidate on `clock_timestamp()`:**
      - Acquire `pg_advisory_xact_lock_shared(receipt_key_lock_id(kid))` FIRST, then exclusive
        `pg_advisory_xact_lock(intent_nonce_lock_id(cell_id, actor_account_id, nonce))`, then shared
        `pg_advisory_xact_lock_shared(mailbox_capability_lock_id(mailbox_id, actor_account_id))` (all
        domain-separated 64-bit hash keys acquired in this exact order before any row locks; both admin
        write/report capability revocation and `mailbox_members` member removal acquire ONLY exclusive
        `pg_advisory_xact_lock(mailbox_capability_lock_id(mailbox_id, actor_account_id))` before updating
        capability or membership state, so both revocation and member removal are strictly linearizable
        against report creation, reactivation, `429` retry, and Case A **Not Spam** with zero deadlock cycles).
      - Under all three held advisory locks, **first authenticate the receipt and bindings** before reading or
        returning any generation state: verify live mailbox ownership or BOTH current `mailbox_members`
        membership AND active write/report capability on `messageRef.mailbox_id` (refusing `403` if capability
        is absent/revoked or membership is absent/removed), `cid == messageRef.copy_id`, `mailbox_id ==
        messageRef.mailbox_id`, `cell == local cell`, re-read `receipt_verify_keys` by `kid`, and verify the
        Ed25519 signature, `key.state IN ('active', 'verify_only')`, and per-key `[activated_at - 5m,
        last_signed_t + 5m]` (immediately refusing forged, tampered, cross-binding, unauthorized, or
        revoked/unpublished/retired receipts with zero DB mutations and zero state disclosure — even for
        `reportOutside = false` against an existing fence or intent).
      - Next (deferring only the 30-day global freshness check so a genuinely signed, key-valid, expired-but-
        still-fenced request resolves as `canceled` before `422 receipt_expired`), check existing generation
        state across `spam_report_cancel_fences` (`FOR UPDATE`) and `spam_report_intents` (plain `SELECT`,
        serialized by `intent_nonce_lock_id`, verifying `mailbox_id == messageRef.mailbox_id AND message_id ==
        messageRef.message_id` on any matched row):
        - **Pre-intent fence exists (`fenced_generation = f`):** if `expected_generation < f` (e.g., **Not
          Spam** arrived during a cache-miss RDAP/ASN lookup), roll back immediately with **zero** side
          effects (zero 50-report/day debit, zero intent row, zero local effects, zero `krotri` capsule, zero
          `arf_inflight_leases` row, zero 7-scope ARF meter debits, zero mailbox move, releasing any replica
          slot via `defer`) and return `{intent_status: "canceled", intent_generation: f, arf_state:
          "canceled", move_state: "canceled"}`; if `expected_generation > f`, roll back with `409
          generation_mismatch`; if `expected_generation == f`, require `undo_move_state = 'done'` (otherwise
          roll back with `409 cancellation_cleanup_pending` so pending fence reversal finishes first) and
          proceed as a fresh submission with `next_generation = f + 1` (deleting the satisfied
          `spam_report_cancel_fences` row atomically in step 5 below).
        - **Existing intent exists (`intent_generation = cur`):** if `intent_status = 'active'` and
          `expected_generation <= cur - 1`, roll back and return the recorded state idempotently (handing off
          to step 2 for an eligible `429` retry when `expected_generation == cur - 1`); if `intent_status =
          'canceled'` and `expected_generation < cur`, roll back and return the recorded `canceled` state
          with zero side effects; if `expected_generation > cur` (or `intent_status = 'active' AND
          expected_generation == cur`), roll back with `409 generation_mismatch`; if `intent_status =
          'canceled'` and `expected_generation == cur`, require `undo_move_state = 'done'` (otherwise roll back
          with `409 cancellation_cleanup_pending` so the prior generation's mailbox link removal & tombstone
          never get superseded) AND `reactivation_count < 5` (otherwise roll back with `429
          reactivation_limit_reached`) and proceed as a deliberate reactivation with `next_generation = cur +
          1`.
        - **Neither exists (`cur = 0`):** require `expected_generation == 0` (else `409 generation_mismatch`),
          with `next_generation = 1`.
      - Still under both held advisory locks, enforce the global receipt freshness window against live
        **`clock_timestamp()`** (`receipt.t >= clock_timestamp() - interval '30 days'` and `receipt.t <=
        clock_timestamp() + interval '5 minutes'`, NOT transaction-start `now()`, so a transaction stalled
        across fence expiry can never pass validation after the fence is pruned; returning `422
        receipt_expired` on failure), and simultaneously snapshot the caller's live paid+aged org eligibility
        inside this transaction (if ineligible, downgrade `reportOutside` and P5 sample sharing rather than
        aborting local Mark as Spam effects).
   2. **Atomic per-actor 50-report/day reservation (first-use upsert, generation-idempotent):** Run
      `INSERT INTO actor_daily_report_meters(cell_id, actor_account_id) VALUES ($1, $2) ON CONFLICT
      (cell_id, actor_account_id) DO NOTHING`, then `SELECT ... FROM actor_daily_report_meters WHERE
      cell_id = $1 AND actor_account_id = $2 FOR UPDATE` (applying the same first-use `INSERT ... ON CONFLICT
      DO NOTHING` + `SELECT ... FOR UPDATE` pattern to every shared ARF rate-meter and RDAP lookup-meter row
      so nonexistent rows can never race under `READ COMMITTED`). Check the rolling 24-hour count on DB time
      (skipping debit if `(cell_id, actor_account_id, nonce, next_generation)` already exists). If the actor
      has already reached **50 recorded reports / rolling day**, roll back with zero DB mutations (no intent,
      reactivation, capsule, complaint, evidence, or sample is created) and perform a **generation-fenced Move
      to Junk** under the mailbox write lock: read the mailbox store's monotonic
      `cancel_fence_generation(mailbox_id, message_id, actor_account_id, nonce)` (default `0`); if
      `cancel_fence_generation > expected_generation`, make **no** folder change and return `move_state =
      'canceled'`; otherwise move the message to Junk without recording an active message-junk link (if a
      racing **Not Spam** has already committed `undo_move_state = 'pending'` in PostgreSQL but not yet run
      its mailbox reversal, that reversal acquires the mailbox write lock afterward, advances
      `cancel_fence_generation`, sees zero active links, and moves the message back to Inbox — guaranteeing
      **Not Spam** wins under both mailbox-lock serializations with zero cross-store lock nesting); otherwise
      atomically debit 1 slot keyed by `(cell_id, actor_account_id, nonce, next_generation)`.
   3. **First-use upsert, `closed → collecting` reopen, then lock `domain_review_state` (P5):** Run
      `INSERT INTO domain_review_state(cell_id, domain, queue_epoch, status) VALUES ($1, $2, 1, 'collecting')
      ON CONFLICT (cell_id, domain) DO NOTHING`, then `SELECT ... FROM domain_review_state WHERE cell_id = $1
      AND domain = $2 FOR UPDATE`.
      - **Explicit `closed → collecting` transition:** If `status = 'closed'` AND `DB now() >=
        suppressed_until`, atomically transition `status = 'collecting'`, reset `block_disposition =
        'pending'`, reset `spamhaus_disposition = 'pending'` (preserving the separate `last_spamhaus_at`
        30-day cooldown column), and clear per-epoch view/attempt fields on the already-incremented
        `queue_epoch`.
      - Then lock any existing parent `domain_report_evidence` row `FOR UPDATE` (in this `queue_epoch`) and
        existing parent `review_samples` row `FOR UPDATE`.
   4. Lock `junk_senders(actor_account_id, sender) FOR UPDATE` (P2 personal mailbox).
   5. Insert the new `spam_report_intents` row (deleting any satisfied `spam_report_cancel_fences` row in the
      same transaction) OR `UPDATE ... FOR UPDATE` the existing `canceled` row for deliberate reactivation,
      keyed by `(cell_id, actor_account_id, nonce)`: set `intent_status = 'active'`, `intent_generation =
      next_generation`, `last_active_generation = next_generation`, `reactivation_count = reactivation_count +
      (1 on reactivation else 0)`, `undo_move_state = 'none'`, `receipt_owner_account_id`, `mailbox_id`,
      `message_id`, fresh opaque parent references (`domain`, `junk_sender_id`, `evidence_id`, `sample_id`,
      NULL when unused, for deterministic cancellation lock ordering — never storing plaintext sender
      addresses on the intent row), fresh explicit consent flags, and the frozen paid/aged org eligibility
      snapshot (evaluated at **report acceptance time**).
   6. Lock `lockSESAccount` (same-cell Krotri, P2 — skipped if `krotri_state` is already `'done' |
      'in_flight' | 'expired_undelivered'` from an earlier generation).
   7. Execute and commit **all same-cell PostgreSQL effects atomically in this same transaction**:
      - Personal `junkFuture` (P2, personal mailboxes only): upsert `junk_senders` + link `(actor, sender,
        intent_id)` → `junk_state = 'done'`.
      - Same-cell Krotri complaint (P2): if `krotri_state` is not already `'done' | 'in_flight' |
        'expired_undelivered'`, verify live attribution + `d.Recipient == r`, insert `ses_events`
        (`krotri:<did>`) + `ses_suppressions` → `krotri_state = 'done'` (preserving prior recorded complaint
        state untouched on reactivation so Krotri complaints are never double-counted).
      - Domain evidence (P5): if `domain_review_state.status = 'closed'` (meaning `DB now() <
        suppressed_until`), record `evidence_state = 'domain_suppressed'` (reports arriving during the 30-day
        suppression window do **not** contribute to the next post-suppression epoch); otherwise upsert
        `domain_report_evidence` keyed by **`domain_review_state.queue_epoch`** + insert
        `domain_report_evidence_contributors(evidence_id, intent_id)` → `evidence_state = 'done'`.
      - Consented provenance sample (P5, paid+aged only): if `domain_review_state.status = 'closed'` (`DB
        now() < suppressed_until`), record `sample_state = 'domain_suppressed'`; otherwise (`status IN
        ('collecting', 'open')`) insert/attach `review_samples` + `review_sample_contributors` (§5) →
        `sample_state = 'done'` or `'org_slot_full'`.
   8. Reserve capacity + budgets and initialize cross-store/external effect states directly (zero
      unrecoverable `pending` ARF state):
      - `move_state = 'pending'` (separate mailbox store; needs only opaque `mailbox_id`, `message_id`,
        `intent_id`, `intent_generation` — zero receipt fields persisted).
      - Cross-cell Krotri complaint (`cell_src != local cell`, P2 — **enqueued for the unified dispatcher,
        never dialed directly by public HTTP handlers**): if `krotri_state` is already `'done' | 'in_flight' |
        'expired_undelivered'` from an earlier generation, leave it untouched; otherwise set `krotri_state =
        'in_flight'`, `krotri_dest_cell = cell_src`, `krotri_attempts = 0`, `krotri_next_attempt_at = DB
        now()`, `krotri_lease_until = NULL`, `krotri_claim_token = NULL`, and persist a **bounded,
        purpose-encrypted cross-cell input capsule** (`krotri_input_ciphertext`, ≤1 KiB, holding only
        `{cell_src, did, r, complaint_alias_id}`), AEAD-encrypted under a cell-managed, worker-only, 30-day
        epoch-rotated `intent_input` KEK unavailable to PostgreSQL/backups alone, with canonical AAD
        `("kypost-krotri-input-v1", kek_id, cell_id, intent_id, actor_account_id, nonce)`.
        `krotri_input_ciphertext` is deleted **only** atomically inside the transaction that transitions
        `krotri_state` to a terminal state (`done` or `expired_undelivered`).
      - Outside ARF (`reportOutside = false`: set `arf_state = 'skipped'` unless a prior generation already
        reached `'in_flight' | 'sent' | 'unknown'`, which stays preserved untouched; `reportOutside = true`,
        P4 — exhaustive deterministic mapping after step 2's 50-report/day check has already rolled back with
        move-to-Junk-only if `≥50/day`):
        0. **Prior generation already reached an irreversible ARF state (`arf_state IN ('in_flight', 'sent',
           'unknown')`):** leave `arf_state` untouched with zero ARF meter debits, zero DB lease row, and
           zero second SMTP attempt (an outside ARF is strictly at-most-once per `(cell_id, actor_account_id,
           nonce)` across all generations).
        1. **Paid/aged org ineligible, empty `receipt.sender` (unauthenticated sender), Krotri-originated
           (`did != ""`), or `ip_source = 'none'` (from Transaction 1's authoritative check):** commit local
           effects + Move to Junk normally with **`arf_state = 'not_sent'`** (`arf_reason = 'ineligible'`),
           zero ARF meter debits, zero DB lease row.
        2. **Resolver skipped before Transaction 1 (`resolver_skipped_reason != none` — e.g., preliminary
           10-outside-ARF/day cap, or a preliminary 50-report/day / eligibility snapshot that changed before
           Transaction 1 committed, without an authoritative ineligibility or 50/day rollback):** commit local
           effects + Move to Junk normally with **`arf_state = 'rate_limited'`** (`arf_next_eligible_at`
           derived from the actor's rolling-24h 10-ARF meter window when over the 10-ARF cap, or
           `clock_timestamp()` for bounded immediate retry when a preliminary snapshot aged out before commit;
           returning HTTP `429` + `Retry-After` alongside the committed local intent state), debiting **zero**
           ARF meters and inserting **zero** DB lease row — **never** falling through to branch 5 without a
           live resolved destination.
        3. **Permanent/negative RDAP/ASN resolution failure (no valid abuse contact or ASN):** commit local
           effects + Move to Junk normally with **`arf_state = 'not_sent'`** (`arf_reason =
           'destination_unavailable'`), zero ARF meter debits, zero DB lease row.
        4. **Transient RDAP/ASN lookup contention, lookup-budget exhaustion, or lookup timeout/error:** commit
           local effects + Move to Junk normally with **`arf_state = 'rate_limited'`** (`arf_next_eligible_at
           = clock_timestamp() + retry_after`, returning HTTP `429` + `Retry-After` alongside the committed
           local intent state), zero ARF meter debits, zero DB lease row.
        5. **RDAP/ASN succeeded:** check replica slot acquired above, then acquire 1 of the cell's **8
           PostgreSQL `arf_inflight_leases` slots** (pruning expired leases under
           `pg_advisory_xact_lock(arf_inflight_lock_id)`) AND check/reserve all 7 shared rate-meter scopes
           (§4, including the authoritative 10-outside-ARF/day meter) in deterministic key order inside **this
           same transaction**, keyed by `(cell_id, actor_account_id, nonce, next_generation)`:
           - Only if replica capacity, cell capacity (≤8), AND all 7 rate meters succeed: generate a fresh
             opaque `arf_claim_token`, insert `arf_inflight_leases(arf_claim_token, intent_id, lease_until =
             clock_timestamp() + interval '90 seconds')`, debit the 7 meters, and commit directly with
             **`arf_state = 'in_flight'`**, `arf_claim_token`, and `arf_lease_until = clock_timestamp() +
             interval '90 seconds'` (irrevocable authority transfer).
           - If replica capacity, cell capacity, OR any rate meter rejects: debit **zero** rate meters, insert
             **zero** DB lease row, release any acquired replica slot on return, and commit directly with
             **`arf_state = 'rate_limited'`** (`arf_next_eligible_at = clock_timestamp() + retry_after`,
             returning HTTP `429` + `Retry-After`). There is **no `pending` state** for `arf_state` (`skipped
             | rate_limited | in_flight | sent | not_sent | unknown | canceled`), and **zero** receipt or ARF
             input bytes are persisted in PostgreSQL.
2. **Cross-binding refusal vs idempotent replay vs `429` retry vs deliberate reactivation:**
   - A receipt presented by an unauthorized caller, or for a different mailbox, `messageRef`/`cid`, or cell,
     is **refused** before any state change or network lookup.
   - Replaying the same `(cell_id, actor_account_id, nonce)` for the same binding with a stale or matching
     active `expected_generation` returns the recorded intent state idempotently without re-executing effects
     (while `expected_generation == current canceled generation` triggers deliberate reactivation through step
     1 above, capped at 5 reactivations, with fresh explicit consent and preserved irreversible `krotri_state`
     / `arf_state`), **except** when `intent_status = 'active'`, `expected_generation == intent_generation -
     1`, `arf_state = 'rate_limited'`, and `reportOutside = true`:
     - If `DB now() < arf_next_eligible_at`, return HTTP `429` with the remaining `Retry-After` before any
       RDAP/ASN lookup.
     - If `DB now() >= arf_next_eligible_at`, run the **same** unified single-flight, budget-gated RDAP/ASN
       lookup gate above:
       - On transient contention, lookup-budget exhaustion, or lookup timeout/error: return HTTP `429` +
         `Retry-After` without touching local effects or debiting ARF meters.
       - On permanent/negative lookup failure (no valid abuse contact or ASN): inside one PostgreSQL
         transaction acquire `pg_advisory_xact_lock_shared(receipt_key_lock_id(kid))`,
         `pg_advisory_xact_lock(intent_nonce_lock_id(cell_id, actor_account_id, nonce))`, and
         `pg_advisory_xact_lock_shared(mailbox_capability_lock_id(mailbox_id, actor_account_id))`; reverify
         live mailbox ownership or BOTH current `mailbox_members` membership AND active write/report
         capability (rolling back with `403` and zero mutation if capability was revoked or membership was
         removed), revalidate key & receipt against `clock_timestamp()`, lock the intent row with `SELECT
         ... FOR UPDATE`, and execute a guarded CAS `UPDATE spam_report_intents SET arf_state = 'not_sent',
         arf_reason = 'destination_unavailable' WHERE intent_id = $1 AND intent_status = 'active' AND
         intent_generation = $2 AND arf_state = 'rate_limited'` (if **Not Spam** already committed `canceled`
         or generation changed, make zero mutations and return the recorded state unchanged).
       - When RDAP/ASN succeeds: try-acquire a replica SMTP slot, record monotonic `txStart := time.Now()`,
         then in one PostgreSQL transaction reacquire `pg_advisory_xact_lock_shared(receipt_key_lock_id(kid))`,
         acquire `pg_advisory_xact_lock(intent_nonce_lock_id(cell_id, actor_account_id, nonce))`, acquire
         `pg_advisory_xact_lock_shared(mailbox_capability_lock_id(mailbox_id, actor_account_id))`, reverify
         live mailbox ownership or BOTH current `mailbox_members` membership AND active write/report
         capability (rolling back with `403` and zero ARF lease, zero meter debit, zero state change, and
         zero SMTP attempt if capability was revoked or membership was removed during the lookup), revalidate
         the receipt and key against `clock_timestamp()`, lock the intent row with `SELECT
         ... FOR UPDATE` requiring `intent_status = 'active' AND intent_generation = expected_generation + 1
         AND arf_state = 'rate_limited'` (returning the recorded state unchanged if canceled or already
         transitioned), acquire a cell `arf_inflight_leases` slot (≤8) with a fresh `arf_claim_token` and
         reserve all 7 shared budget scopes keyed by `(cell_id, actor_account_id, nonce, intent_generation)`,
         and CAS `arf_state` directly to `'in_flight'` with `arf_lease_until = clock_timestamp() + interval
         '90 seconds'` (or update `arf_next_eligible_at` without debiting meters on capacity/budget
         exhaustion), skipping all already-`done` local effects and executing the single SMTP attempt from the
         retry JSON receipt.
3. **Cross-store mailbox folder move (`move_state`, generation-scoped):**
   - Immediately after step 1 commits (and retried by `api-sweepers` on crash using only opaque `(mailbox_id,
     message_id, intent_id, intent_generation)`), acquire the mailbox write lock and check for that exact
     generation's cancellation tombstone `(mailbox_id, message_id, intent_id, intent_generation)`. If absent,
     record active message-junk link `(mailbox_id, message_id, intent_id, intent_generation)`, move the
     message to Junk if not already there, and run a generation-fenced PostgreSQL CAS `UPDATE
     spam_report_intents SET move_state = 'done' WHERE intent_id = $1 AND intent_generation = $2 AND
     move_state = 'pending'`. If the tombstone exists, make no folder change and CAS `move_state = 'canceled'`
     on that same `intent_generation`. Earlier-generation tombstones never block a reactivated generation's
     move to Junk.
4. **Irrevocable external network execution (`arf_state`, cross-cell `krotri_state`):**
   - **Outside SMTP (`arf_state = 'in_flight'`, monotonic absolute deadline + `arf_claim_token` CAS):**
     - **Irrevocable transfer point:** Because `arf_state = 'in_flight'` committed in step 1 (or in the `429`
       retry CAS in step 2) only after checking `spam_report_cancel_fences` under `intent_nonce_lock_id` and
       acquiring replica capacity, cell DB lease capacity (≤8), and all 7 rate meters, authority has
       transferred to the single outbound SMTP attempt and **`Not Spam` can no longer cancel that send**
       (`Not Spam` cancels pre-intent requests via `spam_report_cancel_fences` before Transaction 1 commits
       and already-committed `rate_limited` ARFs, never already-`in_flight` ARFs).
     - **Monotonic absolute deadline & pre-dial fence:** Immediately after commit, derive the single absolute
       monotonic deadline **`arfHardDeadline := txStart.Add(60 * time.Second)`** (anchored to `txStart`
       recorded *before* Transaction 1 began, so `arfHardDeadline` is guaranteed at least 30 seconds *before*
       `arf_lease_until` regardless of host/DB clock skew or commit latency). Arm `context.WithDeadline(ctx,
       arfHardDeadline)` immediately. Right before dialing SMTP, assert `time.Now().Before(arfHardDeadline)`
       with ≥5 seconds remaining; if the handler was paused past the deadline, **refuse to dial** and let
       `api-sweepers` reap the expired lease.
     - Execute the single SMTP attempt (§4) under that armed context. On completion, release the replica slot
       (`defer`) and execute a **claim-token-fenced completion transaction** (`WHERE intent_id = $1 AND
       arf_state = 'in_flight' AND arf_claim_token = $2`), deleting the matching `arf_inflight_leases` row
       and recording the terminal outcome (`250` → `sent`; definite pre-envelope refusal before `MAIL FROM` →
       `not_sent`; ambiguous post-envelope response → `unknown`). If `api-sweepers` already reaped an expired
       lease to `unknown`, the CAS matches 0 rows and leaves `unknown` intact. The API/UI truthfully surfaces
       `sent`, `not_sent`, or `unknown`.
   - **Cross-cell Krotri complaint (`krotri_state = 'in_flight'`, unified DB-fenced dispatcher only):**
     - **No immediate public-handler dispatch:** Public HTTP handlers never dial remote cells; all cross-cell
       complaints are dispatched exclusively by `api-sweepers` using PostgreSQL-backed leases and circuit
       state (so even brief dual-leader election overlap per `worker.go:43` cannot exceed concurrency caps or
       bypass an open circuit):
       1. Record monotonic `claimStart := time.Now()` before claiming.
       2. In one PostgreSQL transaction under `pg_advisory_xact_lock(krotri_dispatch_lock_id)`, prune expired
          rows from `krotri_inflight_leases`, check `krotri_dest_circuits(dest_cell, consecutive_failures,
          open_until, half_open_probe_token, half_open_probe_until)`:
          - If `open_until > clock_timestamp()`, skip `dest_cell`.
          - If `consecutive_failures >= 5` and `open_until <= clock_timestamp()` (half-open): allow at most
            **one** probe by claiming a single row ONLY when `half_open_probe_token IS NULL OR
            half_open_probe_until <= clock_timestamp()`, setting `half_open_probe_token = krotri_claim_token`
            and `half_open_probe_until = clock_timestamp() + interval '60 seconds'` atomically (other
            concurrent sweepers see the live probe lease and skip `dest_cell`).
          - Otherwise (closed circuit), claim due rows (`krotri_state = 'in_flight' AND
            krotri_next_attempt_at <= clock_timestamp() AND (krotri_lease_until IS NULL OR
            krotri_lease_until <= clock_timestamp())`, `FOR UPDATE SKIP LOCKED`, `LIMIT 20`, **regardless of
            `intent_status`**) strictly within PostgreSQL-enforced caps of **≤4 live leases per `dest_cell`
            and ≤8 live leases per reporting cell**.
          For each claimed row, stamp a fresh opaque `krotri_claim_token`, set `krotri_lease_until =
          clock_timestamp() + interval '60 seconds'`, and insert into `krotri_inflight_leases`. Capacity
          exhaustion or an open/probing circuit leaves rows due and unclaimed.
       3. **Strict absolute deadline nested inside lease:** Immediately arm `context.WithDeadline(ctx,
          claimStart.Add(40 * time.Second))` (leaving ≥20s margin inside the 60s `clock_timestamp()` lease)
          covering dial, mTLS handshake, request/response I/O, and finalization. Before dialing, assert
          `time.Now()` is strictly before the deadline; abort with zero network I/O if paused past it.
       4. Decrypt `krotri_input_ciphertext`, verify AAD, and POST to `/internal/cell-complaints` with
          deterministic `krotri:<did>`.
       5. **Token-fenced completion:** Every finalization MUST CAS on `WHERE intent_id = $1 AND
          krotri_claim_token = $2 AND krotri_lease_until > clock_timestamp()`, deleting the
          `krotri_inflight_leases` row atomically:
          - On `204`: set `krotri_state = 'done'`, clear `krotri_input_ciphertext`, reset
            `krotri_dest_circuits.consecutive_failures = 0`, clear `half_open_probe_token`/`until`, and close
            the circuit.
          - On permanent rejection or irrecoverable capsule error, commit `expired_undelivered`,
            erase the input, release any matching probe without changing the failure count and emit
            a metadata-free error after commit.
          - On transient network/timeout/429/5xx error: increment `krotri_attempts`, schedule exponential backoff with
            full jitter (`1m, 2m, 4m, ...`, capped at **1 hour**) in `krotri_next_attempt_at`, clear
            `krotri_claim_token`/`krotri_lease_until`, and update `krotri_dest_circuits`: if this was the
            fenced half-open probe (`half_open_probe_token = krotri_claim_token`), clear the probe token and
            re-open `open_until = clock_timestamp() + interval '5 minutes'`; otherwise increment
            `consecutive_failures` (tripping `open_until = clock_timestamp() + interval '5 minutes'` at 5
            consecutive failures).
          - If continuous failure reaches the 29-day pre-KEK-retirement cutoff, atomically transition
            `krotri_state = 'expired_undelivered'`, clear `krotri_input_ciphertext`, and emit a high-severity
            alert/audit event.
5. **Durable actor-scoped "Not spam" cancellation saga (pre-intent fence + serialized teardown under parent locks):**
   1. Parse bounded JSON (≤16 KiB `{messageRef, receipt}`, strict `DisallowUnknownFields`). In **one
      PostgreSQL transaction**, acquire locks in the **exact same deterministic ascending order** as step 1 to
      prevent deadlocks, pre-intent races, and `READ COMMITTED` orphan races:
      - Acquire `pg_advisory_xact_lock_shared(receipt_key_lock_id(kid))` (when `kid` is present), exclusive
        `pg_advisory_xact_lock(intent_nonce_lock_id(cell_id, actor_account_id, nonce))`, and shared
        `pg_advisory_xact_lock_shared(mailbox_capability_lock_id(messageRef.mailbox_id, actor_account_id))` —
        strictly serializing this cancellation against any racing `POST /api/mail/spam-reports`, `429` retry,
        write/report capability revocation, or `mailbox_members` member removal.
      - Read `spam_report_intents` for `(cell_id, actor_account_id, nonce)` inside the transaction:
        - **Case A — No intent row exists yet (pre-intent cancellation fence, e.g., arriving during a
          cache-miss RDAP/ASN lookup before Transaction 1 starts):** Verify live mailbox ownership or BOTH
          current `mailbox_members` membership AND active write/report capability on `messageRef.mailbox_id`
          AND run full Ed25519 receipt verification under the held
          `receipt_key_lock_id` shared lock (`key.state IN ('active', 'verify_only')`, per-key `[activated_at
          - 5m, last_signed_t + 5m]`, global `[clock_timestamp() - 30d, clock_timestamp() + 5m]`, `cid ==
          messageRef.copy_id`, `mailbox_id == messageRef.mailbox_id`, `cell == local cell`) — rejecting
          forged, expired, or unauthorized requests with **zero** DB writes. Then atomically upsert
          **`spam_report_cancel_fences (cell_id, actor_account_id, nonce, mailbox_id, message_id,
          fenced_generation = 1, canceled_at = clock_timestamp(), undo_move_state = 'pending', expires_at =
          GREATEST(receipt.t + interval '31 days', clock_timestamp() + interval '1 day'))`** (`PRIMARY KEY
          (cell_id, actor_account_id, nonce)`, `ON CONFLICT (cell_id, actor_account_id, nonce) DO UPDATE SET
          fenced_generation = spam_report_cancel_fences.fenced_generation + 1, canceled_at =
          clock_timestamp(), undo_move_state = 'pending', expires_at = GREATEST(spam_report_cancel_fences.
          expires_at, excluded.expires_at)`; zero plaintext sender or provenance fields) and commit. Because
          every Case A **Not Spam** strictly advances `fenced_generation` and Transaction 1 requires
          `expected_generation == fenced_generation` under `intent_nonce_lock_id`, any racing report carrying
          an older `expected_generation` aborts with zero side effects and zero external disclosure.
          Immediately after commit (and on **Not Spam** retries or `api-sweepers` reconciliation whenever
          `spam_report_cancel_fences.undo_move_state = 'pending'`), acquire the mailbox write lock: upsert the
          mailbox store's monotonic `cancel_fence_generation(mailbox_id, message_id, actor_account_id, nonce) =
          GREATEST(existing, fenced_generation)` (fencing any paused 50/day overflow Move to Junk carrying an
          older `expected_generation`), and if the message is in Junk and zero other active message-junk links
          exist on `(mailbox_id, message_id)`, move it back to Inbox idempotently without touching any other
          member's intents; then run a generation-fenced CAS `UPDATE spam_report_cancel_fences SET
          undo_move_state = 'done' WHERE cell_id = $1 AND actor_account_id = $2 AND nonce = $3 AND
          fenced_generation = $4 AND undo_move_state = 'pending'`.
        - **Case B — Intent row exists:** Verify that the authenticated caller owns the existing intent
          (`actor_account_id`) AND that its immutable `(mailbox_id, message_id)` matches `messageRef`
          (allowing self-withdrawal of the actor's own existing intent even after write/report capability
          revocation, `mailbox_members` removal, key retirement, or receipt expiry). Record `undo_move_folder =
          true` if the caller currently holds mailbox ownership or BOTH current `mailbox_members` membership
          AND active write/report capability on `messageRef.mailbox_id`, and `undo_move_folder = false` if
          either their write/report capability was revoked or their `mailbox_members` membership was removed
          (so revoked or removed actors withdraw their consent/evidence/sample/link without regaining
          shared-folder move authority). If
          `intent_status = 'active'`, read the intent's opaque parent references (`domain`, `junk_sender_id`,
          `evidence_id`, `sample_id`) inside this transaction and lock:
          - `domain_review_state(cell_id, domain) FOR UPDATE`, then the parent `domain_report_evidence` row
            (`evidence_id`) `FOR UPDATE` and the parent `review_samples` row (`sample_id`) `FOR UPDATE`
            (serializing teardown against concurrent final cancellations and concurrent same-message
            attachments);
          - the parent `junk_senders` row (`junk_sender_id`) `FOR UPDATE`;
          - the caller's own `spam_report_intents` row `FOR UPDATE`.
          If `intent_status = 'canceled'` already, lock only the caller's own `spam_report_intents` row `FOR
          UPDATE` (its parent links were already deleted on prior cancellation) and handle the two subcases
          distinctly:
          - **Pending reversal retry (`undo_move_state = 'pending'`):** Do **not** change `intent_generation` or
            `undo_move_folder` (preserving the reversal authority captured when `active → canceled` committed);
            commit/release the PostgreSQL lock and run step 3 idempotently to finish driving `undo_move_state`
            to `'done'`.
          - **Completed cancellation fence / overflow reversal (`undo_move_state = 'done'`, e.g., **Not Spam**
            arriving to fence an in-flight deliberate reactivation, reverse a Case B 50/day overflow move, or
            retry after completion):** Increment `intent_generation = intent_generation + 1` (fencing any
            racing reactivation or paused 50/day overflow carrying the previous `expected_generation`),
            **recompute `undo_move_folder` fresh from live authorization under the held
            `mailbox_capability_lock_id` lock** (never preserving folder-move authority from an earlier
            generation: `undo_move_folder = true` **if and only if** the caller currently holds mailbox
            ownership or BOTH current `mailbox_members` membership AND active write/report capability on
            `messageRef.mailbox_id`, and **`undo_move_folder = false`** if either capability was revoked or
            `mailbox_members` membership was removed), set `undo_move_state = 'pending'`, commit, and run step
            3 idempotently (which advances `cancel_fence_generation` under the mailbox write lock, moves the
            message back to Inbox iff `undo_move_folder = true` AND zero other active links exist, and CASes
            `undo_move_state = 'done', undo_move_folder = false`).
   2. Under those locks (Case B, `active → canceled`): set `intent_status = 'canceled'`, increment
      `intent_generation = intent_generation + 1` (preserving `last_active_generation`), set `undo_move_state
      = 'pending'` and `undo_move_folder` (per step 1), flip `arf_state` from `rate_limited` to `canceled`
      (leaving `in_flight`, `sent`, `not_sent`, `unknown`, and `krotri_state = 'in_flight'` untouched); delete
      this `intent_id`'s `junk_senders` link and delete the locked `junk_senders` parent row if zero links
      remain; delete this `intent_id`'s `domain_report_evidence_contributors` row and delete the locked
      `domain_report_evidence` parent row if zero contributors remain; delete this `intent_id`'s
      `review_sample_contributors` row and delete the locked `review_samples` parent row **if and only if zero
      contributors remain**; and clear `junk_sender_id`, `evidence_id`, and `sample_id` to `NULL` so any
      future deliberate reactivation attaches fresh parent rows cleanly. Other shared-mailbox members'
      intents, samples, and evidence links remain intact.
   3. Immediately run the idempotent mailbox reversal under the mailbox write lock: upsert the mailbox store's
      monotonic `cancel_fence_generation(mailbox_id, message_id, actor_account_id, nonce) = GREATEST(existing,
      intent_generation)` (fencing any paused 50/day overflow move carrying an older `expected_generation`),
      upsert this canceled active generation's `(mailbox_id, message_id, intent_id, last_active_generation)`
      cancellation tombstone, remove this active generation's `(mailbox_id, message_id, intent_id,
      last_active_generation)` message-junk link, and move the message back to Inbox **if and only if
      `undo_move_folder = true` AND** zero other active message-junk links remain on `(mailbox_id,
      message_id)` (a separate explicit "Move to Inbox" folder action moves the shared message without
      canceling any other member's report intent). Then run a generation-fenced CAS `UPDATE
      spam_report_intents SET undo_move_state = 'done', undo_move_folder = false WHERE intent_id = $1 AND
      intent_generation = $2 AND undo_move_state = 'pending'` in PostgreSQL (clearing `undo_move_folder` on
      completion so no completed cancellation ever retains stale folder-move authority).
   4. A client retry of **Not Spam** when `intent_status = 'canceled'` and `undo_move_state = 'pending'`
      re-runs step 3 idempotently without changing `intent_generation` or `undo_move_folder` until
      `undo_move_state = 'done'` (and `undo_move_folder = false`).
   5. Already-`in_flight`/`sent`/`unknown` external ARFs, already-`in_flight`/`submitted`/`unknown` Spamhaus
      submissions, and Krotri-sender complaints (including `krotri_state = 'in_flight'`) are irreversible by
      the user.
6. **Elected reconciler (`api-sweepers`):** Periodically scans:
   - `active` intents with `move_state = 'pending'` (using opaque `(mailbox_id, message_id, intent_id,
     intent_generation)` with generation-fenced CAS),
   - **ALL intents (both `active` and `canceled`)** with due `krotri_state = 'in_flight'` (`krotri_next_attempt_at
     <= DB now()` and expired/null `krotri_lease_until`), claimed in bounded batches with exponential backoff
     + jitter, per-destination concurrency cap (4/dest, 8/cell), and destination circuit breaker, until `204`
     → `done` or atomically transitioning to `expired_undelivered` and clearing the capsule at 29 days,
   - **ALL intents** with expired `arf_state = 'in_flight'` (transitioning directly to terminal `unknown`
     without retrying SMTP),
   - `canceled` intents with `undo_move_state = 'pending'` (retrying mailbox tombstone + ref-counted Inbox
     move until `undo_move_state = 'done'`),
   - pre-intent fences in `spam_report_cancel_fences` with `undo_move_state = 'pending'` (retrying the
     ref-counted Inbox move under the mailbox write lock until `undo_move_state = 'done'`), AND
   - expired pre-intent fences in `spam_report_cancel_fences`: select up to 100 candidate `(cell_id,
     actor_account_id, nonce)` keys with `expires_at < clock_timestamp() AND undo_move_state = 'done'`, and
     for each candidate open a short transaction that acquires `pg_advisory_xact_lock(intent_nonce_lock_id(
     cell_id, actor_account_id, nonce))` FIRST and then runs `DELETE FROM spam_report_cancel_fences WHERE
     cell_id = $1 AND actor_account_id = $2 AND nonce = $3 AND expires_at < clock_timestamp() AND
     undo_move_state = 'done'` (serializing deletion against Transaction 1's post-lock `clock_timestamp()`
     window check so a stalled report can never outrun fence pruning, and never deleting an incomplete
     reversal).

### Krotri senders and dedicated cell-complaint mTLS transport

If the verified receipt carries a non-empty `did` and `cell_src` (meaning `X-KyPost-Delivery-ID` was signed
by a configured Krotri cell feedback domain `d=<cell-code>.fb.krotrimail.com` at receipt time), the report is
routed to the source cell's complaint path (P2 cross-cell routing depends on P3):

- **Stable, rotation-immune complainant identity (`complaint_alias_id`).** Each cell assigns every account
  one **immutable, opaque random 128-bit `complaint_alias_id`** (generated once on account creation or first
  complaint, stored on the account row, never rotated, never exposed to users, deleted on account purge).
  Because `complaint_alias_id` never rotates, no HMAC or TLS key rotation can ever split one account into
  two distinct complainants within the 30-day window.
- **Same-cell report (`cell_src == local cell`):** processed atomically in the intent-commit transaction
  against the local cell's `globalStore` with `complaint_principal = local_cell || ":" ||
  actor.complaint_alias_id`.
- **Cross-cell report (`cell_src != local cell`) — dedicated least-privilege mTLS transport:**
  - Cross-cell complaints **never** reuse RX R3 MX-gateway pins or `receiving serve` (`receiving_tls.go` /
    `receiving_serve.go`).
  - Define a **separate least-privilege cell-complaint mTLS identity** per cell, registered in a dedicated
    `peer_complaint_pins` table (hybrid PQ-TLS, `SessionTicketsDisabled: true`, fresh SPKI pin lookup per
    connection), calling a dedicated internal endpoint `POST /internal/cell-complaints` on the source cell's
    internal mTLS listener. Unknown cell codes fail closed without probing other cells.
  - The source cell derives `reporting_cell` **exclusively from the authenticated client certificate's SPKI
    pin** (never from a caller-supplied field in the JSON body).
  - The authenticated request carries `{deliveryId, recipient, complaintAliasId}` (where `complaintAliasId` is
    `actor_account_id`'s immutable 128-bit random alias, revealing no account ID or email address).
  - The source cell computes a deterministic event ID bound to `did` (`krotri:<did>`) so retries/replays and
    multi-member shared-mailbox reports are idempotent (`ON CONFLICT(id) DO NOTHING`), and stores
    `complaint_principal = reporting_cell || ":" || complaintAliasId` directly (zero key-rotation dependence
    on either side).
- **Frozen-recipient binding.** Both same-cell and cross-cell paths verify that the live attribution record
  exists **and** that its frozen delivery recipient equals the receipt's frozen recipient `r` (preventing a
  forwarded message from suppressing another recipient or charging the original sender).
- **Account-scoped breaker evaluation.** `ses_events` adds `complaint_principal`, and breaker evaluation
  counts `COUNT(DISTINCT complaint_principal)` rather than `COUNT(DISTINCT address)`, so one account
  reporting mail delivered to multiple aliases counts as one complainant and can never trip the
  two-complainant gate alone. The frozen recipient address `r` remains separate for `ses_suppressions`.
  External provider reports retain address-based principals because the external account is unknown.
- The existing account, org and cell thresholds apply. No outside report, no staff sample, and no external
  domain count happens, because the problem is ours to handle.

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

- **Server-synthesized, minimized domain-level ARF (`text/rfc822-headers`) with honest correlation disclosure.**
  - No raw headers, no message body, no `Subject`, no `Message-ID`, no `DKIM-Signature` (`b`/`bh`/`t`), no
    raw `Received`, no sender local part, and no reporter addresses/aliases are included in the ARF.
  - The server synthesizes an RFC 5965 ARF (`Feedback-Type: abuse`) exclusively from the edge-signed receipt
    payload (`authenticated_domain = domain(receipt.sender)`):
    - Machine part (`message/feedback-report`, RFC 5965 §3.1): `Feedback-Type: abuse`, `User-Agent:
      KyPost/1.0` (fixed platform identifier, never user/client info), `Version: 1`, `Source-IP: <edge-
      recorded receipt.ip>`, `Arrival-Date: <receipt.t truncated to UTC hour>`, `Reported-Domain:
      <authenticated_domain>`.
    - Evidence part (`text/rfc822-headers`), synthesized **exclusively** from domain-level receipt metadata:
      1. `From: redacted@<authenticated_domain>` (domain only — exact local part is never disclosed).
      2. `To: redacted@redacted.invalid`.
      3. `Date: <receipt.t truncated to UTC hour>`.
      4. `Authentication-Results: <cell-code>.fb.krotrimail.com; spf=pass
         smtp.mailfrom=<authenticated_domain>; dkim=pass header.d=<authenticated_domain>` (normalized
         domain/result summary only).
  - **Honest correlation boundary:** This payload is **minimized, not fingerprint-free**. Because it must
    still name the authenticated domain, edge-recorded `Source-IP`, and UTC arrival hour, a sender who used a
    unique DKIM/SPF-aligned subdomain, dedicated sending IP, or unique send hour for one recipient may still
    identify the message and recipient. The per-message consent dialog states this explicitly before sending.
- **Destination (RDAP SSRF contract).** Resolve the abuse contact for `receipt.ip` (refused if `ip_source =
  'none'`) via RDAP:
  - Pin HTTPS IANA RDAP bootstrap endpoints (never HTTP).
  - Refuse HTTP redirects and arbitrary response-provided links; allow at most 1 bootstrap-to-RIR hop to an
    allowlisted RIR HTTPS host and forbid further referrals.
  - Bound response size, read timeout, total lookup deadline, and entity recursion depth.
  - Validate resolved IPs are public at dial time through `netguard` (defeating DNS rebinding).
  - Accept only syntactically valid abuse-role mailboxes; negative-cache lookup failures and cache hits for
    24 hours.
  - If `ip_source = 'none'` (Cloudflare profile) or no valid contact exists, nothing is sent and the dialog
    states that before confirmation.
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
  - **bounded in-flight concurrency & strict deadline inside lease:** replica cap (max 4 per replica) and
    cell-wide PostgreSQL `arf_inflight_leases` cap (max 8 active outbound ARF sessions cell-wide) are
    acquired **before** committing `arf_state = 'in_flight'` (capacity exhaustion commits `rate_limited` with
    `429` + `Retry-After` without debiting rate meters); hard total SMTP timeout is **60 seconds**, strictly
    inside the 90-second `arf_lease_until`;
  - completely separate from the user's account and sending quota.
- **Eligibility, atomic shared budgets, and no server-side queue:**
  - **Paid + aged org required.** Only orgs with a completed first payment and at least 7 days old (frozen at
    report acceptance time) may send outside ARF reports; trial orgs' reports stay local only.
  - **Atomic multi-scope PostgreSQL reservation (never process-local).** Following
    `blocks-and-forwarding-design.md:219`, reserve **all** scopes together in one PostgreSQL transaction on
    database time (`now()`) using deterministically ordered meter keys and the intent's stable attempt key
    `(cell_id, actor_account_id, nonce)` before dialing SMTP:
    - Per-actor account: `10 / rolling day`.
    - Per-org: `25 / rolling day`.
    - Per-abuse-contact + sender domain: `1 / hour`.
    - Per-abuse-contact (global, regardless of sender domain): `10 / hour / cell`.
    - Per-source-IP: `20 / hour / cell`; per-source-ASN: `50 / hour / cell`.
    - Cell-wide hard ceiling: `200 / hour / cell` (operator config lowers per-cell ceilings as cell count
      grows to preserve a bounded platform-wide ceiling).
  - **Fail closed on missing classification.** If abuse-contact resolution or source-ASN lookup is
    unavailable, refuse the outside report (never bypassing contact or ASN meters).
  - **Refuse over budget with retry window (no queue, not stored).** When any meter rejects the reservation,
    record `arf_state = 'rate_limited'` and `arf_next_eligible_at = DB now() + retry_after`, and return HTTP
    `429` + `Retry-After` (Move to Junk and authenticated-sender Junk still succeed; the client may retry
    with the same JSON request after `Retry-After` per §2). Zero ARF message bytes are queued or persisted on
    disk.

## 5. Cell domain review queue, staff-confirmed blocks, and Spamhaus

**Mode scope:** The multi-org cell domain review queue, consented staff sample store, and Spamhaus submission
queue operate **exclusively in hosted multi-tenant mode (`KYPOST_TENANCY=multi`, PostgreSQL `TableSenders`)**
and are disabled/refused in single-tenant file-backed SQLite mode (which has only one org, no billing
eligibility feed, and no `tenancy.db`; single-tenant admins manage blocks directly via Sender Blocks).

### Evidence (contributor-linked, separate from `TableSenders.sender_evidence`) and per-domain review epochs

The existing `sender_evidence` table (`tenancy.go:130`, `PRIMARY KEY(kind, id)`) remains reserved
**exclusively** for `TableSenders` automatic-block state (`address`, `domain`, `good`, `unblocked`). P5 adds
a dedicated versioned migration creating two new tables:

- `domain_report_evidence(evidence_id TEXT PRIMARY KEY, cell_id TEXT NOT NULL, domain TEXT NOT NULL,
  queue_epoch BIGINT NOT NULL, day DATE NOT NULL, sender_hmac TEXT NOT NULL, org_hmac TEXT NOT NULL,
  paid_eligible_flag BOOLEAN NOT NULL, UNIQUE(cell_id, domain, queue_epoch, day, sender_hmac, org_hmac,
  paid_eligible_flag))`
- `domain_report_evidence_contributors(evidence_id TEXT NOT NULL REFERENCES
  domain_report_evidence(evidence_id) ON DELETE CASCADE, intent_id TEXT NOT NULL REFERENCES
  spam_report_intents(intent_id) ON DELETE CASCADE, PRIMARY KEY(evidence_id, intent_id))`

Each verified, non-Krotri report with a non-empty `sender` (when `domain_review_state.status IN
('collecting', 'open')`) upserts an aggregate row in `domain_report_evidence` (keyed by the domain's current
**`queue_epoch`**, with `day` derived from `receipt.t` and `paid_eligible_flag` frozen at **report acceptance
time**) AND inserts a contributor row in `domain_report_evidence_contributors` — atomically inside Transaction
1 (§2). Rows expire after 30 days.

- **Contributor-counted evidence:** A `domain_report_evidence` row counts toward the 5/3/25% trigger **if and
  only if** at least one `domain_report_evidence_contributors` row points to an `active` intent. One actor's
  `Not Spam` removes only their contributor row; the aggregate evidence row stays counted while any other
  actor's contributor row remains active, and is deleted only when its last active contributor is removed.
- **Key-epoch stability.** Evidence HMACs use a dedicated stable evidence-key epoch (or explicit epoch
  normalization across rotation) so rotating the receipt Ed25519 key (`kid`) never splits one sender or org
  into two distinct identities.
- **Denominator integrity.** The edge tracks receiving orgs per authenticated sender domain as an
  `HMAC(org)` set with explicit saturation tracking. If the receiving-org denominator or paid/aged
  eligibility feed is incomplete, saturated, or unavailable, the queue trigger **fails closed** (disables
  opening the domain for review rather than letting eviction inflate the ratio).
- **Domain review epoch lifecycle (`domain_review_state`):** Every non-allowlisted domain with incoming
  reports has a `domain_review_state(cell_id, domain)` row tracking a monotonic `queue_epoch` (starting at
  `1`), `status ∈ {'collecting', 'open', 'closed'}`, and `suppressed_until` (30-day dismissal/unblock
  cooldown):
  - **`collecting`:** accepts qualifying evidence and up to 5 consented samples (1 per qualifying org) while
    below the 5/3/25% threshold. Hidden from the staff review queue and **strictly unreadable by staff**
    until the domain transitions to `open`.
  - **`open`:** entered when the 5/3/25% threshold holds and `DB now() >= suppressed_until`. Visible to
    staff for step-up inspection, block confirmation, and Spamhaus submission; continues accepting samples up
    to the 5-sample cap while `open`.
  - **`closed`:** entered atomically on dismissal or terminal disposition closure (incrementing `queue_epoch`
    and setting `suppressed_until = DB now() + 30 days` on dismiss). Reports received while `status =
    'closed'` and `DB now() < suppressed_until` record `evidence_state = 'domain_suppressed'` and
    `sample_state = 'domain_suppressed'` and do **not** contribute to the next cycle. Once `DB now() >=
    suppressed_until`, the next report under the `domain_review_state FOR UPDATE` lock explicitly transitions
    `closed → collecting` and resets per-epoch `block_disposition` and `spamhaus_disposition` to `pending`
    (preserving `last_spamhaus_at`) on the new `queue_epoch`. Because `domain_report_evidence` is keyed by
    `queue_epoch`, same-day evidence from a closed epoch can never bleed into the new epoch and post-reopen
    same-day reports count cleanly.

### Consented redacted domain-provenance samples (contributor-linked, org-scoped AAD)

When a **paid + aged qualifying org** user explicitly ticks the per-message opt-in checkbox *"Share redacted
domain provenance with Krotri staff for domain/Spamhaus review"* (off by default, eligibility frozen at
**report acceptance time**, never batch, hidden for trial/ineligible orgs so ineligible orgs cannot fill
sample slots):

- The server synthesizes the exact same **minimized, domain-level `text/rfc822-headers` provenance summary**
  defined in §4 from the edge-signed receipt (`From: redacted@<authenticated_domain>`, `To:
  redacted@redacted.invalid`, UTC-hour `Date`, normalized `Authentication-Results`, edge-recorded `Source-IP`
  with its `ip_source` tag, and UTC-hour `Arrival-Date` — zero sender local part, zero `DKIM-Signature`
  `b`/`bh`, zero raw `Received`, zero `Subject`, zero recipient aliases, zero body).
- **AEAD encryption with epoch-KEK-keyed metadata tags and full org/sample AAD (zero unkeyed digests in DB):**
  Stored separately from mailbox tables, AEAD-encrypted under a cell-managed, purpose-bound, **30-day
  epoch-rotated sample-review KEK** unavailable to PostgreSQL and PostgreSQL backups alone (same key boundary
  as `blocks-and-forwarding-design.md:161`).
  - **No unkeyed content or provenance hashes in PostgreSQL:** Never persist raw `SHA-256(MIME)` or an
    unkeyed provenance hash in database columns (which would let a DB/WAL/backup dump match a sender's known
    MIME or low-entropy provenance even after KEK destruction). Instead, derive an epoch MAC subkey
    `mac_key = HKDF-SHA256(epoch_kek, "kypost-sample-mac-v1")` from the non-DB epoch KEK and store only
    keyed HMAC-SHA256 tags whose verification dies with the epoch KEK:
    - `message_match_tag = HMAC-SHA256(mac_key, "copy\x00" || cell_id || "\x00" || domain || "\x00" ||
      queue_epoch || "\x00" || org_pseudonym || "\x00" || receipt.cid || "\x00" || receipt.n)` — bound
      strictly to the immutable copy ID `receipt.cid` and receipt nonce `receipt.n` (NEVER raw MIME equality
      `receipt.h`), so only members reporting the exact same shared-mailbox copy share a tag while two
      distinct deliveries with byte-identical MIME always get distinct tags.
    - `provenance_tag = HMAC-SHA256(mac_key, "prov\x00" || canonical(t_hour, ip, ip_source,
      authenticated_domain, spf_pass, dkim_domains))`
  - Canonical length-delimited AAD binds **all** authority-bearing sample fields:
    `("kypost-spam-sample-v1", kek_id, cell_id, domain, queue_epoch, sample_id, org_pseudonym, paid_eligible_flag, message_match_tag, provenance_tag, consent_version)`,
    while the provenance fields themselves remain inside the AEAD ciphertext.
  - PostgreSQL enforces `UNIQUE(sample_id)`, `UNIQUE(cell_id, domain, queue_epoch, org_pseudonym)`, and
    `UNIQUE(sample_nonce)`. Every staff read recomputes AAD from the authoritative database columns before
    decrypting, and verifies that the decrypted provenance matches `provenance_tag`.
- **Contributor ownership & distinct-delivery contention rule (atomic inside intent commit):**
  - Each active consenting actor's intent is linked via `review_sample_contributors(sample_id, intent_id)`
    with `UNIQUE(sample_id, intent_id)`.
  - Under the `domain_review_state(cell_id, domain)` lock (asserting `status IN ('collecting', 'open')` and
    `DB now() >= suppressed_until`):
    1. **No live sample exists for `(cell_id, domain, queue_epoch, org_pseudonym)`:** if fewer than 5 org
       samples exist in this epoch, insert the new `review_samples` row and insert `(sample_id, intent_id)`
       into `review_sample_contributors` (`sample_state = 'done'`).
    2. **A live sample exists for this org with the SAME `message_match_tag` (recomputed under the existing
       sample's `kek_id` `mac_key` from `receipt.cid` + `receipt.n` — i.e., Actor B reporting the exact same
       shared-mailbox copy):** attach `(existing_sample_id, actor_b_intent_id)` to `review_sample_contributors`
       (`sample_state = 'done'`). If Actor A later clicks `Not Spam`, only A's contributor row is deleted and
       the sample stays live under B's active consent.
    3. **A live sample exists for this org from a DIFFERENT delivery (`receipt.cid`/`n` differ, even if raw
       MIME is byte-identical):** do **not** attach Actor B to Actor A's delivery; keep the org's 1-sample
       slot intact and mark Actor B's intent `sample_state = 'org_slot_full'` (returned transparently in the
       API response; if Actor A later cancels and vacates the slot, a subsequent report can fill it).
- **Read-time expiry & contributor enforcement (never relying solely on sweepers):** Every staff list,
  inspect, and Spamhaus-eligibility query MUST enforce in SQL:
  `domain_review_state.status = 'open' AND sample.queue_epoch = domain_review_state.queue_epoch AND
  sample.arrival_at > now() - interval '30 days' AND EXISTS (SELECT 1 FROM review_sample_contributors c JOIN
  spam_report_intents i ON i.intent_id = c.intent_id WHERE c.sample_id = sample.sample_id AND
  i.intent_status = 'active')`.
- **Bounds, logical deletion, and audited epoch-KEK cryptographic erasure:**
  - Maximum 16 KiB per sample payload, maximum 5 qualifying samples retained per `(domain, queue_epoch)`,
    maximum 1 sample per qualifying org per `(domain, queue_epoch)`.
  - Live sample rows are deleted immediately from PostgreSQL when their **last active contributor** clicks
    `Not Spam`, when staff closes the queue item (after flipping `domain_review_state.status = 'closed'`), or
    after 30 days by `api-sweepers`.
  - Each 30-day KEK (both `sample_review` and `intent_input`) records `kek_id`, `active_from`,
    `verify_until = active_from + 60 days`, and `destroyed_at` in an audited key-lifecycle table; once
    `DB now() > verify_until` and zero live rows reference `kek_id`, the key material is destroyed and
    audited (`action: "destroy_epoch_kek"`), rendering archived WAL/backup ciphertext undecryptable.

### Staff review queue trigger (never automatic blocking)

A domain transitions `domain_review_state.status` from `collecting` to `open` (and is **never** automatically
blocked from user reports) when all of these hold for active-contributor evidence in the domain's **current
`queue_epoch`** within the last 30 days and `DB now() >= suppressed_until`:

1. **Not allowlisted.** Not on the reviewed repo allowlist (major shared mailbox providers plus the cell's
   own and customers' verified domains).
2. **At least 5** distinct authenticated sender addresses on the domain have active-contributor evidence.
3. **At least 3** distinct reporting orgs (with active-contributor evidence), each with a completed first
   payment and at least 7 days old (frozen at report acceptance time). Trial orgs' reports still move mail
   and add personal Junk entries (on personal mailboxes), but do not count here and cannot occupy sample
   slots.
4. **At least 25% of the orgs** that received authenticated mail from the domain in those 30 days reported it,
   with a complete, non-saturated denominator.

### Staff actions, separate dispositions, and crash-safe Spamhaus submission

Admin → Server → Sender blocks → Review queue shows `open` domains, first/last seen, aggregate trigger
counts, and the count of live qualifying samples. Inspecting samples requires staff step-up, writes an audit
event naming the actor, domain, `queue_epoch`, and opaque `sample_id`s, and records `(actor, domain,
queue_epoch, sample_id, viewed_at)` in `sample_views`.

Block confirmation and Spamhaus submission are **separate disposition fields** on the open queue item (so
confirming a block does not delete samples needed for Spamhaus), plus an optional atomic combined "Confirm
block & Submit to Spamhaus" action:

- **Confirm cell domain block.** Requires staff step-up and at least 1 live, unexpired, active-contributor
  qualifying sample in the current `open` epoch recorded in `sample_views` for the approving actor (staff
  with independent out-of-band evidence can always use the existing manual Sender Blocks UI directly).
  Writes an audit event, inserts a `SenderBlock` into `SenderStore` with `source: "manual"`, `level: 0`,
  `reason: "spam"`, `actor: <staff actor>`, and sets `block_disposition = 'confirmed'` **without** closing
  the queue item or deleting samples while `spamhaus_disposition` remains open.
- **Staff unblock (atomic block removal + automatic-reblock suppression + review-queue closure).** Existing
  `TableSenders.Remove` (`senders_table.go:87`) opens its own internal block and evidence transactions and
  does not update `domain_review_state`. P5 therefore introduces a transaction-aware `TableSenders.RemoveTx`
  primitive so removing any domain block in hosted multi-tenant mode executes **one single PostgreSQL
  transaction** that:
  1. Upserts (`ON CONFLICT DO NOTHING`) and locks `domain_review_state(cell_id, domain) FOR UPDATE`, refusing
     with `409` if `spamhaus_disposition = 'in_flight'`;
  2. Records the existing automatic-reblock suppression row in `TableSenders`'s `sender_evidence` table
     (`tenancy.go:130`, `PRIMARY KEY(kind, id)`), using the exact `BIGINT` Unix-millisecond schema
     (`autoblocks.go:450`): `kind = 'unblocked'`, `id = BlockID("domain", domain)`, `ref = ''`, `hits = '[]'`,
     `level = 0`, `last = (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT) +
     UnblockWindow.Milliseconds()` (`+ 30 * 24 * 60 * 60 * 1000`), `blocked = 0` (`ON CONFLICT (kind, id) DO
     UPDATE SET last = excluded.last`), so fresh scanner reject verdicts cannot automatically recreate the
     domain block for 30 days;
  3. Deletes the `SenderBlock` row from `TableSenders`;
  4. Applies the exact Close/Dismiss transition: sets `status = 'closed'`, sets `suppressed_until =
     clock_timestamp() + interval '30 days'`, deletes all live `review_samples` and
     `review_sample_contributors` for the current `queue_epoch`, advances `queue_epoch = queue_epoch + 1`,
     and writes an audit event.
  (Because §5 is disabled in single-tenant file-backed SQLite mode, no cross-store file/SQLite unblock
  reconciliation path exists.)
- **Crash-safe Spamhaus submission (`pending → in_flight → submitted | not_submitted | unknown`):**
  1. Requires staff step-up. Record monotonic **`txStart := time.Now()` before opening the PostgreSQL
     transaction**. Then in one PostgreSQL transaction, lock `domain_review_state(cell_id, domain) FOR
     UPDATE` and assert: `status = 'open'`, `spamhaus_disposition = 'pending'`, no `submitted` or `unknown`
     Spamhaus submission for this domain within the last 30 days (`last_spamhaus_at`), and at least **3 live,
     unexpired, active-contributor qualifying samples from distinct paid+aged orgs** in this `queue_epoch`
     recorded in `sample_views` for the approving actor.
  2. Atomically CAS `spamhaus_disposition = 'in_flight'`, recording `spamhaus_attempt_id`, `spamhaus_actor`,
     and **`spamhaus_lease_until = clock_timestamp() + interval '60 seconds'`** (using `clock_timestamp()`
     rather than transaction-start `now()`, so even a long row-lock wait preserves the full 60-second lease)
     **before** making the HTTPS request.
  3. **Closure fence:** Dismissing or closing the queue item is refused (`409`) while `spamhaus_disposition
     = 'in_flight'`, so closure can never race an outbound portal request.
  4. Immediately arm `context.WithDeadline(ctx, txStart.Add(30 * time.Second))` (leaving ≥30s safety margin
     strictly inside the 60s `clock_timestamp()` lease; refuse to dial if already past deadline), and call
     the Spamhaus Submission Portal API (`/portal/api/v1/submissions/add/domain`, threat type spam, sending
     `spamhaus_attempt_id` if an idempotency key is supported), with reason text generated from counts and
     verified auth summary (never leaking user addresses).
  5. Finalize via `WHERE domain = $1 AND queue_epoch = $2 AND spamhaus_disposition = 'in_flight' AND
     spamhaus_attempt_id = $3`: definite `2xx` → `submitted` (records `last_spamhaus_at = clock_timestamp()`
     and audit event); definite pre-request or `4xx` non-acceptance refusal → `not_submitted` (audited; no
     blind auto-retry); timeout, `5xx`, ambiguous response, or worker crash → elected `api-sweepers`
     transitions expired `in_flight` rows (`spamhaus_lease_until <= clock_timestamp()`) to terminal
     **`unknown`** (audited, recording `last_spamhaus_at = clock_timestamp()` to enforce the 30-day
     submission cooldown so a crashed-after-accept submission can never double-submit). Never automatic.
- **Close / Dismiss.** Refused (`409`) while `spamhaus_disposition = 'in_flight'`. Otherwise locks
  `domain_review_state`, sets `status = 'closed'`, sets `suppressed_until = DB now() + 30 days` on dismiss
  (or `DB now()` when closing without dismissal so a future cycle may reopen immediately if new reports
  arrive), deletes all live sample rows and contributor links for that `queue_epoch`, and advances
  `queue_epoch` for the next cycle. Automatically runs when both `block_disposition` and
  `spamhaus_disposition` reach terminal states (or when staff clicks **Close item** after confirming only a
  block).

## Phases

Each phase is one PR, independently buildable and testable, with explicit API/schema additions per phase:

| # | PR | API / Schema Surface Added | Depends on |
|---|---|---|---|
| P1 | Per-copy receipt stamp at the edge (strict base64url grammar, canonical Ed25519 signature, `kid`, `receipt_owner_account_id`, `cid`, `ip_source`, content digest, frozen bindings), signer-only `kypost_receipt_signer` mount & `SELECT`-only API DB role for `receipt_verify_keys`, single-controller fenced multi-signer rotation (`receipt_signers`) with advisory-lock linearizable revocation and per-key `[activated_at, last_signed_t]` enforcement, strip-on-receive | Receiving edge stamp + verifier library + `receipt_verify_keys` + `receipt_signers` + compose signer secret mount & DB role grant (no HTTP route yet) | — |
| P2 | Mark as Spam dialog (single-message; move-only fallback for batch, pre-P1 missing receipts, and >30d expired receipts; `junkFuture` personal-mailbox only), `POST /api/mail/spam-reports/state` (≤4 KiB read state), `POST /api/mail/spam-reports` (≤16 KiB JSON `{messageRef, receipt, expected_generation, junkFuture}` only; rejects unknown/future flags and `junkFuture` on shared mailboxes; supports capped deliberate reactivation after Not Spam), single-transaction atomic intent + local effects, purpose-encrypted cross-cell `krotri_input_ciphertext` capsule, unified DB-fenced cross-cell dispatcher (`krotri_inflight_leases`, `krotri_dest_circuits`, 40s deadline in 60s lease, token CAS), generation-scoped shared-folder ref-count + pre-intent `spam_report_cancel_fences` + durable `undo_move_state` cancellation saga + mailbox tombstone + `api-sweepers` reconciler, ref-counted personal authenticated-sender Junk store, Krotri-sender complaints (`complaint_alias_id`, `complaint_principal`, dedicated `/internal/cell-complaints` mTLS transport) | `POST /api/mail/spam-reports/state`, actor-keyed intent table (incl. `intent_generation`, `last_active_generation`, `reactivation_count`, `undo_move_state`, `krotri_input_ciphertext`, `krotri_claim_token`), `spam_report_cancel_fences`, `krotri_inflight_leases`, `krotri_dest_circuits`, generation-scoped message-junk ref table, `junk_senders` + intent-link, `accounts.complaint_alias_id`, `ses_events.complaint_principal`, `peer_complaint_pins` | P1, P3 |
| P3 | Per-cell feedback subdomain `<cell-code>.fb.krotrimail.com`, second DKIM signature, `Feedback-ID`, report intake route | Platform DKIM key + receiving intake route | — |
| P4 | Consent-gated minimized domain-level outside ARF (`text/rfc822-headers` synthesized from edge-signed receipt; `From: redacted@<domain>`; explicit correlation disclosure), unified single-flight budget-gated RDAP/ASN resolver (`POST /api/mail/spam-reports/destination` + submit/retry), SSRF-hardened dedicated automated-report SMTP sender, atomic PostgreSQL multi-scope budgets + capacity leases (429 + `arf_next_eligible_at` retry contract, `txStart + 60s` deadline inside 90s lease, `arf_claim_token` CAS, no queue, zero persisted ARF input) | `POST /api/mail/spam-reports/destination`, `rdap_asn_cache`, `rdap_lookup_claims`, extends `/api/mail/spam-reports` JSON with `reportOutside`, `arf_state`, `arf_claim_token`, shared budget meters, `arf_inflight_leases`, UI checkbox & correlation notice | P1, P2, P3 |
| P5 | Contributor-linked cell domain evidence (epoch-stable, fail-closed denominator; hosted `KYPOST_TENANCY=multi` PostgreSQL only), `domain_review_state` (`collecting`/`open`/`closed`), contributor-linked AEAD-encrypted consented domain-provenance sample store (org-scoped full AAD with epoch-KEK-keyed tags, audited 30-day epoch KEK, SQL read-time expiry & active-contributor fence), staff review queue, separate block & crash-safe Spamhaus (`pending → in_flight → submitted|not_submitted|unknown`) dispositions, atomic `TableSenders.RemoveTx` | Extends `/api/mail/spam-reports` JSON with `shareProvenanceForReview`, `evidence_state`, `sample_state`, `domain_report_evidence`, `domain_report_evidence_contributors`, `review_samples`, `review_sample_contributors`, KEK lifecycle table, `sample_views`, UI checkbox + staff UI | P1, P2 |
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

- **Stamp, custody & linearizable revocation.**
  - Strict parser rejects duplicate keys, unknown params, oversized (>2,048 B) headers, and bad base64url;
    frozen recipients containing `;` or `=` round-trip unambiguously.
  - Forged, edited, expired (`t < now - 30d`), future (`t > now + 5m`), `cid`-mismatched, or forwarded
    `X-KyPost-Receipt`, or a cross-binding replay by an unauthorized caller or on another mailbox,
    `messageRef`, or cell, is refused (including `reportOutside = false` submissions carrying forged or
    tampered receipts against existing `spam_report_cancel_fences` or `spam_report_intents` rows).
  - Same-intent replay `(cell_id, actor_account_id, nonce)` returns recorded state idempotently without
    re-executing effects or double-counting; authorized `429` retry after `arf_next_eligible_at` re-attempts
    only `arf_state` once under the same attempt key.
  - Hosted custody test: API containers do not mount `kypost_receipt_signer`, and the API DB role is refused
    `INSERT`/`UPDATE`/`DELETE` on `receipt_verify_keys`.
  - Linearizable revocation interleaving test under `READ COMMITTED`: a verifier holding
    `pg_advisory_xact_lock_shared(kid)` blocks revocation until commit, and no verifier can commit an intent
    after revocation returns; `published`, `retired`, and `revoked` keys are rejected; `receipt.t <
    activated_at - 5m` is rejected; `verify_only` key rejects `receipt.t > last_signed_t + 5m`; rotation
    waits for every live `receipt_signers` acknowledgement before deleting old private material.
  - An incoming copy of the header never survives receipt; multi-recipient fan-out stamps distinct receipts
    per bound mailbox copy; messages with large (65–128 KiB) header sections and 25 MiB bodies stamp and
    report cleanly via the ≤16 KiB JSON API.
  - `ip_source` records `mx_asserted`, `local_observed`, or `none`; `none` disables outside ARF reporting.
- **Shared mailboxes, Mark as Spam, atomic commit & crash reconciliation.**
  - Shared-mailbox permission boundary & post-revocation/post-removal withdrawal: an ordinary read-only
    `mailbox_members` member without an existing intent presenting a valid receipt receives `403` across all
    spam-report endpoints (`POST /api/mail/spam-reports`, `/destination`, `/state`, and pre-intent Case A **Not
    Spam**) with zero folder move, intent, RDAP lookup, complaint, ARF, evidence, or sample mutation, while the
    mailbox owner (and any current `mailbox_members` member explicitly granted a separately administered
    write/report capability) succeeds; granting a member write/report capability and then removing **only**
    their `mailbox_members` membership (leaving the separately administered capability active) causes submit,
    destination preflight, `429` retry, and reactivation to return `403` with zero folder move, intent, meter
    debit, evidence, sample, or outbound effects, while Case B **Not Spam** withdrawal of any prior intent they
    own still succeeds (`undo_move_folder = false`, `/state` returning `next_expected_generation: null`);
    likewise, granting report capability, creating an opted-in intent with evidence and sample, revoking the
    capability (or removing the actor from `mailbox_members`), and then submitting Case B **Not Spam** withdraws
    only that actor's own intent, `rate_limited` ARF, evidence contribution, sample contribution, and active
    message-junk link without moving the shared mailbox folder (`undo_move_folder = false`, proving own-consent
    withdrawal survives both capability revocation and mailbox removal), while post-revocation/post-removal
    `/state` reads return `next_expected_generation: null` for both `active` `rate_limited` and `canceled`
    intents, and new reports or reactivation are refused with `403`; completing a cancellation while authorized
    (`undo_move_state = 'done'`, clearing `undo_move_folder = false`), removing `mailbox_members` membership
    while leaving write/report capability active, moving the shared message back to Junk, and retrying **Not
    Spam** advances the fence with `undo_move_folder = false` and leaves the shared message in Junk (proving no
    stale folder-move authority survives across generations); pausing a `429` `rate_limited` retry or
    submit after RDAP/ASN lookup, revoking the actor's report capability or removing their `mailbox_members`
    membership under exclusive `mailbox_capability_lock_id`, and resuming returns `403` with zero
    `arf_inflight_leases`, zero 7-scope ARF meter debits, zero state change, and zero outbound SMTP attempt;
    non-members without an existing intent are refused `403`; `junkFuture: true` on a shared mailbox is hidden
    in UI and refused with `400 shared_mailbox_junk_future_unsupported`.
  - Two report-authorized actors on one shared mailbox (e.g., owner and a write/report-capable member)
    reporting the same message get independent intents `(cell_id, actor_account_id, nonce)`, independent
    consent/budgets, shared contributor rows on `domain_report_evidence` and `review_samples`, and Actor A's
    `Not Spam` leaves Actor B's sample, evidence contribution, rate-limited ARF, and shared Junk placement
    intact (deleting the sample/evidence only when B also cancels). Two actors in one org reporting distinct
    deliveries (`cid-A` vs `cid-B`), even with **byte-identical MIME**, return `sample_state =
    'org_slot_full'` for `cid-B` without ever attaching `cid-B` to `cid-A`'s sample.
  - Unauthenticated sender (`receipt.sender == ""`) gets Junk only: no authenticated-sender Junk entry, no
    sample, no evidence row, no outside ARF (preflight hides the checkbox with zero RDAP traffic; direct
    `reportOutside = true` submits commit Move to Junk only with `arf_state = 'not_sent'`, `arf_reason =
    'ineligible'`, zero RDAP traffic, and zero ARF meter debits).
  - Spoofed unauthenticated `From` matching a junked authenticated sender is NOT matched by the
    authenticated-sender Junk store.
  - Reference counting & direct delete (personal mailbox): two reports on one sender survive one `Not Spam`;
    direct deletion deletes all links atomically with zero async worker recreation.
  - Batch Spam and historical/expired-receipt fallback: batch Spam, pre-P1 messages without `X-KyPost-Receipt`,
    and >30-day expired-receipt messages move to Junk via the move-only folder path with sender-list,
    complaint, domain evidence, staff sample, and outside ARF disabled; `POST /api/mail/spam-reports` still
    strictly refuses missing, forged, cross-binding, revoked, or expired receipts with zero DB mutations and
    zero mailbox move.
  - Deliberate reactivation after **Not Spam**: marking a message Spam (`expected_generation = 0`), clicking
    **Not Spam** (`intent_generation = 2`), and later deliberately marking Spam again (`expected_generation =
    2` with fresh consent) moves the message back to Junk under generation-scoped mailbox links/tombstones,
    re-attaches opted-in local effects, debits a fresh 50/day slot, preserves already-recorded `krotri_state`
    and already-`in_flight`/`sent`/`unknown` `arf_state` without double-sending, enforces the 5-reactivation
    cap, fences a racing **Not Spam** during reactivation's RDAP lookup by advancing `intent_generation`, and
    refuses reactivation (`409 cancellation_cleanup_pending`) if paused between **Not Spam**'s PostgreSQL
    commit (`undo_move_state = 'pending'`) and mailbox reversal until cleanup finishes (`undo_move_state =
    'done'`), leaving zero orphaned generation-1 mailbox links.
  - Crash & reconciliation tests:
    - Crash immediately after the atomic intent-commit transaction (before mailbox move, before cross-cell
      mTLS `krotri`, and before synchronous SMTP completes): `api-sweepers` finishes the mailbox move from
      opaque IDs, finishes the cross-cell complaint from `krotri_input_ciphertext` (even if the user clicks
      `Not Spam` while `krotri_state = 'in_flight'`) and clears the capsule on `done` or
      `expired_undelivered`, and transitions expired `arf_state = 'in_flight'` directly to terminal `unknown`
      (no `pending` ARF state exists); PostgreSQL/backups alone contain zero plaintext receipt fields and
      zero unencrypted provenance.
  - Concurrent first-report & teardown tests under `READ COMMITTED`: two simultaneous first reports on a
    brand-new domain serialize cleanly via `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE`
    without aborting; two final contributors canceling simultaneously leave zero orphaned `review_samples` or
    `domain_report_evidence` rows; a final cancellation racing a same-message contributor attachment
    serializes cleanly under `domain_review_state` + parent-row `FOR UPDATE` locks with zero orphans and zero
    lost consent.
  - Atomic 50-report/day meter test (cold first-use) & overflow cancellation race matrix: starting from a
    brand-new or unbackfilled migrated actor with **no pre-existing `actor_daily_report_meters` row**, 100
    simultaneous unique valid reports produce **exactly 50** recorded intents (and the remaining 50 perform
    generation-fenced Move to Junk only with zero DB intents/capsules/evidence/samples); run a matrix across
    Case A (first-use) and Case B (overflow during deliberate reactivation of a canceled intent), both
    mailbox-lock serializations, and both personal and report-authorized shared mailboxes, pausing the
    overflow request between Transaction 1 rollback and its Move to Junk while **Not Spam** runs — asserting
    for every row across both lock serializations: (a) on personal mailboxes or shared mailboxes with zero
    other active Junk links, **Not Spam** wins and the message ends in Inbox (via `cancel_fence_generation`
    when reversal runs first, or via pending reversal moving back to Inbox when overflow runs first — including
    for an authorized caller on Case B where live re-authorization under `mailbox_capability_lock_id` sets
    `undo_move_folder = true` to reverse the overflow move and then clears `undo_move_folder = false` on
    `'done'`, whereas a removed or revoked member gets `undo_move_folder = false` and cannot move the shared
    folder); (b) on shared mailboxes where Actor B holds an active Junk link, Actor A's cancellation wins for
    Actor A only while Actor B's active link remains intact and the shared copy stays in Junk; and (c) no
    PostgreSQL lock
    is held while acquiring the mailbox write lock and the mailbox write lock is released before the
    PostgreSQL completion CAS.
  - Pre-intent cancellation fence test (`TestSpamReportPreIntentCancellationWins`): pause a `POST
    /api/mail/spam-reports` request during a cache-miss RDAP/ASN lookup before Transaction 1 begins, submit
    **Not Spam** for the same `(cell_id, actor_account_id, nonce)`, and verify: (a) **Not Spam** persists an
    authenticated `spam_report_cancel_fences` row under `intent_nonce_lock_id` (while forged, expired, or
    unauthorized pre-intent cancellations are refused with zero DB writes); (b) resuming the original report
    hits the fence inside Transaction 1 before intent insertion and ARF authority transfer, rolling back with
    zero intent row, zero 50-report/day debit, zero local effects, zero `arf_inflight_leases` row, zero
    7-scope ARF meter debits, and zero outbound SMTP disclosure; (c) canceling an already-committed intent
    still succeeds after receipt key retirement or 30-day receipt expiry; (d) a crash after committing Case A
    `spam_report_cancel_fences` (`undo_move_state = 'pending'`) and before the Inbox move is reconciled by
    both `api-sweepers` and **Not Spam** retries until `undo_move_state = 'done'`, and fence pruning under
    `intent_nonce_lock_id` runs only when `expires_at < clock_timestamp() AND undo_move_state = 'done'`; and
    (e) stalling Transaction 1 across the 30d/31d fence-expiry boundary while `api-sweepers` prunes the
    expired fence still causes Transaction 1's post-lock `clock_timestamp()` window check to reject the
    stalled report (`422 receipt_expired`) with zero local, Krotri, or ARF side effects, AND exercising the
    client error handler on that `422 receipt_expired` performs zero automatic Move-to-Junk so the message
    remains in Inbox (while an expired-but-still-fenced request returns `canceled` before `422`).
  - Pre-lookup & single-flight RDAP/ASN test: forged, expired, unauthorized, or ineligible JSON receipts
    trigger **zero** RDAP/ASN lookups; concurrent cold-miss requests (same nonce, same IP, or preflight
    `POST /api/mail/spam-reports/destination`) share a single PostgreSQL `rdap_lookup_claims` flight and
    respect DB-backed lookup budgets (`20/account/day`, `50/org/day`, `300/cell/hour`); a claim owner paused
    past `lookupStart + 15s` refuses network I/O and cannot overwrite `rdap_asn_cache` after lease expiry;
    and on initial `POST /api/mail/spam-reports` (`reportOutside = true`), an RDAP/ASN failure, negative
    destination, or lookup-budget/contention refusal still commits Move to Junk and all local effects
    normally while recording `arf_state = 'not_sent'` (`destination_unavailable`) or `arf_state =
    'rate_limited'` (`429` + `Retry-After`) with zero 7-scope ARF meter debits.
  - Cross-cell dispatcher bounds test: public HTTP handlers never dial remote cells; `api-sweepers` enforces
    PostgreSQL `krotri_inflight_leases` (`≤4/dest`, `≤8/cell`, even under simulated dual-leader overlap),
    shared `krotri_dest_circuits` (`5` consecutive failures → `5m` open; fenced `half_open_probe_token`/lease
    ensuring strictly 1 probe across concurrent sweepers), `claimStart + 40s` hard deadline strictly inside
    `60s` `clock_timestamp()` claim lease, `krotri_claim_token` CAS rejecting expired claimants, exponential
    backoff + jitter (`1m..1h`), and terminal `expired_undelivered` + capsule deletion at 29 days.
  - ARF capacity, deadline & token-CAS test: exhausting the 4-slot replica semaphore or 8-slot cell
    `arf_inflight_leases` cap commits `arf_state = 'rate_limited'` (`429` + `Retry-After`) without debiting
    rate meters; a handler paused past `txStart + 60s` refuses to dial; a late handler's `arf_claim_token`
    CAS cannot overwrite an `unknown` state already reaped by `api-sweepers`.
  - Spamhaus lock-wait lease test: holding the `domain_review_state` lock for >30s before releasing it still
    grants a full 60s `clock_timestamp()` `spamhaus_lease_until` strictly containing `txStart + 30s` (or
    refuses to dial if `txStart + 30s` elapsed during the lock wait).
  - Domain reopen & epoch-keyed evidence test: reports received during `status = 'closed'` before
    `suppressed_until` record `domain_suppressed` and never carry over; the first report after
    `suppressed_until` atomically transitions `closed → collecting`, resets per-epoch dispositions
    (preserving 30-day `last_spamhaus_at`), and isolates new-epoch `domain_report_evidence` by `queue_epoch`
    even on the same calendar day as an earlier closure.
    - Crash after PostgreSQL commits `intent_status = 'canceled', undo_move_state = 'pending'` and before
      the mailbox transaction is reconciled by both `api-sweepers` and Not Spam retries until the tombstone
      and ref-counted Inbox move commit (`undo_move_state = 'done'`).
    - Once `arf_state = 'in_flight'` commits, SMTP proceeds at-most-once (`sent` / `not_sent` / `unknown`,
      never retried).
  - P2 rejects `reportOutside` / `shareProvenanceForReview` until P4/P5 land.
- **Krotri senders & cross-cell transport.**
  - Cross-cell complaints use `/internal/cell-complaints` + `peer_complaint_pins` (an RX R3 MX gateway pin is
    rejected); `reporting_cell` is derived exclusively from peer cert SPKI pin.
  - Krotri-to-Krotri report checks `r` against the frozen delivery recipient (a forwarded copy fails),
    records one deterministic event keyed by `krotri:<did>`, uses immutable `complaint_alias_id`, and adds
    `r` to the sender's suppression list.
  - One account reporting mail sent to two aliases — even across key rotations — counts as **one**
    complainant, never tripping the two-complainant pause gate.
  - Unknown cell codes fail closed without probing other cells.
- **Intake.**
  - Reports to `fbl@<cell-code>.fb.krotrimail.com` and `b+*@<cell-code>.fb.krotrimail.com` route directly
    to that cell; unknown routes fail closed.
  - Oversized (>256 KiB until measured) provider ARFs are explicitly rejected with metrics rather than
    weakening outer DKIM verification.
  - A real JMRP report and a real Yahoo CFL report, captured after enrollment, resolve to the right
    delivery. These are provider facts, so they stay **unproven** until real reports exist.
- **Outside report & retry contract.**
  - Never sent without the per-message checkbox (which displays the explicit correlation disclosure); refused
    for trial/unaged orgs and `ip_source = 'none'`; request strictly bounded to ≤16 KiB JSON (no raw MIME
    upload).
  - Minimized RFC 5965 ARF test confirms mandatory `Feedback-Type: abuse`, fixed `User-Agent: KyPost/1.0`,
    and `Version: 1` in `message/feedback-report`, plus `From: redacted@<authenticated_domain>` (sender local
    part never appears), `To: redacted@redacted.invalid`, UTC-hour `Date`, normalized
    `Authentication-Results`, zero body, zero `Subject`, zero `Message-ID`, zero `DKIM-Signature`
    (`b`/`bh`/`t`), zero raw `Received`, zero `Reply-To`/`Bcc`/`X-*`, and zero current or deleted reporter
    aliases.
  - RDAP malicious redirect, referral loop, oversized body, and DNS-rebinding fixtures are refused.
  - Dedicated automated-report SMTP sender refuses private/loopback/reserved MX targets, uses port 25 only,
    uses null envelope sender `<>`, `Auto-Submitted: auto-generated`, loop suppression, enforces the cell
    in-flight SMTP lease cap, and never retries after SMTP envelope/DATA ambiguity.
  - Concurrent multi-replica budget tests prove all 7 scopes hold atomically on DB time, fail closed on
    missing ASN/contact, return `429` + `Retry-After` without persisting message bytes, and permit exactly
    one successful retry on the same nonce once `DB now() >= arf_next_eligible_at` (including when the
    actor's 50th report of the day committed as `rate_limited`, exempt from the 50/day new-report cap while
    still enforcing the 10-outside-ARF/day cap).
- **Staff review queue, domain blocks & crash-safe Spamhaus.**
  - Three paid orgs hitting `5 addresses / 3 orgs / 25%` never create an automatic block; they transition
    `domain_review_state` from `collecting` to `open`.
  - Early triggering reports during `collecting` store consented domain-provenance samples (no sender local
    part) that remain unreadable to staff until `open`; trial orgs cannot occupy sample slots.
  - Fails closed for allowlisted domains, trial orgs (including after later upgrade), fewer than 3 orgs,
    under-ratio domains, and saturated/unavailable denominators or eligibility feeds.
  - Consented samples are stored AEAD-encrypted with epoch-KEK-keyed `message_match_tag` and `provenance_tag`
    (zero raw `SHA-256(MIME)` or unkeyed provenance digests in PostgreSQL columns; tampering org/tag/epoch
    rows fails decryption), bounded to 16 KiB / 5 qualifying per epoch / 1 per org, enforced at SQL read time
    against `arrival_at > now() - 30d` AND active contributors even if sweepers stall, deleted immediately
    from live tables when the last active contributor cancels / on closure / on expiry, and rendered
    cryptographically undecryptable and unmatchable in archived WAL/backups upon audited epoch-KEK
    destruction.
  - Confirming a cell domain block preserves samples for Spamhaus until closure; Spamhaus submission runs
    through `pending → in_flight → submitted|not_submitted|unknown` (refusing closure with `409` while
    `in_flight`, enforcing 30-day cooldown on `submitted` and `unknown`, refusing with fewer than 3 inspected
    live active-contributor distinct-paid-org samples, never automatic). Audit lines are written for sample
    views, KEK destruction, block confirmations, staff unblocks, dismissals/closures, and Spamhaus
    attempts/outcomes.
  - Dismissal or staff unblock (`TableSenders.RemoveTx` in hosted multi-tenant mode, exercised against the
    real PostgreSQL `tenancy.go` schema) atomically removes any block, writes `sender_evidence(kind =
    'unblocked', id = BlockID("domain", domain), last = BIGINT Unix ms + UnblockWindow.Milliseconds())`
    (proving fresh scanner reject verdicts cannot auto-reblock the domain for 30 days), sets
    `domain_review_state.status = 'closed'`, advances `queue_epoch`, deletes live samples/contributors, and
    suppresses re-queuing for 30 days (refusing with `409` while `spamhaus_disposition = 'in_flight'`).
    Single-tenant file-backed SQLite mode explicitly disables/refuses the §5 multi-org review queue.

## Open questions (resolved)

1. **`feedbackDomain` for hosted.** Resolved via D1: per-cell subdomains `<cell-code>.fb.krotrimail.com`
   (e.g., `a.fb.krotrimail.com` for `eu-central-1`).
2. **Thresholds & review model.** Resolved via 11 Dec approval + D2–D7: `5 addresses / 3 paid orgs (≥7d) /
   25% of receiving orgs` feeds a **staff-confirmed** review queue (not automatic blocks); Spamhaus requires
   ≥3 consented minimized domain-provenance samples from distinct paid orgs; outside ARFs are server-
   synthesized domain-level header-only (`From: redacted@<domain>`) with explicit correlation disclosure,
   paid+aged gated, atomically multi-scope capped, and `429`-refused with bounded retry when over budget (no
   queue, no raw MIME upload); Krotri complaints are irreversible by the user.
