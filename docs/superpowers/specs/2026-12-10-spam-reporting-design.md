# KyPost: spam reporting in and out

2026-12-10 · Approved by the owner, 11 Dec 2026. This document does not enable a feature or change a launch gate.

## What the owner asked for

1. Complaint intake from Microsoft, Yahoo and Gmail.
2. The **Mark as Spam** button feeds the same complaint system.
3. Mark as Spam blocks the sender for that user. The user may also report the message to the sender's
   provider; it is sent only with their approval.
4. Outside a narrow allowlist, a domain with too many blocked addresses is blocked for the cell, and the
   domain is reported to central spam filters.

Owner decisions, 10 Dec 2026:

- **Outside reports:** the user consents per message. The checkbox is off by default and there is no staff step.
- **Spamhaus:** the cell domain block is automatic; the Spamhaus submission waits for one staff click.
- **Gmail `Feedback-ID`:** one value per cell and mail stream, never per org or per account.

## Starting point

Checked against KyPost `main` at `5865ed83`:

- **Direct delivery** stamps a DKIM-signed `X-KyPost-Delivery-ID` on each recipient's copy. It uses
  `b+<id>@<feedbackDomain>` as MAIL FROM when `feedbackDomain` is set ([DIRECT_DELIVERY](../../DIRECT_DELIVERY.md#authenticated-delivery-reports)).
- **`POST /api/feedback/direct`** already turns a DKIM-verified DSN or ARF from an enrolled reporter into a
  bounce or complaint in the shared ledger. The ledger drives suppressions and the account, org and cell
  pauses. `directfeedback/report.go` accepts `message/rfc822` and `text/rfc822-headers` originals.
- **Not built:** the collector that receives report mail and posts it there, and any provider enrollment.
- **Mark as Spam** (`ReadPage.tsx`, inbox action `spam`) only moves the message to Junk. It records nothing
  and blocks nothing.
- **Personal blocks** (`/api/mail/blocks`) silently discard future mail and need a fresh password or MFA
  confirmation. Staff cannot see a member's list.
- **Automatic sender blocks** (`ingress.SenderStore`) are fed only by scanner reject verdicts:
  - an address counts only with SPF pass plus strictly aligned DKIM;
  - a domain is blocked only if the cell never accepted clean mail from it.

  User reports can't reuse the domain rule as written: the spam a user reports was accepted, so every reported
  domain would fail it.
- **Hosted mail** is sealed at the edge. Rules, Junk and the classifier run there first, on plaintext
  ([edge seal](2026-11-29-edge-seal-design.md#rules-junk-and-the-classifier)). After that, the server cannot
  read a stored message.

## 1. Receipt stamp

The edge adds one server-owned header **before sealing**, and drops every incoming copy first:

```
X-KyPost-Receipt: v=1; t=<arrival unix>; ip=<peer IP or empty>; s=<authenticated sender or empty>; n=<96-bit nonce>; m=<MAC>
```

- `s` is set only when the existing identity rule holds: envelope sender equals the single From address,
  SPF passes, and DKIM `d=` exactly equals that address's domain. Otherwise it is empty.
- `m` is an HMAC over the account ID and every field before it, under a key that only the cell's receiving tier
  and API hold. The key is per cell and rotates on the same schedule as other cell secrets.
- The stamp lives inside the sealed message, so nothing about the sender is stored in plaintext.

**Why:** when a user presses Mark as Spam, the client returns this stamp. The server can then prove that this
account got this mail from this authenticated sender, at that IP and time. It does that without reading the
message and without storing per-message sender data. A forged, edited or reused stamp, or one from another
account, does not verify. Each nonce counts once.

## 2. Mark as Spam

Pressing it opens a small dialog:

- **Move to Junk.** Always happens, as it does today.
- **Send future mail from `<address>` to Junk.** On by default when `s` is set. Hidden when it is empty,
  because an unauthenticated From may be spoofed, and junking it could junk the real person's mail.
- **Also report to `<provider>`** (§4). Off by default. Shown only when the stamp verifies and the sender is
  outside Krotri.

The "future mail" entry is a **personal Junk rule** (existing rules engine, action `spam`, match on the
authenticated sender). It is **not** a discard block:

- **No step-up.** A Junk rule is reversible, so it needs no password prompt. A stolen session can do no worse
  than move mail to Junk.
- **"Not spam" undoes it:** it removes the rule and withdraws this user's report.
- **Discard stays separate:** the existing **Block address…** (discard, with confirmation) is unchanged.
- **Same caps as blocks:** 500 per member, and entries count toward the member's block list display.

`POST /api/mail/spam-reports` with `{messageRef, receipt, junkFuture, reportOutside}` does all of this in one
call. Each account may make 50 reports per day; any over that are moved to Junk and recorded nowhere else.

### Krotri senders

If the reported message carries a valid `X-KyPost-Delivery-ID`, it came from a Krotri account. That holds only
when the ID is signed by one of the cell's own DKIM domains and a live attribution record exists. The report
then becomes a `complaint` in the shared ledger, exactly as if Microsoft had sent the ARF:

- the reporter's address joins the sender account's suppression list;
- the existing account, org and cell thresholds apply, so one complainant never pauses anyone.

No outside report and no domain count happens, because the problem is ours to handle.

**Build check:** confirm that Krotri-to-Krotri delivery on the same cell, and between cells, stamps the delivery
ID. If it doesn't, stamp it there.

## 3. Complaint intake

### Microsoft and Yahoo: per message, automatic

- **Second DKIM signature.** Every direct message gets a second DKIM signature with `d=<feedbackDomain>`, the
  platform domain, alongside the customer's. Yahoo CFL and Gmail Postmaster key on the signing domain. This
  way one enrollment covers every custom domain, and customers need no DNS changes.
- **Intake route.** The receiving tier treats mail to `fbl@<feedbackDomain>` and `b+*@<feedbackDomain>` as
  reports, not mailbox mail. It passes the raw bytes in-process to the existing `directfeedback` processor.
  That processor already checks the reporter's DKIM, the report format and the delivery ID. No new service and
  no new public endpoint. `POST /api/feedback/direct` stays for out-of-band collectors.
- **Reporter rules.** `KYPOST_DIRECT_REPORTERS` gets one rule per recipient domain, taken from the enrollment
  evidence:
  - Microsoft: outlook.com, hotmail.com, live.com, msn.com and their national variants;
  - Yahoo: yahoo.com, aol.com, ymail.com and their variants.
- **Microsoft's June 2026 JMRP format.** It is header-only ARF with the sender redacted, but it keeps X-headers,
  so the delivery ID survives. The `text/rfc822-headers` original is already accepted. Prove this with a real
  report before relying on it.

### Gmail: aggregate only

Gmail sends no per-message complaints, so this is a monitoring signal, not a suppression source.

- **Header.** Every direct message carries `Feedback-ID: <stream>:<cell>:kypost:krotri`, where `<stream>` is
  `user` or `system`. It contains no org or account.
- **Daily poll.** A job reads the Postmaster Tools v2 API for each verified platform domain: the overall spam
  rate and the `Feedback-ID` loop rate. Above 0.1% raises a staff alert; above 0.3% pages.
- **No automatic pause.** An aggregate number can't name an account, so pausing on it would pause innocent
  senders.
- **Unverified API details.** The v2 API names come from third-party write-ups, not Google's own docs. The build
  confirms them against Google's reference first.

### Microsoft SNDS IP status

The same daily job reads the SNDS IP Status API (OAuth) for the sending IPs. A yellow or red status raises an
alert.

## 4. Reporting to the sender's provider

Only when the user ticks the box. There is no automatic path.

- **Bytes.** The client sends the original message, after removing the seal it holds the key to, together with
  the stamp. The server verifies the stamp, then builds an ARF report (RFC 5965, `Feedback-Type: abuse`) with:
  - `Source-IP` and `Arrival-Date` from the stamp;
  - `Reported-Domain` set to the sender domain;
  - the original as `message/rfc822`.
- **Redaction.** Before sending, the server:
  - replaces every occurrence of the reporter's addresses (all of their aliases) in the original's headers with
    `redacted@redacted.invalid`;
  - drops `X-KyPost-*` headers and Krotri's own `Received` lines.

  Body text isn't rewritten; the dialog says the message body is sent as it is.
- **Destination.** The RDAP abuse contact for the stamp's peer IP, resolved through `netguard` and cached for
  24 hours. If there is no peer IP (Cloudflare profile) or no contact, nothing is sent, and the dialog says so
  before the user confirms.
- **Transport.** KyPost's direct sender, from `abuse-reports@<feedbackDomain>`, DKIM-signed. This is never the
  user's own account and never uses their quota.
- **Budgets.**
  - 10 outside reports per account per day.
  - One report per abuse contact per sender domain per hour. Later reports in that hour are folded into a
    count, so Krotri never mail-bombs an abuse desk.
  - A cell-wide cap, after which reports queue.
- **Not stored.** The server keeps no copy of the message, only a counted, hashed record for the budgets.

## 5. Cell domain blocks

### Evidence

Each verified, non-Krotri report with a non-empty `s` adds one evidence row to the cell's receiving store:
`HMAC(sender address)`, `HMAC(org)`, `domain`, `day`. Rows expire after 30 days. There are no addresses,
account IDs or message data, so neither staff nor a database dump can read who reported whom.

### Trigger

A domain is blocked for the cell when all of these hold within 30 days:

1. **Not allowlisted.** It is not on the allowlist, which is a reviewed file in this repo. It covers the big
   shared mailbox providers (gmail.com, googlemail.com, outlook.com, hotmail.com, live.com, yahoo.com, aol.com,
   icloud.com, me.com, proton.me, protonmail.com, gmx.*, web.de, mail.ru, yandex.*, qq.com, 163.com, …),
   plus the cell's own and its customers' verified domains.
2. **At least 5** distinct authenticated sender addresses on the domain are reported.
3. **At least 3** distinct reporting orgs, each with a completed first payment and at least 7 days old. Trial orgs' reports still move
   mail and block for that user, but they don't count here. This stops a swarm of free sign-ups from getting a
   rival's domain blocked.
4. **At least 25% of the orgs** that received authenticated mail from the domain in those 30 days reported it.
   The edge keeps that count alongside the existing accepted-domains record, as an HMAC(org) set per domain
   with the same caps. A real business that mails many customers isn't blocked because a few of them reported it.

### Block

The block goes into the existing `SenderStore`:

- `source: automatic`, `reason: spam`, with a new evidence kind `user-reports`;
- the same cooldown ladder (1 hour, 24 hours, 7 days), the same half-list ceiling, and the same rule that
  manual blocks win;
- the same 30-day re-block suppression after a staff unblock.

Admin → Server → Sender blocks shows the counts behind each block.

### Spamhaus

Each new `user-reports` domain block enters a staff queue with domain, first and last seen, the counts from the
trigger, and the cooldown level. It holds no addresses and no messages.

- **Approval.** One staff click with step-up submits the domain to the Spamhaus Submission Portal API
  (`/portal/api/v1/submissions/add/domain`, threat type spam). The reason text is generated from the counts.
  The submission is audited with the actor.
- **Dismissal.** Dismissing is also one click, and the domain block stays in place.
- **Never automatic.** Nothing is submitted without the click, and a domain is submitted at most once per 30 days.

## Phases

Each phase is one PR, and each is useful on its own.

| # | PR | Depends on |
|---|---|---|
| P1 | Receipt stamp at the edge, plus strip-on-receive | — |
| P2 | Mark as Spam dialog, `/api/mail/spam-reports`, personal Junk rule, Krotri-sender complaints into the ledger | P1 |
| P3 | Second DKIM signature, `Feedback-ID`, report intake route on `feedbackDomain` | — |
| P4 | Consent-gated outside ARF reports | P1, P2 |
| P5 | Cell domain evidence, the block trigger, the staff Spamhaus queue | P1, P2 |
| P6 | Postmaster v2 and SNDS daily poll, with alerts | P3 |

Clients: the web client ships with P2 and P4. KyPost for Android, Mac, Linux and iOS add the same dialog
against the same API afterwards, one PR per client.

## Owner and operator tasks

None of these can be done by agents.

- **Microsoft.** Enroll the dedicated sending IP(s) in SNDS and JMRP once the IP is live. JMRP target is
  `fbl@<feedbackDomain>`.
- **Yahoo.** Enroll `<feedbackDomain>` in Yahoo CFL.
- **Google.**
  - Verify `<feedbackDomain>` and krotrimail.com in Postmaster Tools.
  - Approve one Google Cloud service account with read-only Postmaster access. That is a new cloud resource,
    so it needs explicit approval.
- **Spamhaus.** Create a Submission Portal account and API key; it is collected through `request_secret`.
- **Allowlist.** Review the allowlist before P5 merges.

## Acceptance tests

- **Stamp.**
  - A forged, edited or replayed `X-KyPost-Receipt`, or one from another account, is refused.
  - An incoming copy of the header never survives receipt.
- **Mark as Spam.**
  - An unauthenticated sender gets Junk only: no rule, and no evidence row.
  - "Not spam" removes the rule and withdraws the report.
- **Krotri senders.** A Krotri-to-Krotri report becomes one ledger complaint, deduplicated, and adds the reporter
  to the sender's suppression list.
- **Intake.** A real JMRP report and a real Yahoo CFL report, captured after enrollment, resolve to the right
  delivery. These are provider facts, so they stay **unproven** until real reports exist.
- **Outside report.**
  - The ARF contains no reporter address and no `X-KyPost-*` header.
  - It is never sent without the checkbox.
  - The per-contact and per-account budgets hold.
- **Domain trigger.**
  - It fails closed for allowlisted domains, trial orgs, fewer than 3 orgs, and under 25% of receiving orgs.
  - A staff unblock suppresses re-blocking for 30 days.
- **Spamhaus.** Nothing reaches Spamhaus without the staff click. An audit line is written for each submission.

## Open questions

1. **`feedbackDomain` for hosted.** Proposed: `fb.krotrimail.com`. The MX for it must reach the receiving tier
   that runs the intake route.
2. **Thresholds.** The numbers in §5 (5 addresses, 3 orgs, 25%) and §4 (10 reports per day) are starting values.
   They need owner approval or adjustment.

### Owner answers — 11 Dec 2026

Approved as written: the §4 and §5 starting thresholds (5 addresses, 3 paid orgs, 25% of receiving orgs, 10
outside reports per account per day) and `fb.krotrimail.com` as the hosted `feedbackDomain`.
