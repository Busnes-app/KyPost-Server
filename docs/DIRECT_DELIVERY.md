# Native direct outbound delivery

Native mail may deliver straight to recipient MX servers using KyPost's existing
encrypted outbox and SMTP sender. Select it explicitly through the protected admin
API. The default remains the operator-owned relay; no deployment is changed on
upgrade and external IMAP accounts keep their existing SMTP configuration.
The native receiving stack is configured separately in [receiving setup](RECEIVING_SETUP.md).

## Configure

Pair KyIdentity, enable native mail and prove the sending domains first. Through
`PUT /api/admin/mail-relay`, submit an administrator-confirmed request:

```json
{"mode":"direct","host":"mail.sender.example","sourceIP":"<dedicated public IP assigned to this outbound host>","feedbackDomain":"feedback.sender.example","domains":["sender.example"],"authSecret":"<administrator derived credential>"}
```

`host` is the operator's public SMTP EHLO name. Use a bare lowercase ASCII dotted
DNS name, not an IP, URL or port. Omit `port`, `smtpUsername` and `smtpPassword`;
combining direct mode with relay credentials or a port is refused. The domains
have the same fresh issuer-bound proof and ownership gates as relay setup.
CSRF and action-bound KyIdentity step-up remain mandatory where applicable.
Configuring a profile sends no mail. `sourceIP` is a canonical public IPv4 or IPv6 address already assigned locally, not merely the address of a NAT gateway. Every connection binds it; an unavailable address fails rather than falling back to the host default. One configured address selects one address family. `feedbackDomain` is the operator-controlled bounce domain; enroll its report intake separately. Both fields are optional for historical single-tenant profiles, which retain OS-selected egress and their original envelope sender; org-bound direct sends require both. A full transport edit rotates the generation; domain-only edits preserve these fields.

GET returns `mode:"direct"`, `transport:"mx-starttls"`, `authRequired:false`,
`host`, `sourceIP`, `feedbackDomain`, `port:0`, its generation, the `dkim` records and `recommended` SPF and
DMARC records. The existing Mail domain browser form configures relay profiles;
direct mode is currently configured through this API, and the form then shows
its DNS records and check.
The saved-relay login check explicitly refuses a direct profile: there is no
relay login to test, and configuration alone is not delivery readiness.
To return to a relay, submit the complete normal host/port/credential profile
with mode omitted (or empty). Either switch rotates the generation; unclaimed
old jobs are quarantined rather than silently adopting another transport.
Keep the key and queued evidence. Domain-set-only edits keep the generation.

## Destination and TLS policy

The sender resolves recipient MX records, tries lower preference numbers first,
and uses the recipient domain as implicit MX when no MX exists. A sole null MX
(`0 .`) permanently refuses delivery. Transient DNS, connection or TLS failures
use the existing bounded definite-refusal retry. Address/MX fallback happens
only before the envelope starts. No second endpoint is tried after DATA.

Every MX is resolved once and its checked IP is dialled directly on port 25.
Any private/reserved answer rejects that MX, including mixed public/private
answers. The account sandbox allowlist cannot relax direct-delivery egress.
There are at most 20 MXs and 16 addresses per MX, under one 45-second attempt
budget; connection/greeting/TLS setup is limited to five seconds per address.
Untrusted server/TLS input is capped at 1 MiB per connection, independently of
the deadline.

STARTTLS, a valid trusted certificate for the MX hostname and TLS 1.2+ are
required. Plaintext fallback is absent and `ALLOW_INSECURE_SMTP` does not weaken
this mode. DNS selection is not authenticated by DNSSEC, DANE or MTA-STS here;
those policies are not implemented. A verified MX certificate alone does not
prove the recipient domain authorized that MX. Qualify DNS and TLS policy for
the intended deployment before public mail use.

## DKIM, SPF, DMARC and reverse DNS

Saving a direct profile creates one RSA-2048 DKIM key per sending domain, with
a selector `kypost-<8 hex>`. The key is sealed inside `native-relay.json` with
`native-relay.key`, never returned by the API, logged or shown by
`setup-status`. Saving the same profile, editing the domain set or switching to
a relay and back keeps every existing key; a key is dropped only when its domain
leaves both the domain set and the retired set. `migrate-native` adds keys to a
direct profile saved before signing existed, keeping its generation. Keys
rotate only when an administrator rotates them (below).

Every direct message gets a customer `DKIM-Signature` (`a=rsa-sha256`,
`c=relaxed/relaxed`, `d=` the From domain, no `l=`) over From, Sender,
Reply-To, To, Cc, Subject, Date, Message-ID, In-Reply-To, References,
MIME-Version, Content-Type, Content-Transfer-Encoding and the server-stamped
X-KyPost-Delivery-ID and Feedback-ID; never Bcc. Each is oversigned (listed in
`h=` once more than it occurs), so adding, replacing or duplicating any of them
after signing, even one the message lacked, fails verification. The signature
is prepended at each attempt; the stored outbox bytes are not changed. A missing
or unusable key is a definite 451 before any DNS lookup or connection, so direct
mail is never sent unsigned. Relay profiles are signed only with relay signing
on (below).

### Relay-profile signing

A relay profile with `signRelay` (sealed; set through `signDKIM` on the relay
PUT) is signed by KyPost exactly as direct mail is: the same per-domain keys,
selectors, headers and canonicalization, prepended before the relay session is
opened. A missing or unusable key is a definite 451 before any connection, so
such a profile never relays unsigned mail. It lets an outbound gateway that
holds no customer key (the hosted cell's `out1` Postfix relay) send
DMARC-aligned mail, keeping every domain's private key inside the cell.

- **Hosted cells** (the hosted build or `KYPOST_TENANCY=multi`) always sign: a
  relay save, including a domains-only save (same generation and credentials),
  turns it on (`signDKIM:false` is refused with 400), and the outbox holds
  remote mail on a saved relay profile without it until it is saved again.
- **Rollback fails closed.** A signing relay is sealed as `native-relay.json`
  version 3; binaries before relay signing accept only versions 1 and 2, so a
  rolled-back cell refuses the profile and sends nothing through the relay
  (queued mail waits) instead of relaying it unsigned. Rolling forward restores
  sending. Still close or hold the gateway before a downgrade, and send a
  signed canary at the current head before reopening it. Ordinary relay and
  direct profiles stay version 2.
- **Self-hosted** relay profiles keep the provider's signing unless the
  administrator sends `signDKIM:true`; a later save without it turns signing
  off and keeps the keys. Direct profiles refuse the field.
- Every sending domain gets a key on save, including a custom domain added to
  the set later (same generation); `dkim` lists the records to publish and
  `dkimSigning` reports the setting. Rotation, the tick and the emergency path
  work as below. The deliverability check stays direct-only, since SPF and PTR
  belong to the relay's host; publish the relay's SPF yourself.
- Mail a cell also stamps for feedback (inter-cell copies) is signed once by
  the customer key in that step; the relay path adds no second signature.
- The relay hop may add trace and result fields (Received, Return-Path,
  Authentication-Results, others not listed above), refold or re-case header
  fields and change trailing whitespace; the `relaxed/relaxed` signature
  survives these. Adding or changing any listed field (a missing Date or
  Message-ID, a Sender, a Reply-To, a subject tag), a footer or a MIME
  re-encoding breaks it, so the gateway must not modify messages (Postfix
  `disable_mime_output_conversion = yes`, `local_header_rewrite_clients`
  empty, no body or header rewriting).
- **Signed is not yet verifiable.** A new key signs at once, before its record
  is published, and the deliverability check does not cover relay profiles;
  `dkimSigning` and `sendingEnabled` are not deliverability proof. Before a
  gateway opens to outside recipients, publish every active selector listed in
  `dkim`, check each with an outside resolver, and have a receiver outside the
  cell report `dkim=pass` aligned to the From domain for a canary through the
  gateway.

`GET /api/admin/mail-relay` lists each domain's DKIM record and recommends
`v=spf1 a:<host> -all` and `_dmarc.<domain>` `v=DMARC1; p=quarantine; adkim=s;
aspf=s`. `GET /api/admin/mail-relay/deliverability` (admin session; read-only)
checks each sending domain's DKIM record against the stored key and verifies a
locally signed test message, its single SPF record, its DMARC record (or the
organizational domain's), and that every A/AAAA of `host` has reverse DNS back
to `host`. Results are `pass`, `warn`, `fail` or `unknown`; a DNS timeout or
error is `unknown`, never `pass`. SPF evaluates only `ip4`, `ip6`, `a:<host>`
and `all`; `include`, `redirect`, `exists` and similar report `unknown`, and
`+all` or an authorizing `ip4` range wider than /8 (`ip6` wider than /32) fails. SPF and
PTR use the EHLO host's addresses (`egressObserved:false`), and no mail is sent
(`mailSent:false`). Each lookup has 5 seconds, the request 30, at most 16
addresses are reverse-checked, DNS text echoed back is cut to 512 bytes and the
check runs once per 10 seconds per instance (otherwise 429 with `Retry-After`).
The Mail domain screen shows the records, a **Check DNS** button and a notice
for every non-passing check.

## DKIM key rotation

DKIM (RFC 6376) and DMARC (RFC 7489) do not require key rotation. KyPost
recommends rotating at 180 days, following M3AAWG's DKIM Key Rotation Best
Common Practices (rotate at least every six months). KyPost never rotates
on its own: from day 180 Mail domain shows a notice recommending rotation.

Each step needs the administrator's step-up confirmation, as the relay save does:

1. **Rotate DKIM key** creates a *next* key with a new selector and shows its
   record. Publish it. The current key keeps signing.
2. **Check and switch** (`POST /api/admin/mail-relay/dkim/confirm`) looks the
   record up. If it is not live yet the answer says why and nothing changes; it
   shares the DNS check's limit of one run per 10 seconds. Once the record
   carries the new key and verifies a locally signed test message, the new key
   signs from then on. Queued mail is signed at send time, so it goes out with
   the key active then; the relay generation and queued jobs are untouched.
3. The old key is *retiring*: keep its record published until the date shown
   (7 days), so mail already signed with it still verifies. It never signs.
4. After that date KyPost destroys the old private key in the live profile and
   shows "<record> can now be removed from DNS" for 30 days. Delete the record.
   Older backups keep the key, encrypted, until their retention expires.

A normal rotation is refused while an old key is still retiring ("finish the
previous rotation first"). **Emergency: rotate now** is for a key that may be
exposed: after you accept the gap, a fresh key signs at once, any waiting next
key is dropped and the old key is destroyed with no window. Mail fails DKIM
until you publish the new record, and receivers may reject it or mark it as
spam; remove the old record at once. A background tick (at start, then hourly)
only advances the retire and removal windows; it never creates or switches a
key and makes no DNS lookup. Each step writes the sealed profile atomically, so
a crash leaves the previous state, with the active key still signing; retry the
step. Every step logs `dkim rotation` with domain, selectors, phase and trigger
(`manual`, `emergency` or `window`), never key material.

## Recipient outcomes and API semantics

Each recipient has a separate durable delivery claim. A refused, uncertain or
crashed attempt for one recipient cannot prevent unrelated recipients from
progressing, and accepted recipients are not automatically sent again. Exact
stored MIME, Date, Message-ID and PGP bytes are retained across retries. Each
attempt replaces any sender-written delivery-ID field with the stable per-recipient
server token, then prepends a fresh DKIM-Signature; Bcc stays
in the envelope/private Sent copy and never enters the wire headers.

The existing `ok:true` send contract still means primary SMTP acceptance,
not merely queueing or inbox placement. Direct sends add
`deliveryMode:"per-recipient"`, `deliveriesConfirmed` and `deliveriesTotal`.
A primary failure returns HTTP 503 with `ok:false`, an outbox ID and a warning
that other recipients may already have accepted. A primary success can have a
warning for other pending/failed/uncertain recipients. Inspect owner-scoped
`GET /api/mail/outbox/{id}` before resubmitting: delivery sequences follow the
original delivery-group order, then each group's recipient order. A new send
request is a new intent, not a retry of only failed recipients.

A lost final DATA acknowledgment remains `uncertain`, never a definite failure
or automatic retry. Definite 4xx uses the existing six-attempt backoff; definite
5xx or retry exhaustion is terminal `failed`. Existing claim expiry/authority
rules and restore quarantine apply. Failure reporting is owner-scoped status
and the send response; this mode generates no SMTP bounces or backscatter.
There is no operator uncertain-retry/reconciliation API yet.

Sent filing occurs once after any confirmed acceptance; a Sent failure never
resubmits SMTP. A partial send's Sent copy retains the original complete intended
recipient set, while outbox states distinguish acceptance. Completed jobs retain
compact encrypted receipts under the existing rules. New independent-job markers
are committed in `outbox_independent` in the same transaction as encrypted intent.
Legacy queued jobs keep their primary-before-follow-on behavior.

Fan-out obeys existing 100-recipient/delivery, 64 MiB total wire-plus-Sent and
mailbox quotas. Each direct recipient currently counts a complete wire copy
against those bounds. Large messages with several recipients can therefore be
refused before SMTP; no limit is raised or quota bypassed. Per-recipient claims
also add SMTP connections and persistent records. Measure those costs under
realistic mail sizes before making capacity claims.

## Authenticated delivery reports

Suppression, account/org/cell breakers, their management APIs and the elected
retention sweeper use the shared ledger regardless of SES configuration. Historical
`ses_*` table names are retained, not migrated away. Account and org policy is
unchanged: above 2% hard bounces or 0.1% complaints from two distinct recipients,
over at least 50 recipients in 30 days; the cell threshold is 4% or 0.3% over
at least 1,000 recipients. Only staff lift pauses or remove complaint suppressions.

Before direct SMTP, KyPost commits an opaque 192-bit HMAC-derived delivery ID,
immutable account/org/mailbox/job/sequence and its one envelope recipient. Each
recipient gets a different ID, stable across retries. The wire's
`X-KyPost-Delivery-ID` replaces every sender-supplied copy, including folded copies,
and is DKIM-signed. Hosted enrollment uses the cell's feedback domain for MAIL FROM. Otherwise, a
configured `feedbackDomain` supplies the domain for `b+<delivery-id>@<feedbackDomain>`.
The visible From and its DKIM domain remain the owned sending address. Report
authentication uses the provider's outer DKIM signature and enrollment rules.

Configure `KYPOST_DIRECT_REPORTERS` from verified enrollment evidence, for example
(this is a placeholder, not Microsoft's or Yahoo's production identity):

```json
[{"signer":"reports.provider.example","from":"complaints@reports.provider.example","recipientDomain":"recipient.example","kind":"complaint"}]
```

Each rule pins the **provider-controlled reporting mailbox**, its DKIM signing
domain, the exact recipient domain and `hard` (DSN) or `complaint` (ARF). A signing
domain alone is insufficient: an ordinary customer mailbox may send DKIM-signed
mail from that domain. Use separate rules for each supported recipient domain;
there are no wildcard domains or inferred Gmail per-recipient complaints.
Malformed rules refuse startup, and replicas must agree on the setting.

An out-of-band collector can still POST original signed RFC 5322 MIME over HTTPS to
`/api/feedback/direct`. Point the bounce-domain MX and Microsoft JMRP/Yahoo CFL
destination to that collector when using this path. Retries on 503 are safe. A 204
acknowledges processing and does not disclose whether an attribution matched.

Both SMTP and HTTPS intake cap the complete report at 256 KiB and outer headers
at 16 KiB and 64 continuation lines before MIME or DKIM parsing. Both require:

- A valid outer DKIM signature from the enrolled signer covering From, Date,
  Content-Type and the complete report body. `Authentication-Results`, envelope
  addresses and sender-written org/account/Message-ID fields grant no authority.
- A bounded three-part `multipart/report`: text, a DSN `message/delivery-status`
  with `Action: failed` and a 5.x.x status, or ARF `message/feedback-report` with
  `Feedback-Type: abuse`, then returned original headers/message carrying exactly
  one server-stamped delivery ID. Encoded/nested or other report formats are refused.
- A live local attribution record, enrollment for its **frozen recipient domain**,
  and a signed Date no more than five minutes ahead or five minutes before that
  attempt. A supplied recipient must match the frozen destination. Redacted ARF
  may omit it because the token already names exactly one recipient.

A transient signing-key DNS failure returns 503 for collector retry; a missing key
or invalid signature is refused. DNS queries are bounded, absolute and limited to
the enrolled signer's DKIM namespace.

Unsigned DSNs and unqualified reporter formats do not change policy. They need
operator investigation, not a weaker fallback. The report MIME and diagnostics
are not persisted or logged. Applied outcomes deduplicate per delivery/kind;
a replay cannot restore a suppression staff removed. Attribution and events expire
with the existing 30-day message window; bounce suppressions stay 365 days and
complaint suppressions until staff remove them. User erasure cascades to attribution.

SMTP acceptance commits a durable mailbox-local accounting marker in the same
transaction as its accepted status. It stays discoverable, even without a Sent
copy or after Sent filing, until the idempotent root-ledger count succeeds and
is acknowledged. Compaction waits for that acknowledgment. A prolonged ledger
outage or coordinator restart therefore retries accounting, never SMTP. SMTP
acceptance counts each recipient once; a pre-DNS attempt alone does not inflate
the rate denominator. An authenticated downstream report can count an
otherwise uncertain delivery for reputation policy, but **never changes its outbox
state or authorizes a retry**. Failed attribution persistence refuses before network.

For Microsoft, enroll the owned IP in SNDS/JMRP and verify the actual reporting
mailbox, signer and report format from enrollment evidence. For Yahoo, enroll each
DKIM signing domain in CFL and verify the same facts. These provider enrollments,
their real signed reports and collector delivery are **unproven by local fixtures**.
Gmail Postmaster Tools supplies aggregate reputation/authentication monitoring;
there is no Gmail per-recipient complaint adapter here.

### Hosted per-cell enrollment

1. Use a single region in `KY_CELLS`. KyPost derives the feedback domain from
   its [existing region code](CELL-RECOVERY.md#region-codes). For example,
   `eu-central-1` uses `a.fb.krotrimail.com`.
2. Provision a distinct RSA-2048 PKCS #8 PEM at `SECRET_DIR/feedback-dkim.pem`
   on each sending replica of that cell, with owner-only access and mode `0600`.
   Publish the public key at `<selector>._domainkey.<code>.fb.krotrimail.com`.
   Set `KYPOST_FEEDBACK_DKIM_SELECTOR` to that lowercase DNS label on the sender
   and the receiving replicas. Fingerprint matching pins the selector and key
   bytes across sending replicas. Use the offline `accept-replica-config`
   procedure for changes. For rotation, publish a fresh selector first and keep
   the prior public key available for mail already sent.
3. Publish the cell's sending IPs in SPF on its feedback domain. Point that
   domain's MX records directly to the same cell's dedicated feedback SMTP
   listener (`docker-compose.mx-feedback.yml`) as described in
   [Receiving setup](RECEIVING_SETUP.md#hosted-per-cell-feedback).
   Set exact provider enrollment rules on the receiving replicas and API before
   enabling report delivery.
4. Qualify Microsoft JMRP and Yahoo CFL using `fbl@<code>.fb.krotrimail.com`.
   For Gmail Postmaster Tools, verify the signing domain and use `ALL_DKIM` when
   reading aggregate metrics. Real JMRP and CFL captures, including JMRP's
   anticipated header-only format, are still needed to verify provider behavior.

Direct SMTP sends with the customer signature and the platform signature, also for
[an organization's own domain](ASSURANCE-CASE.md): there the platform's is always the second one.
Both cover `X-KyPost-Delivery-ID`, `Feedback-ID` and standard message headers.
`Feedback-ID` is `<stream>:<code>:kypost:krotri`. The stream is `user` for
account-authored mail and `system` for server-generated out-of-office replies
and KyPulse notifications. The header carries no account or organization ID.

Same-cell delivery stamps and signs before the mailbox import and incoming seal.
With no customer key configured, this local copy carries the platform signature
alone. Cross-cell mail through direct MX or through the native SMTP relay uses
a separate signed copy and a frozen delivery ID for each envelope recipient.
Drain older grouped cross-cell relay jobs before enabling enrollment. A retained
grouped slot cannot supply one ID per recipient and stays queued while enrollment
is enabled.

To roll back, unset the selector on the sender and receiving replicas, update the
replica fingerprint offline, and refresh the MX profile. Keep old DKIM public
records and redirect outstanding provider reports to an out-of-band collector if
needed.

## Acceptance and operations

Before public activation, qualify reachable outbound port 25 and recipient
receipt/inbox placement, and publish the DNS records below. There is no DNS
installer: KyPost shows the records and checks them; you publish them. Preserve native ownership/revocation, restore holds,
existing backups, sending quotas and inbound/background processing. Include
receiver, scanner, inference and storage budgets in workforce tests.

For a dedicated outbound identity, publish and independently verify:

1. PTR for the selected public source IP to `host` (EHLO), with that hostname's A
   or AAAA pointing back to the same IP. Publish IPv6 only when its egress and PTR
   are qualified; this profile never substitutes an unconfigured source family.
2. One SPF TXT record on each sending domain and on `feedbackDomain`, authorizing
   only the actual IP (`v=spf1 ip4:<address> -all`, or `ip6:`). The API's older
   `a:<host>` recommendation is equivalent only when the hostname resolves solely
   to the intended sender. It is not evidence of actual public egress through NAT.
3. Each sending domain's active selector TXT exactly as returned by KyPost. Keep
   retiring DKIM selectors published until their retention dates.
4. `_dmarc.<sending-domain>` with the approved `p=quarantine` or `p=reject` policy
   and aligned DKIM. The separate bounce domain may not satisfy strict SPF
   alignment; DMARC must pass through the visible From domain's DKIM signature.
5. The bounce domain's MX to the qualified report collector. Verify its storage,
   bounded retries and HTTPS delivery into this cell's endpoint before use.
6. Port-25 permission, firewall rules, dedicated-IP ownership and observed egress
   on the designated outbound host, never by opening cell-wide SMTP egress.

### Cell-exclusive egress preflight

Hosted sending IPs are **cell-exclusive** (coordinator decision, 5 Dec 2026): each
public sending IP belongs to exactly one cell. The InterServer IP serves one cell;
every later cell needs its own sending IP. A second cell must never reuse it,
including through NAT, failover or a shared provider pool. All outside senders on
an assigned IP must use that cell's shared ledger. At the initial
`KYPOST_EXTERNAL_CELL_RECIPIENTS_PER_DAY=500`, the aggregate cell budget also bounds
each of its sending IPs; separate cells need no shared ledger because their IPs
never overlap. Raising the budget changes that bound and needs operator approval.

Before enabling a cell, or changing an outbound/failover route:

1. Compare the operator's cell-to-public-IP allocation with the effective relay
   `sourceIP`, outbound-host addresses, NAT/routing rules and failover configuration
   for **every** cell. Include every enabled address family and replica path.
   Each IP must have exactly one cell owner; no unrelated sender may bypass its ledger.
2. In a separately approved bounded delivery qualification to an operator-controlled
   SMTP receiver, record the receiver-observed source IP for each outbound path,
   including failover, and compare it with that allocation. Use the actual sending
   transport; an HTTP IP lookup, DNS/PTR check or local bind alone is insufficient.
3. Keep rollout closed if any path is shared, unexpected or unverified. Give the
   new cell a different dedicated IP before repeating the qualification. Retain the
   allocation and observed receipts in the operator's rollout record.
4. Confirm the effective 500 budget on every replica, durable queueing at capacity,
   and routing of the `external-send-budget` 80%/100% warnings to the alert sink.

These are operator acceptance checks, not automated IP-ownership enforcement.
Local tests prove the shared counter, not public egress or ownership. The cell
configuration runbook is `ky-kubernetes/docs/CELL-SIZING.md`, "KyPost send limits".

Warm up only with wanted traffic, monitor deferrals, account/org/cell pauses and
queue age, and maintain an abuse desk and compromised-account response. Public
sending remains held until real receiver delivery, DNS, enrollment and collection
are qualified. Local tests do not establish any of these facts.

Tests use controlled recipients and injected package-test DNS/dial seams; no
production egress exception exists. Public Internet delivery, physical clients,
whole-day workforce load and 3,000/10,000-person support are separate gates.
See [native outbox](NATIVE_OUTBOX.md) for persistence/recovery and
[relay settings](DOMAIN_RELAY.md) for protected configuration and rollback.
