# SES bounce and complaint handling, and hosted send limits, design

Date: 2026-11-28, amended 2026-11-29 for owner decision D4 and the hosted-launch review
(KyPost H12). The historical SES design and build are retained below.

**2026-12-04 supersession:** hosted user mail uses operated direct-to-MX delivery from a
dedicated egress identity, rather than SES. Suppression, account/org/cell breakers, management and retention are provider-neutral
and always use the shared ledger. Every statement below that makes those controls depend on
SES configuration is historical, not the current enablement contract. SES/SNS remains an
optional self-hosted adapter only. Current direct attribution, DSN/ARF authentication, exact
reporter enrollment and qualification limits: [direct delivery](../../DIRECT_DELIVERY.md#authenticated-delivery-reports).
The numeric send limits and D4 breaker rules below remain authoritative.

The following was the owner-approved text for the historical AWS form, not a claim of
current hosted infrastructure or provider authorization:

> The SES account-level suppression list is enabled for bounces and complaints. Every bounce
> notification is delivered via SNS to our platform, which verifies the SNS signature, adds
> hard-bounced addresses to the sending account's suppression list, and returns the bounce to
> the sender's mailbox so they can correct the address. Soft bounces are retried by SES and
> recorded. Complaint notifications are processed the same way: the recipient is suppressed
> for that account, and the complaint is counted against the sending account. Every account is
> limited to 20 messages per hour and 100 recipients in any rolling 24 hours, with
> organisation-wide caps on top. Accounts whose bounce rate exceeds 2% or complaint rate
> exceeds 0.1% are automatically paused from sending and reviewed by staff.

**D4 changes one sentence.** The owner ruled on 29 Nov that a complaint pause needs complaints
from at least two distinct recipients, with org-wide and platform circuit breakers on top. The
last sentence of the form then reads: "Accounts whose bounce rate exceeds 2%, or whose complaint
rate exceeds 0.1% with complaints from at least two recipients, are automatically paused from
sending and reviewed by staff. Organisations and the platform as a whole are paused the same way
on their totals." The owner confirms this wording before it goes to AWS (open question 2).

Paths are relative to the repository root.

## Summary

- **Sending is configuration.** Hosted mail goes through the native domain relay
  (`backend/internal/mailmsg/domain_relay.go`), which speaks implicit TLS only. SES serves
  the same SMTP host on **465** (TLS wrapper) as on 587, and `docs/DOMAIN_RELAY.md` already
  names 465 for SES. So the hosted relay is `email-smtp.eu-central-1.amazonaws.com:465`, not
  587 STARTTLS. Nothing about the relay changes.
- **One new public endpoint, `POST /api/ses/sns`**, off (404) unless
  `KYPOST_SES_SNS_TOPIC_ARN` is set. It verifies every SNS message's signature and topic
  before reading it.
- **Notifications map to the sender by SES message ID.** SES answers the SMTP body with
  `250 Ok <message-id>`. KyPost records that ID against the sending account. The message
  itself carries nothing new, so no account ID can reach a recipient.
- **A per-account suppression list** is checked on every send path. A send to a suppressed
  address is refused with a reason that names the address.
- **Rates over a rolling 30 days, after 50 recipients**, pause an account above 2% hard
  bounces, or above 0.1% complaints once at least two distinct recipients have complained
  (D4). One complainant never pauses anyone. **Breakers** apply the same rule to an org's
  total, and a looser one to the cell's total (4% or 0.3% of at least 1,000 recipients). Staff
  lift a pause with step-up, and the lift is audited.
- **One SNS topic per cell (D4).** Each cell has its own SES configuration set, whose event
  destination is the cell's own topic. The relay stamps the set on every message. A cell drops
  any notice that is not tagged with its own set, before storing anything, so no cell holds
  another cell's addresses.
- **Hosted quota is 20 messages an hour and 100 recipients a day**. It comes from two new env
  vars, set on the shared install. Self-hosted keeps the built-in 60 / 1,000.

## SES and SNS configuration (the owner's, outside KyPost)

KyPost creates no AWS resource. The owner sets:

1. The SES account-level suppression list, for bounces and complaints.
2. **Per cell**, one SNS topic in `eu-central-1` with the topic attribute
   `SignatureVersion=2`, so SNS signs with SHA256. Name it after the cell, e.g.
   `kypost-ses-<cell>`.
3. **Per cell**, one SES configuration set (e.g. `kypost-<cell>`) with an SNS event destination
   for `Bounce` and `Complaint` events to that cell's topic. Delivery events stay off.
4. **No identity notifications** for bounces or complaints on the shared `zentrimail.com`
   identity. Every cell sends as that identity, so an identity notification cannot be routed
   to one cell. Cells drop them.
5. **Email feedback forwarding stays on.** SES then mails each bounce to the envelope sender,
   which is the account's own address, so the bounce lands in the sender's mailbox. This is the
   form's "returns the bounce to the sender's mailbox" (open question 1).
6. One HTTPS subscription per topic, to its own cell's `https://<cell API host>/api/ses/sns`,
   with a delivery policy that retries for most of the hour AWS allows. The default is 3 retries
   20 seconds apart, so an extended outage can exhaust retries. For example:
   `{"healthyRetryPolicy":{"minDelayTarget":5,"maxDelayTarget":600,"numRetries":12,"numNoDelayRetries":0,"numMinDelayRetries":2,"numMaxDelayRetries":2,"backoffFunction":"exponential"}}`.
   Attach a dead-letter queue to the subscription so that anything undelivered after the hour is
   kept for investigation. Redrive does not bypass the 24-hour freshness check: feedback
   older than that needs operator reconciliation, not replay to this endpoint.
7. On each cell's KyPost, `KYPOST_SES_SNS_TOPIC_ARN` (its topic) and
   `KYPOST_SES_CONFIGURATION_SET` (its set). Both or neither, or startup is refused.
8. The relay is `email-smtp.eu-central-1.amazonaws.com` on port **465** (implicit TLS), as
   above.

## The SNS endpoint

`POST /api/ses/sns` is a public route. The SNS signature is its only authentication. It does the
following, in order, and refuses with `400` (`403` for a bad signature) at the first failure:

1. **Bounded body.** At most 320 KiB, which is SNS's 256 KiB payload limit plus JSON
   escaping. It must be one JSON object.
2. **Allowlisted topic.** `TopicArn` must equal `KYPOST_SES_SNS_TOPIC_ARN` exactly. The ARN
   is checked at startup (`arn:aws:sns:<region>:<12 digits>:<name>`). Its region fixes the
   only certificate host, `sns.<region>.amazonaws.com`.
3. **Type.** `Notification`, `SubscriptionConfirmation` or `UnsubscribeConfirmation`. Any
   other type is refused.
4. **Freshness.** `Timestamp` must be within 24 hours in the past and 5 minutes in the
   future. Replays inside that window are made harmless by idempotent processing (below).
   AWS caps the HTTP/S retry schedule at 3,600 seconds ([SNS delivery retries](https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html));
   the 23-day schedule is for AWS-managed endpoints such as SQS and Lambda. That cap is not
   a delivery-latency guarantee: SNS self-throttling can queue messages before delivery,
   and an operator can redrive a dead-letter queue later. A backlog or replay bearing a
   timestamp older than 24 hours is refused. Monitor delivery age and the dead-letter queue;
   recovery of aged feedback is an operator task, not an automatic replay path.
5. **Signature.** `SignatureVersion` must be `"2"` (version 1's SHA1 is refused). The
   `SigningCertURL` must be `https`, on host `sns.<region>.amazonaws.com` exactly, with no
   user info, no port, no query, no fragment, and the path
   `/SimpleNotificationService-<16 to 64 lowercase hex>.pem`, which is the only shape SNS
   uses. The certificate is fetched through
   `netguard.Dialer`, which refuses private and reserved addresses. The fetch takes 10
   seconds at most, reads at most 16 KiB, follows no redirects and needs a `200`. The
   certificate must be valid now. It is cached by URL until it expires, in an LRU of 16
   entries, so a flood of other URLs cannot evict the one in use. Concurrent misses for one URL
   share one fetch (singleflight). All misses share a budget: a burst of 4, then one every 15
   seconds. A fetch that fails, or is over budget, gives a retryable `503`, not `403`.
   The string to sign is AWS's canonical form for the message type. The signature is
   RSA PKCS #1 v1.5 over SHA256 with the certificate's key. A bad signature gives `403`.
6. **Act.**
   - `SubscriptionConfirmation`: the `SubscribeURL` must pass the same host and scheme checks
     as the certificate URL. KyPost then GETs it through the same guarded client. It reaches
     here only for the allowlisted topic. The response body is not logged.
   - `UnsubscribeConfirmation`: logged, `200`, nothing done. Re-subscribing is the owner's
     job.
   - `Notification`: processed as below, then `200` if applied or ignored, `202` if held. A database failure gives `503`, so SNS
     retries.

The route sits outside the session, CSRF and org middleware (`withPublicRoute`). It has no
other authentication to bypass. One client address gets a burst of 60 requests, then 10 a
second; over that the answer is `503` with `Retry-After`, which SNS retries (SNS posts from
many AWS addresses). It logs the SNS message ID and the outcome, never the recipients.

## Mapping a notification to the sending account

Two options were weighed:

- **A configuration set with message tags.** KyPost would add `X-SES-CONFIGURATION-SET` and
  `X-SES-MESSAGE-TAGS: account=<opaque>` headers, which SES strips. The tags reach only
  configuration-set event destinations, not identity notifications. The headers are inside the
  message KyPost builds. If an install pointed the relay at a provider that does not strip
  them, they would reach recipients. (D4 now uses the configuration set, without account tags,
  to route by cell; see "Multi-cell". The account still comes from the message ID.)
- **The SES message ID from the SMTP reply (chosen).** SES answers DATA with
  `250 Ok <message-id>`, and every bounce and complaint carries that ID as `mail.messageId`.
  KyPost reads the reply and records `(message ID → account, recipients, time)` after an
  accepted delivery. The message is unchanged, so nothing about the account can leak. It
  works with identity notifications and with configuration sets. KyPost's own `Message-ID`
  is no use: SES replaces it (`docs/DOMAIN_RELAY.md`).

The ID is read in `writeSMTPMessage`, the shared MAIL/RCPT/DATA step. DATA is driven through
`smtp.Client.Text`, so the 250 text is kept instead of discarded. Acceptance and error
classification are unchanged. The domain relay returns the ID. `NativeOutbound` records it
only when feedback is configured. A reply with no ID-shaped token (`[A-Za-z0-9-]{10,100}`)
records nothing.

Recording happens after the provider accepted the message. A failed record is retried four
times over about five seconds, then logged; it never fails the send. With feedback on,
admission and outbox retries need the same store moments before, so only a blip in between can
exhaust the retries. That message's feedback is then unmapped.

A notification can also beat the record: SES may bounce before KyPost has written the ID.
So an unmapped notification's events wait an hour in `ses_pending` (install-wide, keyed like `ses_events`). Recording the ID applies any held events for it. Otherwise they
expire. An elected API worker sweeps expired rows once a minute, even when the cell is idle.
Only this cell's events are held: a foreign notice is dropped first ("Multi-cell").

Recording and holding cannot miss each other (review H12a). The mapping and drain commit in
one write transaction. Before holding each event, the notification path rechecks for a mapping
in its own write transaction; if a mapping won the race, it applies the event immediately.
SQLite and PostgreSQL serialize these writes. Only the held rows actually applied are removed.

A notice with durably held events answers `202 Accepted` (review H12b), distinct from `200`
for an applied or intentionally ignored notice. SNS need not redeliver feedback already held
for reconciliation.

## The per-account suppression list

The tables live in the install-wide `state.db`, on SQLite and PostgreSQL, from the same DDL
pattern as `send_ledger`. All five are new tables, so `CREATE TABLE IF NOT EXISTS` is their
migration:

| Table | Key | Holds | Retention |
|---|---|---|---|
| `ses_messages` | message ID | account, org, time, recipient count, a `counted` flag per breaker | 30 days |
| `ses_events` | SES message ID + kind + recipient | account, message ID, kind (`hard`, `soft`, `complaint`), lowercased recipient (counts distinct complainants), time | 30 days |
| `ses_suppressions` | account + lowercased address | reason (`bounce`, `complaint`), time | bounce: 365 days; complaint: until staff remove it |
| `domain_messages` | message ID | the binding of the customer domain it was sent from, its own `counted` flag | with its `ses_messages` row |
| `ses_pauses` | account, `org:<id>`, `domain:<org>:<binding>` or `cell` | paused at, lifted at, reason | kept; the rows of an org and its domains go with the org purge |
| `ses_pending` | SES message ID + kind + recipient | SES message ID, kind, address (no account yet) | 1 hour |

- **Idempotence.** An event row is inserted with `ON CONFLICT DO NOTHING`. Its suppression is
  written only if the row was new. The key is the SES message, outcome and recipient, not the
  SNS envelope. So an SNS retry, a replay, or one bounce published twice (identity notifications
  and a configuration set on one topic) counts once, and a replay cannot bring back an entry the
  user removed.
- **Hard bounce** (`bounceType` `Permanent`): suppress each bounced recipient for the
  account (reason `bounce`) and record a `hard` event. A `Permanent` bounce with
  `bounceSubType` `OnAccountSuppressionList` is suppressed but not counted, because SES sent
  nothing.
- **Soft bounce** (`Transient`, `Undetermined`): record a `soft` event. SES retries; there is
  no suppression.
- **Complaint**: suppress each complained recipient (reason `complaint`, replacing a
  `bounce` entry) and record a `complaint` event.
- **At send**, every recipient (To, Cc, Bcc) is checked against the account's live entries.
  A match refuses the whole send with `422`: "Not sent: these addresses bounced or reported
  your mail as spam, so they are on your suppression list: … Remove an address under your
  suppression list once it is fixed." Nothing is charged. The check runs in `chargeSend`,
  which every API send path calls: compose, client PGP, send-as verification, scheduled
  sends, KyCalendar invites and KyPulse alerts. It also runs before out-of-office replies.
  An auto-reply to a suppressed sender is skipped.
- **The user** reads their list (`GET /api/send/suppressions`) and removes a bounce entry
  (`DELETE /api/send/suppressions/{address}`). Removing a complaint entry gives `403` with
  "only staff can remove a complaint". Staff remove any entry with
  `POST /api/users/{id}/suppressions/remove` (body `{"address"}`), which needs step-up and is
  audited.
- The account-level SES list still applies underneath. If a user removes an address SES has
  also suppressed, the next send to it bounces as `OnAccountSuppressionList`. That bounce
  re-adds the entry here and is not counted.

## Rates and auto-pause

- **Window**: rolling 30 days, or since the last lift if that is later.
- **Denominator**: recipients in `ses_messages`, which counts what SES accepted for the
  account.
- **Minimum volume**: 50 recipients in the window before either rate applies, so one bounce
  on a new account does not pause it.
- **Pause** when `hard × 100 > 2 × recipients` (above 2%), or when
  `complaints × 1000 > recipients` (above 0.1%) **and at least two distinct recipients
  complained** (D4). SES can report several possible complainants for one report. Those
  addresses are suppressed but do not count toward the breakers; only reports with one
  candidate count. Complainants are counted by lowercased address, so one person
  complaining about several messages is one complainant. Soft bounces never count. The rule is
  applied after each new hard bounce or complaint, and again at every send admission. So an
  account whose earlier feedback crosses the threshold once later sends pass the minimum, or
  whose evaluation after a notification failed, is paused before it sends again.
- **Breakers (D4, review H12e).** Per-account rates alone let many small accounts spend the
  shared SES reputation: a 20-seat org could send 49 recipients per seat, each under the
  minimum. So the same counting runs over two wider scopes, each with its own pause:

  | Breaker | Counts | Minimum | Hard bounces | Complaints (≥ 2 complainants) | Pauses |
  |---|---|---|---|---|---|
  | Account | the account's messages | 50 | > 2% | > 0.1% | the account |
  | Org | every member's messages | 50 | > 2% | > 0.1% | every member |
  | Customer domain | every message sent from it | 50 | > 2% | > 0.1% | that domain, not its members' other addresses |
  | Cell | every message in the cell | 1,000 | > 4% | > 0.3% | every account in the cell |

  The cell breaker sits below SES's own review levels (5% bounces, 0.1% complaints measured by
  AWS over its own window) only for bounces; for complaints it is a last brake before SES's
  0.5% pause, after the account and org breakers have had their turn. Accounts and orgs are
  read at every admission; the cell's total, a scan of the window, at most once a minute per
  process and after every new hard bounce or complaint. A breaker's pause is a row in
  `ses_pauses` keyed `org:<org id>`, `domain:<org id>:<binding id>` or `cell`. The org purge
  deletes the rows of the org and its domains. A binding is one holding of a domain, so the
  next holder starts at zero.
- **Lifts restart one breaker.** Each message carries a `counted` flag per breaker
  (`counted`, `org_counted`, `cell_counted`, and `counted` in `domain_messages`). A lift clears its own flag on the messages so
  far, in the lift's transaction, so its rates restart from what follows. Lifting an org or the
  cell leaves account rates alone, and the reverse.
- **Pausing** writes `ses_pauses` with the rates in its reason, logs a warning naming the
  account, and refuses every send path in `chargeSend`. The refusal is `403`: "Sending is
  paused for this account because too much of its mail bounced or was reported as spam. Staff
  will review it; receiving mail is not affected." Out-of-office replies stop too. Receiving,
  reading and everything else go on. A native outbox retry rechecks before it submits: a paused account's queued
  job is held and sent after the lift; a delivery whose recipient was suppressed since admission
  is quarantined, never sent. The check runs in `NativeOutbound.Submit`, just before each
  provider attempt of a queued job, so a pause stops attempts already queued (review H12c), not
  only new admissions. A foreground send's only attempt follows its admission check in the same
  request.
- **Staff review**: `GET /api/admin/send-pauses` lists paused accounts with their reason
  (platform admin). `POST /api/users/{id}/send-pause/lift` lifts one. It is org-bound, needs
  step-up and the action digest, and is audited like the send-quota route next to it. The
  lift sets `lifted_at`, so the rates restart from zero after review. A lift on an account that
  is not paused is `404`. `POST /api/admin/send-pauses/lift` lifts an org breaker
  (`{"scope":"org","orgId"}`), a customer domain's
  (`{"scope":"domain","orgId","domainId"}`) or the cell's (`{"scope":"cell"}`), for platform staff, with
  step-up and the action digest, audited the same way. The pause list names each row's
  `scope`: `account`, `org`, `domain` or `cell`.

## Hosted send limits

Send admission uses the existing rolling ledger (`backend/internal/state/send_ledger.go`).
The two optional environment settings are `KYPOST_SEND_MESSAGES_PER_HOUR` and
`KYPOST_SEND_RECIPIENTS_PER_DAY`. In single mode, each set value replaces the matching
`config.yaml` value; a valid per-account override takes precedence. Single mode is unchanged.

**Multi-tenant mode (KP-2, review H9).** The hosted limits no longer depend on a deployment
setting them:

- **The account ceiling comes from KyIdentity's org feed.** As of the 2 December decision,
  KyIdentity derives top-level `memberSendPerHour` and `memberRecipientsPerDay` from the org's
  plan: Business gets 60 and 1,000; all other plans get 20 and 100. KyPost ignores copies inside
  editable `quotas`. A missing field falls back to 20/hour or 100/day; the hard maximum is
  60/hour and 1,000/day. The env vars and a staff account override can only lower those limits;
  `config.yaml`'s `sendQuota` is ignored. The next new send after the poll uses the updated
  entitlements without resetting usage. The cache stores limits with their org revision: a newer
  row written by an older poller uses the fallback, not the earlier plan's limits.
- **Rollout order:** Upgrade all serving KyIdentity replicas first. The KyPost cache upgrade
  starts its next complete org poll at revision zero to seed existing orgs. Keep the old cell
  environment clamps until that poll and the new KyPost rollout are verified.
- **Every customer org has a separate ceiling.** Its `quotas_json` caps (`sendPerHour`,
  `recipientsPerDay`) apply to the sum of its members' sends. An org with no caps gets
  `sendadmit.DefaultOrgQuota`, 200 messages an hour and 1,000 recipients a day. The staff
  org has no org ceiling and keeps the 20/100 per-account default.
- **One admission for every sender** (`backend/internal/sendadmit`). Compose, client PGP,
  send-as verification, scheduled sends, KyCalendar invites, KyPulse alerts (all through
  `chargeSend`) and out-of-office replies (`processor.admitOOO`) call the same
  `Admitter.Admit`: SES pauses and suppressions, then the org being served, then the account's
  quota and the org's ceiling in **one** `INSERT … SELECT` (`state.AdmitOrgSend`). So the
  account and the org are charged together or not at all; before, the account was charged
  first and released if the org refused, and auto-replies skipped the org entirely. A retry
  of an admitted send is admitted again without a second charge, unless the org's cap was
  lowered below its usage since.
- **The database's clock.** On a shared (PostgreSQL) install, admission reads the time from
  the database (`state.SendNow`), so replicas whose clocks disagree still share one window.

Out-of-office "internal" text is scoped the same way (review H1). In multi mode one native
domain serves every org, so neither an established domain nor a suite-directory match proves
a colleague. A sender is internal only if it is an active native address whose mailbox's owner
is in the replier's own org (`processor.oooAddressOwner`). Everyone else gets the remote text,
or nothing when remote replies are off.

## Multi-cell

**One SNS topic per cell (D4, review H12f).** SNS fan-out to every cell, the first design, made
every cell store the bounce addresses of the others for an hour. Instead:

- **Routing.** Each cell has its own SES configuration set and topic (above). When feedback is
  on, the relay path stamps `X-SES-CONFIGURATION-SET: <the cell's set>` as the first header of
  every message it submits, after removing every `X-SES-*` header already there. So a sender
  cannot pick another cell's set, or none, to escape its feedback. AWS documents that SES
  removes the header before delivery. Direct (non-relay) mode stamps nothing.
- **Dropping foreign events.** A verified notice is acted on only if it is an event-publishing
  record (`eventType`) whose `mail.tags["ses:configuration-set"]` is exactly the cell's set.
  Anything else, another cell's or an identity notification, is answered `200` and logged
  `foreign_configuration_set`, with nothing stored, not even in `ses_pending`.
- **One cell per deployment.** The tables live in the deployment's one `state.db`. A
  multi-tenant deployment whose `KY_CELLS` names more than one cell refuses to start with
  feedback on, because two cells' feedback would share it. Hosted cell deployments name one.
- **Which process**: the API process of each cell, at `https://<cell API host>/api/ses/sns`.
  With several replicas any one may answer, because the tables are shared.
- Orgs never move between cells, so the cell that recorded the message ID is the cell that
  holds the account. No router is needed, no KyIdentity lookup, and the receiving workers are
  not involved.

## Self-hosted

All of it is off unless `KYPOST_SES_SNS_TOPIC_ARN` and `KYPOST_SES_CONFIGURATION_SET` are
set. When it is off, the route is
`404`, no SES message ID is recorded, and the suppression and pause checks do not run. The
install's behaviour is byte-identical to today. A self-hosted install relaying through its own
SES creates a topic and a configuration set the same way, sets both variables and subscribes
its own URL. The send-quota env vars are separate,
and they too are unset by default.

## Open questions for the owner (built with the recommendation)

1. **Who returns the bounce to the mailbox.** (a) SES email feedback forwarding, which needs
   no code. (b) KyPost files a notice into the native mailbox itself. *Recommend (a):* SES's
   bounce is the standard DSN that clients already understand. (b) would duplicate it. The
   build relies on (a). Do not turn forwarding off.
2. **Complaints at low volume. Decided (D4, 29 Nov):** at least two distinct complainants,
   with a 50-recipient minimum, plus org and platform breakers. One complaint from one recipient
   never pauses an account. *Still open:* the owner confirms the amended AWS form sentence
   (top of this note) and the cell breaker's levels (4% and 0.3% of 1,000).
3. **Bounce suppression retention.** (a) 365 days. (b) Until removed. *Recommend (a):*
   mailboxes come back, and the user can remove an entry sooner.
4. **Telling the user about a pause.** (a) Only the refusal on send. (b) Also a notice by
   mail or push. *Recommend (a) now and (b) as a follow-up:* the refusal already explains it.
5. **Routing across cells. Decided (D4, 29 Nov):** one SNS topic (and one configuration set)
   per cell; a cell drops events for other cells. Fan-out to every cell and a central
   forwarder are both dropped.

## As built

- `backend/internal/sesfeedback/sns.go`: `Verifier` (topic, configuration set, freshness,
  `SignatureVersion` 2, certificate host and path, guarded fetch, LRU cache, singleflight,
  fetch budget), `Ours` and `ParseNotice`.
- `backend/internal/state/ses_feedback.go`: the five tables (`schema.go`, `pg_schema.go`),
  the account, org and cell breakers (`sesRule`, `evaluateScope`),
  `SendRefusal`, the list, removal, pause and lift. The org purge (with the org's breaker row,
  `api.rootStateKeys`) and the tenancy store inventory include the tables.
- `backend/internal/mailmsg/ses_header.go`: `StampSESConfigSet`, which `NativeOutbound` applies
  on the relay path when feedback is on.
- `backend/internal/mailmsg`: `writeSMTPMessageReply` drives DATA through `smtp.Client.Text` and
  keeps the 250 text; `DomainRelay.DeliverID` returns the ID. `Deliver` is unchanged for its
  other callers.
- `backend/internal/sso/native_outbound.go`: `NativeOutbound.Feedback` records the ID after an
  accepted delivery. The API and daemon set it only when feedback is on.
- `backend/internal/api/ses_feedback.go`: the routes. `chargeSend` now takes recipient addresses
  and runs `SendRefusal` first, so the existing `TestEverySendPathChargesTheQuota` invariant
  covers the check too. Out-of-office runs it in `processor.sesRefusesOOO`.
- `backend/internal/config`: `KYPOST_SEND_MESSAGES_PER_HOUR`, `KYPOST_SEND_RECIPIENTS_PER_DAY`
  (`InstallSendQuota`), `KYPOST_SES_SNS_TOPIC_ARN` and `KYPOST_SES_CONFIGURATION_SET`
  (`SESVerifier`, which also refuses a multi deployment of more than one cell), all checked by
  `CheckEnv`. All four join the replica fingerprint only when set.
- **Not built: a web UI for the suppression list and the pause review.** Users and staff have
  the API routes. A settings panel is a follow-up.
- **Unproven:** a real SNS signature and certificate, and a real SES `250` reply. The tests use
  a generated RSA key and a scripted SMTP server, because there are no AWS credentials here.
  Before production access, the owner should confirm one live bounce reaches the mailbox and
  the suppression list, tagged with the cell's configuration set, and that SES removed the
  `X-SES-CONFIGURATION-SET` header from the delivered copy.
