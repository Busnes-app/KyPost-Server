# Assurance case

[Product overview](../README.md) · [Security](../SECURITY.md) · [Architecture](ARCHITECTURE.md)

This is the argument that KyPost meets its security requirements: what it protects, from whom,
where the trust boundaries are, and why the design and the code hold at each one. The detailed
behaviour lives in [SECURITY.md](../SECURITY.md); this page ties it together and points at the
evidence. Where a claim names code, the path is relative to the repository root.

## What KyPost must protect

KyPost is a self-hosted mail client and, opt-in, a mail host. Its security requirements:

1. **Only the right person signs in as an account.** Passwords, second factors, sessions and
   agent tokens cannot be guessed, replayed or forged, and the server never holds a user's
   password.
2. **A user reaches only their own mail and settings**, plus read-only access to shared mail
   sealed to them in their own org. Only an administrator reaches administration.
3. **Hostile mail stays inert.** Mail HTML, MIME, vCards and OpenPGP packets come from strangers
   and must not run script in the app, read the session or reach the server's network.
4. **End-to-end encrypted mail stays end to end.** A client-protected PGP private key is wrapped
   in the browser; the server, the classifier and AI agents never see the key or the plaintext.
   An administrator can require each user to create or import a key (and recovery) before mail
   is served, but no administrator route generates, reads or returns key material. Native mail
   for an account with a key is encrypted to it before it is stored; plaintext exists only in
   the receiving buffer.
5. **Secrets at rest stay secret** from anyone who copies the config volume without the private
   key volume.
6. **The server cannot be turned against the network it sits in** through hosts a user
   supplies.
7. **No secret or message content reaches a log.**

## Threat model

| Attacker | Can | Wants |
|---|---|---|
| Anonymous internet client | Send any request to the published port | Take over an account, guess passwords, exhaust resources |
| Anyone who can send mail to a user | Put arbitrary HTML, MIME, attachments, vCards and OpenPGP data in the inbox | Run script in the web app, steal the session, exfiltrate mail, steer an AI agent |
| Signed-in ordinary user | Use their own session and APIs, set their own IMAP/SMTP hosts | Reach admin functions, other users' mail, or internal services |
| AI agent holding a user's token | Call the MCP tools at `/mcp` | Send or delete mail, read encrypted mail |
| Network attacker on a path KyPost uses | Read and alter traffic to IMAP, SMTP and the browser | Steal credentials or downgrade TLS |
| Someone with a copy of the config volume or a backup capsule | Read the files | Recover IMAP passwords, TOTP secrets, PGP keys |
| Another server holding a push relay key | Call the relay's `/send` | Push to devices that belong to someone else |

Out of scope: an attacker who already runs code in the container or holds both the config and the
`/kypost/private` volume (they are the server), and a malicious administrator. See
[Known limitations](../SECURITY.md#known-limitations--trust-boundaries).

## Trust boundaries

The browser supplies an untrusted native reference and signed receipt. `backend/internal/state/reports.go` checks live actor authority and the receipt binding before disclosing submission state. Withdrawal after revocation affects only the caller’s own link. `backend/internal/app/cell_complaints.go` trusts a separately pinned peer to assert an opaque account alias. `backend/internal/state/complaints.go` checks the original delivery and frozen recipient and deduplicates by delivery ID. A compromised peer could misrepresent its aliases. Removing its pin blocks subsequent connections. `TestSpamReportMTLS` and `TestSpamReportHostedAuthority` exercise these boundaries.

Native outbound scanning trusts an operator-controlled private Rspamd with plaintext, not with sender authority. `sso.NativeOutbound.CheckSafety` checks whole jobs before native admission and before retry claims, and authority is rechecked after the scan. `TestNativeOutboundSafetyAdmissionAndRecovery` proves no enqueue on refusal, no SMTP while the scanner is down, a strike pause and log privacy. `TestOutsideFilesRefusedByContent`, `TestOpaqueOutsideMailCapped`, `TestWholeMessagePolicy` and `TestMailSendRefusesOutsideFiles` cover the file and encryption rules. The server can't see inside ciphertext, so a modified client can still send up to 1 MB of opaque data. [Policy](OUTBOUND_SCANNING.md).

1. **Browser and apps → KyPost.** KyPost serves plain HTTP unless `TLS_CERT_FILE` is set. The
   entrypoint refuses a non-loopback cleartext publish without `ALLOW_INSECURE_HTTP=true`
   (`scripts/entrypoint.sh`, proved by the `ci-docker` job). Forwarded headers are read only
   from peers in `TRUSTED_PROXY_CIDRS`, one named header, the right-most hop that is not
   itself a trusted proxy (`clientIP` in `backend/internal/api/server_request_context.go`).
1a. **Replica → replica (PostgreSQL, one host).** Replicas never talk to each other: they trust
   the shared database credentials and the shared `SECRET_DIR`. A start refuses a replica on
   another kernel or volume set, `KYPOST_NATIVE_RECEIVER`, a per-process proof-of-work key, and
   shared settings that differ from the record, which is HMAC-keyed by `totp-secret.key` so a
   database writer reads no value (`backend/internal/replica/`). Sessions are stored as token
   hashes; one-time sign-in steps are spent by compare-and-swap; lockout windows run on database
   time, refund by generation and deny on a store failure; replay guards fail closed
   (`backend/internal/state/coordination.go`, `backend/internal/api/shared_state.go`,
   `shared_rows.go`). A database error answers 503, never 401. The pinned recovery key is
   sealed in the database under `totp-secret.key` with its key ID as associated data, so a
   database writer without the key file cannot substitute a key
   (`backend/internal/backup/replica.go`). Separate-host safety is unproven and refused.
2. **Mail content → the web app.** Mail HTML is sanitised with DOMPurify and rendered in an
   iframe whose sandbox does not allow scripts (`FRAME_SANDBOX` in
   `frontend/src/pages/read/EmailBodyFrame.tsx`), under a CSP without `'unsafe-inline'` scripts.
3. **KyPost → user-supplied hosts** (IMAP and SMTP servers, WKD key lookups, browser and
   UnifiedPush endpoints). These dial through `backend/internal/netguard`, which resolves once,
   refuses the host if any address is loopback, private, link-local (which covers
   169.254.169.254) or otherwise reserved, then dials the checked address, unless the operator
   allow-lists the host. KyCalendar applies the same address check unless
   `KYPOST_KYCALENDAR_ALLOW_PRIVATE` is set. Two operator-configured endpoints that normally live
   on the private network are **not** address-checked: the Ollama classifier (which instead
   refuses cleartext to a public host, `backend/internal/adapters/classifier/base_url.go`) and
   the SSO issuer (`backend/internal/sso/sso.go`, no redirects, bounded responses).
3a. **KyPost → KyIdentity name policy (multi-tenant).** KyPost authenticates as the configured
   `kypost` suite client using the admitted org and its cached home cell. A fresh decision binds
   the requested alias or pending sender ID. Unavailable or unusable answers refuse the write,
   without interrupting previously active identities. The decision is not address ownership or
   sender proof (`backend/internal/tenancy/reserved_names.go`, [contract](RESERVED_NAMES.md)).
3b. **Hosted payment authority → outside sending.** Only the authenticated, revision-bound org feed grants external sending (`backend/internal/tenancy/org_feed.go`, `external_send.go`). Client fields and editable quotas confer none. A grant without a payment ends at its date by the database's clock, and never opens sending from an org's own domain (`TestExternalGrant`, `TestExternalGrantAdmission`). Shared admission atomically charges the outside ramp alongside account/org quotas (`backend/internal/sendadmit`, `backend/internal/state/send_ledger.go`); native enqueue/retry rechecks the grant (`backend/internal/sso/native_outbound.go`). `TestExternalSendAdmission`, `TestExternalPaymentClock` and the browser/device `hosted-payment` cases of `TestNativeOutboundAPIActualTLSAndPGP` test malformed/stale/forged authority, exact expiry and mixed-list refusal. Receiving does not consult payment.
3c. **KyIdentity's domain feed → customer mail domains.** Only the authenticated feed says which
   organization a customer's domain belongs to (`backend/internal/tenancy/mail_domains.go`); no
   request or client field does. One malformed entry refuses the whole answer, a lower revision
   or a read that began before the last one applied changes nothing, the database allows one holder per domain, and an organization's deletion or
   its move to another cell drops its domains here. `TestApplyMailDomains`,
   `TestListMailDomainsRefusesTheWholeAnswer`, `TestDeletedOrgLosesItsDomains`,
   `TestOrgDeletedDuringADomainPoll` and `TestPurgeMailDomains` test this. The same feed names the
   account holder, the only customer who gives out addresses there; the holder of a stale
   organization entry counts as none. An address belongs to the binding, not to the domain's
   name, so another organization that proves the domain later gets none of the first one's
   (`backend/internal/sso/custom_address.go`, `backend/internal/api/domain_addresses.go`,
   `TestMailDomainScope`, `TestCustomAddress*`, `TestDomainAddresses*`,
   `TestHostedBindCustomAddresses`). At `RCPT TO`
   (`backend/internal/app/receiving_custom_domains.go`) a copy over 10 minutes old, or stamped by a
   clock that runs ahead, answers for no customer domain, a final refusal needs a copy from the last
   10 seconds even if two replicas' clocks differ by 5, and strangers asking for domains cause at most one feed read in 10 seconds per
   replica (`TestHostedBindCustomDomainStates`,
   `TestHostedBindUnknownCustomDomainRefreshes`, `TestHostedMaddyCustomDomains`).
3d. **KyPost → customers' DKIM keys and DNS.** A private key is made only for a verified domain of
   a served organization, stored encrypted under `domain-dkim.key` and bound to its owner, slot,
   generation and state before anything is published (`backend/internal/mailmsg/hosted_dkim.go`,
   `backend/internal/tenancy/mail_domain_keys.go`). A key that does not open is never replaced by
   itself: only platform staff can reset a domain's keys, with step-up and an audit entry, and
   that destroys all of them. A backup whose own copy of `domain-dkim.key` does not open its own
   copy of the keys is refused. Every write is conditional on the binding as stored then. KyPost
   writes only at `k1`, `k2` and `k3` below a random label under its own suffix and never over a
   record it did not make. The DNS provider, Amazon Route 53, gets public keys and random names
   only (`backend/internal/route53`). Its access key lies in a private file that no backup takes,
   and needs no right but to read one zone's records and to create and delete TXT records there.
   Errors and logs hold the provider's error code, never its text, the key or a record's name. A zone
   of another name is refused, because every record looks deleted there (`TestAnotherZoneIsRefused`,
   `TestOnlyNamesBelowTheSuffix`, `TestErrorsHoldNoSecretAndNoDetail`, `TestLoadDKIMPublisher`,
   `TestCollectSkipsTheDNSCredential`). Public DNS is untrusted: only one CNAME to that name and one record
   equal to the published one count, and only after older answers have left caches, by the
   longest time they can stay there and not by what is left of it at our resolver. A check that
   ends after the binding moved stores nothing. After a
   restore every domain is held until staff reset its keys. A new key signs only after it was just
   seen behind all three CNAMEs and its wait is over; the old one's record stays seven days and an
   hour. Reports to KyIdentity hold public keys only. Erasure finishes only when the records are
   gone; without a DNS publisher, only when public DNS shows none. An organization's move to
   another cell leaves its label, sealed keys and records here: KyIdentity refuses every such move
   today, and removing them by themselves would let a cell missing from `KY_CELLS` by mistake
   destroy live keys. The later move procedure must remove them. `TestHostedDKIM`, `TestTXT`, the `TestDomainKeeper*` tests,
   `TestForgetRestoredHoldsDomainKeys`, `TestPurgeRestoredWithoutPublisher`,
   `TestDomainKeysNeedTheirKeyInTheCapsule`,
   `TestPurgeMailDomainKeys`, the `TestDomainRotation*` tests, `TestDomainKeysReset`,
   `TestDomainReport` and `TestCustomerDomainRoutes` test this.
3e. **An organization's own domain → outside.** Mail leaves as a customer's domain only while the
   sender's organization holds it. The grant (`DomainKeeper.SendGrant`,
   `backend/internal/tenancy/mail_domain_sending.go`) is asked for by domain and organization,
   before a message is stored, at each delivery attempt, and once more right before the message is
   handed over, when no lock is held any more. It needs the ownership proof, all three key records
   and the published key seen within the last 5 minutes, a DMARC policy of `quarantine` or `reject`
   for all mail within the last 24 hours, a settled payment and no hold by staff. It runs out 100
   seconds before the oldest of these does, the longest a handover takes. A message already being
   handed over is not called back. The database's clock decides on the first week, on PostgreSQL the
   same one for all replicas. While it and a replica's own differ by more than 5 minutes, that
   replica sends nothing for these domains, and its `/readyz` and log say so; destroying a key and
   taking its record out of DNS still work. A day's count is dropped only when both say it is over. No review comes first: in its first 7 days a domain reaches at most
   200 outside recipients a day, all its members together (`state.NewDomainRecipientsPerDay`). That
   count shares the transaction of the member's own limits and is kept under the registrable name
   alone, so another member, organization, binding or subdomain doesn't bring a new one. A retry
   that another limit refuses doesn't renew its place there. A hold by staff is
   stored under the domain's name alone, so neither a new binding, in any organization, nor the
   deletion of an organization ends it. After a restore every domain waits for staff. The
   relay signs with that key only and refuses without one, so no mail goes out unsigned, under a
   retired key or with the platform's signature in place of the domain's. Mail a cell delivers
   directly also carries the cell's own signature, for complaint reports ([direct
   delivery](DIRECT_DELIVERY.md)). Customers' domains need `KYPOST_INTERNAL_ENCRYPTION=enforce`;
   KyPost refuses to start otherwise. The ledger key of the From address carries the domain's scope,
   so a later holder never sends from the first one's address. Mail between accounts stays encrypted
   or unsent, these addresses included; a domain not confirmed since a restore counts as "can't
   tell", never as outside. Too many bounces or complaints about one domain's mail stop that domain
   until platform staff lift the pause (`backend/internal/state/domain_breaker.go`); the
   count and the pause go by the domain's name, so a new binding, another organization or the
   deletion of the first one ends neither. A direct delivery that can't be counted
   isn't made; relayed mail, which gets its ID only once it has left, is recorded and counted in one
   transaction. A lift ends the count of what has left, not of a direct delivery that is still being
   tried (`TestLiftKeepsAttemptsUnderWay`). An earlier release, which knows no such breaker, ignores the setting's name
   and sends nothing from these domains. A breaker that can't be read refuses the message. `TestDomainBreaker*`,
   `TestDomainMessages`, `TestDomainMessageIsRecordedWhole`, `TestDomainBreakerOutlivesOrganisation`, `TestCustomerDomainPauseRoutes`, `TestCustomDomainFeedback`,
   `TestSendGrant`, `TestNewDomainFirstWeek`, `TestStaffHoldSurvivesNewBinding`,
   `TestNewDomainCap*`, `TestNewDomainRefusedRetryRenewsNothing`, `TestAdmitFromNewDomain`,
   `TestDomainKeeperDMARC`, `TestTakenOverLabelWaitsForStaff`, `TestCustomDomain*` in
   `backend/internal/sso`, `TestDomainSendingAnswers`, `TestSendFromOwnDomain`,
   `TestScheduledMailWaitsForOwnDomain`, `TestMailToOwnDomainIsEncrypted` and
   `TestCustomerDomainSendingRoutes` test this.
4. **KyPost → its volumes.** Secrets are encrypted with AES-256-GCM under master keys that live
   in `/kypost/private`, separate from the data they protect.
4a. **Hosted KyPost → object storage.** `backend/internal/vol/object.go` validates cell and
    prefix scope and never deletes a version. Removing a current object leaves a marker over
    retained ciphertext. The bucket's [lifecycle rule and scoped credentials](STORAGE-AND-RECOVERY.md#hosted-object-retention)
    enforce retention and eventual erasure. The app cannot prove the provider applied either
    policy; the purge status records a deadline, not a deletion receipt.
5. **KyPost → AI agents.** `/mcp` accepts only a bearer agent token and refuses any request that
   carries an `Origin` header.
6. **KyPulse → KyPost.** `POST /api/suite/kypulse/alert` takes no session: a `syncauth`
   signature under the secret KyIdentity's suite directory hands both apps, with a replay guard
   (`backend/internal/suitepair`) and a durable per-event claim, so a
   replay across pods or restarts sends nothing twice (`backend/internal/state/calendar_sealed.go`). It can only send a fixed plain-text template from a member's
   own outbox, after the member turned it on, to their own addresses or extra ones that
   confirmed through a signed link (`GET` renders only, the `POST` confirms; the owner's Sent
   copy withholds the link), at most 30 an hour
   per mailbox in the shared send ledger, on top of the sending quota. Nothing KyPulse sends
   reaches a header except the subject text (`backend/internal/api/kypulse_handlers.go`,
   `kypulse_handlers_test.go`).
7. **Self-hosted servers → push relays.** The relays store only the SHA-256 of each API key, and
   the first key to deliver to a device token owns it; another key gets `403`
   (`worker/README.md#token-pinning`, `push-relay-shared/push-relay-common.ts`).
   New FCM service-account assertions require a literal RSA-2048 minimum
   (`worker/src/fcm.ts`), checked from the public modulus rather than workerd's
   byte-rounded metadata. The native runtime regression verifies undersized-key
   refusal before provider requests, strong signing and cached-token continuity
   (`worker/src/fcm-workerd-key-floor.test.mts`); hosted TLS policy is separate.

**Sender blocks.** A browser session can change only the personal scope derived from its admitted identity
(`backend/internal/api/mail_blocks.go`); it cannot select a different account, mailbox or organization.
Receiving uses the current frozen mailbox assignment (`backend/internal/sso/native_sender_blocks.go`)
and commits suppressed obligations and daily counts together (`backend/internal/ingress/mail_blocks.go`).
A personal match adds no mailbox payload or key grant; continuous Worker policy never carries these lists.
Hosted org list access additionally requires a one-minute, holder-only KyIdentity grant for the same subject, org and served cell. Adds and removals also require exact-action KySignOn step-up. A staff role or org header cannot substitute (`backend/internal/api/org_mail_blocks.go`). The durable spend and audit commit with a successful operation (`backend/internal/ingress/org_mail_blocks.go`); pre-start and pre-restore approvals are rejected after failover.

**Outbound feedback.** Suppression and pause checks are independent of SES configuration
(`backend/internal/sendadmit/sendadmit.go`, `api/native_outbound.go`, `app/native_outbound.go`).
Direct SMTP commits per-recipient job/account/org attribution before network, replaces
sender-written delivery IDs and binds any configured source IP without fallback
(`sso/native_outbound.go`, `mailmsg/direct_feedback.go`, `mailmsg/direct_mx.go`).
An enrolled hosted cell also signs the delivery ID and the non-identifying `Feedback-ID`
before local or cross-cell handoff. The MX renders a dedicated feedback Maddy listener
(`mx-feedback-smtp.sock`, `max_message_size 320K`, `max_header_size 32K`) separate from
the 25 MiB mailbox listener — sharing one proxy TCP admission gate and partitioning
Maddy's concurrency and rate budgets so both listeners combined stay within the single
qualified host envelope — so a single SMTP transaction cannot mix mailbox and feedback
recipients and unauthenticated feedback senders cannot force 25 MiB RAM buffering; helper
and replica checks also reject mixed recipient sets before reading bytes. The feedback
route accepts reports for only the receiving cell's assigned feedback domain and rejects
bytes over 256 KiB before verification; it never stores the report in a mailbox
(`backend/internal/app/receiving_config.go`, `backend/internal/app/receiving_feedback.go`).
Both SMTP and HTTPS require one valid enrolled provider DKIM signature covering From,
Date, Content-Type and the whole outer body. A report must match its kind and the frozen
recipient enrollment before policy changes (`backend/internal/sso/direct_feedback.go`).
Uncertain SMTP claims remain uncertain after feedback. Live provider enrollment and report
collection still require verification. Tests include
`TestDirectFeedbackAuthenticatesReporterAndFrozenTenant`, `TestCrossCellMaddyOutage`,
`TestCellFeedbackRoutingRefusesForeignAndOversizedReports`,
`TestMixedMailboxAndFeedbackRecipientsRefusedBeforeBodyRead`,
`TestDedicatedFeedbackListenerConfig`, and
`TestNativeLocalDeliveryHostedPaidGateAndRealOrgGate`.

The native receiving edge signs one receipt per exact mailbox copy. Hosted API startup requires a direct database login with read access to public verification keys. Each receiving process makes its own signing key, keeps the private half in memory only, and holds the key-state write privileges. PostgreSQL per-key advisory locks serialize revocation with verification transactions. When a process is gone, its key gets a durable verification cutoff once its lease has ended. Single-container verification uses the public key derived from the existing owner-only local seed and checks the authorized mailbox copy and receipt time window. In RX R3, an enrolled MX gateway supplies the original SMTP peer IP. Revoking the gateway pin stops new assertions from it, and the signed receipt records the assertion's source. See [receipt verification code](../backend/internal/receipt/keys.go) and [receipt custody and operation](RECEIVING_SETUP.md#receiving-receipts).

## Secure design principles applied

- **Least privilege.** The runtime user owns `/kypost` and nothing else; `/opt/kypost`, which
  holds the entrypoint and the frontend, stays root-owned ([AGENTS.md](../AGENTS.md)). The
  API requires every agent token to name its access level and the page offers read only first;
  no MCP tool sends or deletes mail. Administrator accounts get
  no agent.
- **Fail-safe defaults.** `KYPOST_BIND` has no default. Forwarded headers are ignored until a
  proxy is named. SMTP submission without STARTTLS is refused unless `ALLOW_INSECURE_SMTP=true`.
  Private addresses behind user-supplied hosts are refused unless allow-listed.
- **Complete mediation.** Authorization is checked on every request, so a deactivation or
  demotion takes effect on the next request, not at the next sign-in. Shared mailbox reads
  recheck current native authority for both accounts, same-org membership and the seal's
  per-message grant (`backend/internal/api/shared_mailbox_read.go`,
  `backend/internal/mailbox/shared_read.go`). Owner actions do not accept member authority.
  Delegated Junk moves commit only while both membership and the independent report grant
  hold under the capability lock (`tenancy.AuthorizeSharedJunk`). The mailbox checks the copy
  grant and intervening folder changes before writing. `TestSpamReportSharedMoveRevocation`
  covers revocation before commit and recovery afterwards.
- **Economy of mechanism.** One container, the standard library for HTTP and crypto primitives,
  twenty direct Go modules, four of them `golang.org/x` (`backend/go.mod`).
- **Separation of privilege.** TOTP, recovery codes and push approval as second factors;
  step-up re-authentication for sensitive changes, including every credential that outlives
  the session (agent tokens) and confirming a contact's PGP key
  (`confirmActor` in `backend/internal/api/contacts_handlers.go`); KyPost refuses to remove
  the last active administrator.
- **Open design.** Only published algorithms: Argon2id, PBKDF2-SHA256, HKDF, AES-256-GCM and
  OpenPGP through ProtonMail's go-crypto. The code and this argument are public.
- **Psychological acceptability.** Every place where security yields to convenience is
  signposted where the user reads it ([CONTRIBUTING.md, the user contract](../CONTRIBUTING.md#the-user-contract)).

## Common weaknesses and how they are countered

| Weakness | Counter | Where |
|---|---|---|
| Password theft from the server | The browser sends only a derived half of the password (PBKDF2-SHA256, 600,000 iterations, then HKDF); the server stores that as Argon2id (64 MiB, 3 passes, 4 lanes, 16-byte random salt) | `frontend/src/lib/authSecret.ts`, `backend/internal/users/authsecret_derive.go`, `HashPassword` in `backend/internal/users/users.go` (via `ky-primitives/password`) |
| Encryption requirement bypassed or turned into a lockout | The policy is enforced by the server: every mailbox-admitted route and `/mcp` answer `403 encryption_setup_required` until the account has a client-protected key and a recovery slot (and incoming encryption when Required); a browser session is held from its next sign-in, devices and agent tokens on every request. Required is refused beside an SSO provider whose discovery does not advertise KySignOn's step-up ACR and `roles` claim, and so is switching to one while Required; SSO-only accounts that could not finish setup are never held. Policy and per-user changes take the admin step-up and are audited before they are made | `backend/internal/api/encryption_setup.go`, `encryption_setup_test.go`, `sso.Provider.KySignOn` in `backend/internal/sso/sso.go`, [E2E_PGP.md](E2E_PGP.md#first-sign-in-setup) |
| Received mail stored in plaintext on the server | Every receipt and file import into a native mailbox is encrypted to the owner's key in `mailbox.Store.append` before the row or object body is written, on every receiving path; the buffer is acknowledged only after the sealed commit. Plaintext lives only in `ingress.db`, which runs with `secure_delete` and truncates its WAL after each archive (SQLite only). Keyless accounts' mail is stored as received and swept once a key exists; mail too large to store sealed is quarantined, not stored | `backend/internal/mailbox/seal.go`, `backend/internal/processor/incoming_seal.go`, `backend/internal/ingress/capacity.go` (`scrub`), `ingress/seal_test.go`, `mailbox/seal_test.go`, `processor/incoming_seal_test.go`, [E2E_PGP.md](E2E_PGP.md#native-mail-encrypted-at-import-required) |
| Credential stuffing and guessing | 3 failures lock an account for 15 minutes; a looser per-address lockout keyed on a rotating hash of the address (IPv6 by /64); an instance-wide login limit; proof-of-work CAPTCHA by default | `backend/internal/api/login_lockout.go`, `limiterAddr` |
| Rate-limit allowlist abused or mistyped | Office networks skip only the per-address sign-in limits, and only while one shared office budget per limit lasts; then the per-address limit applies again. The per-account lockout, instance-wide budget, CAPTCHA and MFA still run. Matched on the `clientIP` result, so an untrusted peer's `X-Forwarded-For` claims nothing. Ranges broader than /16 or /48 and loopback are refused; only a step-up confirmed admin changes the list, and each change is logged | `backend/internal/api/exempt_networks.go`, `exempt_networks_test.go`, `ky-primitives/netallow` |
| Session theft or fixation | A fresh 24-byte `crypto/rand` token per sign-in, in an `HttpOnly`, `SameSite=Lax` cookie, `Secure` on HTTPS; 24-hour idle expiry; removed on sign-out | `backend/internal/api/server_auth_session.go`, `randomToken` in `server.go` |
| CSRF | Double-submit token per session, compared in constant time on state-changing requests | `csrfCheckOK` in `backend/internal/api/server_auth_session.go` |
| Cross-site scripting through mail | DOMPurify, an allowlist for a sender's CSS, an iframe sandbox without `allow-scripts` and with its own CSP, and an app CSP with no `'unsafe-inline'` or `'unsafe-eval'` in `script-src`, `object-src 'none'`, `frame-ancestors 'none'` | `frontend/src/lib/emailHtml.ts`, `frontend/src/lib/emailCss.ts`, `frontend/src/pages/read/EmailBodyFrame.tsx`, `backend/internal/api/security_headers.go` |
| Alert mail abused as a spam or phishing relay | KyPulse can mail only recipients the owner listed and that confirmed by a button press (a link fetch confirms nothing), from the owner's own address, as plain text with a fixed `[KyPulse] ` subject prefix and `Auto-Submitted`; per-mailbox limit and sending quota; addresses, subjects and bodies never logged | `backend/internal/api/kypulse_handlers.go`, `kypulse_handlers_test.go` |
| SQL injection | `database/sql` with `?` parameters; the one formatted statement adds columns whose names are constants in the same file | `backend/internal/state/schema.go` |
| Command injection | The only subprocess is `restic`, started with an argument list, never a shell | `backend/internal/backup/bulk.go` |
| Server-side request forgery | User-supplied hosts use one guarded dialer, address checked after resolution and before connect; the operator's classifier and SSO issuer are trusted configuration | `backend/internal/netguard/netguard.go`, `backend/internal/api/ssrf_guard.go` |
| TLS downgrade on submission | STARTTLS required when not on implicit TLS; refused otherwise unless the operator opts out for the whole deployment | `requireSTARTTLS` in `backend/internal/mailmsg/smtp_send.go` |
| Interception of a paired phone after a certificate renewal | The phone pins the relay leaf. After a renewal it accepts a new leaf only with an Ed25519 signature over that leaf's SPKI and the host, made by the relay identity key it learned over the pinned channel; the fetch carries no credential. The relay signs, and publishes in pairing links, only a key the operator vouched for: its own served certificate, the `KYPOST_TLS_CERT_FILE` certificate (which must name the host and be valid), or, only with `KYPOST_TLS_PIN_PROBE=true`, what its outbound probe of `SERVER_BASE_URL` is shown. With that opt-in, an interceptor of the relay's own outbound path holding a certificate the relay trusts is accepted risk, warned at startup | `backend/internal/api/relay_identity.go`, `pairing_pin.go`, `TestPairingSPKIPinSources`, `TestNativeTLSPinSignsOnlyTheFile` |
| Secrets at rest | AES-256-GCM with a random nonce per encryption and 32-byte master keys; client-protected PGP keys wrapped in the browser with AES-GCM under a PBKDF2 key | `backend/internal/cryptutil/cryptutil.go`, `frontend/src/lib/keyVault.ts` |
| Undersized browser OpenPGP RSA keys | Literal 2048-bit minimum for new encryption, signing and signature trust; retained historical keys still decrypt old ciphertext. A weak recipient refuses the operation without omission or plaintext fallback | `RSA_POLICY` in `frontend/src/lib/pgpClient.ts`; attack-path and history controls in `frontend/src/lib/pgpClient.keyFloor.test.ts` |
| Undersized provider, server OpenPGP and certificate keys | RSA below 2048 bits refused in the OIDC ID-token JWKS (logout tokens via `oidcverify`), for server-side OpenPGP encryption and signing, and for certificates KyPost serves or hands to the receiver; the optional `GODEBUG=fips140=on` profile restricts every Go TLS client to RSA-2048+, P-256+ and Ed25519 chains. Upstream components are out of scope | `backend/internal/sso/jwks_strength.go`, `backend/internal/pgpmail/keyfloor.go`, `backend/internal/cryptutil/certkey.go`, [STRONG-CRYPTO.md](STRONG-CRYPTO.md); tests named there, run under both modes in CI |
| Unreviewed key-delivery construction | Native-device key delivery uses only RFC 9180 HPKE (mode_base, DHKEM(P-256, HKDF-SHA256) 0x0010, HKDF-SHA256 0x0001, AES-256-GCM 0x0002, via `@hpke/core`); `info` binds version, device ID and OpenPGP fingerprint. The browser never seals the retired custom v2/v3 envelopes, the server refuses them on upload, and a device without a v4/v5 claim is refused rather than given a legacy seal | `deviceEnvelopeVersion` and `sealHpkePayload` in `frontend/src/lib/deviceEnrollment.ts`; `ParseDeviceEnvelopeVersion` in `backend/internal/users/pgp_device_delivery.go`; [DEVICE_ENROLLMENT.md](DEVICE_ENROLLMENT.md#normative-the-hpke-envelope-v4v5) |
| Weak or broken crypto | No MD5, DES or RC4; SHA-1 appears only where a protocol fixes it (WKD's local-part hash); `golang.org/x/crypto/openpgp` is kept out of the build graph by a CI step | `backend/internal/api/pgp_wkd.go`, `carddav_client.go`, `ci-backend-checks` |
| Prompt injection through mail | Agents cannot send, delete or move mail to Trash; encrypted mail reaches them as metadata only; the README warns before granting write access | `backend/internal/api/mcp*.go`, [README](../README.md#connect-an-ai-agent) |
| Secrets in logs | A field allowlist, a redaction pass (fuzzed in CI) and a source-harvesting test of every log key | [LOGGING.md](../LOGGING.md), `backend/internal/redaction`, `backend/internal/api/log_privacy_test.go` |
| Vulnerable dependencies | Dependabot for Go, npm, Actions and base images; `govulncheck` and `npm audit --omit=dev --audit-level=low` in CI | `.github/dependabot.yml`, `.github/workflows/ci.yml` |
| Hosted receive exposes plaintext or reflects a forged sender | The receiver sorts original MIME only in memory, stores a result beside the sealed copy, and requires a valid From-aligned DKIM signature before granting a reply. The leased importer queues only after the receipt and current send admission; it never copies the original subject or body to the reply. | `backend/internal/app/receiving_verdicts.go`, `backend/internal/processor/hosted_receipt.go`, `TestHostedPresealVerdicts` |
| Unauthorized automatic forwarding | Hosted and unqualified installs do not dispatch; the dedicated worker needs pre-DATA consent, a final clean verdict and a current authority check at durable begin. A no-copy original is sealed to its owner, and an ambiguous SMTP result keeps it. Redirects require whole-ruleset consent and always keep a copy. Backups discard pending outbound bytes and restored rules cannot re-arm. Feedback needs an authenticated relay and matches only the recorded attempt. | [Forwarding policy and relay qualification](FORWARDING.md); `backend/internal/app/forwarding.go`, `backend/internal/ingress/forward_attempt.go` |
| Supply-chain tampering | Actions pinned by commit and checked by CI; base images pinned by digest; release images attested and built only from a commit that passed CI; the server binary rebuilds to the same bytes | [VERIFYING-RELEASES.md](VERIFYING-RELEASES.md) |

## Residual risk

Known limitations are listed, not hidden: anyone with both the config and private volumes can
decrypt IMAP credentials and TOTP secrets, account metadata and mailbox state are stored
unencrypted, DOMPurify is a defence layer rather than a boundary, rate limits are process-local
(on PostgreSQL replicas the lockouts, login budget and office budgets are shared; the per-account
meters stay per replica, so N replicas allow N times them),
and native receiving is still in qualification. Each is in
[SECURITY.md](../SECURITY.md#known-limitations--trust-boundaries) with what to do about it.

## Evidence

- **Tests:** attack-path tests such as `backend/internal/api/*_security_fixes_test.go`,
  `security_headers_test.go`, `hardening_test.go` and `log_privacy_test.go`; CONTRIBUTING requires
  attack-path coverage for security changes. CI runs every backend package under the race
  detector on every push and pull request, plainly and again with `GODEBUG=fips140=on`.
- **Static analysis:** CodeQL for Go, JavaScript/TypeScript, Python and Actions on push, pull request and
  a weekly schedule; `go vet`, `golangci-lint` (staticcheck included), `deadcode` and
  `govulncheck`.
- **Dynamic analysis:** the race detector on the full suite, four Go fuzz targets run for 20
  seconds each in CI (filter rules, redaction, reply threading, IMAP header records), and
  container smoke tests that prove the cleartext bind guard and private-root ownership.
- **Review:** every change goes through a pull request with green CI and an adversarial review
  ([CONTRIBUTING.md](../CONTRIBUTING.md#every-pr-must-pass-hostile-ai-code-review)).
- **Releases:** attested images and a repeatable binary ([VERIFYING-RELEASES.md](VERIFYING-RELEASES.md)).

This case is updated when a trust boundary or a security requirement changes. A pull request that
moves one must update this page in the same change.

## Kept-contact imports

The optional per-change `omitUnusableKey:true` on device-authenticated contact
sync is consent to import a contact without a key the existing validator refuses.
Only that validation error can remove its submitted key; unrelated failures still
refuse/roll back. Default edits stay strict. This does not authorize plaintext
mail fallback or change contact-pin/encryption trust. See `docs/API.md` and
`TestContactsSyncReplay*` in `backend/internal/api/contact_key_replay_test.go`.

### Additive OpenPGP PQ rollout

P4 retains the interoperable v4 certificate and all historical private material
while adding a category-3 RFC 9980 certificate. Browser packet tests
(`frontend/src/lib/pgpClient.pqc.test.ts`) require homogeneous PKESK versions,
matching signatures and Bcc isolation; the WASM engine independently rejects mixed
versions. `TestIncomingPQCWaitsForEveryDevice` proves actual incoming ciphertext
stays v4 with a classical device and becomes v6 only with current-ring acknowledgements.
The new recovery ring is verified locally and both envelopes commit under one
revision; lost responses require read confirmation (`pgpUpgrade.test.ts`). These
checks do not qualify archive re-encryption, P5 outside-client interoperability or
physical-device persistence. Release tenancy/ownership refusal gates are unchanged.
