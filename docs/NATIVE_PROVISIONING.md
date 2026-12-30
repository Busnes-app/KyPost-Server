# Native domain proof and account allocation

Production directory webhooks retain verified desired state and enforce account
access. Admin mail-domain setup is available under Server → Mail domain and through the API. Native allocation
and reconciliation are enabled only with `KYPOST_NATIVE_MAIL=true`. The default
remains external IMAP. This opt-in selects prepared native mailboxes in both API
and daemon. Direct receiving additionally requires `KYPOST_NATIVE_RECEIVING=true`;
primary-address sending uses the operator-owned [domain relay](DOMAIN_RELAY.md).

## Operator domain setup

Pair/configure KyIdentity first. As an admin, read `GET /api/admin/mail-domain`,
then `PUT /api/admin/mail-domain` with `{domain,authSecret}`.
Mutations require session CSRF and the current account
credential; KySignOn sessions use the existing request-bound step-up round trip.
The response includes the exact `recordName` and `recordValue` to publish:
`_kypost-mail.<domain>` TXT `kypost-mail-verify=<random challenge>`.
Then `POST /api/admin/mail-domain/verify` with the same credential fields.
Responses are `Cache-Control: no-store` and always `receivingEnabled:false`.
The Server → Mail domain screen lists every domain of the set (see
[Several domains](#several-domains)) as one table row with its status
(established, awaiting verification with expiry, lapsed, retired), founding and
relay tags, domains awaiting action first, and offers Add, Verify (Recheck once
established), Replace challenge (New challenge once lapsed), Retire and Re-add
through the same protected operations. The exact TXT fields, with copy buttons,
show for domains awaiting verification; established domains' records sit in a
collapsed "TXT records to keep" section. Replacing a challenge and retiring ask
for confirmation first; the retire prompt names the in-use refusals, that address
records are kept and that re-adding needs fresh DNS proof. Against a server
without the domain-set API it shows the single founding domain. It does not
install a public receiving gateway or change MX.

The first profile binds one lowercase ASCII DNS domain and the configured issuer.
Changing either is refused. Configure the issuer without a trailing slash before
claiming a mail domain, matching the provider verifier's effective spelling. Reconfiguring the same pair rotates the challenge,
expires initial verification after 24 hours and clears prior establishment/verification.
An exact TXT match establishes the profile. Thereafter retain the same record
and automatically recheck it; operators need no daily DNS rotation. The
`established` field only remembers that initial setup completed; it never grants
authority without a fresh exact DNS match. A match gives at most five minutes
of evidence; the first match is also capped by initial challenge expiry. Every allocation performs a fresh lookup; stored positive status alone
never authorizes it. Lookup timeout is five seconds; contention has a 30-second
context. DNS failure, expiry and in-flight challenge rotation fail closed.
Queries use an absolute DNS name; resolver search suffixes cannot stand in for
the configured domain. Domains whose challenge name exceeds DNS name limits
are refused at configuration. System DNS does not prove DNSSEC authenticity or instantaneous revocation;
resolver caching remains a trust dependency. WKD challenges have a separate
purpose and never authorize mail-domain ownership.

Unauthenticated requests return 401, non-admin/CSRF refusal or a wrong step-up credential 403, malformed or
oversized bodies 400, missing KyIdentity setup/unreadable GET state 503, and
refused configuration/verification 409. KySignOn step-up returns the existing
403 challenge response. A failed proof does not enable transport: correct the
exact TXT record/DNS availability or rotate an expired challenge and retry.
The owner-only `$CONFIG_DIR/native-domains.json` (domain set, version 1) holds
the issuer, the founding domain and each domain's public challenge, not a
secret, plus the retired domains. Its `native-domains.json.lock` is the domain
fence in every lock order. Configuring a domain also creates an empty
version-2 ledger with the initialization fence set, then replaces the version-1
`native-domain.json` with the tombstone `{"migratedTo": "native-domains.json"}`.
Do not publish production MX or assume outgoing delivery readiness.

### Several domains

The single-domain routes above serve the founding domain (the first configured
one still in service) and refuse any other, so existing clients are unchanged.
The domain-set routes take the same CSRF, credential confirmation and KySignOn
step-up, answer `no-store` and use the same status codes:

- `GET /api/admin/mail-domains` returns `{issuer, founding, domains[]}`; each
  entry has `domain`, `configured`, `retired`, `recordName`, `recordValue`,
  `established`, `expiresAt` and `verifiedUntil`. Retired entries have no record.
- `POST /api/admin/mail-domains` with `{domain}` adds a domain with its own
  challenge, under the set's one issuer, or rotates the challenge of one already
  configured. Re-adding a retired domain configures it afresh (new challenge, not
  established): nothing routes, sends or allocates on it until it verifies again,
  then its kept addresses resume for their recorded mailboxes. Re-adding never
  changes the founding domain unless no domain is in service.
- `POST /api/admin/mail-domains/{domain}/verify` proves that domain only.
- `DELETE /api/admin/mail-domains/{domain}` retires it: refused (409)
  while any address on it is `active`, a `queued`/`retryable` outbox job sends
  from it, accepted (pending) incoming mail is bound to it, or the relay still
  sends for it (remove it from the relay first); a restore hold also refuses.
  Retirement keeps its address records, so generations are never reused and old
  bindings and snapshots still validate. It is never automatic. Until the domain
  is re-added and verified, a subject whose KyIdentity primary sits on it cannot
  be provisioned or admitted. Retiring the
  founding domain hands the single-domain routes to the smallest remaining one.

Every fence compares only the proofs of the domains an operation touches:
allocation the requested primary's domain, receiving each recipient's domain,
sending the `From` domain. Re-verifying one domain never fences work on
another; a lapsed proof suspends only its own domain, and a delivery to several
domains is all-or-nothing. A version-1 binary refuses a set with more than one
domain or any retired one.

A primary whose domain is missing or not a configured, non-retired member is
recorded once per revision as `failed` / `primary_domain_unavailable`, without
DNS. Sending ends a job (stale, quarantined) whose `From` domain is unconfigured
or retired or no longer in the relay set; a lapsed proof on a configured domain
leaves it for retry. Ownership and directory staleness are checked before the
proof is required, so a deactivated owner's job ends even while DNS is down. The
repair worker records deactivations with a disable-only reconcile that refuses
if the subject is active again.

## Storage format migration

Container startup runs `kypost-server migrate-native` as the runtime user after
the data-volume ownership handoff and before supervisord starts any service. It
converts version-1 native storage in place, under domain → directory → users
locks, following [the addressing spec](NATIVE_ADDRESSING_V2.md#migration-v1--v2):

1. copy `native-domain.json`, `native-provisioning.json` and `native-relay.json`
   to `*.v1-migrated`, re-copying each while it still holds version-1 data;
2. write `native-domains.json` from the domain copy;
3. write the version-2 ledger from the ledger copy (or an empty one when a domain
   has no ledger), seeding each primary address generation from the subject's
   directory revision and setting `legacyMixedUse` for administrator subjects
   ([administrator separation](#administrator-separation));
4. reseal the relay as version 2 with the same key and `generation`;
5. replace `native-domain.json` with the tombstone.

Every output derives from the copies, so a crash or a version-1 binary run in
between converges on re-run. Every copy is validated before the first output is
written; a version-1 ledger behind an unset initialization fence (which version 1
refused) is refused, not migrated. A tombstone means already migrated; fresh installs
and deployments without native files are untouched. Migration ignores and keeps a
restore hold and grants no authority. On failure it logs the cause with a
remediation and the container keeps booting: every native path then refuses
(`ErrNativeMigration`) because `native-domain.json` still holds version-1 data,
the ledger is not version 2, or the tombstone lacks `native-domains.json` or the
ledger, so domain setup cannot adopt a leftover version-1 ledger; external IMAP
accounts keep working. Keep the config volume and its `*.v1-migrated` copies, fix
the reported cause and restart. Runtime readers accept only ledger and relay
version 2.

Rollback to a version-1 binary fails closed: it rejects the tombstone (empty
token), ledger version 2 and relay version 2, so domain setup, allocation,
receiving, admission and sending all refuse. To roll back, restore the backup
taken before the upgrade; see [restore](RESTORE.md#storage-format-migration).

### Version 2 → 3: per-account authority store

The same `migrate-native` run then moves the lifecycle (`sso-lifecycle.json`)
and the ledger (`native-provisioning.json`) into one SQLite database,
`native-authority.db` ([design](NATIVE_AUTHORITY_PER_ACCOUNT.md) section 5), for
every SSO install, native or not (owner decision Q2), under the same locks:

1. copy both files to `*.v2-migrated` while each still holds version-2 data;
2. validate the copies before any output: the whole lifecycle, the whole
   version-2 ledger, generations seeded where the marker is missing, and the
   initialization rule (a ledger behind an unset flag is refused);
3. build `native-authority.db.tmp` from scratch, check it (exact schema,
   `integrity_check`, foreign keys, every row decoded and validated, and a
   round trip: the database reads back as the copies, with the same recovery
   authority digest), fsync it, rename it over `native-authority.db` and fsync
   the directory;
4. replace `sso-lifecycle.json` with its stub, and 5. `native-provisioning.json`
   last.

Every output derives from the copies, so a crash anywhere converges on re-run,
and a version-2 binary run between steps 1 and 3 is picked up. Once both stubs
are in place the step only validates the database (integrity, foreign keys and
every row) and writes nothing. A fresh install has nothing to move: its first
authority write creates the database, then both stubs; a crash between the two
is finished by the next write. Version-2 files found beside a database that
already took version-3 writes are refused, never adopted.

On failure the cause is logged with a remediation and the container keeps
booting: native mail **and SSO sign-in** refuse (`ErrNativeMigration`), while
password logins and external IMAP keep working. The runtime serves only the
database beside both exact stubs (or a fresh install); any other mix refuses.
A version-2 binary fails closed on the stubs: its lifecycle reader cannot
decode `{"movedTo":"native-authority.db",…}` and its format check refuses
ledger version 3. Rollback is restoring the pre-upgrade backup (owner decision
Q4); the `*.v2-migrated` copies are a valid version-2 state only as of the
migration and must never be adopted after version-3 traffic.

## Mailbox quotas

Every native mailbox, primary and extra, has the same limits (owner decision
2026-10-07): a 25 MiB message (both receiving profiles), a storage quota of
`KYPOST_MAILBOX_QUOTA_BYTES` (default 5 GiB, 5 × 2^30 = 5368709120 bytes;
256 MiB to 1 TiB; with `KYPOST_NATIVE_MAIL=true` anything else refuses
startup, and `migrate-native` reports it and leaves native mail refused, while
an IMAP-only deployment ignores the variable) and
1,000,000 retained records (tombstones included). The quota counts live raw
bytes plus queued outgoing mail. It is one deployment-wide setting: every
process reads the same environment, and a change applies at the next start.

Limits are persisted in four places that must agree: the ledger
(`native-provisioning.json`, each mailbox's `limits`; extra mailboxes carry the
owner's), each mailbox's `native-mailbox.json`, its `mailbox.db` `identity` row,
and the comparisons that admission, preparation and restore validation make
between them. After the format migration, `migrate-native` applies the
configured limits under the same domain → directory → users locks:

1. the ledger, in one atomic write, when any mailbox differs;
2. each published mailbox (`mailbox.ConvergeLimits`, under its preparation
   lock): the `mailbox.db` identity row first, `native-mailbox.json` last, so a
   preparation file at the target proves both are.

The ledger is the source of truth and every step is idempotent, so a crash
anywhere, or a quota changed between two starts, completes on the next start;
until then the half-converged mailbox is refused like any mismatch, never
silently adopted. A second run writes nothing. A mailbox that cannot take the
limits is named in the error (`sso.ErrNativeMailboxLimits`); only it stays
refused and the others converge. Locks wait at most a minute; the work gets a
minute plus two seconds per mailbox, at most 30 minutes. A restored backup with older limits is migrated the
same way at the next start (the restore hold stays). New mailboxes are prepared
with the configured limits.

A quota lowered below what a mailbox holds does not lock it: it opens, reads,
moves and deletes as before and backup validation accepts it; only new mail
(delivery, import, outgoing queue) is refused until its usage is back under the
quota. Receiving counts accepted mail still waiting in the receiving buffer
for a mailbox as part of its usage, and acceptance runs under the directory
fence, so parallel deliveries cannot together overfill a mailbox and sit stuck
in the shared buffer. Maddy passes no message size to the RCPT helper, and a
DATA refusal refuses every recipient of the transaction, so RCPT refuses a
mailbox with less room than one largest (25 MiB) message: `452 4.2.2 Mailbox
full` (helper exit 9) for that recipient alone, so the others are delivered
and the sender retries the full one. DATA checks the actual size again; it
refuses (the whole transaction, temporarily) only when other deliveries took
the room since RCPT, and the sender's retry then refuses only that recipient at
RCPT. Nothing is lost. Hosted pickup leaves a full mailbox's message in R2
while others' mail flows. Mail accepted before a mailbox filled (an import or
a lowered quota) stays pending and imports once space is freed.

The drive reserve is separate from quotas: new mail is refused before the
filesystem holding `STATE_DIR` fills, keeping 10% of it or 5 GiB free, whichever
is larger (`fsutil.CheckDriveReserve`, one helper shared with the backup
scratch check). Receiving refuses growth inside it with `452 4.3.1 Insufficient
system storage` (exit 10) at RCPT and DATA; hosted pickup stops fetching and
leaves mail in R2; imports refuse the upload (507) and stop before the message
that would cross it. Exact retries of already accepted mail still answer.

The mailbox store enforces the reserve itself at its two growth paths, for
every caller: `append` (drafts and client appends through `Client.SaveDraft`,
file and IMAP imports through `ImportMessage`) and `QueueOutbound` (outgoing
jobs, counting the Sent copy). New growth of n bytes needs 2n + 1 MiB above the
reserve (SQLite's WAL copy and pages) and is refused with an error wrapping both
`ErrCapacity` and `fsutil.ErrDriveReserve`, writing nothing. Exempt, because
refusing would lose or strand mail rather than protect the disk: delivered mail
(`Import` with a gateway receipt, used by receiving import and quarantine
release), whose bytes the receiving buffer already holds and checked at
acceptance; exact replays (receipt, duplicate import and identical outgoing
job), which return before any growth; filing the Sent copy after the relay
accepted the mail (`FileOutboundSent`), whose bytes were counted when the job
was queued; and incoming-encryption replacements, which rewrite mail already
stored (refusing would keep plaintext). Flag, label, folder and move edits add
only metadata and are not checked.

`GET /api/mailboxes` gives each of the caller's mailboxes `usedBytes` (absent
when its database cannot be read) and `quotaBytes`; Settings → Mail → Storage
shows them, warning at 80% and more strongly at 95%. `GET
/api/admin/mail-addresses` (and `/api/admin/mailboxes`) adds the same per
mailbox and a `storage` summary: `quotaBytes` (sum), `usedBytes` (sum),
`freeBytes`, `totalBytes`, `reserveBytes` and `overcommitted`, which is true
when quota not yet used exceeds 80% of the free space beyond the reserve.
The summary always covers every mailbox, also with `?user=`, since the drive is
shared. Server → Mail addresses shows it as a warning, never a refusal: quotas
are promises the drive may not keep, and the reserve is what actually protects
it.

Mailbox limits are part of the native recovery authority digest, so a quota
change (a restart with a different `KYPOST_MAILBOX_QUOTA_BYTES`) between
recording recovery evidence and completing the repair voids that evidence:
start a new challenge ([native restore authority](NATIVE_RESTORE_AUTHORITY.md)).

Rollback: an older image refuses a receiving buffer whose limits were raised
("ingress limits differ from durable configuration") and keeps native
receiving stopped. To roll back, restore the backup taken before the upgrade
([restore](RESTORE.md)); do not edit the limits back by hand.

## Account allocation

`LifecycleStore.AllocateNativeAccount` is an internal new-account publication
flow. It proves the domain before acquiring locks, then holds locks in order:
domain → directory → users → account. It requires a live retained signed SCIM
resource with matching issuer/subject and active state. Roles come from that
resource, never a token email/name or classifier label. Single mode requires
exactly one explicit primary email, unchanged. Hosted multi mode requires exactly
one `emails` entry with `type:"mailbox"`; the primary sign-in email is never a
fallback. With no mailbox entry, allocation stays `pending` with
`mailbox_address_missing` and publishes no account or mailbox storage. A later
signed profile can finish allocation. Hosted allocation also reads KyIdentity's
current `/api/suite/email-domains` using the configured SSO client credentials;
an unavailable or malformed answer leaves provisioning pending. The requested
domain must be on that list and a configured, non-retired, freshly DNS-proven
member of KyPost's own set. Addresses must be bare ASCII dot-atom emails;
comparisons are case-insensitive. Quoted/SMTPUTF8 addresses and implicit aliases
are refused.

Reuse an existing durable reservation's local ID or reserve a new UUID. Resolve
username collisions under the users lock with a stable `native-<localID>` name.
Existing linked IMAP accounts are refused before anything is reserved; no
migration or adoption is attempted. A new account then takes three commits, each
under the directory fence:

1. **Storage.** The mailbox and prebound state are built. The ledger row stays
   `pending` and names no source. In table mode the two schemas stay pending in
   the catalog too, so nothing opens them and no backup takes them.
2. **Account.** The transaction that adds the account first checks again, with
   point reads only, that no restore hold stands, that the domain's proof is still
   current, that the directory still has the same active revision above the release
   floor, that the ledger still reserves the address for this person, that the
   organisation is not on hold, and that the storage is still the one step 1 built
   (table mode; it holds the catalog rows until it commits). This
   transaction is serializable, and PostgreSQL keeps finished serializable
   transactions of every database in the cluster while one stays open, so no
   storage work may run inside it.
3. **Acknowledgement.** The storage is opened for use, compared with the source the
   account names, the manifest is written and the ledger row becomes `applied`
   with the source.

Between steps 2 and 3 the attempt lets go of the directory fence, but not of the
domain fence, and takes it again. Directory events that waited are applied first,
because their sender waits only a few seconds. Step 3 then repeats the checks of
step 2, and the attempt ends there if the person changed or was deactivated.

Until step 3 nothing is admitted: mail for the address, from outside or from a
colleague, is refused for now and the sender tries again (for good if the person
was deactivated meanwhile). An ordinary lazy state opener cannot win first, because
the storage exists before the account does.

What the directory says about such a person is applied at once: the account, its
credentials and its sign-ins change, and nothing has to be revoked in storage that
was never open (`withUserStoreForRevocation`: the ledger row names the same owner
and no source yet; a source is never cleared once set). An erasure and the search
for phones pass over storage that is still pending (`dbbackend.Settled`).

In table mode with more than one server, stop all of them before the first one with
these three commits starts. An older server repairs such an account by building its
storage anew, and the account then no longer matches it.

An attempt that ends between the steps loses nothing. The next one, on any server,
keeps the reserved ID. Before the account exists it may build the storage anew:
nobody has used it. Once the account exists storage is never built again, only
finished, and a deactivation finishes it too before it is recorded. If the person
was deactivated or deleted first, no account is created and the next repair pass
removes the storage (`DiscardUnclaimedStorage`); the reservation stays, so a return
prepares it again. Storage with an account, or with an acknowledged source, is never
removed this way. In table mode only pending schemas go, and the transaction that
drops them asks once more whether an account has the ID, so a server that lost the
fence cannot drop the storage of somebody who came back. A storage lookup that
fails stops the removal, which is tried again. A preparation cut short earlier
leaves only a `.native-prepare-*` stage; the same worker removes up to 20 per
minute in each place (`SweepAbandonedStages`).
Both hold the exclusive directory fence, under which every preparation runs, so
neither can touch a running attempt.

An organisation that is suspended or being deleted gets no new accounts. The
attempt is repeated on every pass and does not count as a failed repair; it asks
for the hold first, before DNS and the instance-wide fences. The "provisioning
stuck" warning therefore doesn't count these people. An organisation whose app is
only switched off is not on hold.

Private `nativeMailboxIssuer` and `nativeMailboxSource` fields bind the user
record to prepared ownership. Retries require the same issuer/subject/local ID
and exact source, without changing roles, activity, credentials or revocation.
Issuer-aware login and signed-directory lookup refuse foreign issuers. Directory
handling uses the captured verified issuer, never a later settings read. The
existing issuerless link method refuses all native relinks; unlink retains
ownership and revokes the credential. Supported native reauthorization is an
activation gate. Legacy link/unlink behavior is preserved, and the shared users
writer now refuses duplicate nonempty SSO subjects across creation and linking.

## Administrator separation

A subject whose retained directory resource carries `kypost.admin` is an
administrator identity and owns no native mailbox, per the suite rule and
[the addressing spec](NATIVE_ADDRESSING_V2.md#behaviour):

- In native mode the webhook creates it as an ordinary non-native, mailbox-less
  account inside the directory apply, so administrators can be provisioned while
  native mail is held. The repair worker does the same for a retained
  administrator resource with no account. Neither reserves an address, prepares
  storage or sets `nativeMailboxIssuer`/`nativeMailboxSource`; allocation refuses
  a new reservation for an administrator resource. A reservation left
  unpublished when its subject was promoted stays orphaned: retained, never
  published or delivered to.
- Demotion leaves that account non-native: the worker never converts an existing
  non-native account. An everyday identity is a separate KyIdentity subject.
- Native admission (API mail, sending, receiving bind/import, daemon polling)
  refuses an administrator-role subject unless its ledger account has
  `legacyMixedUse`. Promotion of an everyday native subject is enforced by
  admission from the next request; mail, reservation and storage are retained and
  demotion restores access. The directory apply that grants the role also
  disables all of the subject's addresses with a generation bump (see
  [addresses](#addresses-aliases-and-generations)). The role change does bump `nativeSendEpoch`, so outbox jobs queued before
  promotion are quarantined and never resume after demotion.
- The refusal is `sso.ErrNativeAdministrator` (it wraps `ErrNativeProvisioning`,
  so receiving and outbox keep their refusal handling). HTTP mail routes, device
  credentials, decision history, IMAP settings and native sending answer 403
  `{"error":"administrator identities have no mailbox; use your everyday
  identity","administratorIdentity":true}`, never 401, and log actor, action,
  target and result. Administrator routes stay available.
- In native mode an administrator also cannot save or test personal IMAP
  settings (`POST /api/imap/config`, `POST /api/imap/test`), and an
  administrator cannot assign IMAP to an administrator account
  (`PUT /api/users/{id}/imap-config`); same 403. IMAP-only deployments are
  unchanged. IMAP configuration stored before native mode is neither deleted nor
  blocked: removing it is part of the separately specified mixed-use migration
  and out of scope here.
- `legacyMixedUse` is set only by migration, for subjects holding a mailbox and an
  administrator role. It is cleared, under the directory lock, when an active
  resource lacks the role (in the directory apply and in reconcile); deactivation
  alone does not clear it. A demotion that cannot read or write the ledger fails
  the webhook, so KyIdentity retries it and the revision is never recorded over a
  surviving flag. While an initialized ledger is missing or unreadable, every
  applied revision therefore fails and is retried (the address state rule must
  run); a deactivation's account revocation inside the apply still takes effect,
  only its record waits. Deployments that never initialized a native ledger are
  unaffected. While storage awaits `migrate-native`, directory events refuse
  (`ErrNativeMigration`) and KyIdentity retries them after the migration, which
  recomputes the flag from the directory it moves. Nothing sets the flag again; restoring an older backup brings
  back flag and directory together, and the replayed demotion clears it. Snapshot
  validation refuses a flag on a demoted subject; the recovery authority digest
  includes it.
  Exception owner: the deployment owner. Expiry: the mixed-use migration, which
  moves the content to an everyday identity and removes the flag.

## Addresses, aliases and generations

Every ledger address is `active` (routes, may be `From`), `disabled` or
`reserved` (a released alias held until an administrator reassigns it).
Addresses are unique across domains, lowercase dot-atom, and never deleted.
Primary addresses come from KyIdentity and cannot be released or reassigned; a
KyIdentity primary that equals any existing alias or reserved address is
recorded as `address_conflict`.

- **Generations change only on reassign, disable, re-enable and release**, each
  to the previous value plus one, so ordinary directory edits never fence mail.
  Reassignment appends `(mailbox, generation)` to `history`.
- **Desired-state rule**, level-triggered on every applied directory revision
  inside `ApplyDirectory` (directory lock, before the lifecycle record), on
  every reconcile save and in the API worker's minute pass
  (`ReconcileNativeAddresses`, which writes only on divergence, such as a
  re-added domain): `active` iff the owner is active, has no
  `kypost.admin` role (or is `legacyMixedUse`) and the address domain is
  configured (not retired); otherwise `disabled`; `reserved` stays `reserved`.
  Each change bumps the generation. Every address a commit changes to a
  non-`active` state is recorded in `routes_pending` in the same transaction;
  after the commit its ingress route is written inactive at its generation
  (`ingress.DeactivateRoutes`; no receiving store is a no-op) and the row
  cleared. A directory event commits its directory record, event record and
  ledger changes in one transaction, so a failed ledger write fails the webhook
  and KyIdentity's retry converges. A route write that fails after the commit
  leaves the change durable (`ErrNativeRoutesPending`, the event recorded);
  every later commit and the worker pass retry `routes_pending`, and import
  already quarantines on the ledger generation.
- **Administrator actions** (`withAdmin`, CSRF, `withActionDigest` +
  `confirmActor` step-up, audited with actor, action, mailbox and result; never
  the address), under domain → directory locks and refused by a restore hold:
  - `GET /api/admin/mail-addresses[?user=<id>]` lists mailboxes with `address`,
    `kind`, `state`, `generation`.
  - `POST /api/admin/mail-addresses` `{mailbox, address}` adds an alias on a
    configured, non-retired domain to an everyday identity's mailbox. An address
    that any subject's KyIdentity resource names as its primary
    (case-insensitive, any domain, administrators and not-yet-provisioned
    subjects included) is refused, for add and reassign alike.
  - `DELETE /api/admin/mail-addresses/{address}` releases an alias (`reserved`,
    generation + 1, route inactive).
  - `POST /api/admin/mail-addresses/{address}/reassign` `{mailbox}` hands a
    reserved alias to a mailbox, the original included, at generation + 1.
  - 400 malformed address, 404 unknown mailbox/address, 409 taken, reserved,
    primary, a KyIdentity primary, wrong state, administrator or
    `legacyMixedUse` owner, unconfigured or retired domain, or a restore hold. A
    committed change whose route write failed answers 200 with the committed
    record and a `warning`, audited `committed_routes_pending`; repeating it gets
    the ordinary answer for the new state (a second release is 409).
- **Admin screen.** Server → Mail addresses lists each mailbox (labelled by its
  primary address and owner) with every address's kind, state and generation,
  filterable by user. Aliases offer Release (confirmation: the address becomes
  reserved, delivery and sending stop immediately, delivered mail stays,
  reassignment is explicit) and, once reserved, Reassign to a chosen mailbox
  (confirmation names the target); primaries offer nothing. Add alias takes a
  mailbox and an address and confirms that the address is held permanently. The list does not say which owners are
  administrators, so their refusal is the server's 409 text. A `warning` answer
  is shown as a committed change with pending routes, not an error.
- **Switch-over safety.** Ledgers written before this change (no
  `addressGenerations` marker) carried the directory revision in routes and
  bindings; loading raises each address generation to the owner's current
  directory revision, and the first write records the marker and freezes the
  result. Generations therefore never fall below any route or binding already
  written, and the ingress store's monotonic rule holds without a route rewrite.
  An older binary refuses a ledger holding aliases (native mail stops, IMAP is
  unaffected); without aliases it resumes raising generations, which stays
  monotonic. Roll back by restoring the pre-upgrade backup.
- The recovery authority digest includes every address record.

## Addresses on customers' own domains

Hosted only, and off unless `KYPOST_CUSTOMER_DOMAINS=true`. KyIdentity proves which organization a
domain belongs to; the platform's own domain set above never holds one.

- **Who gives them out.** Only the organization's account holder, as KyIdentity names them, under
  Settings → Mail → Own domain addresses ([`/api/domain-addresses`](API.md)). Nobody else sees that
  tab. The change itself checks once more that they still are. Platform staff neither see nor change
  these addresses, and members do not make their own. Role names such as `info@` are allowed.
- **What they are.** An extra address of a mailbox whose owner belongs to that organization, at most
  20 for each mailbox, released ones and those of a domain that may still come back included. Never a
  mailbox's own address: that one stays KyIdentity's, on the platform's
  domain.
- **Sending from them** works once the domain may send: its proof, its three DKIM records and its
  key were seen in public DNS within 5 minutes, its DMARC policy is `p=quarantine` or `p=reject`
  for all mail, the organization has paid, and platform staff do not hold
  it. Otherwise a new message is refused and nothing is stored.
  Mail already queued waits up to 5 days and then goes back to its sender with the reason; if the
  domain no longer belongs to the organization, it goes back at once. Queued mail
  also waits while the outbound gateway [does not list the domain
  yet](RECEIVING_SETUP.md#the-sending-gateways-list). A scheduled message waits a while too, then
  returns to Drafts. A suspended or unpaid organization comes first: its mail waits
  like any other. Calendar invitations go from the platform's address only. While
  `KYPOST_CUSTOMER_DOMAINS` is off, or the server can't tell whether the domain may send, queued mail
  from these addresses waits the same 5 days. Keep the clocks of the servers and the database in
  step: more than 5 minutes apart, these domains send nothing, and `/readyz` and the log say so
  ([RUNNING.md](RUNNING.md#drain-and-readiness)).
- **The first week.** In the 7 days after a domain could first send, it reaches at most 200 outside
  recipients a day, all its members together, beside each member's own limits. Mail over that waits
  like mail over any other limit. The count belongs to the registered domain: a subdomain, removing
  and adding the domain again, or moving it to another organization doesn't start a new one, and a
  binding made anew has its own first week. A hold by staff doesn't make the week longer. It isn't
  ended by removing and adding the domain or by moving it to another organization either: staff
  release it. It is forgotten only when the organization that had the domain is deleted.
- **Bounces and complaints** are counted for each domain too, with the limits of an organization:
  more than 2% hard bounces, or 0.1% complaints from at least two people, over at least 50
  recipients in 30 days. Above them the domain stops sending, like a hold by staff, until platform
  staff lift the pause with [`/api/admin/send-pauses/lift`](API.md). The count then starts again with
  what leaves after the lift, queued mail included. Receiving goes on. The same
  mail also counts for the account and the organization, which have their own pauses. The
  count and an open pause belong to the domain's name: they stay when the domain is added again,
  moves to another organization, or its organization is deleted.
- **Mail to them** from accounts on the same server is encrypted or not sent, like all mail between
  members.
- **The ledger's key.** A domain can pass to another organization and a ledger address never can.
  So the ledger, the ingress routes and the frozen bindings hold
  `<address>.<scope>.invalid`, where the scope is the ID of the domain's binding in KyIdentity.
  People, mail headers, receipts and API answers only see the address, and mail sent to such a key
  is refused. Mail for `postmaster@` and `abuse@` that goes to the account holder is bound to
  `<the holder's own address>.<scope>.holder.invalid`: it stays theirs only while the domain is
  their organization's and KyIdentity names them as its account holder. If it names nobody, or
  somebody else, the mail is quarantined; while a newer entry of the organization is only half
  read, the mail waits, and a sender is told to try again later. The ledger holds no such key.
- **When the domain goes.** Its addresses become disabled within a minute and delivered mail stays.
  While the proof is only gone for a while (`lapsed`) they stay active, and
  [receiving](RECEIVING_SETUP.md#customers-own-domains) ends after 7 days. If the same organization
  proves the domain again within 90 days, and nobody else had it in between, the addresses work
  again. Otherwise the domain starts with none. Who holds the domain is checked again when a message
  ends and when it is imported, so mail for the former organization never reaches the new one, nor
  the other way round. A domain or an account holder changes only under the native-domains fence,
  which receiving shares until the message is written, and changes to addresses hold too.
- **When the setting is turned off,** mail already accepted for these domains waits until it is on
  again.
- **Forwarding** to an address on a customer's domain is refused, whether or not it exists.
- **After a restore** the domains wait until KyIdentity lists them again. Their scopes come back
  with the backup, so the addresses do too. No domain sends until staff release it, because a hold
  set after the backup is not in it.
- **A hold by staff** belongs to the domain, not to an organization. KyPost keeps the held domain's
  name, and nothing else about it, until staff release it, also when the organization that had the
  domain is erased.
- **Erasing a member** leaves a tombstone for each address they have here, released ones included.
  One that a colleague has now stays the colleague's, without a tombstone, and another colleague can
  still get one that is free. The record of an ended delivery holds a hash in place of such an
  address, so it names nobody and still recognizes the same delivery when it comes again.
- **Erasing an organization** erases them all.

## Plus addressing and masked addresses

- **Plus addressing** (RFC 5233). A ledger address that holds a `+` (a
  KyIdentity primary such as `john+work@`, or an alias issued before `+` was
  refused) matches exactly in any state: active, it keeps receiving and
  sending for its own mailbox; disabled or reserved, it is refused like an
  unknown address and never falls to the base address's owner, for receiving,
  `From`, scheduled sends and the outbox alike, and the Worker table carries
  it as a `refused` route. Only with no ledger record does receiving read
  `local+tag@domain` as `local@domain` (`sso.LifecycleStore.NativeAddressFor`;
  the part before the first `+`) for primaries, aliases and masked addresses
  alike, and binds the delivery to the resolved address: routes, bindings,
  import and quarantine never see the tag. Maddy `bind` does this itself; the
  Cloudflare Worker matches a full-address route first, then the base, and
  freezes the route address in the envelope
  (`docs/CLOUDFLARE_CONTINUOUS_RECEIVING.md`). On by default; a user's
  `refusePlusAddresses` setting (`PUT /api/addresses/plus`) refuses tagged mail
  with the unknown-recipient answer (Maddy `bind` exit 3 / 550, Worker "Address
  refused" through the route's `noPlus`). `/api/mail/send` and scheduled sends
  accept `From: base+tag@` when the base is an owned active address and plus
  addressing is on; the outbox fences it by the resolved address's
  generation. New aliases, masked addresses and administrator-created
  mailboxes refuse a local part holding `+`; KyIdentity primaries (directory
  events and HR reservations) are taken as KyIdentity sends them. Existing
  `+` addresses need no migration.
- **Masked and disposable addresses** are ledger `alias` records on the user's
  primary mailbox, made by its owner with `POST /api/addresses/masked` on a
  domain the administrator listed (`masked_address_domains` in root `state.db`
  meta, `PUT /api/admin/masked-domains`; none listed is off). The owner's
  record (note, state `active|paused|deleted`, `expiresAt` for disposable) is a
  row of `kypost_user_state.masked_addresses` on a hosted server with user state
  in the shared layout, else an entry of `maskedAddresses` in the user's
  `config.yaml`. The record and the ledger together
  decide: mail flows only while the record is live (active, not expired) and
  the ledger address is `active`. Pause and delete reserve the ledger address
  (the released-alias mechanism, generation + 1); resume reassigns it to the
  same mailbox. The record closes before the ledger and opens after it, under
  the user's settings lock (order settings → domains → directory), so a crash
  between the two leaves mail refused. A record whose ledger address never
  appeared, or whose disposable lifetime ended, becomes `deleted` in the API
  worker's minute pass, which also reserves any non-active record's ledger
  address. Both receiving profiles refuse a paused, expired or deleted address
  exactly as an unknown one (same exit code and SMTP reply; the Worker table
  simply omits it, with no fallback to an earlier route). A deleted address is
  never reissued: the ledger never deletes records, and the administrator
  release and reassign routes answer 409 for any address a user's record
  holds. Limits: 100 not deleted per user, 20 created in any 24 hours; on a
  multi-tenant server the organization's quotas instead, then an hourly limit for
  one organization and for all together (`KYPOST_MASKED_CREATIONS_PER_HOUR`,
  [CONFIGURATION.md](CONFIGURATION.md)).
- **Moving the records into the table** (shared layout). An account's list moves
  once, under its settings lock: with the first change to its masked addresses or
  in the worker's minute pass, whichever comes first. The settings first say that the table
  counts (`maskedInTable`); then the rows and the mark
  `masked_addresses_moved` follow in one transaction. Until both are there the list in
  the settings counts, afterwards only the table, so a stop at any point leaves
  exactly one of them in force. The old list stays in the settings, unread and
  unchanged, for [going back](OPERATIONS.md#going-back-past-the-masked-address-table).
  When an older release has rewritten the settings since, the next change or pass
  merges its list into the table, here the rows first and the settings last. What the
  older release changed counts, but an address deleted in either stays deleted, and one
  paused in the table since the move stays paused; mail follows the same rule before the
  merge. A process looks once for the mark of an account whose settings don't name the
  table, so an older release never runs beside this one. Notes are sealed under the
  organization's key, as in the settings. The rows go with the account; its
  addresses stay blocked by the ledger and `kypost_tenancy.address_tombstones`.
- **Keys of masked addresses** (hosted, with user state in the shared layout). Each
  masked address can have a v4 and a v6 certificate of its own, which name nothing but
  the address. The owner's web app calculates them from a secret in the account's ring
  (ky-primitives `addresskey`) and publishes them when the address is made or resumed,
  and what is missing after an unlock, each signed with the account's own key, so a
  stolen web session publishes nothing (`TestAddressKeyNeedsTheAccountsSignature`); the
  server stores no private half and calculates nothing. Until then, and on every other installation, a masked address has no key to
  look up (`TestMaskedAddressHasNoKeyToLookUp`), so members can't write to it. Lookups
  answer with the published certificates of a live address, also for its plus tags, and
  as for an unknown address when it is paused, expired, deleted or without a key, or
  when the owner is suspended or has no key of the same kind any more
  (`TestMaskedAddressHasItsOwnKey`). Only what is sealed to the address's own key is
  delivered to it. Records are never changed, and are deleted only with the account's key
  or the account; which one is published can change. The web app compares what is
  published with its own calculation at most every 12 hours, and always on Settings →
  Addresses; it puts its own key back and warns the owner when another one was there.
  Mail from outside is encrypted to the owner's own key as before. Publishing needs every
  server on a version that knows these keys: an older one drops the ring's
  `addressSecret` when it writes the account, so don't go back to one afterwards.
- **Sending as a masked address**: From and the envelope sender are the masked
  address, the Message-ID domain is its domain, DKIM signs `d=` that domain
  with no `i=`, and no Reply-To, Sender or Autocrypt header names the primary
  (`TestMaskedSendLeaksNoPrimaryAddress`, `TestDKIMSignatureCarriesNoIdentity`).
  It is never signed with the account's PGP key: the web app turns signing off for
  it, and `/api/mail/send-pgp` takes from it only encrypted deliveries whose client
  says `signed: false`, since the server can't look inside. Outside the ciphertext such a
  delivery may show only `From`, `To`, `Cc`, `Subject`, `Date`, `MIME-Version`,
  `Content-Type` and the reply headers the server adds, and exactly the two RFC 3156
  parts with nothing before, between or after them (`outboundscan.OnlyCiphertext`,
  `TestMaskedSendIsNeverSigned`).
  Out-of-office never answers mail whose delivery receipt names a masked
  address (even when To/Cc names a regular alias), since its reply comes from
  the account address. The web client replies from the address the receipt
  names (`deliveredTo` on `/api/mail/body`, keeping a tag the headers show);
  when none is the user's own it leaves From empty and refuses to send until
  the user picks one, never defaulting to the primary. Forwards and calendar
  answers sent as mail follow the same receipt (an answer with no address that
  fits is not sent), a reopened draft keeps the From it was saved with or asks,
  and a masked From never gets the default signature. Mail from masked
  addresses counts toward the owner's sending quota.
- **Hosted relay domain** (multi-tenant only, hosted receiving profile): the
  masked-address domains are the relay domain. After 50 unknown-address
  refusals there from one IPv4 address or IPv6 /64 in 10 minutes, every
  relay-domain `RCPT` from it gets `450 4.7.1` for 10 minutes, live addresses
  included, so probing past the budget learns nothing
  ([receiving setup](RECEIVING_SETUP.md#hosted-receiving-tier-multi-tenant-only)).
  Self-hosted installs have no budget.

## Extra mailboxes

Administrators give an everyday identity further mailboxes beside the
KyIdentity primary ([spec](NATIVE_ADDRESSING_V2.md#mailbox-storage)).

- **Ledger.** An extra mailbox is a `mailboxes` record of kind `extra`, owned by
  an existing account's subject, with a random ID `mbx-<uuid>` (user IDs are bare
  UUIDs, so the two never collide), its own `stateRoot`/`limits` copied from the
  owner's primary, `state` `active` or `disabled` (the administrator's choice)
  and `source` once prepared. Its primary address is an address record of kind
  `primary` in that mailbox. Primary mailbox IDs stay equal to user IDs.
- **Shared reads (multi mode).** Administrators can grant native accounts in the
  same org membership of an extra mailbox. Members see only messages the seal
  encrypted to them; they cannot change, send from or export the mailbox. Removal
  stops server access on the next request. When the owner is deleted or erased, the
  mailbox [passes to a member](superpowers/specs/2026-11-29-shared-mailbox-fanout-design.md#when-the-owners-access-ends);
  while the owner is only disabled it stays open for the members.
  A release without this rule refuses a ledger with a mailbox in either state, so roll back
  by restoring the pre-upgrade backup. See [mailbox selection](PLATFORM_BASELINE.md#native-mailbox-selection-additive).
- **Storage.** `$STATE/mailboxes/<mailboxID>/` with `native-mailbox.json`,
  `mailbox/mailbox.db` and a mail-only `state.db` (processed, decisions,
  checkpoint, deferrals; never devices, pairing, subscribers or
  notifications). `mailbox.PrepareMailboxContext`/`ValidatePreparedMailbox`
  take the parent directory. Device, notification and sorter state stays in the
  owner's primary `state.db`.
- **Desired-state rule.** An extra mailbox's addresses are `active` only while
  the mailbox is prepared and not administrator-disabled, besides the owner
  terms above, so subject deactivation or promotion disables every mailbox of
  the subject and disable/re-enable bump generations through the same rule. A
  shared mailbox kept open for its members is the exception: its addresses stay
  `active` under the same generation.
- **Admin API** (same gates, audit and error mapping as the address routes;
  audit names the mailbox, never an address):
  - `GET /api/admin/mailboxes[?user=<id>]` lists mailboxes with `kind` and
    `state` (the address listing carries `state` too).
  - `POST /api/admin/mailboxes` `{user, address}` creates an extra mailbox for a
    published native everyday account. The address must be on a configured,
    established, non-retired domain, globally unique and not any subject's
    KyIdentity primary; administrator and `legacyMixedUse` owners are 409, an
    unknown or non-native user 404. The ledger records the mailbox before its
    storage and the source after; repeating the request with the same user and
    address resumes an interrupted creation.
  - `POST /api/admin/mailboxes/{id}/disable` and `/enable` change an extra
    mailbox's state (409 when already in it, 404 for a primary or unknown ID).
    Mail is retained while disabled; outbox jobs still queued or retryable in
    it are quarantined on their next recovery attempt and never resume, even
    after re-enabling (accepted Sent obligations still finish).
  - Listings carry `prepared`: false while a creation has reserved a mailbox
    but not published its storage. Poller, outbox discovery and
    `GET /api/mailboxes` skip unprepared mailboxes; repeat the creation to
    finish it.
  - Creating or enabling one is also 409 while the owner has incoming
    encryption on or a replacement pending (see below).
- **Admin screen.** Server → Mail addresses captions each mailbox with its
  kind and state; an unfinished extra mailbox shows "not in service" and how to
  finish it, with no actions. New mailbox takes a user and an address and
  confirms that the address is held permanently and the mailbox cannot be
  deleted, that the user selects it in their client, and that incoming
  encryption is unavailable while it is active (disabling restores the option;
  it cannot be re-enabled while their encryption is on). Prepared extra
  mailboxes offer Disable (confirmation: delivery and sending stop at once,
  mail is kept, the user cannot open it until it is enabled, queued outgoing
  mail is quarantined for good) or Enable; primaries offer nothing. Errors,
  warnings and locking follow the address actions.
- **Authority.** `AdmitNativeMailbox` and `WithNativeMailAccess` take mailbox
  IDs: the owner is admitted as today, then an extra mailbox must belong to the
  same subject, be `active` and prepared, and pass storage validation. Unknown,
  foreign and disabled IDs refuse alike (`ErrNativeMailboxUnknown`).

Allocation context is at most 30 seconds and never outlives the domain proof.
Cancellable flock/mutex waits leave no abandoned waiter that acquires later.
Legacy writers wait for their locks without cancellation (polling, never a blocking `flock(2)`). Open/fsync and read-only SQLite
validation are not cancellable: healthy-volume qualification/watchdog and prompt
revocation under stalled storage remain activation gates. No network lookup runs
under directory/users locks. Instance-wide preparation serializes directory
updates; whole-file reservation rewrites/address scans require scale measurement.

## Reservations, failure and restore

The ledger (`accounts`, `mailboxes` and `addresses` rows of
`$CONFIG_DIR/native-authority.db`; the version-2 file before the store moved)
retains immutable issuer/subject/local ID (the primary mailbox ID),
primary address, absolute state root and limits; revision/digest/activity;
pending/applied/failed status, failure code and acknowledged source. Every
address keeps its state, a `generation` that never decreases and its `history`
(see [addresses](#addresses-aliases-and-generations)); this profile has only
primary mailboxes. Reserve
pending before touching files. Keep reservations through failure/offboarding.
Preparation uses no-replace publication; lost acknowledgement reuses the exact
published namespace. Acknowledged sources validate existing files read-only,
refusing missing, legacy or damaged storage rather than recreating it.
Conflicting primary updates retain current failed status and the old address.
Offboarding revokes access without deleting mailbox data or freeing an address.
Status is historical preparation evidence, never a live access/receiver grant.

The lifecycle initialization flag commits in the same transaction as the first
ledger rows; ledger rows behind an unset flag (a restored, unfenced lifecycle)
are refused, and a missing database beside its stubs refuses everything.
Backup exports/drills and offline restore validate historical domain claim,
users/issuer/source, directory lifecycle, reservations, mailbox/state and receiver
bindings together. Restored roots are authoritative for file lookup, never saved
absolute paths. Consistent older paired files cannot prove current authority.
Offline native restores persist `state/native-restore-hold.json`; allocation
refuses any present/unreadable hold until it is released; see
[releasing the hold](RESTORE.md#releasing-the-hold). Follow
[restore gates](RESTORE.md#offline-restore-and-native-quarantine), including fresh
access repair and stale-message-ID fencing, before runtime activation.
Release floors in the lifecycle (`native-authority.db`) refuse provisioning, allocation and
activating directory events from state older than, or contradicting, the
evidence the hold release consumed; deactivation always applies
([release design](NATIVE_RESTORE_RELEASE.md)).

Rollback preserves all these files and mailbox bytes. Disable workers before
changing binaries; older writers can discard new fields/fences. Use a compatible
binary and fresh verified directory revision before resuming. Never erase a
ledger or switch sources to make failed preparation succeed.

## State admission before runtime integration

API ordinary/maintenance state access and daemon state access check native
issuer/subject/local ID/source against the acknowledged reservation and prepared
mailbox/state before every cache lookup. A present or unreadable restore hold
refuses state access. Native HTTP/notification references carry a separate mailbox
reference generation; stale/foreign/bare IDs fail before reads/actions. API and
daemon bind the rebuildable cache to that prefix before use, dropping old windows
while retaining body-omission policy. Internal owner/source/journal IDs stay intact.
Missing acknowledged storage is not recreated.
`state.OpenNative` opens an existing database with SQLite mode=rw and checks its
source before schema migration; it does not initialize a new database or import
legacy JSON. SQLite file URIs escape the configured path, including `#`, `?`
and `%`, so path punctuation cannot discard the existing-only open mode.
Losing the file after validation therefore fails at the open boundary.
Refusal does not close a handle already borrowed by a request.

This checks immutable storage ownership, not current activity/roles or live mail
permission. Inactive state remains available for administrative revocation when
not held. Native classification assumes intact private user markers; arbitrary
mixed-root/older-writer recovery is unsupported, and qualified restore rejects
missing markers. Live mail admission is separate from this storage-only check, as described below.

## Opt-in native runtime

The [internal outbox](NATIVE_OUTBOX.md) now preserves encrypted intent/claims/Sent through qualified storage and sealed snapshots. Native primary sending now uses fresh domain/settings/directory/users/device admission and a joined recovery worker; historical storage evidence alone grants no sending authority.

Protected admin domain-relay settings are available separately; [the relay contract](DOMAIN_RELAY.md) describes credential confirmation, fresh DNS/issuer fencing, encrypted storage and backup dependencies. Explicit native mode enables primary-address compose and client PGP through current admission and the durable outbox; saving credentials alone proves no provider readiness.

Set `KYPOST_NATIVE_MAIL=true` for both API and daemon, after configuring the
issuer and mail-domain proof. Empty or `false` preserves external IMAP mode;
other values refuse startup. Existing linked IMAP accounts stay external.
New native accounts require retained signed directory resources; token-only
JIT creation is refused while provisioning is pending. Webhooks retain desired
state before attempting allocation outside the directory lock. A failed attempt
returns the normal accepted-directory status with `mailboxStatus:pending`;
the API worker retries retained subjects at startup and every minute. In multi-tenant
mode a burst is acknowledged the same way after the first few events; the process that
took an event goes on with its set-up in the background, and the worker retries what that
leaves unfinished. Signed newer
revisions apply activity/roles before retention; storage retries leave local
deactivation intact. Mailboxes get the [native limits](#mailbox-quotas); a
reservation keeps its ledger limits, which `migrate-native` keeps current.
Once a subject's repair has failed for 15 minutes, every worker pass logs
`native mailbox provisioning stuck` with the number of such subjects
(`deferred`) and the oldest one's wait in seconds (`unhealthy_for_seconds`),
never who they are; the wait counts from the first failure the running
process saw. People who are gone don't count: a removal is finished also when the
person never had an address, was erased, or belonged to an organisation that was deleted.

Each worker pass reads lifecycle and mailbox preparation evidence once to find
unfinished repairs. Already-applied revision/digest pairs with an existing account
are skipped; this avoids repeatedly decoding the whole instance ledger per user.
Discovery is not authorization: pending repairs still re-read current authority
and storage through the usual fenced path. Lookup failures and unpublished accounts
remain work, while local deactivation is never undone by replaying an acknowledged
revision. Discovery errors are reported and retried on the next normal pass.

Every mailbox operation and mail-authenticated cache read checks the configured
active issuer, current user and retained directory activity/role, primary
address on a configured, non-retired domain, reservation revision and immutable
storage source under the directory fence. Restore holds deny admission. Cached clients confer no continuing
permission. An operation already admitted may finish after revocation; network
and database work do not hold the directory lock. Missing databases are opened
existing-only before initialization. Runtime clients retain their store during
active operations; dropping a cache reference does not close a borrowed handle.

`GET /api/imap/config` reports native accounts as configured, managed and native,
with their primary username, INBOX and `smtpConfigured:false`. User IMAP changes,
IMAP connection tests and admin IMAP assignment refuse native accounts. Drafts,
folders, labels, reads and incoming encryption use the existing client contract;
native inbox refresh uses full snapshots. PGP bootstrap suggests the verified
primary address; incoming encryption uses native INBOX rather than a leftover
IMAP file. Existing key custody and WKD publication proofs are unchanged.

Native compose/client-PGP sends use the configured relay and durable outbox,
from the primary or any `active` alias of the sending mailbox (an unowned or
inactive `From` is 403).

Mail endpoints accept an optional `X-KyPost-Mailbox` header selecting one of
the caller's mailboxes (absent, or the caller's user ID, is the primary). It is
resolved through the ledger on every request after authentication; an unknown,
foreign or disabled mailbox answers `404 {"error":"mailbox not found"}` before
any storage is opened (an administrator subject gets the usual 403). Per-user
endpoints (devices, pairing, contacts, PGP keys, settings, rule
definitions) ignore it; `/api/labels` reports the primary mailbox's labels.
The web client lists the mailboxes in its sidebar when there is more than one
and sends the header for an extra one on its mail routes; compose sends from
the selected mailbox's addresses. The
manual `POST /api/rules/run` runs the user's rules in the selected mailbox. `GET /api/mailboxes` lists the caller's
accessible mailboxes and their active addresses. Every mail cache is keyed by
mailbox ID. The poller polls each active mailbox with the owner's settings,
rules and labels, skipping disabled and unprepared mailboxes; sorter learning
covers the primary mailbox only. Incoming encryption keeps one journal per user
for the primary mailbox, so it and extra mailboxes exclude each other: creating
an extra mailbox is 409 while the owner has incoming encryption on or a
replacement pending, so is re-enabling one, enabling incoming encryption is 409
while the user has an active, prepared extra mailbox (disabling every extra
mailbox lifts it; an unfinished one finishes only through create), and the
poller refuses to poll an extra mailbox whose owner has it on. Where mail is
encrypted as it arrives (the installation's policy isn't `off` and the owner has a
usable key) the setting adds nothing: only enabling it is refused then, so a mailbox
can pass to somebody who has it on. Both sides decide
under the owner's settings file lock, so concurrent requests cannot leave both
on; the lock order is settings, then domains, then directory. Native pickup creation and system/own-address SMTP
probes remain refused or skipped pending their authority/dependency integration. A leftover IMAP
credential file cannot enable any native legacy SMTP path. Do not publish MX for this runtime alone. Roll back by
disabling both native flags in both processes and keeping all
native storage/ownership files intact; native mail becomes unavailable without
being converted to IMAP. Use a compatible binary, not an older metadata writer.

### Mail export

Users export their own native mailbox, or one folder of it, from Security →
Export Mail; [mail import](#mail-import) is its mirror.

- `GET /api/export/folders` lists every folder of the selected mailbox
  (`X-KyPost-Mailbox`).
- `POST /api/export` with `{mailbox, folder, format, authSecret}`:
  `mailbox` is an ID from `GET /api/mailboxes` (empty or the user ID is the
  primary), `folder` empty for all folders (exact name; only `INBOX` is
  case-insensitive), `format` `mbox` or `eml-zip`. Browser session only (a
  paired-device credential has none and gets 403), CSRF, and `confirmActor`
  behind `withActionDigest`, so the mailbox selection is part of the confirmed
  request. Answers `{url:"/api/export/<64 hex>", expiresInSeconds:300,
  messages}`; `messages` is the live count when the grant is made, shown so the
  user can compare it with the file. One unspent grant per user; a new one
  replaces it. A foreign, unknown or disabled mailbox is 404, a missing folder
  404, an external IMAP account 409, mbox over HTTP/1.0 409. Export follows mail
  admission: an administrator identity holding no mailbox gets 409, a promoted
  KyIdentity administrator 403, and a `legacyMixedUse` administrator exports
  their own mailboxes until migrated. Nobody can export another user's mail.
- `GET /api/export/{token}` spends the grant once and streams
  `Content-Disposition: attachment`; HEAD is 405 and spends nothing. The grant
  is held in memory and bound to user, session, mailbox, folder and format.
  The browser navigated here, so every refusal is `303 See Other` to
  `/settings/security?tab=export&export=<code>`, which explains it: `expired`
  (another session or user, expired, spent or unknown), `busy` (the slot is
  taken; the grant is kept and `retry=<token>` lets the page retry it),
  `proxy` (mbox over HTTP/1.0; grant kept) or `unavailable` (the mailbox or
  folder is no longer admitted; grant spent).
- One export streams per user and two server-wide (`maxExports`). A reader
  gets 30 seconds plus the message size at 64 KiB/s to take each message
  (a 25 MiB message: 430 seconds), replacing the server-wide 10-minute write
  timeout; a stalled reader times out and frees its slot. Admission is
  rechecked when the download starts and on every 200-message page, so a
  mailbox disabled mid-export stops it.
- A failed stream aborts the connection. Over HTTP/1.1 the body is chunked, so
  the client sees an unterminated body rather than a clean end. HTTP/1.0 has no
  chunking and the response no Content-Length, so a cut-off mbox would end like
  a whole one: mbox therefore requires HTTP/1.1 (behind nginx, set
  `proxy_http_version 1.1;`; its default upstream protocol is 1.0). An EML zip
  is still served over HTTP/1.0, since a truncated zip lacks its central
  directory.
- mbox and EML zip hold the exact stored bytes, so PGP-encrypted messages stay
  encrypted; the [readable copy](#readable-copy) is made in the browser. The
  server decrypts nothing. Flags and labels are not exported.
  mbox is mboxrd: a `From <envelope sender> <asctime UTC>` separator
  (`MAILER-DAEMON` when no delivery receipt holds a sender, or it contains
  whitespace or control characters), one `>` added to every `^>*From ` line,
  stored line endings kept (normally CRLF) and an LF blank line after each
  message. The zip holds `<folder>/<message id>.eml` (Deflate); each folder
  segment keeps letters, digits, space, `-`, `_` and `.`, replaces anything
  else with `_`, is cut to 64 bytes, loses leading and trailing dots and
  spaces, and gains a `_` prefix when it names a Windows device (`CON`, `PRN`,
  `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, any case, with or without an
  extension), so no entry is absolute, climbs out or opens a device. Messages
  are read in ID order, one in memory at a time; one moved or deleted
  mid-export is skipped.
- Each export is audited as `mail export` with actor, target (the mailbox),
  folder, format, `messages` and `bytes` as integers, a random per-grant
  `correlation_id` (never the token) and result (`authorized`, `started`,
  `finished`, `failed`, `refused`, and `part` for one part of a readable copy);
  never subjects or addresses.

#### Readable copy

The page's default. The browser takes the stored messages, opens them with every
key of the person's keyring, old ones included, then with the keys of their private
addresses, and writes the files. The server
sees no key and no plain text, and stores nothing. In an export-only session the page
forgets every key it holds in memory at the end of each run, however it ends, and after
a start that failed. In any session it does so when the server refuses a part or the
list below with 401 or 403, when the address book, read to check signatures, is refused
because access has ended, when a start finds the session gone or the organisation not
active, and when another tab signs out, whichever page of the app is open. The keys of
private addresses are calculated in the page from the list of `GET /api/addresses/keys`,
which an export-only session may read too. While that list can't be loaded, a message
that may need it isn't counted as closed: the page asks again, then stops where a later
run can go on. A list refused with 401 or 403 ends the run as a refused part does, and no
key the page knew before opens another message.

- `POST /api/export` with `format: "messages"` answers `{url, expiresInSeconds,
  messages}`. One confirmation covers one run: a part doesn't spend the grant,
  which ends with the run (`DELETE /api/export/{token}`), with the session, or
  after one hour, even within a part, whichever comes first. An export-only session also
  gets `wrappedKey`, the account's sealed key as `/api/pgp/bootstrap` would give
  it, since it reaches no other key route. The page opens it with the key KyIdentity
  handed over at that sign-in, which stays in the page's memory and is never stored,
  or with one the browser had before.
- `GET /api/export/{token}/messages?after=&limit=` sends the messages with an ID
  above `after`, in the order of their IDs. A first line `{"left":{folder: count}}`
  counts them. Then comes for each a JSON line
  `{id, folder, sender, at, size, digest}` and exactly `size` raw bytes. `digest` is
  the SHA-256 of the message as it came, taken before the server encrypted it. A
  part ends with the mailbox (or the one folder the grant names), or with the message that reaches `limit`
  bytes (at most 256 MiB), and closes with the line `{"end":true,"more":bool}`; a
  part without that line was cut off. The last part's line also has `messages`,
  the number the mailbox or folder holds then. A message keeps its ID when it is
  moved, so a move neither skips nor repeats one. Refusals are JSON: 410 the run
  ended (confirm again), 409 with `busy` `organization` or `server` (try again).
  A grant of one kind never serves the other's route. A part takes the same
  places as a download, so others get their turn between parts.
- Only a mailbox's owner can export it. A member of a shared mailbox gets 404.
- A message the server encrypted when it arrived or was stored comes out byte for
  byte as it came, under the line below, but only when its SHA-256 is the
  `digest`. Nobody signed that encryption, so a sender can imitate it; the digest
  proves which content the server had. Of the fields that mail servers add
  (`Authentication-Results`, `ARC-*`, `Received`, `Received-SPF`,
  `DKIM-Signature`, `Return-Path`, `X-KyPost-*`), one the outside has too stays as
  it is outside. Any other message, and one from an older server that sends no
  `digest`, keeps its stored headers, with the opened content
  under them, attachments and parts the sender signed included. From the headers
  inside the encryption only the content's own (`Content-*`), the subject, and
  recipients the outside doesn't name (a draft keeps them inside) are taken.
- A signature inside the encryption is gone with it. Over every message
  without a valid one, encrypted or not, a line says so: `X-KyPost-Signature: wrong`,
  `missing` or `not checked` (no confirmed key of the sender was available, the
  signature is still in the message, or the message could not be opened), each with a
  short explanation. If the sender
  encrypted a message that the server then encrypted again, the sender's
  signature counts. A field of that name the message brought itself is taken out,
  because any sender can write one. So no line means a valid signature, and a line with
  a good result is never written. Text that stood after an encrypted block in the body was
  neither encrypted nor signed: it comes under a line that says so, and a signature that
  is valid for the block is then noted as `missing for a part of it`.
- Whose key may vouch for a signature is told by the one mailbox in `From`. With a second
  `From` or mailbox, or an address inside a comment, mail programs could show another
  sender: the signature is then `not checked`.
- A `multipart/encrypted` message is opened only when it has exactly the two parts of
  RFC 3156 and nothing else in or after them. With more in it, it stays as stored, so
  nothing is left out of the copy without a word.
- A message that can't be opened stays in the file as stored, under that line. The page counts
  them by reason and `messages-still-encrypted.txt` in each zip lists them. At
  the end it shows how many messages the mailbox holds, how many were written and
  how many were not opened.
- Files are `mail-<date>-<n>.zip`, stored without compression, with one mboxrd per
  folder: about 250 MB each, 64 MB on a phone. A folder's file has its name; when that
  had to be changed to be a safe file name, or another folder's would be the same,
  `~` and a number made from the whole folder name follow, and a count should two such
  names still be the same. One file at a time is put
  together in memory and handed to the browser's downloads; the page writes no
  mail to site storage. The last file stays in memory to be saved again, until another tab
  signs out, 30 seconds after access ended, or the page is left.
- A run that stops early saves what it read, whole messages only, and the file's
  name says so: `…-to-be-continued.zip` when the copy can go on (the session or its
  confirmation ran out, a lost connection, "Stop and save"), `…-incomplete.zip` when
  nothing follows (403, the right to export ended; or the folder or mailbox is
  gone). `messages-missing.txt` in it counts the missing messages by folder and
  names the last one the copy has. If the run stops right after a full file, that
  text comes in a file of its own.
- A page can't learn whether the browser finished a download. A file the browser
  refuses at once ends the run and doesn't count. For all others the page lists the
  names and asks for the first missing one. "Continue" makes that file and
  all after it again, or goes on after the last one when none is missing. A copy is
  called complete only once the person has said that every file is there.
- A copy of one folder can miss a message that was moved into it, or have one that was
  moved out, while it was read. The page always says so and points to a copy of all
  folders, which moves don't touch. Any copy can miss a message that was deleted while it
  was read. New mail can make up for it in the numbers, so the page says that too, even
  when they are the same.
- Site storage holds how far each file not confirmed yet came (its name, message ID and
  counts), for each person and mailbox, until the person has confirmed the files, a
  sign-out or "Forget it". A
  sign-out in any tab also ends a run in another. After a closed tab or an ended
  session "Continue" goes on there in the same browser.

### Mail import

Users import mbox and EML files, or the folders of another mail account over
IMAP, into their own native mailbox from Security → Import Mail ("From a
file" or "From another mail account"). The file rules come first; [import from
another account](#import-from-another-mail-account) adds its own below.

- `POST /api/import` with `{mailbox, folder, authSecret}`: `mailbox`
  as for export, `folder` an existing folder or a new one under an existing
  parent (empty is `Imported`; only `INBOX` is case-insensitive). Browser
  session only (a paired device gets 403), CSRF, and `confirmActor` behind
  `withActionDigest`, because a stolen session must not plant mail (a fake
  bank message) in the user's history. Answers `{url:"/api/import/<64 hex>",
  expiresInSeconds:300, folder, maxBytes}`. The folder name and its parent are
  checked here; a new folder is created only when the upload arrives. One
  unspent link per user, held in memory and bound to user, session, mailbox
  and folder. A foreign, unknown or disabled mailbox is 404, a missing parent
  404, an invalid name 400, an external IMAP account 409, a busy user or server
  409. Admission matches export: an administrator identity holding no mailbox
  gets 409, a promoted KyIdentity administrator 403, and a `legacyMixedUse`
  administrator imports into their own mailboxes until migrated. Nobody can
  import into another user's mailbox.
- `POST /api/import/{token}` spends the link and takes the raw file as the body
  (`application/octet-stream`). It streams to a `0600` temp file in
  `$STATE_DIR/imports/` (on PostgreSQL replicas, `$STATE_DIR/imports/<instance>/`),
  never to memory, refusing more than `maxBytes` (413)
  and an empty body (400); the cap is the mailbox's whole storage quota
  (5 GiB by default), since nothing larger can fit. An upload that would cut
  into the [drive reserve](#mailbox-quotas) is refused (507, temp file
  removed): up front for its declared length plus what other uploads still
  promise, and again every 4 MiB written, so an upload without a length or
  several at once cannot cross it. An
  upload idle for a minute, or still sending after two hours in total (at
  least 0.7 MiB/s for 5 GiB), is cut off (408), so a trickling upload frees
  its slot. It answers `202`
  with the job status and the job runs in the background, past the end of
  the request. A busy refusal (409) keeps the link. An upload that finishes
  after shutdown began starts no job (503).
- `GET /api/import` is the caller's latest job: `{state, mailbox, folder,
  imported, duplicates, skipped, bytes, error?, maxBytes, maxMessageBytes}`
  with `state` `idle`, `uploading`, `running`, `finished`, `failed`,
  `cancelled` or `interrupted`. `POST /api/import/cancel` (CSRF) stops a running
  job before its next message; 409 when none runs.
- One import uploads or runs per user and two server-wide (`maxImports`).
  A job runs in the process that took its upload: a restart or shutdown cancels
  it and waits up to 10 seconds for its last message and final status; every other path removes the temp file when the job or upload ends. The
  user re-imports, and duplicates make that safe. On SQLite links and jobs live
  in memory and the startup removes `$STATE_DIR/imports/`.
- On PostgreSQL replicas the link is an `auth_challenges` row (keyed by a hash
  of the token, spent by compare-and-delete), so it uploads on any replica,
  once. The job's status is the user's `import_jobs` row, written by the
  replica running it at least every second; status reads it on every replica,
  and the two limits count the active rows of live replicas in one write
  transaction. Cancel sets the row's flag, which the runner reads back within a
  second. A job whose replica has stopped (its liveness lock gone) reads as
  `interrupted` and no longer counts. A starting replica removes only loose
  files and the upload folders of replicas that are not live.
- Formats are detected by content: a zip (`PK`), an mbox (starts `From `),
  otherwise one EML. mbox splits at a `From ` line at the start of the file or
  after a blank line, drops that blank line, removes one `>` from every
  `^>+From ` line (mboxrd; for mboxo it undoes the `>From ` quoting) and keeps
  CRLF or LF line endings as they are, so a KyPost export round-trips exactly.
  Messages are stored as parsed from the file, which for mboxo is not always
  the original: mboxo never quoted a genuine `>From ` line, so it loses one
  `>`, and an unquoted body line starting `From ` after a blank line splits the
  message in two.
  A zip passes every `*.eml` entry (any case) into the one target folder, in
  directory order, read into memory one at a time; entry names are never used
  as paths and folders inside the zip are not recreated. More than 10,000
  entries, a central directory over 8 MiB, one whose headers (walked by their
  own name, extra and comment lengths) do not end exactly at the (zip64) end
  record or number other than recorded, a zip64 end record not directly before
  its locator, or prepended data (all checked before the directory is parsed,
  since the parser reads headers until one fails and holds several times their
  size in memory), or more
  inflated bytes than `maxBytes`, refuses the archive; an
  entry inflating past 100 times its compressed size (at least 1 MiB) is a
  bomb and skipped, as are entries not named `*.eml` and unreadable or
  corrupt ones.
- Each message is stored as its parsed bytes, seen, with the `Date` header as
  its date (now when absent or invalid) and no flags or labels. A message that
  is empty, has no RFC 5322 header, or exceeds the smaller of the 25 MiB
  inbound cap and the mailbox's message limit (also 25 MiB) is skipped and
  counted, before any lock or admission is taken; one bad message never stops
  the import. A job handles at most 2,000,000 messages (twice the mailbox's
  1,000,000 records), counting duplicates and skipped ones, and fails beyond that
  with a request to split the file, so a flood of empty separators or
  duplicates is bounded work. Each stored message takes the settings lock and
  mailbox admission on its own: holding them across a batch would block the
  user's settings writes, or keep storing into a mailbox already disabled, for
  the whole batch. A folder already holding a
  live copy of the same bytes (SHA-256, indexed per folder) counts a
  duplicate instead; a deleted copy no longer blocks re-import. A full
  mailbox, the drive reserve reached, a mailbox no longer admitted or a zip
  refused as a whole stops the job as `failed` with the reason.
- Imported mail is not received mail: no delivery receipt (receiving dedupe
  and quarantine are untouched). It is stored seen and recorded in the
  mailbox's `imported` table, which the poller's unread-INBOX query excludes,
  so even marked unread or moved to INBOX it never gets rules,
  classification, sorter learning, notifications or push, and it is not
  scanned for spam. The screen says so. (Advancing the poller's checkpoint
  instead would mean the API writing daemon-owned state.)
- Incoming encryption sweeps only unread INBOX mail, so imported mail would
  stay plaintext: import is refused (409) while the user has incoming
  encryption on or a replacement pending, at the link, at upload and before
  every message, which is stored under the owner's settings file lock (the
  lock enabling encryption takes) with the setting re-read. Turning
  encryption on mid-import fails the job before its next message.
- Each import is audited as `mail import` with actor, target (the mailbox),
  folder, `messages` (imported), `duplicates`, `skipped` and `bytes` as
  integers, `reason` for a failure, a random per-link `correlation_id` (never
  the token) and result (`authorized`, `started`, `finished`, `failed`,
  `cancel_requested`, `cancelled`); never subjects or addresses.
- `archive/zip` reads the whole central directory before the entry cap
  applies: about 4.5 times the upload live and 6 times allocated at worst.
  That is bounded by the quota cap; raising the per-mailbox quota raises it
  too.

#### Import from another mail account

The server signs in to the user's other provider and copies the folders they
choose. Admission, the per-user and server-wide job limits, status and cancel,
the per-message cap, the job's message cap, dedupe per folder, the `imported`
table, the incoming-encryption refusal (at the grant, at start and before every
message, under the settings lock) and shutdown are the file import's.

- `POST /api/import/imap` with `{mailbox, host, port, security, username,
  authSecret}` (the KyPost step-up; never the provider password):
  browser session, CSRF and `confirmActor` behind `withActionDigest`. `security`
  is `tls` on port 993 or `starttls` on 143; nothing else, because no other port
  is an IMAP server worth reaching and a free port would make the server a
  scanner of other services. Plaintext and unverified certificates are not
  offered. `host` is a DNS name or IP literal. Answers `{token: <64 hex>,
  expiresInSeconds: 600, target: "Imported/<host with '.' as '-'>"}` (folder
  names cannot contain `.`). The grant is stored like the upload link (in memory,
  or a row on PostgreSQL), one per user, bound to user, session and mailbox, and
  holds host, port, security and username. Minting refuses (409) while the user's import runs or the server's
  two import slots are taken, and (503) once shutdown began; it cancels the
  user's previous grant, including a listing still in flight.
- `POST /api/import/imap/{token}/folders` with `{password}` (the provider's)
  connects, signs in and answers `{folders: [{name, path, attributes}], target}`.
  It needs no step-up of its own: the grant is the proof. Sign-ins are bounded
  per user, not per grant, so a fresh step-up does not reset them: six listings
  that do not sign in (wrong password, unreachable or refused server) lock the
  user out of listing for an hour (429 with `Retry-After`, before any dial); a
  successful sign-in refunds only its own attempt. At most four listings dial
  out at once server-wide (503 after waiting up to 3 s for a slot, spending no
  attempt), one per user (a new grant cancels the old listing), and
  none while the user's import runs (409) or after shutdown began (503). A
  listing reads at most 4 MiB, which also bounds what the grant holds. The
  provider password is kept out of the step-up request because the
  KySignOn grant is bound to a SHA-256 of that request's body; an unsalted
  digest over otherwise guessable fields would be an offline guessing target
  wherever it was kept, and replaying the body after the KySignOn popup would
  resend it. After a successful sign-in the grant keeps the password sealed
  (AES-GCM under `SECRET_DIR/imap-import.key`, bound to the user and a hash of
  the grant token, so a sealed value copied to another grant does not open), so
  the start can run on any replica. The sealed value goes when the grant is
  spent, replaced or expires (a timer at 10 minutes deletes it); the job's
  opened copy is wiped when it signs in. The wipe is best effort: the JSON
  decoder's string, the TLS buffers and the copies Go made along the way are
  only dropped and left to the collector. A listing is in flight on one
  replica: a new grant cancels it there, and on another replica the listing
  finishes and finds its grant gone.
- `POST /api/import/imap/{token}/start` with `{folders: [name], target}` spends
  the grant and answers `202` with the job status. Folders must come from the
  listing; `target` (default above) and each mapped folder must be valid folder
  names, else 400 naming the folder. Missing folders are created as the job
  reaches them.
- SSRF: the host is resolved once (`netguard.IsPrivateOrReserved`, the guard the
  UnifiedPush clients share). Any loopback, private, link-local,
  CGNAT, multicast, unspecified or reserved answer, IPv4-mapped forms included,
  refuses the name (400), so it cannot pair a public address with an internal
  one. The connection goes to that validated IP and the job reuses it, while TLS
  verifies the certificate for the host name (system roots, TLS 1.2 or newer).
  `SANDBOX_PRIVATE_HOSTS` does not apply.
- The client is `imap.ImportSource`, not go-imap: that library dials the host
  name itself, again on every automatic reconnect, keeps certificate checks in a
  process-wide variable, has no STARTTLS and buffers whole responses. Its
  vocabulary is `STARTTLS`, `LOGIN`, `LIST "" "*"`, `EXAMINE`, `FETCH lo:hi (UID
  RFC822.SIZE FLAGS INTERNALDATE)`, `UID FETCH <uid> (BODY.PEEK[])` and
  `LOGOUT`: read-only by construction, and EXAMINE plus BODY.PEEK leave `\Seen`
  alone. A greeting other than `* OK` (PREAUTH would skip TLS) or bytes after the
  STARTTLS answer are refused. Responses are bounded at 64 KiB outside literals
  and a literal at the per-message cap (64 KiB outside a body fetch). Timeouts:
  10 s to connect, 30 s per command, 2 minutes per message, 45 s for a listing (so a server that never answers holds a slot that long),
  4 hours for a job.
- Folders: `\Noselect` and `\NonExistent` are skipped, as are names over 255
  bytes or with a control character, backslash or double quote (they cannot be
  quoted back safely). Names are decoded from modified UTF-7 and split at the server's
  delimiter; each level maps under the target with `/` and `.` replaced by `_`.
  Two remote folders that map to the same local name (say `a.b` and `a_b`) are
  merged into one folder. The screen leaves `\All` and `\Flagged` (Gmail's All
  Mail and Starred) unchecked, since they hold every message again and dedupe is
  per folder, and shows names with control, bidi and zero-width characters
  escaped as code points.
- Message counts and sequence numbers from the server are at most 2^31-1 and
  sizes at most 2^32-1; a wider value is a protocol error, never wrapped. A
  response line over its 64 KiB budget ends the session at once. Messages are paged 200 at a time by sequence number; a message deleted on the
  server meanwhile is skipped. Every sequence number a folder's `EXISTS`
  announces counts toward the job's message cap before any page is fetched, so
  a huge `EXISTS` fails the job at once. One announcing more than the
  per-message cap (`RFC822.SIZE`) is skipped without being downloaded; each
  other is fetched with its announced size as the limit, so sending more than
  announced stops the job. Each message is stored as its exact
  bytes with `INTERNALDATE` as its date (the `Date` header when absent), `\Seen`
  as read and `\Flagged` as starred; other flags are ignored. Unread imported
  mail stays out of the poller through the `imported` table. The job's session
  reads at most twice the mailbox's storage, counting every byte from the
  server (duplicates, metadata and unsolicited responses included), then
  stops.
- Not resumable: a failed, cancelled or restarted job is imported again, and
  duplicates are skipped. The status adds `host`, `current` (the local folder in
  progress), `foldersDone` and `foldersTotal`; never the username.
- Audit: the `mail import` record adds `source` (`file` or `imap`) and `host`,
  never the username or password, with results `authorized`, `listed`,
  `list_failed` (with the reason shown to the user), `started`, `finished`,
  `failed`, `cancel_requested` and `cancelled`. The provider's own error text is
  never shown or logged.

## Direct receiving runtime (qualification profile)

`KYPOST_NATIVE_RECEIVING=true` requires `KYPOST_NATIVE_MAIL=true` and is disabled
by default. It adds trusted-local `kypost-server receiving init|bind|accept`
commands and a daemon importer; `receiving config` generates the bounded TLS-only
Maddy qualification profile described in [controlled setup](RECEIVING_SETUP.md).
It does not install or start a public receiver.
Use Linux with mounted procfs, existing owner-only configuration/state roots,
at least one established issuer-bound domain, prepared accounts and no restore hold.
Run `receiving init` explicitly once after domain setup; it refuses an existing
receiving directory. Normal operation opens existing users and ingress storage
without bootstrap, migrations or lost-spool recreation.

The gateway identity is fixed to `maddy-local`. Trusted gateway configuration
passes its own transaction ID, SMTP envelope sender and recipient to
`receiving bind <receiver-id> <sender> <recipient>` at RCPT. An empty reverse
path is valid. Definite unknown addresses return exit 3 (map to SMTP 550);
a [blocked sender](#sender-blocks) returns exit 6 (550 5.7.1, before DNS proof
or any binding), a sender shape the Cloudflare Worker would also refuse exit 7
(550 5.1.7) and an unreadable block list exit 8 (451); storage/proof failures return exit 1 (map to 451). After every accepted recipient,
`receiving accept <receiver-id> <sender>` reads exact raw MIME from stdin and
commits it before exit success. Map DATA failures to 451. Run binding as the
last RCPT authority check: a later recipient rejection would leave a phantom
binding. No header supplies ownership, gateway identity or transaction identity.
The process writes operation/result/correlation logs to stderr and no stdout.

SMTP stdin must be a named pipe or regular file. Pipe reads have a 30-second
deadline; inherited pipes are reopened through `/proc/self/fd` for Go's poller.
Regular files and filesystem operations retain the stalled-volume ceiling.
New reception performs fresh DNS proof of each recipient domain outside locks;
an address on a domain outside the set is unknown (exit 3). Domain → directory →
users locks then fence every frozen owner through acceptance. Import validates
all prepared owners/sources before commits and holds the same authority fences
through mailbox receipts and ingress acknowledgment; no network or stdin work
runs inside these fences. Local deactivation waits for admitted commits.

The buffer limits are 25 MiB per message, 512 MiB live payload (a burst of
held mail) and 10,000 records; each recipient's own message limit and remaining
quota are checked at RCPT and again before acceptance. SMTP headers added by the
receiver count toward this limit. Every opener raises a buffer created with
lower limits (the earlier 4 MiB / 64 MiB) to these in one SQLite transaction
and keeps its held mail; lower configured limits are refused, never applied. The daemon revisits pending
deliveries every five seconds. Partial mailbox failure retains holding bytes;
after lease expiry, exact receipts prevent duplicate local delivery. The
acknowledgment that follows every owner's commit archives the delivery in the
same transaction: a compact tombstone (sender, digest, recipients) replaces the
row and its bindings, answers exact replays and stops the receiver ID from being
delivered again. The 10,000-record limit counts only staged, pending and
quarantined deliveries; tombstones are never pruned and count only toward the
physical budget. A typical tombstone is about 190-210 bytes (millions fit the
budget below); an attacker flooding many aliases with 320-byte senders and
100 recipients fits several hundred thousand. Sealed backups without
`KYPOST_BULK_BACKUP_REPOSITORY` refuse `ingress.db` above 64 MiB, at about
360,000 typical tombstones or 64 MiB of held mail; the bulk backup has no such cap. Already
accepted mail imports without fresh DNS, refreshing authorized route TTLs
before claiming. Missing storage, restore holds, directory lag, lock timeouts,
missing sign-on settings and local deactivation retain pending mail. Local
reactivation without a directory state change permits delivery to that same
owner. When admission refuses an import and the ledger durably records a frozen
address as moved, inactive or at a newer generation (an administrator disabled
the mailbox or released the address, or KyIdentity offboarded the owner or
promoted it to administrator), the delivery is quarantined instead: it could
never import again and would hold the 10,000-record and 512 MiB budgets for
good. A restore hold suppresses this. After re-enabling the mailbox an
administrator can release it, since release goes to the frozen mailbox. Routes and bindings carry the address generation;
a binding whose address is no longer `active`, owned by the bound mailbox and at
the bound generation quarantines with its bytes and frozen bindings intact; an
active competing claim cannot be invalidated. Ordinary directory edits change no
generation, so they fence nothing. Quarantine is never reassigned or released
automatically; an administrator releases or discards it (below).

### Quarantine release

Administrators list quarantined deliveries and release or discard each one,
through the admin API or the CLI. Both show envelope metadata only: gateway,
delivery ID, received time, envelope sender, size and, per recipient, the
address, frozen mailbox ID, owning user ID (empty once the mailbox is gone) and
frozen generation. An address on a
[customer's own domain](#addresses-on-customers-own-domains) is left out and only marked as
one. Bodies, subjects and headers are never shown, and the reason
a delivery was quarantined is not stored.

- **Release** delivers to the mailboxes the delivery was frozen to, never to a
  newly chosen target or an address's current owner. Each frozen mailbox must
  still exist, be active, belong to the same issuer/subject, and its owner and
  storage must pass the same admission import uses, checked under the
  directory and users fences import holds. The address generation is not
  checked: the mail was addressed to that mailbox at that time, and a
  reassignment is the usual reason it was quarantined. Admission is all
  owners or none, but a capacity failure or crash during the commits can
  leave some owners with the mail; a retry completes it, and mailbox receipts
  prevent duplicates. A refusal answers 409 with one of two reasons: the
  mailbox was deleted or disabled, or its owner was offboarded, promoted or
  changed (durable; discard remains available), or the mailbox is not
  currently admitted (directory sync, storage or sign-on configuration;
  resync and retry). Release ends in the same tombstone as import, with
  disposition `released`. Repeating a completed release succeeds.
- **Release to the current owner** applies only to an *unresolved* delivery:
  one the hosted Cloudflare profile captured under a routing table this server
  never published, typically mail that waited at Cloudflare through a restore
  and takeover. Its original owner cannot be proven (after a restore the
  original and the restored instance can each bump an address's generation from
  the same base, so equal generations prove nothing), so it is stored with an
  empty owner. Listing marks it `unresolved` and names the recipient address's
  owner today (`currentMailbox`, `currentUser`), which is not proven to be the
  original. An ordinary release refuses it with that explanation; the explicit
  release binds it to that owner at the address's current generation, under
  the same fences as import and only while the address is active and its
  owner's mailbox is still the one the administrator reviewed in the list (the
  request names it), then releases as above. If the address moved to another
  mailbox between review and confirmation, it refuses: today's owner changed
  since you reviewed it; reload. It is refused while the address is inactive (discard
  remains), and for any delivery that already has an owner. It is audited as
  its own action. A crash between binding and release leaves the delivery bound
  to that owner; finish it with an ordinary release.
- **Discard** removes the bytes and bindings and leaves a tombstone, so an
  exact receiver replay or re-pickup is answered without delivering. Its
  disposition is `discarded`, or `partially_released` when a release had
  started: that release may already have reached some frozen mailboxes, and
  those copies stay. Discard remains available after an interrupted release
  because one owner may stay disabled for good. SQLite free pages, WAL and
  earlier backups may hold the bytes until reused or rotated.
- A release in progress holds a five-minute lease; discard refuses until it
  ends. Both refuse under a restore hold.

API (admin only; POSTs need CSRF and the account credential, or KySignOn
step-up, as for `/api/admin/mailboxes`):

- `GET /api/admin/receiving/quarantine[?after=<sequence>]` returns up to 100
  `{deliveries:[{sequence,gateway,id,sender,receivedAt,size,unresolved,recipients:[{address,customDomain?,mailbox,user,generation,currentMailbox?,currentUser?}]}]}`;
  page with the last `sequence`. `customDomain: true` comes with an empty `address`. An unresolved recipient has an empty `mailbox`
  and `user` and, while its address is active, today's owner.
- `POST /api/admin/receiving/quarantine/{gateway}/{id}/release` and
  `.../discard` return `{gateway,id,result}` (`released`, `discarded` or
  `partially_released`); 404 unknown or malformed, 409 not quarantined,
  release in progress, release refused or restore hold, 503 storage or mailbox
  capacity (the holding copy is kept). For an unresolved delivery, release
  takes `{"toCurrentOwner": true, "currentMailbox": "<currentMailbox as listed>"}`
  beside the credential (the step-up binds both; either alone is 400)
  and is audited as `release_quarantine_to_current_owner`; discard refuses the
  flag with 400.

CLI, as the runtime user that owns `STATE_DIR` (it refuses any other):

```sh
docker compose exec --user kypost kypost-server kypost-server receiving quarantine list [<after-sequence>]
docker compose exec --user kypost kypost-server kypost-server receiving quarantine release <gateway> <id> --confirm <id>
docker compose exec --user kypost kypost-server kypost-server receiving quarantine release-to-current-owner <gateway> <id> <currentMailbox-as-listed> --confirm <id>
docker compose exec --user kypost kypost-server kypost-server receiving quarantine discard <gateway> <id> --confirm <id>
```

Shell access as that user already reaches every key the API's step-up
protects, so the CLI asks for deliberate intent instead: the delivery ID typed
again after `--confirm`. Discard prints its disposition. Every action is
audited with actor, action, gateway/ID and result, never correspondence. API
actions go to the API log (`api.err.log`) with the administrator's user ID.
CLI actions are logged as actor `cli:<uid>` to the invoking terminal only:
KyPost opens no log files of its own (see `LOGGING.md`). For the CLI the
durable record is the tombstone disposition and, for a release, the mailbox
receipt.

The sender is attacker-controlled: any interface must render it, and every
other listed field, as plain text.

Admin UI: Server → Quarantine lists the same envelope fields 100 at a time
(Load more pages with `after`), as plain text with control, bidi,
zero-width and blank-letter characters and stacked combining marks shown as
`[U+XXXX]` (a run of one code point as `[U+XXXX ×N]`). An empty user reads "mailbox gone or owner changed; release will
be refused". Release confirms first that the mail goes only to the frozen
mailboxes, then names them; Discard confirms first that the deletion is
permanent and may be recorded as partially released. A cancelled KySignOn or
local credential failure changes nothing and leaves the screen usable. Both use
the account credential or KySignOn step-up. A 409 reason is shown as returned
and the list re-read; an unanswered or mismatched answer locks until reload.
With native mail off (404) the tab says so. A delivery whose gateway or ID is
a URL dot segment (`.` or `..`) is CLI-only.

### Personal sender blocks

In the message reader, open **More actions** and choose **Block address…** or **Block domain…**.
**Settings → Mail → Blocked senders** lists the caller's blocks, adds and removes entries, and shows the
last 30 UTC daily counts without a per-message history. Changes need fresh confirmation. The message
already in the mailbox does not change.

Native Maddy, the hosted edge and continuous Cloudflare pickup check the trusted envelope sender or a
parsed top-level From address. This is address matching, not identity verification. Domains match exactly
(no subdomains); domain names use IDNA and `+` stays part of a sender address. This does not filter mail
fetched from an external IMAP server or the one-message Cloudflare pilot.

For admitted mail, a personal match settles the recipient's obligation without filing an Inbox, Junk or
Trash copy or sending a bounce. Other recipients keep their own normal result, and installation-wide
refusals and spam scoring are unchanged. Aliases of the same frozen mailbox count once. An owner can
block on their primary and extra personal mailboxes; shared mailboxes ignore personal blocks. Policy
read errors defer unsettled mail. Removing a block admits new mail but does not recover discarded mail,
and another block or spam rule may still apply. A quarantine release rechecks the admitted recipient’s
blocks rather than bypassing them. If a sealed item lacks the original headers needed to rule
out a match, release stays deferred rather than decrypting the body to inspect it.

There is no staff access to a member's list or counts. Forwarding is not enabled by this feature.
Backups of the receiving store include the current list and retained counts. Upgrade all receiving writers
before enabling a block-management path they don't enforce. A Cloudflare provider backup is outside
KyPost's deletion boundary.

### Hosted organization sender blocks

When the customer portal integration is enabled, **Settings → Mail → Blocked senders** also has an
**Organization blocked senders** section. The verified account holder can list, add or remove up to 2,000
exact-address or exact-domain blocks. Start the action in Mail, approve it in the customer portal, then
return to the same Mail session and finish. Adds and removals also require fresh KySignOn confirmation of
that specific action. A platform administrator or regular org member session alone cannot list or change
org blocks. There are no allow overrides. An org match silently settles both personal and shared mailbox
deliveries in that org, without filing a copy or bouncing the message. The native SMTP and continuous
Cloudflare pickup paths apply the list before payload persistence in KyPost. It does not cover external IMAP
or the one-message Cloudflare pilot.

**Portal integration.** Leave `KYPOST_ORG_BLOCKS_PORTAL_URL` unset until this flow is qualified. Set it to the
fixed HTTPS approval page on every hosted API replica, and accept it as a shared replica-config change.
The page receives `request` and `mail_origin` in its URL fragment. Remove the fragment from browser history,
resolve `mail_origin` only through a server-owned allowlist of Mail deployments, and require an explicit,
CSRF-protected approval by the holder signed into the customer portal with KyIdentity. Use the holder's
portal access token and a separate `kypost:org_blocks` platform token to request a fresh KyIdentity grant
from `POST /platform/v1/orgs/{id}/kypost/org-blocks-grant`. The portal backend immediately calls
`POST /api/org/mail/blocks/approve` on the allowed Mail deployment with `{ "request": "…" }` and
`Authorization: Bearer <grant>` (no browser cookie or Origin). On `204` tell the holder to return to Mail and
finish. Never put the portal access token, platform token or grant in the browser, a URL or a log. The
request ID is not authority. KyPost requires the same issuer, subject, org, home cell and original live Mail
session, and consumes the grant atomically with the result and mutation audit. Retry a failed or expired
operation from Mail to get a new request and grant. Restart all API replicas after lossy database promotion;
pending requests issued before startup or restore completion are refused. Removing the portal URL closes
management but keeps existing blocks in effect.

### Sender blocks

Administrators block an envelope sender address or domain manually, through
the admin API or the CLI; with the Rspamd sidecar, the Maddy profile also
blocks authenticated abusive senders automatically ([below](#automatic-sender-blocks)).
Both receiving profiles enforce the same list before storing anything.
Admin → Server → Sender blocks lists the blocks in force with the evidence
status below, adds manual blocks and removes either source; see also
[abusive senders](CLOUDFLARE_CONTINUOUS_RECEIVING.md#abusive-senders).

- **Multi-tenant installs** (`KYPOST_TENANCY=multi`, hosted receiving tier) keep the
  same list and the automatic-block evidence in `tenancy.db`'s `sender_blocks` and
  `sender_evidence` tables instead, with the same rules, and never read or write the
  files below. Single-tenant installs keep the files.
- **Store.** `STATE_DIR/receiving/sender-blocks.json` (0600), written under its
  own lock file and published by rename; it exists only after `receiving init`
  (writes refuse before, and never create the receiving directory). Sealed
  backups collect it. Each entry has `id` (first 16 hex of SHA-256 of
  `kind:value`), `kind` (`address` or `domain`), `value`, `until` (Unix
  milliseconds, or null: manual blocks never expire unless one is set),
  `source` (`manual`, level 0; or `automatic`, actor `automatic`, reason
  `abuse`, with its escalation `level` 1-3), `createdAt`, `actor` and `reason` (a code: `spam`,
  `phishing`, `abuse` or `other`, the default; no free text). Expired entries
  are ignored and dropped at the next write. At most 5000 blocks (the Worker's
  limit) and 512 KiB of their exact signed-table encoding (measured with the
  table's own encoder, where `&`, `<` and `>` take six bytes), half the
  Worker's 1 MiB table; a list over either limit is refused when added, read
  or backed up. Blocks never stop route publication: if routes grow into the
  blocks' share, the publisher signs routes with as many blocks as fit,
  keeping manual before automatic and newest first, and reports how many it
  left out as `error` in Cloudflare status.
- **Senders both profiles accept, and so can block.** One rule
  (`cfreceiving.ValidSender`, the Worker's `senderOk`, fixture
  `receiving-worker/senders.json`): the null sender, or at most 320 UTF-8
  bytes with a dot-atom local part of ASCII atext or any non-ASCII character
  and an ASCII dot-atom domain. Quoted local parts, domain literals and
  internationalized (U-label) sender domains are refused at reception in both
  profiles (Maddy: `550 5.1.7` at RCPT), because no block could match them the
  same way on both sides. Every accepted sender can be blocked by address, and
  its domain by domain (underscores and other atext included; internationalized
  domains as A-labels).
- **Values and matching.** Both matchers lowercase A-Z only and compare
  non-ASCII exactly (`receiving-worker/blocks.json` is the fixture Go and the
  Worker test against): Unicode case mapping differs between Go and
  JavaScript (U+0130 `İ`) and folds some non-ASCII into ASCII (the Kelvin sign
  to `k`), so `Ü@x.example` and `ü@x.example` are different blocks. An address
  block matches the whole sender address; a domain block matches the sender's
  domain exactly, not its subdomains (block `sub.example` separately). The
  null sender (bounces and other notifications) has no address or domain and
  is never blocked, so delivery reports for mail your users sent still arrive.
- **Your own domains.** The deployment's configured mail domains, and any
  address on them, cannot be blocked (409): a typo there would bounce your own
  users' mail. Adding or re-adding a mail domain is refused (409, "unblock it
  first") while a block matches it or an address on it. Blocking the envelope
  domain of a relay provider your users send through also refuses your own
  users' mail that comes back through it (forwards, list copies); block the
  abusive address instead.
- **IDs.** A block's `id` is an unsalted, truncated SHA-256 of `kind:value`:
  it keeps addresses out of URLs and logs, but anyone holding an ID can confirm
  a guessed address. Treat IDs as sensitive as the list.
- **Enforcement.** Maddy: `receiving bind` exits 6 and the generated
  configuration answers `550 5.7.1 Sender blocked` at RCPT, before DNS proof
  or any binding. An unreadable list makes `receiving bind` exit 8, answered
  `451 4.3.0 Sender blocks unreadable` for every RCPT until it is repaired or
  restored from backup: senders retry, nothing is lost, and no unchecked mail
  is bound. This differs from Cloudflare on purpose: a temporary refusal there
  would not reach the sender (the Worker already accepted the mail), while a
  table that stops publishing ages out and refuses everything permanently, so
  Cloudflare keeps the last published blocks instead. Maddy has no published
  copy to fall back to, and the list is written only by rename, so an
  unreadable one means damaged storage worth stopping for; the refusal is in
  the receiver logs (`receiver.log`, `receiver.err.log`), since there is no Maddy status screen. Cloudflare: the publisher signs the blocks in force into the
  routing table's `blockedSenders`; a change to the list republishes within
  one loop tick (5 seconds), and the Worker rejects with "Sender blocked". An
  unreadable list never stops route publishing (the Worker refuses all mail
  once its table is 14 days old): the table is still published, hourly and on
  every route change, with the blocks of the last installed revision
  (`cloudflare.db` records each revision's blocks), or none if nothing was
  published before. Status shows `error` with that reason and the daemon logs
  it until the list is repaired or restored. Mail already accepted or
  waiting in R2 is unaffected: blocks never delete mail retroactively.

API (admin only; POST and DELETE need CSRF and the account credential, or
KySignOn step-up, in the JSON body as for quarantine):

- `GET /api/admin/receiving/blocks` returns `{blocks:[{id,kind,value,until,source,level,createdAt,actor,reason}],evidence:{damaged,resetAt,domainBlocksFrom,goodFull,automaticFull}}`
  for blocks in force (empty before `receiving init`).
- `POST /api/admin/receiving/blocks` with `{kind, value, until?, reason?}`
  returns `{block}`; adding an existing kind/value replaces it, and automatic
  blocks give way when the list is full. 400 invalid value, kind, reason or
  past `until`; 409 own domain, list full of manual blocks or receiving not
  initialized; 503 storage.
- `DELETE /api/admin/receiving/blocks/{id}` with the listed 16-hex `id`
  returns `{id,result:"unblocked"}`; 400 malformed ID, 404 when no such block
  is in force. The URL carries the ID, never the address, so reverse-proxy
  access logs record no blocked senders. Removing a block (either source)
  also suppresses automatic re-blocking of that exact address or domain for
  30 days; if that cannot be recorded the block is still removed and the
  answer carries a `warning`.

CLI, as the runtime user that owns `STATE_DIR` (it refuses any other), with the
value typed again after `--confirm`:

```sh
docker compose exec --user kypost kypost-server kypost-server receiving blocks list
docker compose exec --user kypost kypost-server kypost-server receiving blocks add address|domain <value> [--until <RFC3339>] [--reason spam|phishing|abuse|other] --confirm <value>
docker compose exec --user kypost kypost-server kypost-server receiving blocks remove address|domain <value> --confirm <value>
```

Both audit `block_sender`/`unblock_sender` (the CLI's `list` as `list_sender_blocks`) with actor, kind, result and the
block `id` whenever the value is valid (refusals included; empty otherwise),
never the address or domain (API to `api.err.log`, CLI to the terminal). The value is attacker-chosen: render it as plain text.

#### Automatic sender blocks

Maddy profile with `KYPOST_RECEIVING_RSPAMD=true` only. The Cloudflare
profiles never feed evidence (the Worker has no SMTP peer, so there is no SPF),
but automatic blocks in the shared list are published like manual ones.

- **Evidence.** A reject verdict counts against an address only when all
  hold: the envelope sender equals the single address of the message's single
  `From` header (A-Z lowercased on both sides, non-ASCII exact); the scanner's
  `R_SPF_ALLOW` is present (SPF pass for the envelope domain, evaluated from
  the actual Maddy peer IP); and an `R_DKIM_ALLOW` option `d:s=selector` has
  `d` exactly equal to that address's domain (DMARC strict alignment: a parent
  or subdomain signature does not count). Nothing else is trusted:
  `Authentication-Results`, `DKIM_TRACE`, other headers and symbols are
  ignored. Tagged, deferred and accepted mail never counts; the null sender,
  the deployment's own domains (and addresses on them) never count.
- **Address blocks.** 5 counted verdicts within 1 hour block the address
  (`source: automatic`) for 1 hour, then 24 hours, then 7 days on each repeat
  (level 1-3, capped). The level climbs only when a block was actually made.
  30 days with no counted verdict resets it. Blocks expire at `until`.
- **Domain blocks.** When 5 distinct addresses on one domain have been
  automatically blocked within 24 hours (counting only blocks since that
  domain's last automatic block), the domain is blocked with the same
  escalation, but only if no *authenticated* mail (same identity rule) was
  accepted from it. Accepted authenticated domains are recorded and never
  evicted, so a flood of authenticated throwaway domains cannot unprotect a
  real one: at most 50,000 in all and 50 per crude parent (the last two
  labels, so all of `co.uk` shares one parent: past 50 there, further domains
  stay unprotected). A full record stops recording (`goodFull` in status);
  domain blocks continue for unrecorded domains only. Domain
  blocks start only 30 days after the first authenticated acceptance was
  recorded, so a new or freshly restored-from-nothing deployment cannot
  mistake its short history for "never". A restore keeps that start time.
  Automatic domain blocks are listed with `source: automatic`, `kind: domain`.
- **Administrators win.** An automatic block never replaces or extends a
  manual block that covers the address or its domain. Automatic blocks may
  use at most half the list (2500 entries and half its wire budget). A manual
  block that needs room evicts the soonest-expiring automatic block
  (unaudited; the list shows what is in force), so it never fails because of
  automatic ones. An automatic block never evicts anything: past the share it
  is refused, without escalation, logged (`receiving sender evidence`, result
  `automatic-full`) and reported as `automaticFull` in status, so an attacker
  cannot earn blocks on throwaway identities to free an abuser early. Add a
  manual domain block to cover a flood. Removing any block suppresses
  automatic blocks of that exact address or domain for 30 days; by then its
  escalation has reset. The removal never depends on that record: if it
  cannot be written, the block is still removed, the API answers with a
  `warning` and the CLI prints one.
- **State.** `STATE_DIR/receiving/sender-evidence.json` (0600, own lock,
  rename publish, never creates the receiving directory). Every key is a block
  ID and every value a count or time: per address or domain the counted verdict
  times inside the hour, level and last evidence/block times; accepted domains
  with last-seen time and the warm-up start; unblock suppressions. No addresses
  and no content. At most 4096 records of each kind (one-off identities are
  evicted before any with a level, so a flood cannot reset a known abuser),
  which keeps the file under 6 MiB at worst (8 MiB bound). A malformed or
  oversized file is renamed to `sender-evidence.damaged.json` on the next write
  and counting restarts (logged; `resetAt` in status). Backups seal a valid
  file and skip a bad or damaged one with a warning; it is heuristic state.
- **Status.** `GET /api/admin/receiving/blocks` and `receiving blocks list`
  include `evidence: {damaged, resetAt, domainBlocksFrom, goodFull,
  automaticFull}` (`domainBlocksFrom` is null until an authenticated
  acceptance has been recorded).
- **SMTP path.** Evidence work runs after the verdict or commit with its own
  2-second deadline; on lock contention it is dropped and logged, never
  holding up or changing the SMTP reply.
- **Audit.** Each automatic block logs `receiving sender block change`, actor
  `automatic`, action `block_sender`, kind, result `blocked`, block `id`,
  `block_level` and `until_ms`; dropped or failed evidence logs `receiving
  sender evidence` with the delivery ID. Never addresses or content.
- **Residual risks.** The identity rule trusts the sending provider:
  - A provider that lets one account send with another account's envelope
    and `From` under its own DKIM and SPF can get that other address blocked
    here (for up to 7 days, until an administrator unblocks it).
  - DKIM replay: anyone holding a message DKIM-signed by a victim's domain
    can resend it. If they also send from an IP the domain's SPF authorizes
    (a shared ESP or provider relay that does not bind the envelope to the
    account) with the victim as envelope sender, and the replayed message
    still scores a reject, it counts against the victim.
  - Either way enough addresses on one domain could block a provider your
    users have not yet received authenticated mail from, after the warm-up.
    Unblock it; the 30-day suppression then stands.
  - Saturation is chosen over eviction. Every bound refuses new entries
    rather than evicting existing ones, because eviction would let attacker
    entries free abusers or unprotect real domains. An attacker who earns
    2500 automatic blocks (at least 12,500 reject-scored authenticated
    messages) stops further automatic blocks, and one who records 50,000
    authenticated domains across at least 1000 parents stops further
    protection. Both show in status (`automaticFull`, `goodFull`); the
    remedy is a manual block.
  The [Rspamd sidecar](RECEIVING_SETUP.md#optional-rspamd-sidecar) is
  required; without it there are only manual blocks.

New route writes, RCPT bindings and MIME acceptance also check physical storage
inside the immediate SQLite writer transaction. The admission budget is derived
from the durable limits: `max(32 MiB, 4 × payload bytes + 32 KiB × records)`
(about 2.3 GiB for this profile), counting `ingress.db`, WAL and shared-memory
file lengths. Reserve 32 actual SQLite pages plus twice the incoming payload
for the next write, and keep at least 16 MiB plus that allowance available to
the process on the filesystem, and that allowance on top of the
[drive reserve](#mailbox-quotas). Failure to measure storage refuses new growth;
no mail is evicted. Exact binding/payload retries remain idempotent. Near the
budget, reserve the whole WAL length plus 16 MiB before attempting a bounded
truncation checkpoint: copying uncheckpointed pages can grow the main database
before WAL blocks are released. Insufficient or unreadable headroom skips that
checkpoint and refuses new growth, while exact retries remain available. Recheck
actual bytes and headroom under the writer transaction. A pinned backup
reader can prevent reclamation; admission retries after it releases the snapshot.

These are conservative admission estimates, not hard SQLite or filesystem quotas.
Other writers can consume shared free space; repeated recovery writes and pinned
WAL can exceed the admission budget. The reserve does not guarantee space for
all recipient mailbox commits. Import retains the source after any failure.
The importer may renew only an existing unchanged route (owner, address generation
and activation), then claim/import/acknowledge accepted mail even when new
admission is closed. It cannot use that path to create or reactivate a route.
Free space, finish blocking readers/imports and retry; preserve receipts if
reconciliation or an operator volume quota is needed. Never remove WAL or
shared-memory files from an open database to make space.

This profile is for controlled qualification. Before public MX, qualify bounded
receiver concurrency/rates, safe abandoned-RCPT cleanup, tombstone pruning and
capacity recovery (durable limits cannot be raised, so a full budget stops
reception for good),
hard database/WAL/volume quotas and representative free-space reserves, TLS/spam policy, receiver provenance
and licensing, and power-loss/restore behavior on the intended volumes. Logical
payload limits do not bound physical disk growth. Successful RCPT followed by
disconnect consumes retained records; those records do not expire automatically.
The gateway process shares trusted local storage authority, so this profile is
not isolation from a compromised gateway. Disable acceptance before rollback;
preserve and reconcile all pending/quarantined bytes and receipts.

Qualification uses the pinned Maddy binary from
[receiver assessment](RECEIVING_GATEWAY_ASSESSMENT.md):

```sh
cd backend
MADDY_PROOF_BINARY=/absolute/path/to/pinned/maddy GOTOOLCHAIN=go1.26.9 go test -race ./internal/app ./internal/ingress -run '^TestNativeReceiving|^TestMaddyHoldingBoundary|^TestMailboxImporter' -count=1 -timeout=5m
```

The actual runtime check runs Maddy against the production receiving command
and daemon importer, with test-only loopback DNS. It checks native two-recipient
delivery, hidden envelope recipients, raw MIME, unknown-recipient refusal and
shutdown. Other checks cover local revocation, DNS outages, restore holds,
missing spool, pipe deadline, address-generation quarantine and partial quota
failure/retry. Tests do not prove public deployment readiness.

## Verification and next gates

```sh
cd backend
GOTOOLCHAIN=go1.26.9 go test -race ./internal/fsutil ./internal/users ./internal/sso ./internal/mailbox ./internal/api -run '^TestNativeAllocation|^TestNativeDomain|^TestNativeMailDomain|^TestNativeAccountIssuer|^TestNativePublication|^TestLockFileContext|^TestPrepareAccount|^TestDirectory' -count=1 -timeout=20m
GOTOOLCHAIN=go1.26.9 go test -race ./internal/api ./internal/processor ./internal/mailbox ./internal/config -run '^TestNativeRuntime|^TestRuntimeClient|^TestExistingMailbox|^TestNativeMailRequiresExplicitBoolean' -count=1 -timeout=5m
GOTOOLCHAIN=go1.26.9 go test -race ./internal/state ./internal/sso ./internal/api ./internal/processor -run '^TestOpenNative|^TestNativeState|^TestNativeUserStorage|^TestNativePollerState' -count=1 -timeout=5m
GOTOOLCHAIN=go1.26.9 go test -race ./internal/sso ./internal/app ./internal/backup -run 'TestNativeMigration|TestMigrateNative|TestNativeBackupAcceptsV1AndV2Snapshots' -count=1 -timeout=5m
GOTOOLCHAIN=go1.26.9 go test -race ./internal/config ./internal/mailbox ./internal/ingress ./internal/sso ./internal/app ./internal/api -run 'TestMailboxQuotaBytes|TestConvergeLimits|TestQuotaRefuses|TestNativeOutboxSnapshotAcceptsUsageAboveLoweredQuota|TestHoldingLimitsRaiseOnly|TestDriveReserve|TestMigrateNativeLimits|TestMigrateNativeCommandAppliesMailboxQuota|QuotaAndDriveReserve|^TestNativeMailboxesAdminAPIAndSelection$|^TestMailImport$' -count=1 -timeout=10m
```

The quota checks raise a primary and an extra mailbox with a crash after the
ledger write, a crash between mailboxes and a crash between `mailbox.db` and
`native-mailbox.json`, re-target after a crash, a no-op second run, a restored
copy with old limits, the command reading `KYPOST_MAILBOX_QUOTA_BYTES`, and a
lowered quota that keeps mail readable and deletable while refusing new mail;
the buffer raise and lowering refusal; RCPT/DATA refusals (exit 9 and 10),
hosted pickup leaving mail in R2; the drive reserve with an injected `statfs`
in both receiving paths and import; and the usage API and storage summary.

The migration checks start from real version-1 files (allocated accounts, an
administrator subject, a relay, receiving bindings at an older and the current
directory revision and a queued outbox job) and check unchanged assignments,
relay generation, quarantine/import outcomes and claims; byte-identical results
after a crash at every step; convergence after a version-1 rewrite; refusal of
unmigrated and half-migrated state; version-1 rejection of migrated files; the
unchanged recovery digest and hold; and v1/v2 snapshot validation.
`scripts/check-private-roots.py` seeds a version-1 domain and checks the real
entrypoint migrates it as the runtime user.

Checks use real SQLite/filesystem and authenticated admin routes for DNS purpose,
issuer/profile immutability, expiry/rotation, transient DNS failures, cancellation,
legacy refusal, stable reservations, username collision, retained raw mail,
publication ordering and native login/directory/relink ownership. Existing
preparation/reconciliation SIGKILL checks remain. Process crashes are not
hardware power-loss evidence. `go test -race ./internal/sso -run
'TestStorageIsBuilt|TestAnotherServer|TestRemovalBetween|TestDiscard|TestStalledDiscard|TestDeactivationFinishes|TestAccountTransactionChecks|TestOrgOnHold|TestTwoServersCreate|TestSweepRemoves'`
ends, takes over and undoes an allocation between its commits, on files and, with
`KYPOST_TEST_DATABASE_URL`, on PostgreSQL tables.

Next qualify whole-stack backup/restore and allocator publication crashes, then
qualify the opt-in runtime and its periodic repair at representative scale. Qualify storage waits, scale,
representative receiver revocation/import load and runtime shutdown behavior
before public transport activation; the local receiving/selector checks above
are implemented. Durable scoped client deltas and relay readiness remain
separate work. This change adds system DNS TXT lookups, no dependency or secret,
and no Android/Linux/iOS client wire change.

## HR address reservations

KyIdentity may call `POST /api/sync/hr-mailbox` before creating an employee's
identity. Requires `KYPOST_NATIVE_MAIL=true`, enabled SSO with the configured
issuer, a configured nonretired native domain and no restore hold. Authenticate
with `ky-primitives/syncauth` using the existing pairing signing secret (or SSO
client secret); event type must be exactly `hr.mailbox.reserve`. Ordinary directory
handlers refuse this event purpose. Request and response use JSON over HTTPS:

```json
{"userId":"<future-KyIdentity-UUID>","preferredName":"alice.adams","domain":"example.com"}
```

```json
{"userId":"<same-KyIdentity-UUID>","email":"alice.adams@example.com"}
```

The request body is capped at 4096 bytes and unknown fields are rejected. The
preferred ASCII dot-atom name is at most 48 bytes. KyIdentity validates its narrower
letter/digit/dot/underscore/hyphen contract. The allocator tries the lowercased
preferred name, then `.2` through `.1000`, refusing exhaustion. Existing primary,
alias, released and reserved addresses and retained directory primary emails are
unavailable. Ownership is scoped to the configured issuer plus immutable subject,
never to the display name or source HR UID. Existing directory subjects without
an allocation cannot be adopted; administrator/legacy accounts cannot reserve one.

An exact replay returns the same reserved address. A changed domain refuses.
The API uses domain → directory fences and persists a disabled primary address
with a private mailbox ID. It creates no directory grant, user account or mailbox
storage. No DNS proof is required merely to reserve a name; normal activation still
requires fresh domain proof and configured mail transport before live mail works.
KyIdentity must use this confirmed email to create its pending SSO account, write
back to HR and arrange manual activation and application assignment. Normal signed
active directory provisioning then prepares/publishes that reserved mailbox and
retains the same private mailbox ID. Do not use address reservation as proof that
mail delivery is ready.

Address-only reservations use the existing authority records: `revision=0`, empty
`digest`/`source`, `status=pending`, `failure=hr_address_reserved`, inactive desired
state and no legacy exception. Snapshot validation allows precisely this marked,
unpublished state, refuses account/storage publication against it, and preserves
normal owner/domain/path checks. Recovery includes the reservation in its digest
without requesting authority for an identity that may not exist yet. Any retained
directory subject still requires current evidence; no stored reservation authorizes
access or bypasses a restore hold. The marker clears
when ordinary provisioning reconciles its first directory revision. Addresses are
retained after cancelled hires and connector disconnection, just like other native
address ownership. There is no automatic address recycling.

401 means unsigned/wrong-purpose/disabled-SSO, 400 malformed input, and 409 means
native mode/domain/ownership/restore preconditions need attention. Repeating a
request after a lost response is safe. Success and refusal log event identifiers;
credentials are never logged. This is the KyPost half of the generic KyIdentity HR
integration; it does not connect to Workday or hold HR writeback credentials.
