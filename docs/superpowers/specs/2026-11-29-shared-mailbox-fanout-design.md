# Shared mailboxes: fan-out encryption to every member, design

Date: 2026-11-29. Status: approved by the owner, 29 Nov 2026. An amendment to the incoming-encryption contract in
[E2E_PGP.md](../../E2E_PGP.md#native-mail-encrypted-at-import-required), stacked on the edge-seal
design ([2026-11-29-edge-seal-design.md](2026-11-29-edge-seal-design.md), #780/#781). Build and
spec ship in one PR; see "As built".

Owner decision of 2026-11-29 (D3): shared mailboxes get fan-out encryption to every current
member **before launch**. The 28 Nov rule: a shared mailbox's mail is encrypted to all of its
current members. Today KyPost has no multi-member mailboxes: an extra mailbox has one owner
([NATIVE_ADDRESSING_V2.md](../../NATIVE_ADDRESSING_V2.md), "Out of scope: shared mailboxes").
This design adds the smallest membership model the rule needs, and the fan-out.

## Membership

- A shared mailbox is an **extra mailbox** (`mbx-…`, NATIVE_ADDRESSING_V2) with members besides
  its owner. Its founder stays in the ledger row for good; who owns it now can change (see "When
  the owner's access ends").
- **Multi-tenant mode only.** Members live in `tenancy.db`, table `mailbox_members (mailbox,
  members)`, one JSON list per mailbox, so a replacement is one statement and concurrent
  replacements leave one whole list. Only a multi install has the table. Single mode has no members, so its seal, its mailboxes
  and its golden tests are unchanged byte for byte.
- **Same org only.** A member is another native account (`NativeMailboxSource` set) whose
  `OrgID` equals the owner's. `OrgID` is write-once, so a member cannot move orgs later. The seal
  checks the org again for every message and leaves out anyone else.
- **At most 20 members** besides the owner (`tenancy.MaxMailboxMembers`).
- **Who manages it:** an org administrator, through the extra-mailbox admin routes and their
  gates (`withOrgAdmin`, the action digest, step-up through `nativeDomainGate`, and
  `staffMailboxAdmit`, so a mailbox of another org is a 404):
  - `GET /api/admin/mailboxes/{id}/members` returns `{mailbox, members}`.
  - `POST /api/admin/mailboxes/{id}/members` with `{members:[userID]}` replaces the whole list in
    one transaction.
  - Refusals: single mode answers `409 multi_tenant_only`; more than 20 members is
    `400 too_many_members`; an unknown account, the owner, a non-native account or one of another
    org is `400 invalid_member`, with one answer for all of them so it reveals nothing about
    other orgs.
- An org purge deletes the mailbox's member rows with its other per-mailbox tenancy rows
  (`tenancy.PurgeImports`, checked by `ImportRows`).

## Fan-out at the seal

The one seal every path uses (`processor.IncomingSeal`, installed by `app.Run` and the receiving
runtime) takes a member lookup. In multi mode, for a mailbox with members, it encrypts each
message once to the owner's key and every member's key, as **one OpenPGP message with several
recipients**. The members of one shared mailbox are disclosed to each other anyway, so the
recipient key IDs leak nothing. This is unlike a delivery to several mailboxes, where the edge
keeps one copy per mailbox so that Bcc recipients and other orgs stay hidden. The multi-mode edge
(`sealCopies` → `mailbox.SealFor`), receiving import, file import and IMAP import all go through
this seal, so every path fans out.

- **Keys and versions.** Each recipient's key is picked as it is for an owner
  (`IncomingPublicKey`: v6 once every paired device is ready, else the stored key). One OpenPGP
  message cannot mix v4 and v6 recipients. If the picks differ, every recipient uses whichever of
  their keys has the version of the first recipient's stored key (the owner's, when the owner can
  read). A member with no key of that version is left out of that message. Versions are read from
  the certificates themselves, never assumed from the field that holds them.
- **Key holds.** Each member's key is read first, under that member's own `HoldIncomingKey`,
  which is released as soon as the key has been read. Only then is the owner's key held, through
  the commit, as before. So a delivery never waits for a hold while it keeps one. Concurrent
  deliveries cannot fill the 32-session hold pool with owner holds and then wait on each other, and
  the member count does not matter (the #781 one-at-a-time rule). The message is pinned to the
  member keys read at that moment, as an edge copy is pinned (edge-seal design, "Key lookup and
  pinning"). A member's key change while their hold is live is refused with 409 as usual.
- **Keys that cannot encrypt.** A member is included only if their v4 key encrypts now and meets
  the RSA minimum (`pgpmail.EncryptsStrongly`). The owner is included on the same terms when the
  mailbox has members. With several recipients, any key that fails this is replaced by that
  recipient's v4 key. So one member's signing-only or weak certificate never blocks the mailbox's
  mail.
- **Fail closed.** If the member list cannot be read, or a member's hold fails or times out, the
  message is refused and the sender retries. A deleted member is left out. If encryption fails with
  several recipients, the message is refused, never stored as received. (With a single recipient,
  a weak RSA key still means "no usable key", as before.)

## Members without a key

A member without a usable key (none yet, expired, revoked, or weak RSA) is **left out of the
encryption**, and so is the owner when they have no key. They read nothing new until they have a
key and a keyed member re-grants it to them (below). Only when no one in the mailbox has a usable
key does the mailbox fall back to the keyless rule (stored as received until a key exists, at rest
under the org data key in multi mode).

The other option was an extra copy under the org data key for keyless members. It was rejected:
that copy is readable by any process that holds the volume master key, so every keyed member's mail
would lose its end-to-end protection because one member has no key. Leaving keyless members out
keeps the mailbox end to end for everyone who has a key. The cost is that a keyless member waits for
a re-grant.

## Join, leave and re-encryption

- **Join.** A new member gets every message sealed after the list changes. The seal reads the
  list for every message, with no caching.
- **Backlog grant.** Mail sealed before someone joined is not encrypted to them. The server cannot
  decrypt it, so the backlog is re-encrypted on the client. A keyed member's client decrypts each
  message and re-encrypts it to the current members' keys. It stores the result through the
  compare-and-swap replacement the v6 archive upgrade already uses (`POST` in `api/pgp_reencrypt.go`,
  `ReplaceRawMessageCAS`), which keeps the received-bytes digest and the subject rules. A new route
  beside it checks that the ciphertext opens for exactly the current members' keys, the way the
  archive route checks the caller's v6 key (`pgpmail.ValidateV6ArchiveCiphertext`).
- **Leave.** A removed member is left out of every message sealed after the change. Mail they
  could already read stays readable to them: they may hold copies, and their key still opens those
  ciphertexts. No re-encryption can revoke that. The same backlog re-encryption, run without them,
  stops the stored copies from opening with their key. That protects only against later access to
  the server's copy, not against what they already read, and the client offers it as "re-encrypt
  for current members".
- **Owner.** Nobody can remove the owner by hand. Ownership passes on by the rule below only.

## When the owner's access ends

Amendment of 2026-12-23. A shared mailbox outlives its owner.

- **One rule:** when the owner is deleted or erased in KyIdentity, the mailbox passes to the member
  with the oldest active Mail account.
- **A disabled owner** (in KyIdentity, or deactivated here) keeps the mailbox, and nothing changes
  for the members (owner decision of 2026-12-23): they go on reading, and mail to its address goes on
  arriving, sealed to them and to the owner, who finds it when they are back. The owner themselves
  can do nothing meanwhile, and nothing goes out from the mailbox. The same holds while Mail is
  switched off for the owner alone (a pause).
- **It stays open while one member has access.** While the only ones left are paused, new mail waits
  at its sender (451) and accepted mail is stored. With nobody left it closes as any other mailbox
  of a disabled account. So a suspension that an older KyIdentity reports person by person changes
  no owner and leaves nothing open; a suspended or closed org closes the mailbox in any case.
- **A paused member** isn't gone, but isn't given a mailbox while somebody else is there.
- **Members** are native accounts of the owner's org who are not being erased. The administrator
  role gives no preference: it belongs to staff, who have no mailbox.
- **Nobody to take it:** it waits with its deleted owner and passes on as soon as a member is
  enabled or un-paused, or staff add a member. An erased owner's mailbox passes to a member who is
  only disabled and waits there. With no member at all it is erased with its owner.
- **The former owner** stays in the list as an ordinary member, so they can go on reading if they
  come back. That can make the list one longer than the limit. After a restore that took the list
  away they are not put back.
- **Queued mail** names the account that queued it (`OutboundJob.Account`) and goes out only while
  that account owns the mailbox. After a hand-over the former owner's automatic answers and other
  waiting messages are dropped, and scheduled ones become drafts in the mailbox when they are due.
- **An erased owner** gets no read grants, and those from an earlier hand-over are deleted. The
  erasure's final check counts them (`shared_reads`) in every shared mailbox of the org.
- **What stays the same:** the address and its generation, the mail, routes and the storage's
  identity. All of them are bound to the founder in the ledger row, which never changes.
  The current owner is one `meta` row, `handover:<mailbox ID>`. Whether it is kept for the members is
  another, `kept:<mailbox ID>`. A directory event decides both anew for the mailboxes its person
  owns or may be a member of, and a change of members for its mailbox, always with the same few
  statements (`SharedMailboxes.Look`). The worker's pass each minute looks again at every shared
  mailbox: an error can have kept one that nobody has access to, or left one closed that should be
  open. Staff who switch a mailbox on again have it looked at then. An account that the directory
  never described owns none that is kept, and one whose owner has no account here has no members.
- **Order.** The directory event that ends the access also passes the mailbox on, in one ledger
  write. What happens is decided under the directory fence before that write's transaction opens, so
  no transaction waits for a second one. Before that, everything outside the ledger is only checked (`Ready`): the audit log, the
  mailbox, and its documents and their new owner. If one of them fails, the mailbox stays with its
  owner, open for its members, and an erasure does not start: it looks at all mailboxes before the
  first one passes on. The same ledger write notes in `passed:<mailbox ID>` what is still owed. Then,
  under the same directory fence, the documents get their new owner, the former owner joins the
  member list and gets read grants (an erased one is taken off it instead), and the audit entry `mailbox.hand_over` is written with the
  opaque IDs of the mailbox and both accounts; then the note goes. Each step can be repeated. After
  a crash or an error `finishHandOvers` finishes it after the next org poll. Other directory events
  don't try it, so one mailbox that is stuck slows nobody else down. Until then the new owner has the mailbox, but it can't pass on again, nobody can
  change its members, and neither its new nor its former owner can be erased: their erasure tries
  it first, marks it as an erased person's, and if it still can't be finished the log and
  `purge-status` say what the erasure waits for. An erasure passes the
  mailboxes on and finishes that under the directory fence before it records what it will delete, so
  a hand-over, an erasure and a change of members cannot cross. As a second guard a purge
  deletes the documents of the mailboxes in its own list only.
  Once it is recorded, its list stands: nobody can take over or be added to a mailbox in it.
  After a restore nobody can know from the database who was a member last. While the restore hold
  stands, a mailbox without a saved member list therefore stops its owner's erasure, and the log
  names the mailbox, until staff save a list. An empty list means nobody. When the hold is released,
  the rule runs once for every mailbox. A deletion that only the
  signed evidence of a recovery run reports counts like the directory event: the run's repair
  records it on the account, and the mailbox passes on in that repair or when the list is saved.
- **What waits for the owner.** Their rules still sort arriving mail. What the poller does later for
  an account (labels, notifications, mail stored without a key) waits until they are back.
- **Reading.** Mail sealed to the members opens for the new owner as before. Mail encrypted to the
  former owner alone stays in place, and the web client says "Encrypted for people who no longer
  have access to this mailbox".

## What ships in this PR, and what is left

The fan-out core, the membership store, the admin routes and the tests ship here (see "As
built"). These are still to do before shared mailboxes are usable by members, and are the next PR:

1. **Member access (built in the follow-up).** `GET /api/mailboxes` lists an active membership
   as `shared`. Dedicated reads using `X-KyPost-Mailbox` check both native accounts, same-org
   membership and a durable grant written only for recipients actually included by the seal.
   Owners' routes and permissions are unchanged. Existing ciphertext with no grant stays
   owner-only until a backlog grant is built; replacement of ciphertext invalidates old grants.
2. **Backlog grant and "re-encrypt for current members"** in the web client, reusing the
   key-rotation re-encryption flow (`frontend/src/api/pgpReencrypt.ts`) with the current members'
   keys, which a member route returns.
3. **The backlog sweep fan-out.** `Poller.sealBacklog`, which seals keyless-era mail once the owner
   has a key, still seals to the owner only. It must seal to the members too.
4. Native clients (Android, Mac, Linux) list shared mailboxes once member access exists.

## How it is tested

- `TestIncomingSealFansOutToMembers` (processor): the owner and two keyed same-org members can
  each decrypt the message. A member of another org, a keyless member and a deleted account
  cannot, or are skipped. After one member leaves, a new message no longer opens with their key.
- `TestIncomingSealSkipsMemberKeyThatCannotEncrypt`: a signing-only member is left out and the
  owner still decrypts. `TestIncomingSealReadsMembersBeforeHoldingTheOwner`: the owner's key can
  change during the member lookup, so no owner hold is live there.
- `TestIncomingSealLeavesOutAMemberOfAnotherKeyVersion`: a v4 owner and a member holding only a
  v6 certificate; the owner still decrypts.
- `TestMailboxMembersConcurrentReplace` (tenancy): two concurrent replacements never leave a
  mix of both.
- `TestMailboxMembersCap` (tenancy): 21 members are refused; the list replaces atomically.
- `TestAdminMailboxMembers` (api): single mode answers 409, and in multi mode an other-org member,
  the owner and a non-native account are refused with `invalid_member`.
- Single mode: the existing seal tests pass with a nil member lookup.

## As built

- `tenancy/members.go`: `mailbox_members`, `MailboxMembers`, `SetMailboxMembers`,
  `MaxMailboxMembers`; purge and inventory coverage beside `import_leases`.
- `processor/incoming_seal.go`: `IncomingSeal(…, members)`, `memberKeys` (one short hold per
  member) and `sealTo` with several recipients and the v4 fallback; `pgpmail.EncryptStoredMIME`
  takes further keys.
- `app`: `mailboxMembers(tenancyDB)` passed to both seal installs (nil in single mode).
- `api/shared_mailbox_handlers.go`: the two routes.
- With the member-read follow-up: item 1 is built; items 2–4 remain.
