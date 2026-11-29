# Sealing inbound mail at the edge, design

Date: 2026-11-29. Status: proposed. An amendment to the incoming-encryption contract in
[E2E_PGP.md](../../E2E_PGP.md#native-mail-encrypted-at-import-required) (merged in #772 and
#777). The build is a follow-up PR stacked on this one; see "As built".

Owner decision of 2026-11-29: in multi-tenant mode, inbound mail is encrypted to the owner's key
**at the edge, before launch**, not to an interim per-cell key. Plaintext never reaches
PostgreSQL, its WAL, the standby or a backup. It exists only in memory, while the scanner, the
rules, Junk and the classifier run. Accounts without a key keep the 2026-11-28 rule (stored as
received until a key exists, then the backlog sweep seals it), but that plaintext must stay out of
the WAL as well.

Cited specs: **RX** is the hosted receiving tier (`2026-11-21-hosted-receiving-tier-design.md`),
**RW** the receiving worker in each cell (`2026-11-28-receiving-worker-cells-design.md`) and
**MH11** object storage for message bodies. "Unverified" marks anything not run.

## Why the import-time seal is not enough on PostgreSQL

The 2026-11-28 contract seals at import: `ingress.Store.Accept` commits the received bytes to
the receiving buffer, and the importer seals them on the way into the mailbox. On SQLite the
buffer runs with `secure_delete` and a truncating checkpoint, so archived bytes are zeroed. On
PostgreSQL, which every hosted cell uses, the buffer is the `kypost_ingress` schema. RX answers
`250` only after that commit, and a commit is WAL first. So each message is written to the WAL,
streamed to the synchronous standby and kept in WAL archives and base backups, and its dead
tuple lives until VACUUM. Deleting the row afterwards cannot reach any of those copies. The seal
has to happen before the first durable write.

## The edge, per cell

RW makes each cell's receiver the MX host: Maddy plus the `kypost-server receiving bind|accept`
helper. The helper holds nothing (RW "Fail-safe"): it streams `accept` over pinned hybrid mTLS to
a replica of the recipient's cell, `receiving serve --tls`, and that replica runs
`receivingRuntime.accept` and commits the buffer. That replica is the edge. It already has, in
memory and before any write:

- the message, read once with its 30-second deadline (`readReceivingMessage`);
- the delivery's frozen bindings from `bind`: issuer, subject, mailbox and address generation;
- the accounts store, so the owner's key, and the org of each owner (`tenancy.SubjectOrg`);
- the rspamd scan (`scanReceivingSpam`), which runs before the commit already.

So the seal goes into `commitAccept`, between the per-mailbox admission checks and the buffer
write, under the same directory, users and quota fences. The MX host never sees a key and never
writes mail. Nothing changes on the wire between the MX host and the cell.

Single-tenant mode does not change. Its buffer is SQLite with `secure_delete`, or a PostgreSQL
install the operator runs and backs up for one owner; it keeps the import-time seal and its
golden tests byte for byte.

## What the buffer stores

One sealed copy per bound mailbox, never the plaintext:

- A new table `sealed (gateway, id, mailbox, raw, kind)`, keyed by delivery and mailbox, with
  `ON DELETE CASCADE` from `deliveries`. Every archive, discard and purge that deletes the
  delivery deletes its copies in the same transaction.
- `deliveries.raw` stays NULL for an edge-sealed delivery. `deliveries.digest` stays the
  SHA-256 of the received bytes, so exact `accept` replays, the tombstone and the mailbox receipt
  match as they do today. (The digest is already stored for every delivery and tombstone; it
  confirms a guess of the exact bytes, nothing more.)
- **`kind = owner`:** the copy is `pgpmail.EncryptStoredMIME` to the owner's incoming key,
  exactly the bytes the import-time seal would have stored (`processor.IncomingPublicKey` picks
  v6 or v4). The importer stores these bytes unchanged.
- **`kind = org`:** the owner has no usable key. The copy is the received bytes under AES-256-GCM
  with the owner's org data key (the MH11 key that seals object bodies, `vol.OrgKey`), bound to
  `(gateway, id, mailbox)` as associated data. The data key is stored wrapped by the volume master
  key, which never enters PostgreSQL. So PostgreSQL, the WAL, the standby and the backups hold
  ciphertext, and only a process that also holds the master key can read it: the same standard
  as message bodies in object storage.
- One copy per mailbox, not one OpenPGP message to every recipient: a shared message would list
  every recipient's key ID, including Bcc recipients and other orgs.

Aliases of one mailbox share its copy. Copies are written inside the one admission transaction,
one row at a time, so memory holds one plaintext and one copy at once. The payload budget counts
copy bytes: `admitPayload` and `HeldBytes` add `sealed.raw`.

## Key lookup and pinning

- The seal reads the owner's key under `users.HoldIncomingKey`, from the account that call
  returns, and ends the hold as soon as that copy is sealed. A key replacement or deletion while
  the key is read and used is refused with 409 (the incoming key fence, unchanged), so a copy is
  sealed to the owner's key as it was at that moment. A delivery holds at most one key at a
  time: in table mode each hold is a PostgreSQL session from a pool of 32, and holding one per
  recipient until the commit would let one delivery to many owners exhaust it.
- From then on the copy is pinned: it lands in the mailbox sealed to that key, like a message
  the mailbox committed a moment before a key change. The milliseconds between the seal and the
  buffer commit are no different from the time it waits in the buffer. The key lifecycle already has to keep such
  mail readable (PGP_KEY_LIFECYCLE.md); buffered mail adds nothing new. The OpenPGP ciphertext
  names its key, so nothing else is stored.
- An `org` copy is not pinned to a key. At import the importer opens it in memory, checks its
  digest, and stores it through the normal seal, so an owner who has made a key since the edge
  gets it sealed then.

## Fail closed

Every failure before the commit is a refusal, and the sender retries. Nothing is stored in
plaintext on any path.

- The owner's account or org cannot be read, the hold times out, the key cannot be used, or the
  org key cannot be read: `451`, nothing written.
- A sealed copy larger than the mailbox's message limit (armor adds about a third) is refused
  like any message over a mailbox's limit (`errMailboxMessageLimit`, a temporary refusal today),
  and nothing is written. The import-time contract quarantined such mail with its bytes; at the
  edge that would store plaintext, so it is refused instead.
- **Incoming encryption cannot be turned off in multi-tenant mode.** The policy is install-wide,
  so in a shared install `off` would be one staff decision for every org. In multi mode the API
  refuses any policy other than required/required (`409 multi_tenant_policy`), and every reader of
  the stored policy (`state.IncomingEncryptionOff`, the API's `encryptionPolicy`) reads
  required/required whatever is stored. Hard-coding the read is stronger than refusing to start:
  no stored value, restored or hand-edited, can relax it, and a cell never stops over it.
- **A missing seal is an error in multi mode.** `mailbox.Store` stores received and imported mail
  only through an installed seal; with none installed, a multi-mode store refuses
  (`mailbox.ErrNoSeal`) instead of storing as received. Tests that want plaintext install an
  explicit no-op seal.
- A delivery whose owner the edge cannot name has no copy and is never written. RX and RW never
  bind without an owner in hosted cells; the hosted Cloudflare profile, which can quarantine an
  unresolved binding with its bytes, is single-tenant only (RW "Cloudflare becomes optional").

## Rules, Junk and the classifier

The owner's rules, Junk and the classifier read plaintext, so they run at the edge, in memory,
before the seal, and the result travels as a `mailbox.Verdict` next to the copy. That is the
#777 contract with the call moved from the importer to `accept`. It needs the sorter installed in
`receiving serve`, which today runs no poller. That is KyPost H2 (multi-mode sorting), a separate
Stage 2 PR stacked after this build. Until it lands, multi mode files edge-sealed mail in INBOX
with the fallback label, which is what multi mode does today (H2). Single mode keeps sorting at
import.

The verdict holds results only (folder, read flag, labels, decision label), never text, so it can
be stored beside the copy without weakening the seal.

## Accounts without a key

Plaintext for a keyless account must stay out of the WAL, and the server must still read it:
the owner accepted plaintext until a key exists, and the web client shows it. So the server keeps
it encrypted at rest under a key PostgreSQL does not hold.

1. **The buffer (this build).** `kind = org` above.
2. **The mailbox (a follow-up PR, proposed here).** A keyless account's received mail in multi
   mode is stored as an object body whatever its size (MH11 puts only bodies over
   `ObjectThreshold` in object storage today), and the row keeps the sealed placeholder subject,
   as a sealed message does. The client reads the real subject from the body, as it does for
   sealed mail. Routing headers (From, To, Cc, Date) stay in the row, which is the metadata a
   sealed message keeps outside its encryption too. The derived stores the poller writes from
   plaintext (the mail cache's subject, decision history, content previews) follow the sealed-mail
   rules for such mail. When the owner makes a key, the backlog sweep seals the message and deletes
   the replaced object at once rather than tombstoning it (KyPost M7).

What cannot be done: crypto-shredding one account's keyless mail. The org data key is per org, so
until the sweep, the mail is as readable as any other body of that org to a process holding the
master key. That is the accepted cost of "plaintext until a key exists".

## Migrating what is already stored

No hosted cell has customer mail: multi mode starts only in the `kye2e` test build (KyPost C1).
So the migration is for test and qualification cells.

- The importer keeps reading `deliveries.raw` for a delivery without copies, so pending plaintext
  deliveries from before the upgrade still import and are sealed at import.
- Once those have drained, the cell runs `VACUUM (FULL)` on `kypost_ingress.deliveries` to drop
  the dead tuples, and the operator discards every base backup and WAL archive taken before the
  upgrade. The PostgreSQL backup design (plan D12) starts its retention from that point.
- Mailboxes already holding keyless plaintext rows are migrated by the follow-up PR above.

## How it is tested

- On PostgreSQL, accept a message for a keyed owner and a keyless owner and then scan the
  database for a marker string in the body: `kypost_ingress` rows, `pg_wal` segments (read from
  `pg_ls_waldir` with `pg_read_binary_file`, which the test role may run on its throwaway
  container) and a `pg_dump` of the schema hold no marker. Mutation: commit the plaintext as
  before and the scan finds it.
- The importer stores a `kind = owner` copy byte for byte and decrypts a `kind = org` copy into
  the normal seal.
- Multi mode: the policy PUT is refused, a stored `off` reads as required, and a store without a
  seal refuses received mail. Each with its mutation.
- Single mode: the existing receiving and import tests pass unchanged.

## As built

The build PR (stacked on this spec) ships the buffer, the fail-closed rules and the tests:

- `ingress.Store.AcceptSealed` and the `sealed` table (`ingress/sealed.go`); the multi-mode
  edge in `receivingRuntime.commitAccept` and `sealCopies` (`app/receiving.go`), which sizes
  each copy as the mailbox stores it (`ingress.CopySize`); the importer
  through `Delivery.importInto`, which every import path (`ImportMailbox`, `Import`,
  `Release`) uses; `mailbox.SealFor` and `mailbox.ImportSealed`; `vol.SealOrg`/`OpenOrg`
  with the opener installed beside the object-body placement (`app/objects.go`).
- Policy: `state.IncomingEncryptionOff` and `Server.encryptionPolicy` read required in multi
  mode, and the PUT answers `409 multi_tenant_policy`. An unreadable tenancy mode counts as
  multi.
- `mailbox.ErrNoSeal`.
- Tests: `TestEdgeSealStoresOnlyCopies` (ingress, SQLite and PostgreSQL with the WAL scan),
  `TestEdgeSealMultiAccept`, `TestEdgeSealKeylessNearTheLimitImports`,
  `TestEdgeSealQuotaCountsTheCopy`, `TestEdgeSealHoldsOneKeyAtATime` (app),
  `TestMultiTenantEncryptionPolicyIsFixed` (api), `TestNoSealRefusesInMultiMode` (mailbox).

Keyless mailbox rows at rest (the follow-up PR, stacked on the build): in multi mode, where
every store has object bodies, `mailbox.Store.append` sends a keyless owner's received or
imported mail to object storage whatever its size (`stash`'s `always`) and seals the subject
column under the same org data key (`vol.Object.SealField`, bound to the mailbox's body prefix;
stored as `kyorg1:` + base64). `List`, `metadata` and `unreadAfter` open it, so clients see the
real subject and nothing changes on the wire. This replaces the placeholder subject proposed
above: a plaintext message with a placeholder subject would read wrong in every client. A
received subject that only looks sealed and does not open is shown as stored. Test:
`TestSealKeylessMultiKeepsRowsCiphertext` (mailbox; SQLite files, and on PostgreSQL every
`messages` row and every WAL segment). Not changed: the derived stores. Multi mode runs no
sorting today (H2), and the edge sorter must follow the sealed-mail rules when it lands. Also
not changed: the backlog sweep tombstoning the replaced object (M7), and mail stored before
the upgrade, which stays in its rows until the sweep seals it.

Still to do: sorting at the edge (H2, Stage 2) and the migration steps, which are operator
runbook steps for test cells.
