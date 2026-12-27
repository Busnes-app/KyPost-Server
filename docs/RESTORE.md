# Sealed backup and restore

Configure backups on **Server → Backup**. Pair with KyRecovery using its one-time
six-digit code, or paste the suite public key and k-of-n from its ceremony page.
Compare the key fingerprint out of band. The pin is write-once; unpair removes the
URL and token but keeps the key, receipts and local copies. A KyRecovery admin must
separately revoke the token. Products cannot download from KyRecovery.

On Postgres a capsule holds the same SQLite members as on SQLite: each database is exported
from its own snapshot. Restore with the database variable set loads them into an empty
Postgres database after the holds below; see [restoring into Postgres](RUNNING.md#restoring-into-postgres).
The load checks every table's row count and content digest before it commits. A restore
also clears what belonged to the old deployment's running processes: every session and
revocation mark, one-time sign-in step, rate-limit window, registered replica, import job,
the shared-settings fingerprint, the replica volume ID and the SSO epoch. Spent CAPTCHA
challenges and replay IDs still inside their window are kept (they only refuse a replay);
expired ones go. Every existing hold, revocation and fence below still applies. A pinned
recovery key whose `recovery.pub` is missing from the capsule is refused before anything is
loaded; a pin restored without its sealed record is recorded from `recovery.pub` at the
first start. Sign in again after the restore; the first replica start records new volume
IDs and settings.

A hosted snapshot also receives a **24-hour outside-sending hold from restore time**.
The snapshot cannot include deliveries made after it was taken, so its old counters
cannot safely grant more outside sending. Messages remain queued without spending
transport attempts; raising the operator ceiling does not bypass the hold. The budget
status reports `holdUntil`; expiry is checked against the shared clock, without a timer.
This does not release other native recovery holds, affect receiving or Krotri-only mail,
or add a sending restriction to self-hosted restores. Existing hosted restore/startup
qualification gates remain in force.

Set `KYPOST_BACKUP_DIR=/kypost/state/backups` for local copies on the existing volume,
or mount a separate writable host directory outside the data roots. Backups on the
same disk do not protect against disk loss. Retention defaults to seven own-prefix
capsules; other applications' files are left alone. The interval defaults to 24h;
the UI overrides it without restart (0 off, otherwise 15 minutes–366 days).

A backup seals once, then attempts local delivery and the paired KyRecovery deposit.
Inspect the result and receipt; a remote failure can leave a successful local copy,
and a local failure does not cancel the remote attempt. Uploads are bounded to 16
minutes. Browser disconnects do not cancel uploads; deployment shutdown allows them
to drain separately after the normal 20-second HTTP grace; unrelated requests do
not get the extended backup deadline. Supervisor stops API and daemon groups
sequentially, with 1,000 seconds allowed for each; Compose therefore allows up to
36 minutes overall. Idle services exit promptly. External orchestrators must
provide the same shutdown budget; a shorter forced stop can interrupt deposits.
Reverse proxies may need a matching response timeout. The process lock rejects
competing operations rather than queueing them behind an upload.

For a LAN destination, explicitly set `KYPOST_BACKUP_ALLOW_PRIVATE_RECOVERY=true`.
HTTPS remains mandatory; redirects, loopback and link-local destinations are refused.
The setting admits private/CGNAT destinations and is recorded on pairing audit rows.
If a private hostname needs a LAN resolver:

```sh
KYPOST_DNS=192.168.1.1 docker compose -f docker-compose.yml -f docker-compose.lan-dns.yml up -d --build
```

This resolver also sees IMAP, SMTP and WKD lookups. Verify container DNS with
`docker inspect KyPost-Server --format '{{.HostConfig.Dns}}'`.

## What a capsule carries

[Forwarding](FORWARDING.md#after-a-restore) restores preferences, rules and recent outcomes, not send authority. Capsules and bulk mail snapshots exclude queued ciphertext and the operator’s `forwarding.json`; older snapshots are fenced before publication. Pending originals can still file locally.

- Encrypted domain relay configuration and its matching dedicated master key. Collection and drills decrypt the collected bytes and check the historical domain/issuer binding. A missing or corrupt key refuses backup; see [relay recovery](DOMAIN_RELAY.md#storage-recovery-and-activation).

- Configuration and accounts, including opaque client-wrapped PGP keys.
- An IMAP import started in the 10 minutes before a backup: its grant row (PostgreSQL) holds the
  provider password sealed under `SECRET_DIR/imap-import.key`, and the capsule carries both. A
  restore clears the row, so it is never used again; anyone holding the capsule and the kit
  could open it.
- Deployment secrets in SECRET_DIR, including totp-secret.key, which seals the
  KyRecovery token under a distinct derivation label. Never replace this key.
- Install-wide and per-user state.db snapshots including committed WAL rows,
  address books and other persistent state. Native-device secrets are in the
  per-user databases. Capsules retain historical device/subscription evidence, but restore revokes those of every native mailbox and of every account that signs in through KyIdentity before publication; a local account keeps them. Pending encrypted pickup messages are included.
- Scheduled mail (install-wide state.db, sealed under `SECRET_DIR/scheduled-send.key`;
  without that key it cannot be opened). Restore returns every waiting message to
  Drafts with the reason "restored from a backup" and marks interrupted ones
  uncertain, because the original server may already have sent them.
- AI agent tokens (install-wide state.db). Restore revokes every one before
  publication: the backup may hold tokens the user has since revoked. Users
  create new ones under Security → AI agents.
- Internal mailbox.db and ingress.db snapshots inside the collected roots (or,
  with `KYPOST_BULK_BACKUP_REPOSITORY`, the [bulk manifest](#mail-bulk-backup) naming them),
  including committed WAL rows and exact stored MIME/receipt data. Mailbox snapshots also preserve encrypted outbox intent, claims and Sent receipts; nonempty queues require the matching relay profile/key and additive verification recipe. Native
  reception and provisioning are opt-in qualification paths; public reception remains unavailable.

- Continuous Cloudflare receiving credentials (`cloudflare-receiving.json`) and
  the `cloudflare.db` snapshot (published tables and the pickup ledger). The
  host-local `cloudflare-receiving.host.json` is not collected, so a restored
  instance starts fenced and contacts no Worker until an operator confirms
  `receiving cloudflare takeover`; see
  [continuous Cloudflare profile](RECEIVING_SETUP.md#continuous-cloudflare-profile).
  If compromise prompted recovery, re-bootstrap through the Cloudflare account
  as described there instead of taking over with the restored credentials.
  Take over promptly: mail waiting in R2 under a table newer than the backup
  arrives quarantined as unresolved, and an administrator releases it to the
  address's current owner or discards it
  ([quarantine release](NATIVE_PROVISIONING.md#quarantine-release)). A backup
  older than the last rotation cannot take over; re-bootstrap instead.

IMAP mail, rebuildable mailcache.json, Ollama model blobs, logs and runtime files
are excluded. Each database has a consistent snapshot; separate databases and JSON
files are collected sequentially, not as a transaction across the whole deployment.
For a quiescent recovery point, stop services and use the CLI export.

Native exports and drills now check historical ownership: users, issuer/subject
reservations, directory revisions, mailbox namespace/state, domain set and
receiving routes/frozen bindings must agree. Missing acknowledged storage,
orphan databases and foreign ownership fail closed. Outbox checks decrypt frozen bytes, verify quota/claim/Sent consistency and refuse orphan claims or partial queue schemas; historical evidence grants no replay authority. Validation uses only the
collected/restored roots, never the original absolute ledger path. It does not
prove current external authority or freshness; consistent old backups can pass.
Native validation needs additional scratch space for the collected metadata and
databases. Without `KYPOST_BULK_BACKUP_REPOSITORY` the 64 MiB per-file and 256 MiB total
limits apply to mail databases too; oversized backups fail, naming that variable,
rather than omit mail. Native mailboxes have 5 GiB quotas by default, so set it
before they grow. A restored backup taken with older mailbox limits is raised to
the configured ones by `migrate-native` at the next start
([mailbox quotas](NATIVE_PROVISIONING.md#mailbox-quotas)). Keep
`KYPOST_MAILBOX_QUOTA_BYTES` unchanged while a native recovery repair is in
progress: a quota change between recording its evidence and completing the
repair voids the evidence, and a new challenge is needed. Rolling back to an
image older than mailbox quotas needs the backup taken before the upgrade: the
older image refuses the raised receiving-buffer limits. The limit applies to the consistent snapshot, including committed WAL rows, not just the main database file size. A small main file is therefore insufficient to predict whether a backup will fit. Automated mailbox/receiving capacity checks verify refusal without a local capsule or scratch leftovers and preservation of original committed probe data; they do not qualify domain-sized mail throughput.

Capsules carry the native domain set `native-domains.json` and the
`native-domain.json` tombstone, never the `*.v1-migrated` copies. Validation and
drills accept snapshots taken before the [storage format migration](#storage-format-migration)
(version-1 domain, ledger and relay) as well as after it, and the mixes a migration
crash leaves (a version-1 domain beside a version-2 ledger or relay). A version-2
domain beside a version-1 ledger or relay, or a ledger or relay without a domain,
is refused; a restored version-1
snapshot is migrated by `migrate-native` at the next container start, with the
restore hold left in place. Configuring a mail domain now also initializes an
empty native ledger, so restoring a deployment that configured a domain but has
no native accounts is held like a relay-only restore.

Native authority is stored in the per-account format (version 3,
[design](NATIVE_AUTHORITY_PER_ACCOUNT.md)): `native-authority.db` beside the
exact `sso-lifecycle.json` and `native-provisioning.json` stubs, beside a
version-2 domain set. Backups collect the database as a SQLite snapshot;
validation and drills open it read-only and refuse a schema that is not exactly
the built-in one, a failed integrity or foreign-key check, a group- or
world-readable or non-regular file, or any other mix (a version-2 file beside
the database, a stub without it). `*.v2-migrated` copies are never collected.
Restore fencing, qualification and the hold write a version-3 staging copy
through the store itself, offline, and leave every row in the database file (no
WAL) before publication. A version-1 or version-2 snapshot is restored as
before and converted by the next start's `migrate-native`, hold in place.

With several domains, validation checks each domain's proof format, that every
ledger address sits on a domain in the set (configured or retired), that the
relay's `domains` and `retiredDomains` are within the same set, and outbox jobs
against the relay's `domains ∪ retiredDomains`. Retired domains keep their
address records, so a snapshot taken after retirement, and historical jobs and
bindings on a retired domain, still validate.

Version-2 receiving routes and bindings are checked against each address's
`history`: a route or binding to mailbox `m` at generation `g` is valid only if
some history entry `i` names `m` with `history[i].generation ≤ g <
history[i+1].generation`, or `i` is the last entry and `history[i].generation ≤ g
≤ generation`. A snapshot taken after an alias was released and reassigned
therefore validates (its old route and bindings fall in the old owner's
interval); one bound outside every interval is refused. Every alias and reserved
address must be canonical and on a known domain. Version-1 snapshots keep the
primary-address check. Ledgers written before per-address generations have their
generations raised to the owner's directory revision when loaded, so their
routes and bindings validate unchanged. The recovery authority digest includes
every address record, so any alias add, release, reassignment or state change
invalidates an outstanding recovery challenge: reissue it afterwards.

Extra mailboxes (`$STATE/mailboxes/<mailboxID>/`) are collected like the rest of
STATE_DIR. Validation requires each to belong to a published native user's
subject, carry an `mbx-` ID that is no user's, share the owner's state root and
limits, match its manifest and keep a mail-only `state.db`: any device,
notification, pull-notification or subscriber row refuses the snapshot. Storage
is checked per mailbox root, so a mailbox database under the wrong root, or an
unknown one under either, is an orphan. A mailbox reserved but not yet prepared
(an interrupted creation) carries no storage and still validates. The recovery
authority digest includes extra mailbox records (owner, state, storage), so
creating, disabling or re-enabling one also needs a fresh recovery challenge.

The version-1 recipe remains compatible. Use this version of KyPost or newer to
check all three database names and the additive relay credential/authority recipe; older drills do not attest the new relay checks. A new integrity
check cannot recover WAL rows omitted from an older raw-copy native backup.

The collector refuses missing keys needed by stored encrypted data, symlinks,
unsupported special files, files over 64 MiB or a total payload over 256 MiB.
Secret-file overrides must use their canonical SECRET_DIR locations; VAPID and
TUNING_FILE overrides must be inside collected roots, even when missing. A missing
optional TUNING_FILE inside CONFIG_DIR, SECRET_DIR or STATE_DIR does not block
backup: the default container falls back to its bundled prompt.
Restore into the original configured
root paths or update embedded paths before starting.

Keep a separate protected copy of the operator's `.env`, compose overrides and
external TLS files. Environment-only credentials (for example PAIRING_SECRET,
relay keys and CAPTCHA credentials), DNS/network settings, and TLS mounts are not
captured. Restore them before startup. Client-protected PGP still requires its
owner's password/recovery material; a capsule does not bypass that protection.

## Mail bulk backup

Set `KYPOST_BULK_BACKUP_REPOSITORY` and every `mailbox.db` and
`receiving/ingress.db` goes to a restic repository (restic 0.16.0 or newer; the
image ships Debian's) instead of the capsule; the rest is sealed as before. Two
forms are accepted:

- `rest:https://user:password@host/path`, an append-only
  [rest-server](https://github.com/restic/rest-server) (`--append-only`, its own
  credentials). **Recommended.** A local repository is writable by KyPost, so a
  compromised container could delete snapshots; KyRecovery, by contrast, only
  accepts deposits. HTTPS is required; a query or fragment is refused. The URL
  reaches restic only in its environment; the Backup screen shows scheme, host
  and path with credentials masked. Restic failures are reported as a fixed
  diagnostic (wrong password, no repository, snapshot missing, unreachable…),
  never restic's own text, which can repeat the address or name mail files; run
  restic by hand for details.
- An absolute container path outside CONFIG_DIR, SECRET_DIR, STATE_DIR,
  `KYPOST_BACKUP_DIR` and `KYPOST_BACKUP_SCRATCH_DIR`, compared by path and by file
  identity, so a symlink or bind-mount alias of a data root is refused. Compose:
  mount a host directory at `/kypost-bulk`, owned by the container's `kypost`
  user, ideally on another disk. A path that is not a mount lives in the
  container's writable layer and disappears with the container; KyPost cannot
  detect that, so check `docker inspect` mounts.

- **Key and identity.** The first backup, with no key and an empty or absent
  repository, creates `private/bulk-backup.key`, runs `restic init` and records
  the repository ID in `private/bulk-backup.repo`. Both are sealed in every
  capsule. The restic password is the hex of the key, given to restic only in a
  minimal environment (PATH, HOME, TMPDIR, LANG). It is a dedicated key so the
  repository never depends on keys with other jobs: rotating or losing
  `totp-secret.key` must not strand mail. Refused, never re-keyed: an existing
  repository without the key; a key beside an empty directory (an unmounted
  mountpoint: a repository existed, mount it); a repository whose ID is not the
  recorded one; a non-empty directory that is not a repository.
- **Backup.** At the start of every run, under the backup lock, scratch left by a
  killed backup, drill or restore is deleted: it holds plaintext mail. Free space
  is checked first: the scratch filesystem must hold the mail databases and their
  WAL files and still keep 10% or 5 GiB free, whichever is larger; the error
  names the shortfall. `ingress.db` is snapshotted first, then each `mailbox.db`,
  streamed to `STATE_DIR/backup-scratch/bulk`, or to
  `KYPOST_BACKUP_SCRATCH_DIR/kypost-backup-scratch` (absolute, outside the data
  roots, the backup directory and the repository) when STATE_DIR is short of
  space. After the payload validates, one `restic backup --host kypost --tag
  kypost-mail` stores them from that fixed path, so runs form one series and
  restic reuses the previous snapshot. The capsule seals `state/mail-bulk.json`
  with the full snapshot ID and each file's path, SHA-256 and size, and its
  recipe declares the bulk snapshot. Any restic failure fails the whole backup.
  Server → Backup shows the snapshot of the last capsule that reached a
  destination; drills and exports do not change it.
- **Time.** A run, drill or export may take 16 minutes plus 10 minutes and a
  minute per 2 GiB of mail databases, at most 4 hours more. Shutdown still drains
  backups for only 16 minutes (the supervisor budget below): a run still going
  then is abandoned, leaves no capsule, and the next run sweeps its scratch. A
  reverse proxy in front of the Backup screen needs a matching response timeout,
  or use the CLI (`kypost-server deposit`, `backup-drill`).
- **Drills** restore the snapshot into drill scratch, re-hash it and run the
  usual database checks, so a drill reads all mail once.
- **Retention.** Nothing is pruned automatically. A capsule's snapshot ID cannot
  be read without opening it, so keep every snapshot newer than your oldest
  retained capsule (KyRecovery and local copies) plus a day. With an append-only
  rest-server, prune from the server side with its unrestricted credentials. For
  a local repository, with services stopped:

  ```sh
  restic -r /srv/kypost-restic \
    --password-command "sh -c 'base64 -d /path/to/private/bulk-backup.key | od -An -v -tx1 | tr -d \"[:space:]\"'" \
    forget --host kypost --tag kypost-mail --keep-within 400d --prune
  ```

  where 400d exceeds that age. `--password-command` reads the key file on each
  run; do not paste the derived password into a shell, history or
  `RESTIC_PASSWORD`. `--keep-last` and similar policies work too;
  automated tests check that `forget --keep-last 1` removes older runs.

Restore needs the same repository: the restore command reads
`KYPOST_BULK_BACKUP_REPOSITORY` (and `KYPOST_RESTIC_BINARY`, default `restic`). A
capsule whose recipe declares a bulk snapshot is refused before shares are read
when the variable is unset. After the capsule opens, restore checks the
repository ID against the sealed one, restores exactly the sealed snapshot with
`restic --no-lock restore --verify` into private scratch, re-hashes every file,
refuses missing, extra or mismatched files, trailing manifest data and a capsule
that already holds a mail database, and only then places them before ownership
validation and quarantine. A capsule naming a snapshot the repository lacks
fails; a capsule is never combined with another snapshot. `--no-lock` lets the
repository be mounted read-only:

```sh
docker run --rm -i --user "$(id -u):$(id -g)" \
  -v "$PWD:/restore" -v /srv/kypost-restic:/kypost-bulk:ro \
  -e KYPOST_BULK_BACKUP_REPOSITORY=/kypost-bulk \
  "${KYPOST_RESTORE_IMAGE:?set the recorded image digest reference}" \
  /usr/local/bin/kypost-server restore /restore/backup.kycap /restore/recovered
```

Do not prune while a restore reads the repository.

## Offline restore and native quarantine

1. Stop the deployment and retain its existing volumes. Take a separate copy before
   replacing anything. Download the capsule using a KyRecovery operator session, or
   use a local `.kycap`. Record its expected capsule ID, digest, time and key ID from
   the receipt; successful decryption alone does not prove freshness. Run
   `sha256sum backup.kycap` and compare it with the receipt digest before restoring.
   The manifest payload hash printed by restore is a different hash.
2. Run the same or a newer compatible KyPost binary against an absent target path:

   ```sh
   kypost-server restore backup.kycap "$PWD/recovered"
   ```

   Enter at least k custodian shares on stdin, one per line, then EOF (Ctrl-D).
   Never put shares in argv, chat or shared notes. A capsule with a
   [mail bulk manifest](#mail-bulk-backup) also needs its restic repository. Docker has no ENTRYPOINT; name
   the executable explicitly, use `-i` for stdin and mount a writable staging root.
   Set `KYPOST_RESTORE_IMAGE` to the recorded compatible image digest reference
   (`ghcr.io/busnes-app/kypost-server@sha256:…`), then run:

   ```sh
   docker run --rm -i --user "$(id -u):$(id -g)" \
     -v "$PWD:/restore" "${KYPOST_RESTORE_IMAGE:?set the recorded image digest reference}" \
     /usr/local/bin/kypost-server restore /restore/backup.kycap /restore/recovered
   ```

3. Compare the authenticated manifest summary with the receipt. Refuse stale,
   foreign-service, wrong-key or corrupted capsules. Extraction occurs in an
   owner-only sibling `.kypost-restore-*` directory. Failed extraction/validation
   retains it for inspection and prints no success summary. A native target must
   be absent; Linux publishes it atomically without replacement after validation,
   persistence of `state/native-restore-hold.json`, and quarantine of restored
   queued/retryable outgoing deliveries. Their encrypted contents and claim history
   remain retained; accepted/Sent and submitting/uncertain evidence is unchanged.
   Each quarantine attempt writes a fresh random UUID-v4 `epoch` in the version-1
   hold, including retries and failed validation. It distinguishes this restore
   from historical copies; it grants no recovery authority. An empty-epoch hold
   is persisted before random generation, so a fatal failure or returned error
   keeps staging held and unpublished. Future recovery
   evidence must bind a valid current epoch; retries invalidate earlier evidence.
   For every native ledger account with a source, including one whose user was
   not yet published, restore also atomically removes native device and
   browser push registrations and rotates the subscriber ID. Old device secrets,
   push-MFA approvers, enrollment acknowledgements and outstanding pairing tokens
   do not regain authority. Mail, pull-notification history and opaque wrapped
   keys remain retained. After the account/device fence, remove each native CardDAV app-password hash; failure leaves staging held and unpublished. The same goes for
   every account that signs in through KyIdentity and has no native mailbox, on every
   install: its devices, browser subscriptions, pairing tokens and CardDAV app password
   are removed, also from a `state.json` that a server from before `state.db` left. The
   install's own `state.json` loses them only if the administrator who would inherit it signs
   in through KyIdentity. Those of a local account are unchanged. An account whose KyIdentity link was revoked, for example by
   a change of identity provider, counts as local if it has a password of its own.
   After historical ownership and credential cleanup, restore atomically raises each published native subject’s existing directory ID-token cutoff to at least the current server time plus 31 seconds. This includes the accepted 30-second future clock skew; higher cutoffs and legacy directory entries remain unchanged. Earlier browser/device tokens are refused before grants. Wait for the cutoff interval to pass and obtain a new provider token after future recovery qualification. This does not prove fresh primary authentication or revoke local passwords/MFA recovery material. Missing authority or persistence failure keeps staging held and unpublished.
   Restore also rotates a separate mailbox reference generation, in every
   primary and extra mailbox, preserving the immutable encryption namespace. Native HTTP/notification references include
   this generation; old-generation or bare numeric references are refused.
   Corrupt generation metadata refuses publication; older snapshots without the
   table gain a fresh generation. See [reference qualification](NATIVE_RESTORE_REFERENCES.md).
   A failure leaves staging held and unpublished. As the last step, restore
   writes `state/native-restore-qualification.json`: the hold epoch and each
   native mailbox's new reference generation. It exists only when every earlier
   step succeeded, is never collected into backups and grants nothing by
   itself; release requires it to match the current hold, generations
   and an outbox with no queued/retryable rows. Device, CardDAV and token fences
   are proven by the marker's existence, not re-checked. Holds from older versions lack it:
   restore again with this version before release. See
   docs/NATIVE_RESTORE_RELEASE.md (#331). Legacy restores also
   accept an existing empty target. Occupied targets/files are never overwritten.
4. Native restores remain quarantined until an explicit
   [hold release](#releasing-the-hold), which is off by default.
   Preserve the hold file when copying volumes. Keep a separately provisioned legacy local recovery administrator: a restored native administrator cannot administer a held server. The authentication guard applies even with native feature flags disabled and either private native marker present. Refused MFA completion preserves TOTP/recovery material; held QR exchange preserves its nonce. Offline restore requires stopped services; admission checks do not cancel operations already admitted. Native password/derived login, pending MFA completion, SSO sign-in/step-up, existing session authority (including admin), QR key exchange, allocation, native runtime, local receiving and relay updates refuse a present
   or unreadable hold. Relay-only restores also persist this hold. Keep native workers stopped; manually deleting the hold
   does not qualify recovery. With services still stopped, copy `recovered/config/`, `recovered/private/` and
   `recovered/state/` into the corresponding retained/mounted volumes. Preserve
   owner-only permissions and set ownership for the runtime account. Restore `.env`
   and external dependencies. Recreate the container without deleting volumes.
5. Confirm readiness, the same recovery-key fingerprint and a new successful
   backup. Run `backup-drill` and inspect its SQLite, account and credential checks.
   Sessions are memory-only, so users sign in again. Test external mailbox access.
   Native mailbox/device access remains blocked by the restore hold. After future
   recovery qualification, each native device must pair and enroll again, and
   browsers must subscribe again. Repeating quarantine rotates subscriber IDs
   again while held; no device authority is reintroduced. Device-held private
   keys are not remotely erased. Push-only MFA may require the existing account
   recovery procedure before fresh pairing; restore does not disable MFA.

### Reading release status

`docker compose exec --user kypost kypost-server kypost-server restore status`
(run as the `STATE_DIR` owner) and `GET /api/admin/native-recovery/status`
(administrator) print the same JSON. Both change no state, take no locks and
run no DNS lookups; SQLite may create -shm/-wal companions beside mailbox
databases, which is why the CLI must run as the `STATE_DIR` owner. On an install that keeps
its documents in PostgreSQL the CLI reads the hold and the accounts there and
needs every provisioned key in `SECRET_DIR`. A hosted build has no `restore`
command; use the API, and [this procedure](OPERATIONS.md#after-restoring-a-hosted-database)
after its database was restored. Reads are not
fenced and can mix two moments, so status is advisory; the release re-checks
under its locks. Status shows reasons, never evidence, digests or nonces. `held:false` with `released:true` means a release completed: `resyncSubjects` lists active subjects whose directory row is older than the evidence, and `nextSteps` names the KyIdentity resync they need. `held:false` and `released:false` means there is nothing to release. Otherwise each
precondition of docs/NATIVE_RESTORE_RELEASE.md (#331) has `ok` and `reasons`:

- `P1` stored evidence verifies and repair completed within its evidence window
  (about five minutes after KyIdentity issued the export); `P2` the current
  authority still equals the repair's result and its barriers. A failure, or a
  window that ended, needs a new challenge, fresh evidence and repair.
- `P3` the qualification marker matches the hold, mailbox generations and an
  outbox with no queued/retryable rows; a missing marker needs a fresh restore.
- `P7` the marker predates the recorded challenge and every published native
  subject's token cutoff.
- `P9` flags a hold with no native subjects; its release path comes later.
- `checkedAtRelease:true` (`P4` floors, `P5` step-up, `P6` local-password
  administrator, `P8` fresh domain proof) can only be decided by the release
  itself; `P8` lists each domain's last recorded proof. While a repair in parts is running, `P3`
  and `P7` say it too: they read every mailbox, and come back when the repair is done.

`releaseEnabled` reports `KYPOST_NATIVE_RESTORE_RELEASE` (default off);
`cloudflare` is `live`, `fenced` or `error` when Cloudflare receiving
credentials exist. `nextSteps` lists what to do, in order. Status never removes
the hold.

### Releasing the hold

Off unless `KYPOST_NATIVE_RESTORE_RELEASE=true`; while pending qualification,
enable it only for a deliberate release. The signed evidence lives about five
minutes, so script steps 2–5 and run them back to back.

**A hosted cell, and a server with more than 256 people**, uses a
[run in parts](#releasing-a-hosted-cell-or-more-than-256-people) instead of the steps here.
People who left count too.

1. Sign in as an unlinked local administrator with a password session
   (not native, not KySignOn). Verify a mail domain's DNS record is published.
2. `POST /api/admin/native-recovery/challenge` (see the
   [protected procedure](NATIVE_RESTORE_AUTHORITY.md#protected-consumer-procedure)).
3. Export the evidence from KyIdentity for that nonce and subject list.
4. `POST /api/admin/native-recovery/evidence`, then
   `POST /api/admin/native-recovery/repair`.
5. `POST /api/admin/native-recovery/release` with `{authSecret}`; with the bundled
   receiver (Maddy) first stop the original host's receiver and add
   `"confirm": "original-host-decommissioned"`.

`200 {released:true}` renames the hold to `state/native-restore-released.json`.
The release deactivates non-native accounts whose subject the evidence shows
inactive, demotes non-native administrators the evidence shows without the
administrator role, signs both out, writes inactive subjects' directory rows
inactive, records release floors and raises the ID-token fences. Then run a KyIdentity resync
(not after a [run in parts](#releasing-a-hosted-cell-or-more-than-256-people), which began with one),
restart the container to start receiving, and take over Cloudflare receiving
explicitly if used. Quarantined mail stays quarantined; devices pair again.
A `409` lists the failed preconditions and keeps the hold; one reading
"interrupted" needs a new challenge, fresh evidence and repair (a run in
parts only a new statement: send the release again); a `503` wrote
nothing, so retry. `200` with `confirmed:false` means released but not yet
confirmed durable: repeat the request. A repeated request after success answers
`alreadyReleased:true`. Until the release only KyIdentity decides about the accounts linked to
it: changing their role or password, clearing their second factor, deactivating, reactivating,
linking and unlinking answer `409` (`restore_held`), and nobody new gets an account by signing in. Do not downgrade below this version
afterwards ([rollback](NATIVE_RESTORE_RELEASE.md#rollback)).

### Releasing a hosted cell, or more than 256 people

A run covers up to 10,000 people, in signed parts of 1,000. It has four hours from the challenge
to the release (`run.expiresAt`; `run.secondsLeft` counts down). With 10,000 people, plan for
about two hours; 2,000 take a few minutes. Measured with 1,050 people on one test
machine: `fence-restored-database` 22 seconds, one repair between 40 seconds and a bit over two minutes. When the time is over the run ends, the hold
stays and nothing has been opened: start a new run.

**Start at a quiet hour.** While step 2 queues the resync, about 9 seconds for 10,000 people,
sign-ins and token refreshes at KyIdentity wait, for every organisation, and fail after 5
seconds. Never use two connections at once.

You need a global administrator at KyIdentity and an administrator here:

- **Hosted:** a staff administrator who signs in through KyIdentity. There are no local
  administrators and no `authSecret`; leave that field out everywhere below. KyIdentity confirms
  four of the steps instead ([how](#confirming-a-step-on-a-hosted-cell)). A staff administrator who has a
  mailbox on this cell can't do it.
- **Self-hosted:** an unlinked local administrator with a password session, who sends
  `authSecret`, as [above](#releasing-the-hold).

Before you start, have ready:

- **The settings of the restored server**, all of them. A hosted server also needs
  `KYPOST_INTERNAL_ENCRYPTION` and doesn't start without it
  ([configuration](CONFIGURATION.md)).
- **The published DNS record of at least one mail domain.** The release checks it afresh, on a
  hosted server too.
- **The ID of this server's connection:** at KyIdentity, Administration › Suite sync › ⋯ at this
  server's connection › **Sign for a recovery** shows it. Compare the server's address beside it.
- **The fingerprint of the pairing secret:** the SHA-256, in hexadecimal, of the secret as text.
  Run this in KyPost's container, or with the same settings. It prints only the fingerprint, 64
  characters. If it also shows an error, the file wasn't read and the number is worthless:

  ```sh
  if [ -n "$PAIRING_SECRET" ]; then printenv PAIRING_SECRET; else cat "${PAIRING_SECRET_FILE:-${SECRET_DIR:-/kypost/private}/pairing.key}"; fi |
    sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | tr -d '\n' | sha256sum | cut -d' ' -f1
  ```
- **Your second factor, for every confirmation:**

  | Where | What needs one |
  | --- | --- |
  | KyPost | challenge, repair, release, and `confirm` if you need it |
  | KyPost, hosted | the members of each shared mailbox |
  | KyIdentity | the resync, each part, and each statement for the release |

  With 1,050 people, so two parts, that is three or four at KyPost and four at KyIdentity, and one
  more for each shared mailbox. An older KyIdentity asks for none before the resync.
  If KyIdentity says "Too many requests", wait a minute and a half and press Continue again.

On a hosted cell, the status asks for an "active local-password administrator" under `P6` and in
`nextSteps`. That is only for self-hosted servers; your staff administrator is right.

`GET /api/admin/native-recovery/status` shows at any time where the run stands
([what it says](#reading-release-status)). "The status" below means this answer. It reads every
mailbox, which takes about a minute with thousands of people: ask only every few minutes, and let
the proxy in front of KyPost wait two minutes for it.

**KyPost's steps have no page.** Make the calls in the browser's console, with the
[ready functions](#the-calls-in-the-browser) `step`, `look` and `file`; they also take care of the
confirmations. The examples below use them.

**KyIdentity's signed answers.** Steps 3 and 6 need them. At KyIdentity, a global administrator opens
Suite sync › ⋯ at this server's connection › **Sign for a recovery**, pastes one request, checks
what is shown and confirms. The dialog gives the answer to copy or to save as a file, ready to send
to KyPost. Send it unchanged. The answers hold names and addresses: keep them on your own computer
and delete them after the release. The routes behind the dialog, and the form of the answer for
your own tools, are in KyIdentity's `KYPOST_RECOVERY_EVIDENCE.md`.

After a restore KyIdentity usually shows this server's connection as `failing`. A run goes on
all the same: it uses evidence version 2. Version 1, for self-hosted servers with up to 256
people, is refused by KyIdentity until the connection works again.

**Hosted: confirm the members of the shared mailboxes before the release**
([how](#confirming-the-members-of-a-shared-mailbox)). The mailbox of an owner who was deleted since
the backup passes only to somebody on a confirmed list, before or after the repair. If the owner
was **erased** since then, the release is refused until the list is saved.

1. **Challenge.** `POST /api/admin/native-recovery/challenge` with `{systemId, keyFingerprint}`,
   self-hosted also `authSecret`: the ID of the connection and the fingerprint from above.
   Needs a confirmation. The answer has `run`: the `nonce`, `expiresAt`, and in `requests` one ready request for each part.

   ```js
   run = (await step('challenge', { systemId: 'ID', keyFingerprint: 'FINGERPRINT' })).answer.run
   ```
2. **Resync.** Paste the first request into KyIdentity's dialog, as in step 3, and press **Start the
   resync of this run** before you sign. Without it the release is refused: nobody would hear of a
   person who joined after the backup. "Resync directory" in the menu there doesn't count,
   because it doesn't name the run. Once for each run is enough.
3. **Parts.** Get each entry of `requests` signed, one at a time, and send the saved file as it is to
   `POST /api/admin/native-recovery/part`, in any order. This asks for no confirmation, but for
   the administrator's session. `run.missingParts` in the status names what is still missing.

   ```js
   copy(JSON.stringify(run.requests[0]))  // then [1], and so on: paste it into the dialog, sign, save as file
   await step('part', await file())       // choose the saved file
   ```
4. **People without a record.** `run.withoutRecord` lists people KyIdentity has no record of. A new
   person's first update can take a minute, so look again first. Give whoever should have Mail
   the app in KyIdentity. Confirm the others with
   `POST /api/admin/native-recovery/confirm` and `{nonce, people}`, self-hosted also `authSecret`,
   naming exactly the people listed. Needs a confirmation. They are paused, not ended: they can't
   sign in, their mail waits at the sender, nothing is deleted, and the next update that gives them the app opens them again. To end
   somebody's access for good, remove them in KyIdentity.

   ```js
   (await look()).run                                               // withoutRecord, missingParts, repaired …
   await step('confirm', { nonce: run.nonce, people: ['ID', 'ID'] })  // only if somebody is listed
   ```
5. **Repair.** `POST /api/admin/native-recovery/repair` with `{}`, self-hosted `{authSecret}`, needs a
   confirmation, answers `202` and goes on by itself, also after a restart of KyPost.
   `run.repaired` of `run.people` shows how far it is, and
   `run.failed` says why somebody could not be repaired; they are tried again every minute.
   The repair ends every session from before it, on a hosted cell yours too: a
   `401` in the middle means that your own account was just done. Reload the page to sign in again; the run goes on.
   Then paste the functions again and set the nonce again: it is "Recovery run" in KyIdentity's dialog, and in
   the saved file the `eventId` up to the point.

   ```js
   await step('repair', {})
   run = { nonce: 'NONCE' }  // after signing in again
   ```
6. **Release.** When `run.repairedAt` is set, get KyIdentity's statement the same way, for the
   request `{"version":2,"nonce":"…"}`. It is valid for 5 minutes, and your confirmation at KyPost
   falls into them, so have the second factor at hand first. Then send it: `POST /api/admin/native-recovery/release` with
   `{statement}`, self-hosted also `authSecret`, and on a server with the bundled receiver
   `confirm`. Needs a confirmation, also within these 5 minutes. The refusal
   says how many updates are still open and names the first 50 people. Wait and get a new
   statement. If an update can't arrive, `confirm` with that `statement` pauses the people of this
   run it names. Somebody who isn't in the run can't be confirmed: their update must arrive.
   The release first reads every mailbox and account once. With 10,000 people that can take some
   minutes, and at most nine. If your connection ends before the answer, look at the status: if
   the server is still held, send the release again. A mailbox or account store it can't
   read is named in the refusal and never left out: read the cause in the log and repair that store,
   or restore again.

   ```js
   copy(JSON.stringify({ version: 2, nonce: run.nonce }))   // into the dialog, sign, save as file
   await step('release', { statement: await file() })       // the file goes inside "statement"
   ```
7. **Start normally.** The server is released, but not finished. Stop KyPost, remove
   `KYPOST_NATIVE_RESTORE_RELEASE`, run `kypost-server accept-replica-config` once and start again
   ([the whole order](OPERATIONS.md#after-restoring-a-hosted-database)). Receiving starts only now.
   Self-hosted with a single container, removing the variable and restarting is enough.
8. **Look again after some minutes.** Whoever joined after the backup gets a mailbox by itself
   after this start: with 130 people it took seconds, with 1,050 not quite two minutes. A run in
   parts needs no second resync, because step 2 was it.

While the server is held, an administrator can't reset passwords. A hosted server has no such
route at any time and answers `404`; a self-hosted one answers `409` for accounts linked to
KyIdentity.

KyPost does with each person what KyIdentity signed:

| KyIdentity says | In KyPost |
| --- | --- |
| active | the account is open; the person signs in again |
| inactive with `access_ended`, or deleted | the access ends |
| inactive because the app is off, without a reason, or with a reason this version doesn't know | paused, nothing is deleted |
| no record | the release waits until an update comes or you confirm; then paused |

**Phones after a restore.** The phones of everybody with a mailbox on this server have to sign in or be
paired again: the restore removes them. It keeps a note of each for 100 days: the phone's ID, the hash
of its secret, the account, the KyIdentity sign-in it belonged to with the time of that, and the day.
A note lets nobody in. It only lets the server answer that phone:

| When | What the phone hears |
| --- | --- |
| while the restore hold stands | try again later |
| afterwards, if its person has access | sign in again; it keeps its mail |
| afterwards, if their access ended or they were deleted | erase the mail |

**One phone somebody removed after the backup is not told to erase its mail** when its person still has
access: KyPost no longer knows about that removal. Such a phone gets nothing new, but keeps
what it had already stored. So tell people to remove a lost phone again, in case it was
paired again since, and to erase it with the phone's own remote erase. The same is true for a phone
that was paired after the backup, and for one from a backup made by a version before this one that had
no place for the note.

#### Confirming a step on a hosted cell

Do everything from one browser, signed in to KyPost there, for example with `fetch` in its
console; the session belongs to that browser. Every `POST` carries the header `X-CSRF-Token` with the
`csrfToken` that `GET /api/auth/csrf` answers. Steps 1, 4, 5 and 6 need a confirmation:

1. Send the request. The first answer is `403` with `"error":"sso_step_up_required"` and a `challenge`.
2. `POST /api/auth/oidc/step-up` with `{"challenge":"…"}`, and open the `authorizeUrl` of the answer in
   the same browser. Sign in at KyIdentity again, with your second factor: a password alone isn't
   enough. The page then says "Identity confirmed"; a tab that a script opened closes by itself.
3. Within a minute, send exactly the same request again, byte for byte, with the header `X-Kypost-Step-Up` and the
   `challenge` in it.

You have 5 minutes for all three. A confirmation counts for that one request, once: to send it
again, or with another statement, start at 1. `401` means that your session has ended: sign in, then start at 1.

#### The calls in the browser

Open the console of a tab that is signed in to KyPost as the administrator, and paste this. It
sends nothing by itself. Reloading the page forgets it.

```js
post = async (url, body, more = {}) => {
  const { csrfToken } = await (await fetch('/api/auth/csrf')).json();
  const r = await fetch(url, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken, ...more } });
  const text = await r.text();
  try { return { status: r.status, answer: JSON.parse(text) }; } catch { return { status: r.status, answer: text }; }
};
step = async (name, fields, more = {}) => {
  const url = name[0] === '/' ? name : '/api/admin/native-recovery/' + name, body = JSON.stringify(fields), first = await post(url, body, more);
  if (first.answer.error !== 'sso_step_up_required') return first;
  const { challenge } = first.answer, start = await post('/api/auth/oidc/step-up', JSON.stringify({ challenge }));
  if (!start.answer.authorizeUrl) return start;
  if (!window.open(start.answer.authorizeUrl)) return 'The browser blocked the new tab. Allow it for this address and send the step again.';
  alert('Confirm in the new tab. Press OK here when it has closed or says "Identity confirmed".');
  return post(url, body, { ...more, 'X-Kypost-Step-Up': challenge });
};
look = async () => (await fetch('/api/admin/native-recovery/status')).json();
file = () => new Promise((done) => {
  const i = document.createElement('input');
  i.type = 'file';
  i.onchange = async () => done(JSON.parse(await i.files[0].text()));
  i.click();
});
```

- Each `step` answers `{status, answer}`. `200` is done, `202` goes on in the background, `409`
  gives the reasons, `401` means sign in again.
- `look()` answers [the status](#reading-release-status).
- After signing in, KyPost may show "Set up email encryption". Leave it: the console works there too.
- Self-hosted, add `authSecret` to the fields: `step('repair', { authSecret: '…' })`. The console
  keeps what you type, so clear it afterwards.
- For a server that uses [the steps for up to 256 people](#releasing-the-hold): sign
  `{"nonce":"…","subjects":["…"]}` from the challenge, and send
  `step('evidence', { ...await file(), authSecret: '…' })`.

#### Confirming the members of a shared mailbox

The restore takes every list of members away, because it can't know who lost access after the
backup. The report of `fence-restored-database` has the old lists under `sharedMailboxes`: `org`,
`mailbox` and `members`, all as IDs. There is no page for this; use the functions above.

1. Look up who the IDs are, for one organisation at a time:

   ```js
   org = { 'X-Ky-Org': 'ORG' }
   await (await fetch('/api/admin/mailboxes', { headers: org })).json()  // the mailboxes: addresses, and the owner as "user"
   await (await fetch('/api/users', { headers: org })).json()            // the people: "id" and "ssoUsername"
   ```
2. **Ask the organisation's administrator who should have access today**, by name. Don't save the
   old list unchecked: it may hold somebody whose access was taken away since the backup.
   Whoever is on the list can read new mail of the mailbox, and the member with the oldest
   account becomes its owner if the owner is gone.
3. Save the list. It replaces the whole list and leaves out the owner. Needs a confirmation.

   ```js
   await step('/api/admin/mailboxes/MAILBOX/members', { members: ['ID', 'ID'] }, org)
   ```

   If the owner is gone, the mailbox passes on at once: the answer may then name the former owner,
   and the look-up of step 1 shows the new one.

   An empty list, `members: []`, says that nobody else has access. **The mailbox of an erased
   owner is then erased too**, with its mail.
4. Note who confirmed it, and when.

**What the server says.** For an erased owner, KyPost's log says "an erasure waits: confirm who has
access to the mailbox, or that nobody has", with the mailbox's ID. The status doesn't name it. The
refusal of the release only says that KyIdentity has not been read in full since the restore. About
a minute after the last list is saved, KyPost goes on by itself.

#### Signing in again

**After `fence-restored-database` and after the release, wait about half a minute before signing in
through KyIdentity.** Both refuse every sign-in from before them, with about 30 seconds to spare for clocks
that differ. Whoever is too quick reads "your directory access changed. Sign in again". No access is
lost: signing in again a minute later works. The repair of your own account only ends your session;
sign in again right away. If it changed your role or access, a sign-in from before it is refused too.

Read the [pinned identity authority findings](NATIVE_RESTORE_AUTHORITY.md) before changing hold release: ordinary KyIdentity resync does not establish complete offboarding evidence.

The protected [held repair procedure](NATIVE_RESTORE_AUTHORITY.md#protected-consumer-procedure) reconciles fresh KyIdentity activity/roles and revokes native transport credentials while preserving the hold and retained mail/PGP data. Partial cleanup failure remains incomplete and requires fresh evidence after remediation. The release checks domain proof, receiver generations and restored-credential cutoffs; worker fencing and provider credential/relay evidence remain unqualified, which is why release is off by default. Release only through the route above; never remove the hold manually.
Replaying an already-applied directory revision is insufficient to repair
restored user access. An older database also rewinds message IDs while retaining
its namespace: the separate wire-reference generation rejects stale client
references without changing cryptographic bindings. Outbox recovery preserves interrupted/uncertain claims and quarantines restored
queued/retryable deliveries; a hold release never requeues them. Within about an hour after the release
they [come back to their senders](NATIVE_OUTBOX.md#messages-that-nobody-confirms), who read that a message
may have arrived all the same. See [outbox qualification](NATIVE_OUTBOX.md).

Private staging establishes the process-crash publication boundary, not whole-tree
power-loss durability: extraction does not fsync every restored file/directory.
Hardware fault qualification remains open. Preserve orphan preparation/restore
stages for inspection; deleting directories by prefix can erase mailbox data.
Rollback keeps services stopped and retains the original volumes and failed
staging; use a compatible binary, not an older writer that discards ownership.

Restore always revokes the device pairings and CardDAV app passwords of native mailboxes
and of accounts that sign in through KyIdentity: those people pair their phones and set up
calendar and contacts apps again. If compromise prompted
recovery, also revoke affected local-account devices through Security, revoke old KyRecovery tokens at KyRecovery and pair again to the
same key. For a file-backed pairing secret, stop services and remove
`/kypost/private/pairing.key` to generate a replacement on the next start; an explicit
PAIRING_SECRET must instead be rotated in `.env`. Rotate externally issued relay
credentials at their provider and update the matching protected configuration.
Never regenerate native-relay.key, imap-config.key or totp-secret.key: doing so strands encrypted data.

### The bucket is lost

For a hosted cell whose object storage is gone or can't be trusted any more, while a copy of the
bucket and backups of the database exist. The database and the files come back together: the files
from the copy into a **new** bucket, the database restored to a time that fits them.

**What a copy must have**

- Every object under the cell's prefix (`KYPOST_S3_PREFIX`), **with exactly the same key**. A
  message is sealed to its key, so a file under another name never opens. The prefix, the cell and
  the IDs in the key stay; only the bucket and the endpoint may change.
- `<prefix>/cells/` holds the messages, `<prefix>/restore/` the marks of the [start
  check](OPERATIONS.md#the-start-check-for-a-restored-database). Copy both.

**Which time to restore the database to**

Not later than the **start** of the last copy that finished. A message's file is stored before the
database names it, so everything the database knew when the copy began is in the copy. The end of
the copy is too late: messages that arrived meanwhile may be missing. An earlier time works too,
up to 30 days: KyPost keeps the files of deleted messages that long. Files of a person or an
organisation that was erased in between may be missing.

**Steps**

1. Keep every KyPost process stopped.
2. Create the new bucket like the old one: private, versioning on, old versions kept for 35 days
   ([object retention](STORAGE-AND-RECOVERY.md#hosted-object-retention)), and an app key that
   can't delete versions. KyPost checks at its start only that versioning is on. Read the other
   settings back yourself.
3. Copy the files into it, compare the number of objects and their sizes with the copy, and let
   the copying tool check its checksums.
4. Restore the database to the time above.
5. Set the new bucket and endpoint and run `kypost-server fence-restored-database`, as after
   [every restore of a hosted database](OPERATIONS.md#after-restoring-a-hosted-database). **The
   start check can't replace this here:** if the mark is missing from the copy, or isn't newer
   than the database's, KyPost would start as if nothing had happened.
6. Read `missingBodies` in its report before you run it again with `--confirm`: messages per
   mailbox whose file isn't in the bucket. The command doesn't refuse because of it. If nearly all
   are missing, the prefix, the cell or the bucket is wrong. If some are, look for them in the
   copy first. It looks only for the name; a damaged file shows when the message is opened.
   If `restoreSeen` is `false`, the mark is one of the files missing from the copy, or it isn't
   newer than the database's. Check that this is the restored database, then add
   `--without-restore-mark`.
7. Run `kypost-server accept-replica-config`, because the bucket is a setting that every replica
   must share.
8. Start KyPost and [release the cell](#releasing-a-hosted-cell-or-more-than-256-people).

**Afterwards**

- A message whose file is missing counts as lost after about an hour and opens again as soon as
  the file is back under its key. If no older message of that mailbox can be read, nothing counts
  as lost and the mailbox takes no new mail until a file is back; the log says so every hour
  ([lost message bodies](OPERATIONS.md#lost-message-bodies)).
- Files that are newer than the database belong to no message. They do no harm and are deleted
  after 30 days. Mail that arrived after the restored time can't be brought back from them.
- Until the release, KyPost still deletes files that were already due, and the files of
  organisations that the database lists as deleted. It only hides them; the bucket keeps them for
  35 days.
- The 35 days start anew: versions from before the loss are not in the new bucket.

Rehearsed with a few messages, copied with `rclone copy --checksum` into a new bucket after the old one
was gone, and with a cell of 1,050 people. Not rehearsed: a copy at another provider, a large
bucket, and a message that stays without its file.

## Storage format migration

Each container start runs `kypost-server migrate-native` as the runtime user before
any service, converting version-1 native domain, ledger and relay files to the
version-2 formats; see [native provisioning](NATIVE_PROVISIONING.md#storage-format-migration).
It keeps the version-1 sources as `$CONFIG_DIR/*.v1-migrated` and ends by replacing
`native-domain.json` with a tombstone. Take a backup before upgrading.

The same run then moves the lifecycle and the ledger into `native-authority.db`
(version 3), keeping the version-2 files as `$CONFIG_DIR/*.v2-migrated` and
replacing both with small stubs, the ledger stub last; see
[version 2 → 3](NATIVE_PROVISIONING.md#version-2--3-per-account-authority-store).
A v1 install goes through both steps in one start.

If migration fails, the log names the cause; native mail (and, for the version 3
step, SSO sign-in) stays refused while password logins and external IMAP work.
Fix the cause and restart; re-running is safe. Older binaries refuse migrated
state instead of reading it, so rollback means restoring the backup taken before
the upgrade with the procedure above, not editing or deleting the tombstone,
stubs, copies, database or ledger.

The `*.v2-migrated` copies hold directory PII and authority as of the migration.
Delete them after the first successful backup taken on the new version. Never
put them back over the stubs: they lack every later reservation and generation,
and `migrate-native` refuses version-2 files beside a database that has taken
writes since.

## Verification commands

```sh
kypost-server backup-drill
kypost-server export-capsule fresh.kycap
kypost-server deposit
```

Export refuses to overwrite an existing file. A drill creates a throwaway recovery
key internally, checks the actual opened manifest and wipes its scratch directory.
It tests the payload and recipe, not the real custodian cards. Automated synthetic
restore coverage lives in `backend/internal/backup/backup_test.go` and
`backend/internal/app/backup_test.go`; actual deployment pairing
and a real-card restore remain separate operator proofs.
