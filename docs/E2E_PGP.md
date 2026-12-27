# End-to-end PGP: design, status, and the mobile plan

## Why this exists

KyPost advertised "PGP end-to-end mail encryption" while storing every user's
private key on the server, unlocked, sealed with a master key sitting on the
same volume. Anyone with the disk, a backup, a container shell, or a
path-traversal bug could decrypt every message every user had ever received,
retroactively. That is server-side encryption, not end-to-end, and the gap
between the claim and the design is the thing this work closes.

## The model

Client-protected keys are the only supported mode. The browser generates or
imports the private key, wraps it under a password-derived key, and uploads the
wrapped blob to `POST /api/pgp/identity/client`. Decryption and signing happen
in the browser or an enrolled capable client, not on the server.

`pgpKeyProtection` in `users.json` still distinguishes `client` from legacy
`server` records. A `server` record is migration state, not an available mode:

| | Legacy `server` record | Supported `client` record |
|---|---|---|
| Stored private key | `pgpPrivateKeyEnc`, sealed under the retained legacy master key | `pgpPrivateKeyWrapped`, sealed under the user's password-derived key |
| Server decrypts or signs mail | Refused with migration guidance | Never; clients handle it |
| New key creation/import | Old server endpoints return 400 | Browser wraps and uploads the key |
| Recovery/migration | Credential-confirmed `export-legacy`, then client wrapping/upload | Password unlock or a separately sealed recovery/device envelope |

The legacy master key can still open an old key for export. Migration removes
the server-readable copy; existing keys and encrypted mail are not discarded.
A server-stored recovery envelope does not restore server custody: its secret
stays with the user. Older design sections below describe superseded behavior
where explicitly labeled; they do not re-enable this retired mode.

### Device keyring preparation

The browser has a validated complete-ring preparation helper, sealing complete rings with
v5 P-256 or v6 X-Wing HPKE; the retired [v3 contract](PGP_KEY_LIFECYCLE.md#v3-framing-and-interoperability-vectors)
stays as the reference for its shared vectors. New enrollment delivers v4/v5/v6
HPKE only. P4 conversion and delivery use the complete v2 ring; a PQ ring requires
a v6/RFC 9980 device and X-Wing v6 transport. Devices
can publish envelope-version support as described below; a claim does not prove
that a client durably imported a ring.

### Key wrapping

`frontend/src/lib/keyVault.ts`:

- PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP figure for this
  construction), 16-byte random salt.
- AES-256-GCM, 12-byte random IV.
- Envelope records `kdf` and `iterations`, so a later move to Argon2id is a
  format addition, not a migration — unwrap dispatches on what the stored
  envelope says.

Argon2id would resist GPU attack better and is the eventual target. It is not
in WebCrypto, so today it would mean a WASM bundle on the critical path of
every login. The envelope is versioned specifically so that trade can be
revisited without touching stored data.

### Why the server can't cheat

The browser derives a login auth secret from the password (PBKDF2-SHA256 under
the account's login salt, then HKDF-SHA256 info `kypost/auth/v1`), and the
server accepts and stores only that: an Argon2id hash of the auth secret, never
the password. It therefore cannot derive the wrapping key,
and there is no code path that tries. `cryptutil.OpenString` uses `LoadKey`, not `LoadOrCreateKey`, so a
missing master key is a loud error rather than a silently-minted new one.

### Decrypted mail is never cached

`mailcache.json` is plain JSON on disk. In `server` mode the daemon's warm path
would otherwise write decrypted PGP bodies straight into it, so the sealed
private key sat next to a plaintext copy of everything it had ever opened — a
larger disclosure than the key itself.

`mailcache.Store.Upsert` now drops the body of any entry flagged
`PGPEncrypted`, keeping the flags so clients still render the badge. This is
enforced in the store rather than at the `internal/api` call sites, so a future
caller cannot bypass it. Correctness is unaffected: an empty `Body` has always
meant "not warmed, fetch if needed" rather than "empty message", and every read
path already falls back to a live fetch.

Until 2026-09-14 this had a cost: `Store.Snapshot` counted a window as warm
only when *every* entry had a body, so one encrypted message made the whole
mailbox read cold and every load took the live `ListUnreadMessages` path. The
entry now carries `pgpBodyOmitted`, set only by a classifying (API) write that
found the message encrypted with no decrypt error, and `Snapshot` counts such
an entry as warm. Serving it from cache emits `pgpEncrypted: true` with no
body and no `pgpDecryptError`, which is exactly what the live path emits for
the same message: the server decrypts nothing under any mode, and a
server-custody account's migration error is a decrypt error, so it never sets
the flag and stays on the live path. The flag is cleared with the verdict by
every invalidation (rules version, contact key generation), so a recompute
still forces the message back through the live path. A poller write never
classifies and never sets it; a failed decrypt is transient and never sets it.

### Session handling

The unwrapped key lives in module memory for the life of the page and is
never written to `localStorage` or `sessionStorage` — both survive a tab
close and are readable by any script that achieves XSS, which is exactly what
this protects against. A reload means re-entering the password. There is a
test asserting nothing lands in either store. The key is dropped when the
session ends or another account signs in in the tab, counts only for the
account and fingerprint it was opened for, and work under way when it is
dropped is thrown away. An outage keeps it.

### SSO-only accounts

An account auto-provisioned by Single Sign-On has no password
(`users.User.HasLocalCredential()` is false), so there is nothing to derive
the wrapping key from and nothing to re-enter for a step-up. Such an account
uses two substitutes:

- **Wrapping:** the user chooses an *encryption passphrase* when the key is
  minted or imported. It seals the same `password` envelope slot, with the same
  v2 PBKDF2/AES-GCM construction; the server stores it as opaquely as ever and
  cannot tell the two apart. Unlock, restore and rewrap ask for the passphrase.
  Changing it is a rewrap, after unlocking with the old one.
- **Step-up:** `requirePGPStepUp` confirms every PGP key write (identity
  create/replace, rewrap, envelope slot `PUT`/`DELETE`, identity `DELETE`)
  with a KySignOn action-bound confirmation of that exact request instead of a
  credential (`403 {error: "sso_step_up_required", challenge}`, see the backend
  `AGENTS.md`). A session from a generic OIDC provider cannot confirm and gets
  `409 {error: "kysignon_required"}`. Accounts with a password are unchanged.

The passphrase is not an account credential and the server never checks it:
for an account with no password `requirePGPStepUp` ignores `authSecret`, and
the web client sends none, so nothing derived from the passphrase is
transmitted beyond the sealed envelope itself. `GET /api/auth/me`
reports `hasPassword: false` so the UI can say "passphrase". Native clients
that unwrap the `password` slot must likewise ask an SSO-only user for the
encryption passphrase, not a password.

Not covered: the legacy server-custody export (`export-legacy`) still
re-verifies a password, so an SSO-only account cannot migrate a server-held
key; server custody can no longer be created, so only accounts that once had a
password can hold one. If an administrator later sets a password on an
SSO-only account, step-ups switch to that password while the envelope stays
sealed under the passphrase; "Key won't unlock?" re-encrypts it.

## What this costs, honestly

- **Admin password reset can strand the password envelope.** Recovery needs
  a recovery copy and its separate secret; an admin cannot reconstruct either.
  The untimed `recovery` slot survives a password reset, but identity deletion
  or replacement removes it. Keep a downloaded copy for server loss too.
- **Password change requires the browser.** It opens the old password envelope
  before submitting the new credential and rewrapped key together through
  `POST /api/auth/password`. Both commit atomically. The separate `/rewrap`
  route repairs an envelope using an old password or a recovery copy.
- **The pickup-link fallback is weaker than PGP.** See "Sealed pickup links"
  below for exactly how much weaker.
- **Subject headers are still cleartext** outside the encrypted part, as with
  any PGP/MIME mail. The real subject travels *inside* the ciphertext as a
  protected header (`buildProtectedContent` / `pgpmail.protectContent`); what a
  passing MTA sees is the placeholder. The sender's name travels the same way, as
  a protected `From: "Name" <address>`, present only when the sender has a name and
  sends from their own address. The reader shows it only when that address is the
  outer sender's. The server never sees a name inside encrypted mail, so it can't check it.
- **Recipient addresses are cleartext.** SMTP needs them to route, they are in
  the send request as the envelope, and the Sent-folder listing is unusable
  without them. Nothing can be done about this within PGP.
- **The Sent copy is encrypted to yourself, so the server cannot read it —
  and neither can anyone without your key.** If you lose your key you lose your
  outbox along with your inbox. Until run-4 this copy was uploaded as
  *plaintext*, which meant the server received the cleartext and real subject of
  every message on a mode whose whole claim is the opposite; see M5. A client
  that has not been reloaded since that change will have its Sent copy refused
  rather than stored — the message still sends, and the warning says to reload.


## Sealed pickup links

A recipient with no PGP key has nothing to encrypt to. With explicit opt-in,
KyPost can email a one-time pickup link. There are two paths: client-protected
senders seal the message in the browser; senders with no PGP identity of their
own use a server-sealed fallback. That fallback stores the subject and body
sealed with the server's own `pickup-store.key`, so the server can read them
until consumption or expiry, for up to seven days.

**Behavior change (2026-07-25):** `/api/mail/send` no longer falls back to a
pickup link on its own. An encrypted send to a recipient with no usable key
refuses with 409 unless the request sets `allowPickupFallback: true`. Existing
callers that relied on the silent fallback will start seeing refusals — that
is the point: the fallback stores plaintext server-side for seven days. The
refusal happens before any SMTP delivery, so a client can safely re-send with
the flag set once the user confirms — see "What mobile apps must implement"
below for the exact shape of that 409. This gate applies to the server-side
encrypt path for senders with no PGP identity, on web or mobile. Legacy
server-custody senders must migrate before encrypted sending. A client-protected
sender's browser seals its pickup links through `/api/pgp/pickup` instead.

For client-protected accounts the message is now sealed in the sender's
browser instead:

1. The browser picks a random AES-256-GCM key and encrypts subject and body.
2. It uploads **only ciphertext** to `POST /api/pgp/pickup`.
3. The link is `…/pickup/<id>?t=<token>#<key>`. Browsers never transmit a URL
   fragment, so the key does not reach the server on the fetch.
4. The recipient's page (`/pickup-decrypt.js`) reads `location.hash` and
   decrypts locally, then strips the key from the address bar.
   On the hosted server the page loads that script with a SHA-384 `integrity`
   attribute and `Integrity-Policy: blocked-destinations=(script)`, and says
   "Code not verified: you're trusting Krotri's server for this page."

`?t=` still authenticates the fetch, as before. The key is separate and rides
only in the fragment.

### What this actually protects against

**Protects:** the server's disk, its backups, snapshots, a compromise after
the fact, and an operator reading files. The stored blob is ciphertext and the
key was never written anywhere.

**Does not protect:**

- **Anyone who can read the recipient's mailbox has the key**, because the key
  is in the email. Their provider, an attacker with mailbox access, an
  unencrypted hop. This defends against *your* server, not their mail path.
- **The server sees the key once, in flight**, when it relays the notification
  email over SMTP. Unavoidable while it holds the SMTP credentials. So a
  server compromised *at the moment of sending* still sees it; one compromised
  later does not.

Net: a seven-day plaintext-at-rest exposure becomes a momentary in-flight one.
That is a real improvement and it is not the same guarantee the PGP path
gives. The compose checkbox is off by default and says so.

### Operational hazard: link rewriting

Corporate mail security products (Outlook Safe Links, Proofpoint, Mimecast)
rewrite inbound URLs. HTTP redirects preserve fragments, but a rewriter that
*constructs* a new URL can drop everything after `#` — and then the message is
permanently unreadable. This is the most likely real-world failure, and it is
why the page checks for an absent fragment first and names that cause
specifically rather than reporting a generic decryption failure.

### Other notes

- The subject is inside the sealed blob, not stored alongside it. A subject in
  the clear gives away most of what the encryption was for.
- The page renders the decrypted body as **text**, never as HTML: it has no
  sanitizer available, and the content is written by the sender.
- Consumption happens on the blob fetch, not the page load, so a link-preview
  bot fetching the HTML does not burn the message.
- Server-sealed pickups remain available to senders with no PGP identity via
  `/api/mail/send` with `encrypt: true` and `allowPickupFallback: true`.
  Their stored records use `subjectEnc` and `bodyEnc`, sealed under the
  server's `pickup-store.key`; this is server-readable storage, unlike the
  browser-sealed path above. Legacy server-custody accounts must migrate
  before encrypted sending.

## First sign-in setup

The browser generates or imports the key exactly as above; this adds only who
must do it and what is withheld until they have. An administrator can require
it but can never generate, see or hold a user's key: "Require" means the user
must create or import one on their own device.

**Complete** means a client-protected key (`pgpKeyProtection: client` with a
password envelope) and a `recovery` envelope slot, which the web client stores
only after the user confirms saving the recovery secret. A legacy server-custody
key is not complete; setup offers its migration. Under a Required incoming
policy, incoming encryption must also be on. A native account's mail is sealed at
import, so its key is enough. An external IMAP account turns replacement on,
except for an owner of an active additional mailbox, who cannot (it covers only
the primary).

**Policy** (Admin → Server → Security, `GET|PUT /api/admin/encryption-policy`,
stored in `state.db` setting `encryption_policy`):

| Setting | Values | Default |
|---|---|---|
| Encryption key | `required`, `optional` | `required` |
| Encrypt incoming mail | `required`, `on`, `off` | `required` |

`required` incoming also sets the key to `required`. For native mail, `required`
and `on` both seal at import, and `off` stores new mail as received. For an
external IMAP account, `on`/`off` only preselect the setup step's choice, and a
Required policy never sweeps existing mail. Native mail stored before a key
existed is swept, as described below. An unreadable stored policy falls
back to the default. `PUT /api/users/{id}/key-setup` (`{"required":bool}`) is
"Require key setup" for one account, whatever the policy. Both writes take the
admin step-up and record a `started` row before, and the outcome after, in the
server audit log (`admin.encryption_policy`, `admin.require_key_setup`); an
audit log that cannot take the row refuses the change.

**Who is held.** An account owes setup when the key policy or incoming policy
is Required, or its own flag is set, and it is not complete. Under Optional and
without a key it is offered the step once (`offered`), with "Not now"
remembered in that browser. An account that could not finish setup is never
held or offered it: an SSO-only account (no local credential) is held only
through KySignOn, the one provider whose step-up can confirm its key writes
(`requirePGPStepUp`). A browser session is judged by how it signed in
(`Session.SSOKySignOn`); a device by the configured provider (below).

**What is withheld.** A browser session signed in while setup was owed
(`Session.KeySetupGate`) gets no mail until setup is complete; one signed in
earlier is not cut off by a later policy change, so nothing in progress is lost,
and is held from its next sign-in. A paired device or agent token is checked on
every request. Every mailbox-admitted route (inbox, folders, actions, bodies,
attachments, search, drafts, send, scheduled, export and import, flag links)
and the MCP endpoint answer:

```
403 {"error":"encryption_setup_required","message":"Finish email encryption setup in KyPost on the web before using mail here."}
```

Native clients must show that the user has to finish setup on the web (or on an
enrolled device that can run it) and stop syncing until a later request
succeeds; they must not retry around it or treat it as a sign-out, and they
keep unsent mail. Key, bootstrap, enrollment and settings routes stay open so
setup can be done. Incoming mail is still received and stored (as received, until the account has a
key; see [incoming mail encryption](#incoming-mail-encryption)); only access is
withheld. `GET /api/auth/me` reports `encryptionSetup`
(`required, offered, hasKey, hasRecovery, incomingEnabled, keyPolicy,
incomingPolicy`) for the web client's setup page.

Under a Required incoming policy, `PUT /api/pgp/incoming` with
`enabled:false` is `409 {"code":"incoming_encryption_required"}` and Security →
Encryption shows the switch locked.

**Generic OIDC guard.** Required is refused while SSO uses a provider that is
not KySignOn (`409 {"code":"kysignon_required"}`), and saving SSO settings
for such a provider while either setting is Required is refused with the
settings to lower named (`409 {"code":"encryption_policy_required"}`). Never
silently lowered. An install that already had a generic provider when it
upgraded keeps the default Required; its SSO-only users are skipped as above,
password users are still held, and the admin page asks for Optional.

**Detecting KySignOn** happens at configuration time from the issuer's OIDC
discovery document (`sso.Provider.KySignOn`): it must advertise
`urn:kysignon:acr:mfa` in `acr_values_supported` and `roles` in
`claims_supported`. That is the exact capability the guard protects: a PGP
step-up asks for that ACR (`AuthCodeURL`) and `FactorProof` accepts only a
sign-in that proved a second factor, and the
`roles` claim is what marks a session as KySignOn's. KyIdentity publishes both;
Authentik and Keycloak publish neither by default. The KySignOn preset in the
admin UI only fills fields in the browser and is never stored, so it cannot be
the signal, and a per-token check (`SSOTokenClaims.KySignOn`) would only answer
after someone's sign-in had already failed. The result is stored as
`SSOSettings.KySignOn`, written only by the server: on every save of enabled SSO
settings whatever the policy, when a Required policy is saved, and once at API
start for settings saved before detection existed; opening the policy page
re-checks without writing. A discovery failure counts as not KySignOn, which
skips rather than locks out SSO-only users who might not be able to finish. A
paired device or agent token of an SSO-only account has no session to say how it
signed in, so while enabled settings are unmarked its requests re-run discovery
at most every five minutes per issuer and client (`ssoKySignOn`); a KySignOn
provider whose discovery failed at save is therefore found within five minutes
of the first such request, and its devices are then held like the browser. An operator who points a
generic provider's discovery at KySignOn's ACR misconfigures it on purpose and
its SSO-only users then meet `kysignon_required` at key creation.

## Incoming mail encryption

### Native mail: encrypted at import (required)

[Self-hosted automatic forwarding](FORWARDING.md) is a separate opt-in export of new clean SMTP mail before mailbox encryption. The qualified relay and destination can read that copy. It does not forward sender-encrypted or previously sealed mail. A retained KyPost copy still uses the normal incoming seal; no-copy keeps an owner-key-sealed original until definitive relay acceptance.

Decided by the owner on 2026-11-28. Mail KyPost receives into a native mailbox is
encrypted to the owner's public key before anything is committed to the mailbox
database or object storage. It is mandatory for every account with a usable key,
with no user opt-out. The administrator's Encrypt incoming mail policy defaults to
`required`; only `off` stores new mail as received.

- **One choke point.** `mailbox.Store.append` seals every message that arrives
  with a gateway receipt or as a file import (`mailbox.InstallSeal`, installed by
  every mailbox-writing process: `app.Run` and the receiving runtime). That covers
  native SMTP, relay, the Cloudflare pickup, multi-mode obligations, quarantine
  release and mbox/EML/zip/IMAP imports. Drafts and Sent copies are not incoming
  mail; they are sealed as [own copies](#own-copies). The seal (`processor.IncomingSeal`) resolves the owner's
  account by its frozen issuer and subject and encrypts with
  `pgpmail.EncryptStoredMIME`: the complete original message inside, a placeholder
  outer subject, routing headers outside. At the hosted edge, `pgpmail.EncryptArrivalMIME`
  adds a marker inside that ciphertext (see [Message protection](#message-protection-in-the-web-reader)).
  It uses the v6 key only once every
  enrolled device can read v6 (`processor.IncomingPublicKey`), and the v4 key until
  then. Mail that is already PGP-encrypted is stored as received. If the seal
  cannot read the owner's account, it refuses the import; the mail stays in the
  receiving buffer and is retried.
- **What is stored.** The row's subject column comes from the sealed bytes (the
  placeholder). The receipt and the row keep a SHA-256 of the received bytes, as
  the buffer's tombstone already does. An exact replay after a crash therefore
  returns the first copy, and a re-import is still a duplicate: a retry seals
  again but never stores twice.
- **Acknowledgement.** The buffer is acknowledged only after every bound mailbox
  has committed its sealed copy. A crash after sealing and before the commit
  stores nothing and acknowledges nothing; the retry seals again.
- **The receiving buffer.** Plaintext exists only in `ingress.db`, the short-lived
  buffer. It runs with SQLite `secure_delete`. When a delivery is archived
  (imported, released, discarded or purged), the WAL is checkpointed and truncated,
  so the payload is zeroed in the file and gone from the WAL. This is best effort:
  a busy reader defers it to the next archive, and it does not reach blocks the
  filesystem or disk has already reused. PostgreSQL has no equivalent: a buffer
  commit is written to the WAL first, so the received bytes reach the WAL, any
  standby and any WAL archive or base backup, and deleted rows stay in dead
  tuples until VACUUM. Deleting them later cannot reach those copies. On a
  single-tenant PostgreSQL install, received mail is therefore **not** kept
  out of the database's WAL and backups by this seal. Quarantined mail stays in
  the buffer until an administrator assigns an owner and releases it, and is
  sealed at that import.
- **Multi-tenant mode seals at the edge**
  ([design](superpowers/specs/2026-11-29-edge-seal-design.md)). The cell
  replica that answers the MX host's `accept` encrypts one copy per bound
  mailbox, in memory, before the buffer commit, and the buffer stores only
  those copies: to the owner's incoming key under the incoming key fence, or,
  for an owner without a usable key, under the owner's org data key, which
  PostgreSQL holds only wrapped by a master key it never sees. The importer
  stores an owner copy byte for byte and opens an org copy in memory, sealing
  it there if the owner has a key by then. A seal that fails refuses the
  delivery (the sender retries), and so does a sealed copy over the mailbox's
  message limit, which is never quarantined in plaintext; nothing is stored as
  received. In multi mode
  incoming encryption cannot be turned off, and a process without a seal
  refuses received mail. A keyless account's received and imported mail
  keeps no plaintext in its mailbox rows either: the body goes to object
  storage whatever its size and the subject column is sealed, both under the
  org data key; sender and recipients stay in the row, as for sealed mail.
  Rules and sorting run on the original bytes before this first write; the
  leased importer applies only the verdict for that sealed copy.
- **Accounts without a key.** Mail for an account with no usable key (none yet,
  expired, revoked, or an RSA key below the 2048-bit minimum) is received and
  stored as it arrived. Nothing is refused or lost. Once the account has a usable
  key, the daemon's backlog sweep (`Poller.sealBacklog`) encrypts that mail in
  place in every folder, up to 100 messages per mailbox each tick, resuming from a
  cursor bound to the mailbox's source. Only received and imported mail is swept;
  drafts and Sent copies stored before own copies were sealed are [a pass of their own](#copies-stored-before). A
  message moved or deleted while a
  tick runs ends that tick without advancing the cursor, so it is never skipped.
  A message whose content is lost in object storage is logged, stepped over and
  encrypted when its content is back; any other failed read stops the sweep until
  the next tick.
  Each batch takes its own hold on the key before reading it and keeps it through
  its commits, so the key cannot be deleted or replaced while mail is encrypted to
  it, however many of the owner's mailboxes are swept at once; a batch skips its
  tick while a replacement job holds the key. Receiving, file import and IMAP
  import hold the key the same way, from the owner lookup to the mailbox commit
  (the incoming key fence, `users.HoldIncomingKey`); a key replacement or deletion
  while any hold is live is refused with 409 and can be retried.
  It is idempotent: sealed mail is skipped, and each replacement is a
  compare-and-swap on the stored bytes that keeps the row's received-bytes digest.
  Each sealed message's mail-cache entry, which holds its plaintext subject, is
  dropped, and its cached subject is pinned to the sealed placeholder for 15
  minutes, so a sync that read the message before the seal cannot cache the old
  subject again. Cache bodies were already off. The subject is also blanked in the
  message's classification history (`state.db` decisions) and in any queued
  content-preview pull notification. The cursor records this cleanup as owed
  before the replacement commits, so a failure or a stop after the commit is
  cleaned up on the next tick. Sorter rows hold embedding vectors and a hash, no
  text, and logs never carry sender or subject. `mailbox.db` also runs with
  `secure_delete`, and the sweep checkpoints and truncates its WAL. Earlier
  backups keep whatever plaintext they hold.
- **Extra and shared mailboxes.** An extra native mailbox is sealed to its owner's key. In
  multi-tenant mode an administrator can give it members, other accounts of the owner's org
  (at most 20, `/api/admin/mailboxes/{id}/members`). Each new message is then encrypted once
  to the owner and every member with a usable key, as one OpenPGP message with several
  recipients (all v4 if their key versions differ). A new member gets future mail. A removed
  member is left out of future mail, but mail they could already read stays readable to them;
  no re-encryption can take that back. Members without a key are left out until they have one
  and the backlog is re-granted. Current members can list and fetch only the ciphertext
  the seal recorded for them; removal stops server access on the next request but does not
  revoke copies they already have. Earlier mail, keyless copies and sender-encrypted mail
  left unchanged by the seal have no grant. When the owner is deleted or erased, the mailbox passes
  to a member; the former owner is a member from then on, and mail encrypted to them alone
  stays in place, unreadable for the others. Still to come: the client-side backlog grant
  and "re-encrypt for current members", and the backlog sweep fanning out
  ([design](superpowers/specs/2026-11-29-shared-mailbox-fanout-design.md)).
- **Too large to encrypt.** OpenPGP armor grows a message by about a third, so a
  message near the 25 MiB limit can fit when received but not once sealed. Such a
  delivery is quarantined in the buffer and never stored in plaintext. An
  administrator discards it, or releases it once the limit allows. A file import
  skips it and counts it as skipped. The backlog sweep logs each stored message it
  cannot seal for this reason, and that message stays as received.
- **What encrypted users lose for new mail.** Server-side body search, content
  previews, body caching and KyCalendar invitation forwarding, because the server
  cannot read the body. On the shared-table storage layout (not served by any release
  yet) an "all" search matches encrypted mail by sender, recipients and subject only,
  from its row, and no longer by its other plaintext headers. Rules and sorting still run, at import (below).
- **Rules and sorting at import.** Mail that the seal will encrypt is sorted before
  the seal, in memory, on the plaintext (owner decision). Sorting runs the
  owner's rules (body rules too), the contact and embedding presort, and the
  classifier. This happens in the receiving importer in single mode
  (`processor.SortIncoming`) and at the receiving edge in multi mode
  (`processor.SortHostedIncoming`). Both run before the directory and users
  fences, which allow no network I/O. The result is a `mailbox.Verdict`: folder
  (Junk, Trash, Archive/<year> or an existing folder), read flag and labels. The
  verdict is applied in the transaction that stores the sealed copy. Only results
  are kept: an `import_verdicts` row holds the label name and decision detail
  until the poller records the decision (with the placeholder subject) and sends
  the content-free notification. Nothing about a sealed message runs again.
  - A retried delivery applies its verdict once. The importer skips sorting when
    the mailbox already holds the receipt, and a receipt replay never applies a
    verdict.
  - The classifier is asked only when its endpoint is on this machine: loopback,
    `localhost` or a single-label service name such as compose's `ollama`.
    Otherwise the fallback label is used, as it is when the classifier fails or
    is out of quota.
  - Nothing is cached from the plaintext: no embedding vector or sorter
    prediction is stored for mail sorted at import.
  - The hosted receiver files a trusted rspamd suspect verdict directly to Junk,
    ahead of user rules. A sender-written header cannot make this decision.
  - Not sorted at import, so header rules and the fallback label apply as
    before: mail that arrives already encrypted, mail received while no sorter
    is installed (a receiving-only process, or the moment before the daemon's
    poller starts), and quarantined mail released later.
- **API.** `GET /api/pgp/incoming` reports `enabled: true` and `atImport: true`
  for a native account that is sealed at import. For such an account, `PUT` with
  `enabled: false` is `409 {"code":"incoming_encryption_required"}`.

### External IMAP accounts: replacement after delivery

An external IMAP provider, not KyPost, stores an IMAP account's mail, so it cannot
be sealed at import. For those accounts incoming encryption is a per-user
preference in Security → Encryption. It is on by default in the first sign-in step
and Required where the administrator says so (above), which is the default.
Nothing turns it on without the user's confirmed request. Only unread INBOX mail not already
processed by KyPost is eligible; this does not sweep historical or read mail.
For opt-in native mailboxes, the polling mailbox is INBOX and leftover IMAP
configuration is ignored; primary key User IDs come from admitted domain
provisioning. Key custody and WKD publication proofs are unchanged. Native
primary sending uses the configured relay or explicit [direct delivery](DIRECT_DELIVERY.md) and durable outbox. Client-prepared
PGP keeps current material-generation/device enrollment gates; independently
encrypted Sent bytes are retained before SMTP, with no plaintext fallback.
Replies add `outboxId`; confirmed primary acceptance still controls `ok:true`.
Native pickup/alias/system sending remains pending; see [NATIVE_OUTBOX.md](NATIVE_OUTBOX.md).
The configured polling mailbox must be INBOX; another folder is refused before
replacement, even if it has the same numeric UID. Already encrypted and
oversized messages retain their existing handling.

`GET /api/pgp/incoming` returns `{enabled, pending}` for the signed-in caller.
`PUT /api/pgp/incoming` accepts `enabled`, `acknowledgeReplacement` and (when
enabling) the current `expectedRevision`, plus the existing fresh account
credential or action-bound KySignOn step-up. Enabling requires an active,
unexpired, unrevoked client-protected public key with a stored wrapped private
key and an explicit saved-private-key-backup acknowledgment. Neither an admin
setting nor the presence of a key enables it automatically; a Required policy
holds the account's mail until the user turns it on.

The daemon checks rules, mailbox capabilities and exact ciphertext size before
classification or a replacement job. Rule values are normalized and validated
before admission, and LLM quota is charged only after feasibility succeeds.
Recovery of an older job with unsafe saved rule/label values keeps the encrypted
copy, skips those actions and records an explicit failure while releasing the
pending key reservation. It then uses the existing contact pre-sort,
embedding sorter and LLM classification before replacing plaintext. Corrections
to encrypted replacements do not train the embedding sorter from their original
plaintext: its vector/prediction is not retained for these messages.
Existing stop rules still skip classification, and disabled auto-labeling still
uses the account fallback. Rules may have at most one move/archive/spam/delete,
last apart from stop. The server must support UIDPLUS or IMAP4rev2; moving rules
also require MOVE or IMAP4rev2 before replacement starts.

The stored replacement is standard unsigned OpenPGP/MIME encrypted solely to
the user's public key. The complete original RFC5322 message (attachments,
subject, original signatures and trace headers) is inside ciphertext. KyPost
does not sign on the original sender's behalf. The outer subject is a
placeholder; routing, threading metadata and classification keywords remain
visible. Clients read it using their existing OpenPGP/MIME path and refresh
mailbox rows because replacement changes the UID. New decision/push references
use the replacement UID; the old cache row receives a removal tombstone.

Replacement verifies the authenticated endpoint/account, UIDVALIDITY, original
content hash and exact appended ciphertext before targeted UID EXPUNGE of the
original. It preserves INTERNALDATE and current flags. Sensitive commands never
silently reconnect or retry. A single durable ciphertext-only job per account
reconciles lost acknowledgments, applies labels/rules and atomically records
both UIDs as processed; pending-job failures pause that account without retiring
the mail. Before a job exists, permanent per-message size/rule failures use the
existing 120-attempt deferral limit and record an explicit failure: the original
stays plaintext in IMAP, but no longer holds the polling checkpoint. Recoverable
key/mailbox failures remain retryable without that cap. Failure audits use a
placeholder subject and report that encryption was abandoned.
A pending job resumes before normal polling, even after the setting is disabled.
Moving rules reconcile an uncertain MOVE against the exact destination copy.

Pending jobs prevent deleting/replacing the encryption key; same-key rewrapping
remains available. Previously encrypted jobs can finish cleanup after key expiry
or revocation. Account or UID namespace changes pause recovery rather than
reusing an unrelated UID. Restore the original mailbox endpoint/account and
inspect health if a job remains pending; do not remove its journal or key to
bypass recovery.

This protects stored mail after processing, not delivery: the provider and
KyPost see plaintext first, and provider backups, Trash copies and other clients
may retain it. Classification labels reveal category. Enabling durably clears
cached bodies/protected subjects and keeps body caching disabled, including
after opt-out; routing metadata remains cached. New classification and phishing
audit rows use a placeholder subject, but historical audit rows/backups are not
rewritten. Losing the private key makes these messages unreadable. Disabling
stops future replacements and does not decrypt existing messages.

### Internal native mailbox implementation

The native mailbox adapter implements the same incoming-encryption journal and
pending-key guards in explicit native mode. It binds
a saved source to its immutable owner and a durable random database namespace;
recreating a database for the same owner does not authorize an older job.
One SQLite transaction commits the exact ciphertext under a new ID, preserves
current flags/date, tombstones the original live bytes/header metadata, and
records replacement/removal events plus a recovery receipt. The existing SMTP
import receipt retains the original ID, so retry cannot resurrect plaintext.

Recovery verifies the receipt and exact ciphertext before applying an action in
the same transaction. Lost move acknowledgments reconcile only against that
copy in the expected destination; a verified stop remains valid after a move.
A changed/deleted copy or a mismatched namespace pauses recovery. Restores still
need explicit reconciliation before activation; this is not a backup or rollback
procedure. Earlier backups may retain plaintext after replacement; the receiving buffer and
`mailbox.db` zero freed pages (see
[native mail](#native-mail-encrypted-at-import-required)). Existing client
payloads are unchanged. Native mail sealed at import never reaches this job. Native HTTP/notification message IDs use a separate generation-bound
opaque reference; internal replacement IDs, journal proofs and encryption
namespaces remain numeric/immutable. Copy the inbox reference verbatim to
`/api/mail/pgp-payload`, body and attachment requests. Native payload responses
return that string as `messageId`; external IMAP responses retain a numeric UID.
Stale/foreign/bare native IDs return 400 before MIME lookup; refresh the mailbox.
See [wire contract](PLATFORM_BASELINE.md#7-inbox-listing-and-message-bodies) and
[implementation checks](TURNKEY_MAIL_PHASE1.md#native-incoming-encryption-recovery).

## Own copies

The Sent and Drafts copies an account stores of its own mail go through the same
installed seal as received mail (`mailbox.sealOwnCopy`), whatever route wrote them:
the plain send route, scheduled and held sends, auto-replies, calendar and pulse
mail, paired devices and shared mailboxes. A copy a client already encrypted is
stored as it is. An account without its own key is unchanged.

- The incoming-encryption policy does not apply to own copies.
- An end-to-end encrypted account whose key is not usable keeps no copy: the plain
  route answers 409 (`keyNeeded`) before anything goes out. A calendar reply and an
  auto-reply still go: their copy waits in the outbox under the server's key, retried
  with pauses from a minute up to six hours. So does a copy with no room, not even
  for a note. Seven days after queueing the copy goes, and the job keeps only its
  receipt and, until it is delivered, a notice for the account: the recipients, the
  date and the reason, not the subject. If the mailbox has no room for the notice
  either, it waits with the same pauses and arrives once. Calendar invitations and pulse mail written straight
  to Sent go without a stored copy, and the server logs their IDs.
- An own copy always needs the account's own key. In a shared mailbox the members'
  keys are added to the owner's, never used instead of it, and members get no
  access to the owner's drafts and Sent copies, saved, filed or imported.
- An import into Sent or Drafts is an own copy too and is sealed whatever the policy.
- Whether a copy is sealed is decided first: a copy already encrypted (PGP/MIME) or
  one the seal leaves as it is (no key) is stored byte for byte. A copy that is sealed
  and would exceed the room it has leaves out its largest files first, each replaced
  by a short note naming it. A signed or encrypted part is never entered: it stays
  whole or is replaced whole by a note, with its text above the note. If even the
  text is too large, the routing headers and a note remain. The plain route's
  response says so (`warning`).
- The outbox holds the sealed upper bound for a Sent copy when the mailbox has it,
  else what is free, never refusing more than a plain copy would; the filed copy fits
  what was held plus what the mailbox and the organisation have free, so neither goes
  over its quota.
- One seal over 8 MiB runs at a time per process.
- The subject column holds the placeholder; Message-ID, In-Reply-To and References
  stay outside the seal, so threading is unchanged.
- Not covered: a replica running an earlier version still stores readable own
  copies until it is updated, so the pass that seals existing copies runs only once
  every replica is updated.

### Copies stored before

Copies stored before own copies were sealed stay readable until an operator sets
`KYPOST_SEAL_STORED_COPIES` (`off` by default; `Poller.sealStoredCopies`). `count` writes
numbers to the log and changes nothing. `on` seals them in place.

- **Which copies:** live messages without a receipt that were first stored in Sent or Drafts,
  wherever they are now, imported ones included. The change log says where a message was first
  stored; one it doesn't name is counted as unclear and left alone. So is a copy that says it is
  encrypted but holds readable text around the encrypted part or beside its version, or whose
  encrypted part is broken, and one with a `BEGIN PGP MESSAGE` block in its text. Received mail has a receipt
  and is never touched, also when its owner moved it to Sent. Copies in an outside IMAP mailbox
  stay as they are.
- **Which accounts:** only those whose own copies are sealed today, to the same key.
- **What changes:** the body and the subject column, as for received mail sealed later. Folder,
  date, flags, labels, thread and ID stay. Apps get it as an ordinary change; no notification,
  rule, forward or out-of-office reply runs.
- **Shared mailboxes:** an imported copy that other members can read is left alone and counted.
- **Checked before replacing:** the sealed copy parses, is addressed to the account's key and has
  a plausible size. Nothing is ever left out to make it fit: a copy that is too large, or has no
  room in the quota, stays readable and is counted.
- **Steps:** 25 messages a mailbox and tick, after received mail, and none once a tick has used
  half its interval. Each replacement is one transaction, made only if the bytes are still the
  ones that were read. A stopped pass goes on from its cursor.
- **One bad copy never stops the rest:** whatever is wrong with a single copy is counted and the
  pass goes on. A copy moved meanwhile is read where it is now. One that can't be encrypted, or is
  listed but can't be found, is tried in three ticks first; the log then says why (`reason`). Only
  an error that can go away by itself, such as an outage, holds the pass longer.
- **Changing the setting** forgets the counts and starts again from the first message, but first
  finishes what a stopped pass still owed. `off` leaves that until the next `count` or `on`.
- **Key change:** if the account's key changes while a tick runs, that tick stops there; the next
  goes on with the new key, as mail that arrives then does.
- **Way back:** the readable original is kept as a deleted body, and can be brought back for
  14 days; a day later it leaves storage. A small one, which
  lived in the database row, is written to object storage first; without object storage there is
  no way back, so `on` only counts. An attempt that fails after that leaves one more such copy,
  which goes the same way. It counts neither towards the quota nor in an export, and an
  erasure of the account removes it at once.
- **What stays for a while:** those originals, database remnants until the next vacuum, and
  backups until they expire.
- **Rolling back:** a sealed copy is ordinary encrypted mail to an earlier version. Nothing is
  unsealed. An earlier version stores new readable copies again; the pass finds them by their
  higher ID.

The log line `own copies stored readable` carries the account ID and numbers: `readable`,
`sealed`, `unclear`, `no_room`, `kept` (stayed readable because its original could not be found
again, it can't be encrypted, or the sealed copy failed its check), `lost` (its body cannot be read) and `shared`.

**Bringing one back** within the 14 days, as the runtime user, with the mailbox ID and the
message's number:

```sh
docker compose exec --user kypost kypost-server \
  kypost-server receiving original <mailbox> <message> --confirm <message> > original.eml
```

The file is the readable message; give it to its owner over a safe channel and delete it. The
stored copy stays sealed. After the 14 days only the account's own key opens it.

### Copies in an outside mailbox (IMAP)

KyPost seals the copies it stores itself, for accounts with client protection. When a
self-hosted KyPost files a copy in an outside IMAP mailbox instead, the Sent copy of
ordinary, unencrypted mail stays readable there, so that provider and the account's
other mail apps can read it (owner, 2026-12-22). The Sent copy of a message sent
encrypted is filed encrypted, or not at all.

Drafts filed there follow the same rules as KyPost's own. With client protection only
a draft the client encrypted is accepted; a plaintext one is refused (409). Without it
a draft is filed as written, except one marked Encrypt (`encrypt: true` in the request)
that is not encrypted: it is refused for every account. A client that does not send the
field yet must refuse such a draft itself.

## Status

### Corrections to an earlier version of this document

The first version of this file claimed "Read path passes ciphertext through
untouched for client-protected accounts." That was true of the Go struct and
false end to end. `decryptPGPMessageContent` does leave
`PGPEncryptedPayload` populated, but `inboxEmail` has no field for it and
`mailcache.Entry` does not persist it, so the ciphertext was dropped at JSON
serialization and never reached any client. No client-protected account
could read encrypted mail, on web or anywhere else. Fixed by
`GET /api/mail/pgp-payload`.

It also listed the key endpoints as implemented without noting they were all
`withAuth` (session cookie only), which locked out every paired mobile
device — the clients this mode was designed for. All but `export-legacy` are
now `withMailAuth`.

Both defects came from verifying at the Go boundary and never at the HTTP
boundary. There are now HTTP-level tests
(`api/pgp_client_e2e_test.go`) for exactly that gap.

Implemented:

- Storage model, `PGPProtection()`, and refusal of every server-side PGP
  operation on a client-protected key (`users`, `api/pgp_receive.go`,
  `handleMailSend`, `processor/sendas_check.go`).
- Endpoints, all `withMailAuth` (device or session) unless noted:
  `GET /api/pgp/bootstrap`, `GET /api/pgp/identity/wrapped`,
  `POST /api/pgp/identity/client`, `POST /api/pgp/identity/rewrap`,
  `POST /api/mail/send-pgp`, `GET /api/mail/pgp-payload`.
  `POST /api/pgp/identity/export-legacy` is **session-only** on purpose: it
  is the one endpoint that returns a private key, and it re-verifies the
  account password, which a device secret is not. It has two callers in the
  web UI, both in `SecurityPage.tsx` and both one-shot: the migration to
  client custody, and the recovery backup a server-custody account takes
  before that migration makes the key unrecoverable. Neither writes the
  armored key anywhere — migration rewraps it under the account password and
  uploads the envelope, the backup wraps it under a one-time recovery secret
  and hands the file to the browser. There is no bare `.asc` download and
  should not be one.
- `PUT|GET|DELETE /api/pgp/identity/envelope/{slot}` write, read and delete one
  non-password sealing of the private key — a recovery code, or an enrolled
  device under the `device:` slot prefix. All three are **session-only**, unlike the
  `withMailAuth` routes above: a paired device authenticating with its own
  device secret must not be able to mint a sealing of the account's private
  key, which is the enforcement point a planned passphrase-only account tier
  depends on. `PUT` and `DELETE` additionally require the step-up credential
  (`pgp_stepup.go`, same standard as `rewrap` and `DELETE /api/pgp/identity`):
  installing a slot plants an envelope the server cannot validate, and
  deleting one destroys a sealing that cannot be re-minted without the
  unwrapped key, so neither is undoable from a session alone. `PUT` also
  refuses the `password` slot (400) — that field has exactly one writer,
  `POST /api/pgp/identity/rewrap`, because that route carries the guard
  against a server-custody account losing its only readable key. `GET` is
  **not** step-up-gated and serves whatever `WrappedEnvelopes()` returns for
  the requested slot name, including the synthesised `password` slot — it is
  not a disclosure, since `GET /api/pgp/identity/wrapped` already serves the
  same bytes under this same weaker auth. `GET` 404s only when no envelope
  exists under the requested slot name; `DELETE` of an absent slot succeeds
  (`users.Store.DeletePGPWrappedEnvelope` is deliberately idempotent).
- Slot `GET` also returns `fingerprint` and `publicKey` from the same user
  snapshot as `envelope`. Slot `PUT` and `/identity/rewrap` accept optional
  `expectedFingerprint`: a mismatch at the locked users-store mutation returns
  409 without changing key material. Omission preserves older clients; new
  recovery writes always supply the fingerprint derived from the private key.
- A `device:` slot `PUT` is a **delivery**, and takes more than a recovery
  slot: `enrollmentPublicKey` (required) is the device key the browser sealed
  to and must equal the key the device currently publishes, else
  `409 {"enrollmentChanged": true}`; `expectedFingerprint` is required; and
  on a converted account `materialGeneration` is required and must equal the
  keyring's current generation, else `409 {"pgpStateChanged": true,
  "materialGeneration": <current>}`. The envelope's own `v` selects the
  version and the server checks its framing without decrypting, refusing
  anything else with 400: v4/v5/v6, exactly
  `{v, alg:"HPKE-Base-P256-SHA256-A256GCM", enc, ct}` in canonical padded
  base64 (`enc` 65 bytes starting `0x04` for v4/v5; v6 uses
  `alg:"HPKE-Base-XWing-SHA256-A256GCM"` and exactly 1120-byte `enc`;
  `ct` at least 16 bytes; see
  [DEVICE_ENROLLMENT.md](DEVICE_ENROLLMENT.md#normative-the-hpke-envelope-v4v5)).
  Retired v2/v3 are refused with 400 and a "retired … update KyPost on that
  device" message; v2/v3 slots stored before the retirement are served
  unchanged until their TTL. It accepts `v: 5` or `v: 6` on a converted account
  and `v: 4` or `v: 6` on a legacy one (`409 {"deviceEnvelopeVersion": true}`
  otherwise), and
  refuses a version the
  device did not advertise (`409 {"enrollmentChanged": true,
  "envelopeVersions": [...]}`). The stored slot records `version`,
  `materialGeneration` (0 for a legacy account), `fingerprint` and
  `enrollmentKey`; the response carries `version`. `keyringVersion` is refused
  on a device slot. The 7-day transport TTL is unchanged.

- `POST /api/pgp/device/enrollment-key` and `GET /api/pgp/device/envelope` are
  the two **device-authenticated** routes of the enrollment ceremony
  (`pgp_device_enrollment.go`). They are neither `withAuth` nor `withMailAuth`:
  `withMailAuth` would admit a session, which has no device to scope to, and
  `withAuth` would exclude the device entirely. Both resolve the caller through
  `deviceAuthFromRequest`, which returns the **verified** device record, so
  neither reads an identity out of the request.
  - `POST .../enrollment-key` publishes the device's X-Wing (v6) or legacy P-256 enrollment public
    key. A device may publish its own because a public key is not a
    capability — it only lets a browser seal **to** that device. The device id
    is taken from the credential and never from the body: a device that could
    name another device's id could overwrite the key a browser is about to seal
    to, which is precisely the substitution the verification code exists to
    catch.
    The optional `envelopeVersions` field publishes codec support with that key:
    `{"publicKey":"<base64 X-Wing key>","envelopeVersions":[4,5,6]}`.
    Advertising v6 requires a valid canonical 1216-byte X-Wing key, also checked
    on delivery. P-256 clients keep `[4,5]`. See SAS v2 and the exact v6
    framing in [DEVICE_ENROLLMENT.md](DEVICE_ENROLLMENT.md#normative-the-x-wing-hpke-envelope-v6). Omitted or
    `null` means no claim (`[]`, never `[2]`), including on re-publication of
    the same key; this resets a stale claim when an older client republishes.
    Explicit lists contain
    1–16 distinct integers from 2 through 65535 and are stored sorted. Empty,
    duplicate, fractional or out-of-range lists return 400 without changing the
    key or capabilities. Future version numbers are retained, not interpreted
    as support by this server. The browser prefers X-Wing v6 when advertised;
    otherwise P-256 v5 for a converted account, v4 for a legacy one, with no
    v2/v3 fallback; a device
    that does not advertise it is told to update KyPost on that device. A
    device opens by the server-recorded delivery `version`; P-256 and X-Wing
    device keys cannot be interchanged to downgrade the delivery suite. The entire JSON request is bounded to 4 KiB;
    trailing JSON or oversized padding is refused.

    Key and versions are written together. Push registration cannot set them
    and preserves both existing-device matching paths; identity enrollment reset
    clears the key and the claim (`[]`). Rows that never had the column default
    to `[]`; a `[2]` already stored stays as stored and selects nothing.
    Browser-session publication is refused;
    publication requires the device's own verified pairing credential.

    `GET /api/notifications/native/devices` exposes the sorted list as
    `enrollmentEnvelopeVersions` on each redacted device in the signed-in user's
    inventory. Browsers treat an absent/null field as `[]` and reject malformed
    lists. Webmail delivers the complete ring as v5 to a device on a converted
    account (`sealKeyringForDevice`) and the single key as v4 on a legacy one,
    and refuses setup before requesting a code or password when the
    device's list excludes the version the account needs. Claims are
    compatibility metadata, not proof of key possession, durable import or
    freshness at a later upload; retain SAS.
    The server binds each delivery to the published key, the snapshot revision
    and the material generation, and each acknowledgement to the same (the
    `device:` slot `PUT` and `POST .../enrollment-state` entries here). Only
    advertise v5 after native complete-ring persistence checks pass.
  - `GET .../envelope` serves the one envelope sealed for the calling device and
    takes **no slot parameter** — the slot name is built from the verified
    device record, so there is no input to abuse. This is safe where the general
    `GET .../envelope/{slot}` would not be, because the payload is sealed to a
    key whose private half is non-extractable from that device's secure element.
    An expired transport copy reads as 404, since the handler iterates
    `WrappedEnvelopes()`, which filters on the `device:` slot TTL
    (`users.DeviceEnvelopeTTL`, 7 days). Beside `envelope` it returns
    `version`, `fingerprint` and `materialGeneration` as recorded at delivery,
    and `pgpRevision`, `keyring` and `publicKey` from the account snapshot,
    so the device validates the ring it decrypts against the same metadata
    the browser sealed from and acknowledges exactly that.
  - Minting and destroying a sealing stay session-only. A device may publish a
    key and read what was sealed for it; only a session may seal.
- `POST /api/notifications/native/register` carries an optional
  `encryptionEnrolled` bool: the device's own answer to "can I still open my
  enrollment envelope". It is a pointer server-side because absent and `false`
  differ — an older client that omits it has no opinion and must not have the
  marker cleared, while `false` reports that the keystore key is gone. The
  marker is device-reported rather than a record of what the browser did,
  because those diverge: reinstalling the app destroys the keystore key.
- `POST /api/pgp/device/enrollment-state` is the device's own report on its
  own route, with `encryptionEnrolled` required, and it is where a device says
  **what** it holds: `{"encryptionEnrolled": true, "envelopeVersion": 3,
  "materialGeneration": 4, "fingerprint": "<hex>"}`. The three go together;
  `envelopeVersion` is the version delivered (3 or 5 on a converted account).
  On a converted account they are required — a bare `true` is `409
  {"generationRequired": true, "materialGeneration": <current>, "fingerprint":
  <current>}` and records nothing, because the legacy boolean is never proof
  of v3 enrollment. An acknowledgement **confirms a delivery; it never
  creates one**: the device-slot `PUT` writes the delivered version,
  generation and fingerprint onto the device record, unconfirmed and out of
  the device's reach, and the three acknowledged values must equal exactly
  that record, still be the account's current material, and, while the
  transport copy exists, the device must still publish the key it was sealed
  to; any mismatch, including an acknowledgement with no delivery behind it,
  is `409 {"pgpStateChanged": true, ...current values...}` and records
  nothing. The one exception is an iPhone that got its mail keys while signing
  in; see [phones that signed in](#phones-that-signed-in-natively). A legacy account keeps the boolean semantics (metadata, if
  sent, is checked with generation 0). `false` clears the marker and the
  delivery record, so a fresh delivery is needed before the device can be
  enrolled again. The device record exposes
  `enrolledVersion`, `enrolledGeneration` and `enrolledFingerprint` in the
  owner's `GET /api/notifications/native/devices` listing; a device whose
  `enrolledGeneration` is not the keyring's current one holds retired material
  and must re-enroll before it can send.
- The server derives fingerprint and key ID from the uploaded public key
  rather than trusting the client's claim — otherwise a client could get its
  own key published under someone else's identity through WKD or Autocrypt.
- Every public key the server accepts (this upload, the keyring update,
  contact writes, vCard, WKD, the keyserver and Autocrypt) must pass
  the version/algorithm allowlist in [STRONG-CRYPTO.md](STRONG-CRYPTO.md):
  v4 Ed25519/Curve25519 or RSA-2048+ (ML-KEM-768+X25519 subkeys allowed), v6
  Ed25519/X25519 or ML-DSA-65+Ed25519 / ML-KEM-768+X25519. The browser's
  generated keys (v4 Ed25519 + cv25519) pass. A client that generates or
  imports a key must stay inside it; the refusal names the algorithm.
- Browser crypto: `lib/keyVault.ts` (wrap/unwrap/lock, 12 tests) and
  `lib/pgpClient.ts` (generate, import, decrypt, encrypt, RFC 3156 wrapping
  with a full RFC 5322 envelope and protected Subject).
- Client-protected accounts fetch ciphertext per message from
  `/api/mail/pgp-payload` and decrypt locally.

### PGP revision preconditions

`pgpRevision` is a persisted nonnegative safe integer returned with bootstrap,
identity, wrapped-key, legacy-export and slot snapshots. Initial old records read
as zero. Successful PGP mutations and password changes return their committed
revision; identity deletion preserves the monotonic counter.

The JSON bodies of client identity POST, rewrap POST, slot PUT/DELETE, identity
DELETE and `POST /api/auth/password` accept `expectedRevision`. A supplied value must
match inside the users-store disk lock. A mismatch returns 409 with
`pgpStateChanged: true` and commits neither credentials nor key material. Invalid
numeric values return 400. Omission or null retains current single-key client
compatibility; zero is a real comparison, not a request to skip it. Existing
`expectedFingerprint` checks remain independent and both supplied guards must pass.

The revision changes when public/private identity material, its password envelope,
the recovery slot or credential derivation fields change, including admin password
reset and credential rehash/upgrade. Device-slot changes and unrelated account
settings do not advance it. This is a concurrency token, not the key-material
generation: a password change must not obsolete a complete recovery backup.

Prepare a write from one snapshot and submit that snapshot's revision. On conflict,
reload and prepare again; fetching a fresh revision and attaching it to old
ciphertext defeats the guard. Revision support alone does not validate encrypted
contents, establish backup completeness or enable account conversion.

Browser identity, password, recovery and device-slot writers now require a valid
snapshot revision; older servers remain readable but writes require an update.
The vault retains the revision of its unlock or confirmed commit, even when
bootstrap refreshes. Prepared recovery ciphertext retains that revision across
confirmation, tab switches and failed uploads; it is never retried with a newer
revision. Conflict messages ask the user to reload and prepare again.
Accounts with persisted keyring metadata require a revision for every PGP mutation.
Legacy single-key identity, rewrap and slot PUT writers, and ordinary password-only
changes, return 409 `keyringUpgradeRequired: true` without changing material or
credentials. Explicit identity/slot deletion remains revision-guarded. Admin reset
compares its target snapshot revision and preserves opaque material; forced password
completion must use derived authentication and may likewise preserve it. A
concurrent material change makes an admin reset return 409 without resetting the
credential or revoking sessions; it is not retried automatically. Administrators
should deactivate an actively compromised account to stop concurrent use. Unknown persisted keyring versions fail closed.
Additive v6 conversion uses the revision-guarded P4 route below. Retirement has no HTTP writer.

Snapshots include optional `keyring` (null/absent for legacy accounts):
`{version: 1|2, materialGeneration, primaryFingerprints, keyFingerprints}`. Inventories
contain uppercase full fingerprints; the complete list includes subkeys. The
internal whole-ring transaction stores both sealed envelopes, active public key,
metadata and an optional derived credential under one revision/file lock. Initial
conversion keeps the same active identity and starts material generation at 1;
subsequent inventory growth increments it. Password/recovery rewrap leaves it
unchanged. Inventories never shrink (16 primary keys, 256 total fingerprints), and
each envelope is limited to 512 KiB. Conversion or inventory growth clears device
slots; a new active key must be previously absent and usable for encryption.
Same-active public packet edits are refused pending preservation rules. This
metadata cannot prove opaque ciphertext contains the claimed keys: complete client
validation is performed before P4 conversion; each device must confirm the complete ring before v6 storage is selected.

`GET /api/auth/password` is an authenticated, `Cache-Control: no-store` preparation
snapshot: `{pgpRevision, protection, wrappedPrivateKey, mustChangePassword, keyring}`.
It remains available during a forced password change on the already-exempt
password route. A forced-change snapshot withholds `wrappedPrivateKey`; the browser
changes the credential with the supplied revision and preserves the existing
opaque key for recovery after sign-in. Ordinary changes unwrap and re-seal the
snapshot's envelope, then submit that envelope and revision together. Converted
accounts opt in with `keyringVersion: 1|2` (matching the snapshot) on `POST /api/auth/password`, alongside
`rewrappedPgpKey`, `expectedRevision` and the existing derived credential fields.
The browser validates every member and current public packets before wrapping the
original complete bytes. The server binds the revision to the verified credential
snapshot and atomically replaces only credential/password ciphertext. Recovery
ciphertext (including an absent slot), public identity, inventories and material
generation remain unchanged. Missing/unknown versions never invoke this writer;
forced-reset sessions cannot use it. Existing session/device revocation still
runs after commit. Conversion and other lifecycle writes remain unavailable. Missing
revision, failed snapshot reads and corrupt ordinary envelopes abort preparation.

### Keyring v2 reader contract (Spec A P3)

The browser reads both `kypost-pgp-keyring-v1` and `kypost-pgp-keyring-v2`.
V2 keeps `materialGeneration`, `keyFingerprints` and `keys`, replacing
`activeFingerprint` with `active: {"v4":"<40-hex>","v6":"<64-hex>"}`. Either
slot may be omitted, but at least one must name a matching-version primary member.
Each inventory must match every parsed primary/subkey; all private packets must be
unlocked. No duplicate keys, ambiguous active fields or active subkeys are accepted.
The browser retains both actives and all history, with v4 preferred. Snapshot metadata
version matches the ring (1 or 2); rewrap APIs require that version and preserve it.
Public-packet checks use the snapshot's selected active member; fingerprint equality
alone does not prove that UID certifications or revocations match.

The gopenpgp WASM reader opens RFC 9580 v6 and RFC 9980 composite keys/messages and
verifies ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 signatures. ML-KEM-768+X25519 and
ML-KEM-1024+X448 are supported WASM reader inputs. Server key admission retains
the Spec A Q7 category-3 allowlist; level-5 keys are refused at that boundary.
V4 generation and default outbound selection
remain unchanged. Device codec reporting is specified in
[device enrollment](DEVICE_ENROLLMENT.md#normative-device-openpgp-capabilities-spec-a-p3).

### Browser recovery

Complete-ring records support offline export and read-only drills using
`kypost-pgp-recovery-v2`. Matching-ring restore and verified recovery-slot upload are supported; account
general retirement and older-backup merging remain unavailable. P4 conversion is additive and uses its separate writer. The file is `{format, fingerprint, publicKey, keyring, envelope}`:
`keyring` has the same version/generation/inventory shape as the authenticated
snapshot; `envelope` uses the unchanged v2 PBKDF2/AES-GCM wrapper and seals the
original complete `kypost-pgp-keyring-v1` or `kypost-pgp-keyring-v2` plaintext, including unpublished revocation
certificates. Public identity and fingerprint metadata are outside the encryption;
private key material and revocation certificates stay sealed.

Creation reopens the serialized file and compares the entire original plaintext
before offering the download. Limits are 16 primary keys, 256 total primary/subkey
fingerprints, 512 KiB serialized envelope (including base64 expansion), and 2 MiB
UTF-8 recovery file. Refuse capacity overflow rather than dropping history.

Matching-ring restoration posts `keyringVersion: 1|2` (matching the snapshot), `wrapped`, `expectedFingerprint`
and `expectedRevision` to `/api/pgp/identity/rewrap` with the existing account step-up.
The rewrap request is bounded to 1536 KiB to allow JSON quoting and credential
fields; the embedded envelope retains its 512 KiB store limit.
Only existing client-protected v1/v2 rings with derived authentication and no forced
password change can opt in. The server binds the request revision before step-up
and checks it under the mutation lock. Only password ciphertext changes; recovery
slots, credentials, public identity, inventories and material generation survive.
The browser wraps exact recovered bytes and confirms a fresh bootstrap has exactly
`expectedRevision + 1`, the exact prepared ciphertext and matching complete metadata
before installing keys. A lost POST response is reconciled by that same read, never
by retrying with a newer revision. An unconfirmed write retains the file/secret in
the form and installs nothing. Logout or unmount prevents installation.

Opening validates all members, generation/inventories and the complete active
public packet multiset, including UID certifications and revocations. Packet order
may differ between Go and JS. The drill then compares against a snapshot fetched
after decryption; an old generation, omitted subkey, changed public identity or
legacy v1 backup cannot pass as a current complete ring. An old backup cannot
recover keys created later; retain it for future merge into an unlocked current
ring. Drills do not unlock the vault or write key material. A v2 drill date is tied
to the entire sealed backup and metadata, scoped to this browser/account; a changed
snapshot does not reuse the old date.

After saved-secret acknowledgement, a prepared v2 backup is reopened locally and
validated against current bootstrap at its original preparation revision. The
browser sends `keyringVersion: 1|2` (matching the snapshot), `envelope`, `expectedFingerprint` and
`expectedRevision` with account step-up to `PUT /api/pgp/identity/envelope/recovery`.
No other slot accepts this opt-in. Existing v1/v2 client rings with derived auth and
no forced password change are required. Only recovery ciphertext/timestamps change;
password ciphertext, credentials, public identity and material generation survive.
The request allows 1536 KiB of JSON/credential overhead; the envelope remains 512 KiB.
Confirmation compares exact ciphertext, original revision + 1 and complete public
metadata from one slot GET response. Lost responses never trigger automatic retries.
Session/page liveness is checked immediately before PUT and accepting confirmation.
Uncertainty retains the same file and secret; no recovered plaintext enters the vault.


For legacy single-key accounts, Security → Encryption creates `kypost-pgp-recovery-v1` files with a random
128-bit secret. Creation restores the serialized file in memory and compares
its plaintext before offering either copy. Under client custody, the browser
validates the unlocked key against the current identity, requests the file
download, then shows the secret. Only **I saved the secret — store server copy**
can PUT the v2 wrapped envelope to `recovery` with account step-up. Merely
displaying the secret never starts a remote write: navigation can discard page
memory, so acknowledgement must precede replacement. No private key or recovery secret enters that request. Creating a
new copy replaces the server slot and its secret; old downloaded files still
open with their own secrets. The new file and secret stay in page memory,
including across Security tab switches, when storage fails or the response is
lost; **Download file again** remains available until **I saved the file and secret** dismisses it. Download
completion cannot be observed, so the UI asks the user to check the file.

**Use server recovery copy** fetches the sealed bytes without a file or an
unlocked vault. Both file and server restore open locally, parse the private
key and match its fingerprint against the current client-protected identity,
then rewrap under the current account password with an atomic identity guard.
This repairs the current identity; it does not restore deleted identities or
provide account sign-in recovery. Identity deletion always warns that the
server copy is deleted too. Password change warns when no server copy is
confirmed; absence of a slot says nothing about an offline file.

**Run recovery drill** opens the selected copy and checks the actual key's
fingerprint without unlocking the vault or changing any server data. Only
an ISO date and a SHA-256 hash of that envelope are stored in localStorage,
scoped to the user and identity. The date is labelled **in this browser** and
shown only for matching envelope bytes; a replacement cannot inherit a pass.
Storage failure is reported separately from a successful drill. Server-held
legacy keys still use export-legacy to create the same tested offline file;
they cannot have a client recovery slot until migration.

### Hosted keyring

In multi-tenant mode a hosted member's key is held by the suite keyring, not a passphrase
(`docs/superpowers/specs/2026-12-07-app-keyring-integration-design.md` in KyIdentity-server, row 7).
Self-hosted installs keep everything above unchanged.

- **Sign-in.** `POST /api/auth/oidc/login` takes `keyring_pk` (an X-Wing public key, validated with
  `ky-primitives/keyringhandoff`) and a same-origin relative `returnTo` with no fragment. A GET start with
  `keyring_pk` is refused, so the key never reaches an access log. The flow cookie then lives 10 minutes.
- **Binding.** The callback records the verified coordinates on the session; the browser claims them once,
  within 60 seconds, with `POST /api/auth/sso/keyring-binding` (404 on replay or expiry), strips `#kh=`
  and opens it with its seed. The browser caches only a non-extractable HKDF key.
- **Envelopes.** `wrapped` is a `keyring/1:<base64>` envelope (`0x01 || key_version || nonce || ct || tag`,
  info bound to org, user, purpose and key version); `recoveryEnvelope` is the same plaintext under another
  purpose. The server checks only that framing, never the content.
- **First write.** Under the ID token's `keyring_handoff.delivered` (set by KyIdentity, never the browser) the
  session gets a 60-second allowance that skips the step-up for exactly two writes, in order:
  `POST /api/pgp/identity/client` for an account with no key, then `POST /api/pgp/identity/pqc` against the
  fingerprint and revision the first write created. Both must carry `keyring/1` envelopes and neither may be
  `imported`. A failure between them leaves no recovery slot, so `KeySetupGate` stays set and
  `/setup/encryption` is a retry-only screen that finishes the v6 write under the normal step-up.
- **Reload.** `/api/auth/me` carries `keyring` (issuer, org, user, client) for hosted members only; the browser
  opens `wrapped` with the cached key and makes no call to KyIdentity.
- **Native sign-in on Android (Wave 3) and iPhone.** `POST /api/auth/native/oidc/start` and `POST /api/auth/native/oidc/exchange`
  run the same X-Wing `#kh=` handoff over a verified `https://` App Link (`/auth/android/callback`, with a fail-closed
  fallback page and `/.well-known/assetlinks.json` from `KY_ANDROID_ASSETLINKS_JSON`). An iPhone sends `platform: "ios"` and
  uses `/auth/ios/callback`, which iOS hands only to the app in `/.well-known/apple-app-site-association`; its switch is
  `KY_APPLE_APP_ID`, its device row says `ios` and `apns`, and a flow never finishes on the other platform. Android sign-in stays
  disabled (`404`) unless `KY_ANDROID_ASSETLINKS_JSON` contains valid Android Digital Asset Links statements pinning an
  approved KyPost Android package (`org.kysecurity.mail` and its channel/staging variants), `namespace: "android_app"`,
  `delegate_permission/common.handle_all_urls`, and uppercase SHA-256 signing certificate fingerprints. Exchange persists
  the paired `X-Kypost-Device-Id` / `X-Kypost-Device-Secret` credential (14-day idle renewed on use / hard end 30 days after the sign-in,
  recording and dropping the oldest expired SSO row when at the 20-device cap; it and newer expired rows answer
  `session_expired`) before committing the epoch- and revocation-fenced 5-minute `Authorization: Bearer kyp_setup_…`
  setup token bound to that paired device (requiring the matching live, unrevoked device on every request and
  invalidated when the device is removed, unpaired, or deregistered) and accepted only on
  `POST /api/auth/sso/keyring-binding`, `POST /api/pgp/identity/client`, and
  `POST /api/pgp/identity/pqc` (under the same two-stage insert-only `delivered` allowance, failing closed with
  `403 step_up_required` without step-up fallback). Back-channel logout and SSO configuration changes end native SSO
  devices (and device auth also refuses any SSO device whose issuer/client ID no longer matches current SSO settings)
  and record 100-day tombstones (`revoked_native_devices`), so verified requests receive `401 device_revoked` or
  `401 session_expired`. A logout that KyIdentity sends only because the organisation stopped (`ky_reason: "org_not_active"`) leaves the
  device: it answers `403 org_not_active` until the organisation is active again, unless a second logout without the
  reason follows. If neither the organisation's status nor a pause of the person refuses it (the app is off for
  everyone and the update is late), the device ends as `session_expired`. With `ky_reason: "sign_in_again"` (KyIdentity was restored from a backup, or the person's two-step sign-in was reset) the device ends as
  `session_expired`. Any other reason counts as none. See
  [Why a paired device is refused](CLIENTS-AND-PUSH.md#why-a-paired-device-is-refused).

### Cold start

A client cannot keep the unwrapped private key across restarts — the web
vault holds it in page memory only, and the mobile apps are told not to put
it in the Keystore/Keychain, since anything recoverable without the password
defeats the model. Every launch is therefore a full reload.

`GET /api/pgp/bootstrap` is the single call that makes a client operational
from nothing:

| field | meaning |
|---|---|
| `hasIdentity` | whether this account has a key at all |
| `protection` | `client`, `server`, or `""` |
| `wrappedPrivateKey` | the self-describing envelope to unwrap (client mode) |
| `unlockRequired` | prompt for the password before reading mail |
| `canDecryptServerSide` | true only for legacy accounts |
| `migrationAvailable` | offer the one-time migration |
| `publicKey`, `fingerprint`, `keyId` | the identity itself |
| `signerKeys` | contact public keys, each with the addresses the address book binds it to, so signatures verify without waiting on a contacts sync |
| `payloadEndpoint` | where to fetch ciphertext; absent on older servers |
| `envelopeSlots` | names of every sealing that exists for this identity (e.g. `password`, `recovery`, `device:*`) — always an array, never `null` |
| `suggestedUserIDs` | the User IDs a newly generated key must carry: the account login (even when it is not an address) or native address, then every domain-proven send-as alias. Key generation, WKD and Autocrypt only; empty with no mail account |
| `mailbox` | why `suggestedUserIDs` is empty, for this account only: `ready` (it is not), `pending` (hosted mailbox still provisioning; reloading can help), `none` (no hosted mailbox, ever), `administrator` (administrators get none by design), `unavailable` (the server could not check; logged). Absent on older servers: treat as `pending` |
| `accountAddresses` | the addresses this account sends as, for leaving its own addresses out of Reply All: the From the relay uses when none is named (native address, or the IMAP login only when it is an address), then every verified send-as alias — including code-verified ones, which authorize From but are not domain-proven — de-duplicated case-insensitively. Always an array, possibly empty; absent on older servers, where clients fall back to `suggestedUserIDs` |

Doing this as separate calls gives four chances to render a
half-initialized UI — showing "no PGP identity" to someone who has one, or
treating mail as unreadable because the wrapped-key call was the one that
failed. The envelope carries its own `kdf`/`iterations`/`salt`/`iv`, so
clients must derive from the blob rather than hardcoding parameters; that is
what lets the KDF change later without stranding them.

Immediate external-account sends, including `/api/mail/send-pgp`, report a definite invalid-recipient RCPT refusal as `422 invalid_recipient`; display the plain-text explanation and retain compose for correction. See [the API contract](API.md). This does not change encryption, acceptance uncertainty or partial-delivery handling.

Web UI (wired):

- **Cold start** in `App.tsx`: every authenticated page load fetches
  `/api/pgp/bootstrap` into `lib/pgpSession`. Nothing unlocks at login — the
  prompt appears the first time something needs the key, so a user who never
  opens encrypted mail is never asked. Logout clears the vault.
- **Security page**: browser-side generate and import, protection-mode
  status, unlock/lock, and the one-time migration for legacy keys. Both
  creation paths warn that an admin password reset destroys the key.
- **Read page**: fetches ciphertext from `/api/mail/pgp-payload` and decrypts
  locally; the signature verdict comes from that decrypt, not the server.
- **Compose**: resolves recipient keys via
  `/api/pgp/recipients/resolve`, encrypts per delivery group (BCC each in its
  own), posts to `/api/mail/send-pgp`. Refuses when a recipient has no usable
  key **unless** the "secure link if no key" checkbox is ticked, in which case
  it downgrades that recipient to a one-time link sealed in the browser — the
  server only ever stores ciphertext for this mode, unlike the `server`-custody
  fallback described below, which stores plaintext. The checkbox is off by
  default, so the refusal is what a client-protected sender gets unless they
  explicitly choose the weaker path. Hosted servers differ: see
  [Compose on a hosted server](#compose-on-a-hosted-server).
- **Password change**: rewraps the key, unwrapping before the password write
  so a failure leaves nothing half-applied.

Still open:

- Browser-side send-as User ID reconcile. The daemon skips client-protected
  keys (adding a User ID re-signs the key and needs the private half), so an
  alias verified after key creation is not yet added to the key. Until that
  lands, regenerate the key after verifying a new alias if you need WKD or
  Autocrypt to serve it for that address.

Interoperability, as of 2026-09-13: a live mailbox of encrypted mail was
exercised against Proton Mail in both directions (KyPost to Proton, Proton
to KyPost) and worked. Not yet recorded for that run: attachments, sign-only,
protected Subject, Bcc, reply and forward, revoked or expired keys, and large
messages. A per-feature matrix is still owed before calling this a full
interoperability pass.

Sign without Encrypt, as of 2026-09-14: the browser builds an RFC 3156
`multipart/signed` message (`buildSignedDelivery`). The signed part is the
same protected-headers entity an encrypted send carries, with the body and
attachments base64 and any non-ASCII header as an RFC 2047 word so the part
is 7-bit safe; the detached signature is a binary signature over the part's
exact bytes, which is what `verifySignedMessage` and GnuPG both hash. One
delivery goes to every recipient (Bcc as envelope recipients only) and needs
no recipient keys, so nothing is resolved or refused for a missing key. The
real Subject is on the outside: nothing here is secret, only attributable.
`/api/mail/send-pgp` accepts `multipart/signed` for delivery only, checked by
the same two-part extractor the read side trusts (`pgpmail.ExtractSignedParts`);
drafts and the Sent copy keep the ciphertext-only check, and the Sent copy of a
signed-only message is encrypted to the sender's own key like every other
client-custody Sent copy. The four combinations: neither goes through
`/api/mail/send`; sign only is this path; encrypt only and both go through
`buildEncryptedDeliveries`, where signing is inline inside the ciphertext.

Client-prepared delivery groups must have disjoint envelope recipients, compared
case-insensitively after address parsing. An overlap returns `400` before SMTP,
quota admission or scheduling; distinct Bcc groups remain supported and count
as one message against the hourly quota.

SMTP send errors containing `smtp: acceptance uncertain` indicate a lost or
invalid final DATA acknowledgment. Ordinary and client-prepared PGP sends must
be reconciled against provider/recipient evidence before retrying; the relay
may already have accepted them. The shared transport reports a fixed safe
reason, without echoing the relay's malformed answer. Server-sealed pickup
notifications preserve their encrypted message on uncertain acceptance until
the existing one-time opening or seven-day expiry. This adds no automatic send
retry or native outbox, and does not change HTTP success semantics.
Partial blind-copy and pickup-link warnings likewise describe unconfirmed
delivery and warn against blind retry. They do not assert that nothing was
sent, including an all-keyless request whose every acknowledgment is missing.
Client-prepared PGP sends retain these warnings alongside any Sent-copy warning.

On a converted account every `/api/mail/send-pgp` request must carry
`materialGeneration`, the keyring generation the message was encrypted and
signed with, equal to the current one: a missing or stale value is `409
{"pgpStateChanged": true, "materialGeneration": <current>}`, before any SMTP
work. When the caller is a paired device, its recorded `enrolledGeneration`
and `enrolledFingerprint` must also match, else `409 {"reenrollmentRequired":
true, "materialGeneration": <current>}`: a device holding a retired ring
cannot send until it enrolls again. `DELETE /api/pgp/identity/envelope/device:<id>`
also clears that device's enrollment record, so removing a device's sealing
stops its sends until it enrolls again; it cannot reach the copy the device
already imported, and revoking that still means rotating the identity. Legacy
accounts are not gated, so older clients keep working on them.

Signing defaults on for a new compose, reply, forward, or reopened draft when
the browser key is unlocked, and turns on if the key unlocks while composing.
An explicit Sign choice lasts for that message; locking keeps signing requested
so sending asks for unlock instead of silently sending unsigned. With Sign off,
compose shows `Unsigned`. After successful local decryption, a message without
a signature shows `encrypted but unsigned`. Locked, pending, or failed decrypts
do not establish signature absence. Encryption and sender verification remain
separate badges; only a successful sender-bound signature gets a verification pass.
A detached PGP/MIME signature inside encryption (including a nested multipart)
is detected and reported as unchecked. The browser does not yet verify that
nested detached signature; it must not label such a message unsigned.

Attachments in the browser path: compose attachments go inside the encrypted
entity as base64 parts of the protected-headers `multipart/mixed`, with the
same headers `mailmsg.Build` writes, and the Sent copy carries them too. On
read, `lib/mimeContent.ts` returns them decoded in memory; the reader offers
them as `download` links on `application/octet-stream` blob URLs and inlines
`cid:` raster images as `data:` URLs, so nothing decrypted is posted back or
navigated to in this origin. Limits: the browser engine (gopenpgp WebAssembly) decrypts under a 25 MiB
decompressed cap (mirrors `mailmsg.MaxInboundMessageBytes`), the parser keeps
at most 200 attachments and 25 MiB of decoded attachment bytes and reports the
rest as a count, and a send refuses before encrypting when the attachments
would not fit every ciphertext copy (`encryptedAttachmentBudget`: about 13 MiB
with no Bcc, less per Bcc recipient). Recipients on the secure-link fallback
get no attachments, so a send with both is refused rather than trimmed.

Drafts and the compose safety net, as of 2026-09-14: on a client-custody
account, Save Draft encrypts the whole compose state to the user's own key
(`buildEncryptedDraft`) and posts it as `pgpDraft`, which the server appends
verbatim like the Sent copy after the same PGP/MIME shape check; the plaintext
fields of that request carry the placeholder subject and nothing else, and the
server ignores them. To, Cc, Bcc and Subject travel inside the ciphertext as
protected headers, so reopening a draft from the Drafts folder decrypts it in
the browser and restores recipients, subject, body and attachments. The
reader now shows the protected Subject for every decrypted message instead
of the outer placeholder. The inbox list does too, as of 2026-12-21: while the
vault is unlocked the browser fetches each encrypted row on screen (the page,
or the search results) from `/api/mail/pgp-payload`, four at a time, decrypts
them one at a time (`decryptForList`: no signature check, no attachment
decoded) and shows the protected Subject, a snippet of the body, and the name
of a protected From whose address is the outer sender's, else the user's own
contact name for a bare sender address. The snippet is cut from the HTML
by a single-pass scanner, never parsed into elements (a body that declares
no type is recognised as HTML by a tag-name pattern, not by parsing it), so
listing a message loads none of its remote images or styles. These live only in page memory
(`pages/read/listHeaders.ts`), cleared when the vault locks or the list moves
to another mailbox or account (a decrypt still running then cannot refill them); nothing is
written to storage or sent back. A row keeps the placeholder while it waits,
when it cannot be decrypted, and when its ciphertext is over 2 MiB (main-thread
cost) until the reader opens it. Sorting and server search still use the
outer fields. The compose autosave snapshot in `sessionStorage`
is sealed to the same key while the vault is unlocked; with the vault locked
nothing is written until the unlock, which stores the open message at once,
and after a reload the snapshot waits for an unlock before it is restored.
Closing the window never drops text that cannot be stored (key locked or not
loaded yet, a failed seal): the window stays open, says why, and offers to
unlock the key or to close and lose the text.

**Accounts with no key of their own keep a readable snapshot, also of a
message marked Encrypt**, since there is no key to seal to. It is in that
browser tab's `sessionStorage` only, never on the server, and goes when the
message is sent, saved or discarded, when the tab closes, at sign-out, when
another account signs in, or after 24 hours. When such an account gets its own
key, that snapshot is sealed at the first unlock and is not restored before
it; until then its text stays readable there. Until the PGP bootstrap has
answered, the browser neither saves a draft nor writes a snapshot: an
unloaded or failed bootstrap must not read as "not client custody". The
server backstops this: a plaintext draft from a client-custody account is
refused with the same 409 `clientSideNeeded` shape as a plaintext send, so
a regressed or native client cannot put cleartext in that account's Drafts.
Native clients on a client-custody account therefore have to encrypt drafts
on device, the way they already encrypt sends. Accounts in any other state
keep plaintext drafts, except of a message marked Encrypt: a client sends
`encrypt: true` with the draft, and one that is not already encrypted is
refused for every account with 409 `code: "encrypted_draft_required"`. The
copy a held or scheduled send returns to Drafts follows the same rule and
answers with the same code. The browser does not send such a draft: it keeps
the message open and offers **Set up a key** and **Turn off Encrypt**. The
autosave snapshot records the Encrypt choice, so a reload keeps the rule.
A sign-in deletes the snapshots every other account left in that tab, and an
open message whose session expired returns only to the account that wrote it.

Because the default *key-custody mode* (`client`) is unchanged, offering this
choice was safe to ship incrementally: existing installs keep generating
client-protected keys exactly as before, and no account is silently moved to
`server` custody. That is a separate claim from the pickup-link behavior
change above — that change is the opposite of "nothing silently downgrades"
for the case it targets: a `server`-protected send to a keyless recipient
used to downgrade silently, and now refuses instead unless the caller opts in.

### Contact keys: one v4 and one v6

Groundwork for OpenPGP v6 and post-quantum keys (spec
`docs/superpowers/specs/2026-11-25-pqc-openpgp-v6-design.md`, phase P0). It
changes no one's keys and no encryption output.

- A contact holds at most two keys: `pgpKey` (the original slot, normally v4)
  and `pgpKeyV6`, each with its own pin (`pgpKeyFingerprint`,
  `pgpKeyV6Fingerprint`), source and confirmation. Contacts stored before the
  slot read unchanged: their single `pgpKey`, whatever its version, is the
  original slot.
- Clients keep sending one `pgpKey`. A v6 key written there while the stored
  `pgpKey` is a v4 key is the correspondent **adding** a v6 certificate: the
  server moves it to `pgpKeyV6` and keeps the v4 key, pin and confirmation.
  That is not `key_changed`. A different v4 key still is. The reverse holds
  too: a v4 key written over a contact whose only key is a v6 key in `pgpKey`
  moves that v6 key, pin and confirmation into `pgpKeyV6`. A write that omits
  `pgpKeyV6` keeps it; a write with no `pgpKey` removes both.
- WKD answers may carry several certificates
  (draft-koch-openpgp-webkey-service-22 §3.1). The server reads up to 8, keeps
  each that carries the address as a User ID and is usable, and ranks them: v6
  with an ML-KEM-768+X25519 (RFC 9980 ID 35) key > v4 with an ID 35 subkey >
  v6 > v4. Against a pinned contact, each pinned version must still be served
  with its pinned fingerprint (or not served at all), and at least one pinned
  key must be in the answer; otherwise `key_changed`. Discovered keys are
  pinned into their own slots. Only a lookup of the contact's primary
  address (or its only one) may install a new fingerprint in either slot,
  because a contact's keys sign for all its addresses; a lookup of any other
  address only renews keys already pinned. Autocrypt never adds a v6 key.
- `recipients/resolve` and `recipients/check` add `capability` per recipient:
  `pq`, `v6` or `v4`, the best class among the keys that match their pins
  and can be encrypted to now.
  `publicKey`/the send path still use the v4 key whenever there is one: no
  KyPost sender can encrypt to a v6 PQC key yet. P4 changes that.

### Mail between members of a hosted server

A hosted server accepts mail to an address of its own only encrypted to the key of that
address. Without a usable key there is no readable copy instead: the message is refused.
Self-hosted servers have no such rule.

- **Who counts:** every address on the server's own mail domains, in any organisation, by
  the same classification as the key lookup. Masked addresses and shared mailboxes have no
  key yet. The sender's contacts play no part.
- **No key:** the refusal lists these addresses in `noKey` as well. It doesn't say why
  (setup not finished, masked, shared, switched off, no such address), because the lookup
  doesn't either: a masked address must look like any other. A refusal tells who has a key,
  so its addresses count towards the sender's lookup limits; past them the answer is
  `429 key_lookup_limit` and names nobody. Addresses already looked up that day are free.
- **Where:** `requireMemberEncryption` (`api/member_encryption.go`) runs in both send
  routes, before the sending quota is charged or anything is stored, and in `NativeOutbound.queue`, which
  every native message passes. There, `CheckEncryption` missing for an account in an
  organisation refuses the message, so a new caller can't leave it out.
- **What is checked:** the message holds nothing but ciphertext and its envelope says
  nothing (`outboundscan.SealedMail`), and one of its session keys names a key of the
  recipient that can be encrypted to now, v4 or v6 (`pgpmail.OpensWithCurrentKey`). The server
  can't open the message, so it can't tell whether a named session key really works.
  The separator between the parts is visible, so only the random ones our apps write pass.
- **Kept copies:** Sent and Drafts copies must pass `SealedMail` too, also a draft saved by
  itself.
- **Automatic replies**, which this server writes itself (`mailbox.OutboundJob.ServerWritten`), are
  not checked when they are queued, but before each attempt like any other mail. Their writer
  encrypts them to people on the same server before they are stored, or sends none
  ([OUT_OF_OFFICE.md](OUT_OF_OFFICE.md#where-it-runs)). One that the check refuses ends without a
  notice, since nobody wrote it. No request field makes a message an automatic reply.
- **Calendar mail is no exception:** an invitation, change, cancellation or answer is
  readable, so it goes by mail only to people on other servers. KyCalendar gets `409 encryption_required` and nothing is sent.
- **Mail that waits is checked again** before every attempt to deliver it (`NativeOutbound.Sealed`,
  `DeliverySealed`): it may have been stored while the server only counted, or a key was
  replaced since. What the rule no longer allows isn't sent. The sender gets a notice in the
  Inbox naming exactly who didn't get it, and where the message is: back in Drafts if nobody got
  it, else in Sent. Deliveries to others go on. While a recipient's key can't be read, that
  delivery waits and is tried again. A day after the message was queued it ends the same way,
  once the keys have been unreadable for an hour at least; the notice then says that the keys
  couldn't be read, not that there are none. The server marks this notice, and the one that a
  Sent copy is gone, so they show in the tab that opens first and aren't sorted. A worker without the check holds all mail of organisations.
- **Scheduled mail** is checked when it is accepted and when it is due; if the rule refuses it
  by then, it goes back to Drafts.
- **Unknown is not "no key":** a state that can't be read answers `503`, and nothing is sent.
- **Switch:** `KYPOST_INTERNAL_ENCRYPTION` ([CONFIGURATION.md](CONFIGURATION.md)). Each
  finding is one log line, `member encryption`, with the path, mode, reason and number of
  recipients (`count`), and no address. With `report` a message that would be refused is sent,
  exactly as it was written: also names in To and Cc stay, and don't count as a finding. Reading
  the keys holds a send up for a second at most, for three sends at once; past either the
  reason is `not_told`. Each message counts once, with path `outbox`; `saved_copy` comes from
  the routes. Recipients without a key are the reason `no_key`.
- **Clients follow the switch:** both lookup answers carry `encryptedOnly`, true while the
  server refuses. A client then offers nothing readable for a `hosted` address.
- **One form for each recipient:** no name, comment or quotes, and the domain in ASCII. The
  lookup, saved keys, the rule and the delivery all use it (`asciiAddress`; the shared cases
  for the apps are in `testdata/recipient-addresses.json`). A domain that can't be converted
  counts as this server's without a key, never as one elsewhere.

## Mobile plan

**Historical design and compatibility notes.** The former server-custody choice
is retired. Device-envelope enrollment and each client’s implemented capabilities
now determine native encrypted-mail support; use the client README and the
[webmail handoff contract](WEBMAIL_HANDOFF.md) for current setup and fallback behavior.

**Superseded.** An earlier version of this section prescribed porting the
browser's crypto to Android and Qt. It ran into a constraint it had not
accounted for, described below, and the answer changed. The old prescription is
kept at the end of this section, marked as such, because the analysis behind it
is still the right starting point if the decision is ever revisited.

### Why porting the crypto was the wrong shape

A phone pairs by QR or deep link and never learns the account password. The
wrapped envelope is sealed under a key derived from that password, so unwrapping
on device means introducing password entry on the least-trusted device, for the
credential that also gates web login and admin.

Every way around that is worse:

- **Per-device PGP keys** break inbound mail. A sender encrypts to one key,
  whichever they discovered through WKD or Autocrypt. This is why Autocrypt's
  multi-device story transfers the same key rather than minting one per device.
- **A device key held in the Keystore/Keychain** makes mail recoverable without
  any user secret, which is the property "Cold start" above exists to remove.
- **Server-side re-encryption to per-device keys** requires the server to
  decrypt first, so it holds the account key anyway, in `SECRET_DIR` beside
  `users.json`. An attacker with the disk decrypts from IMAP directly. The
  layer sits downstream of the secret it would be protecting.

### What we do instead

Use client-protected keys and enroll capable devices with their own wrapped
envelopes. A client without the required local support hands off to webmail.
The Security page no longer offers a server/client custody choice at key
creation. Both old server key-creation routes refuse, and there is no supported
downgrade from client custody to server custody.

### What mobile apps must implement

**Superseded compatibility plan:** the list below records the pre-retirement
mobile behavior. Its server-custody send/decrypt branches are no longer
operational. They must not be implemented as a current alternative; legacy
accounts receive migration guidance.

Degradation for `client`-custody accounts, unchanged: the phone never holds
the unwrapped private key and cannot unwrap it without the account password,
which pairing deliberately never learns (see "Why porting the crypto was the
wrong shape" above), so it defers to webmail wherever that key would be
needed. `server`-custody accounts are different — the server already holds a
server-readable key, so a native encrypted send from the phone is the same
request the browser makes, not a degraded one.

1. Read `pgpEncrypted`, `pgpSigned`, `pgpVerified`, `pgpSignerFingerprint` and
   `pgpDecryptError` off the inbox row. They are `omitempty`, so absent means
   "no OpenPGP content".
2. `pgpEncrypted` with an **empty** `pgpDecryptError` means client-protected:
   there is no body, and the app cannot produce one. Say so, and offer a link to
   webmail. A **non-empty** `pgpDecryptError` is the different case where the
   server tried and failed — show that error.
3. `pgpEncrypted` **with** a body means the server decrypted it. Surface that
   too: the user should be able to tell that the server read their mail.
   Mark the *list* row for the first two cases only — a row that opens and reads
   normally does not need a marker, and marking it would decorate most rows of a
   `server`-mode mailbox with nothing the user can act on.
4. Sending for a `server`-custody account is native encrypted send, not a
   degradation: `POST /api/mail/send` with `encrypt`, `sign`, and (once the
   user has confirmed sending a pickup link to a keyless recipient)
   `allowPickupFallback` set on the request — the same fields and the same
   endpoint the web client uses. There is no separate mobile crypto path for
   this custody mode; the server does the encrypting either way.
5. That request can come back **409** two different ways. Both are the same
   status code, so discriminate by field, not by status:
   - `clientSideNeeded: true` means the account is `client`-protected and the
     server categorically cannot sign or encrypt for it — there is no retry
     from the phone that fixes this. Treat it as "not available here" and
     hand off to webmail (item 7).
   - `keylessRecipients` (the list of addresses with no usable key) plus
     `pickupFallbackAvailable: true` means the account is `server`-protected
     but at least one recipient has no key. Show the user which addresses,
     and if they confirm sending a one-time pickup link to those addresses,
     re-send the identical request with `allowPickupFallback: true`. Nothing
     was delivered on the first call, so the re-send is safe.
6. Preflight, so case 5's second 409 is a confirmation rather than a surprise:
   call `POST /api/pgp/recipients/check` before the send to learn, per
   address, whether the caller's contacts already have a usable key. Use
   `check`, **not** `POST /api/pgp/recipients/resolve` — `resolve` exists to
   hand a `client`-protected browser the recipients' actual public keys so it
   can encrypt locally, and it 409s for any account that is not
   client-protected. A `server`-custody mobile app asking `resolve` "does this
   recipient have a key" will always be refused; `check`'s yes/no answer is
   the one built for this question. Getting this backwards is the exact
   mistake this document is meant to prevent — an earlier draft of the design
   made it.
7. For a `client`-custody account, the hand-off to webmail is: `POST
   /api/mail/draft` with a `pgpDraft` (the PGP/MIME draft encrypted to the
   user's own key on the device, To/Cc/Bcc/Subject as protected headers) over
   the same paired-device credentials, then hand `/read?mailbox=Drafts` to the
   system as a normal https intent so the user finishes the send in webmail.
   A plaintext draft for such an account is refused with 409
   `clientSideNeeded` (as of 2026-09-14). Same "not an in-app WebView"
   reasoning as item 8.
8. The webmail deep link for reading a message is
   `/read?mailbox=<mailbox>&message=<messageId>`, the same route a web push
   click uses. Omit `mailbox` for INBOX. Hand it to the system as a normal
   https intent so an installed PWA or the user's browser handles it — **not**
   an in-app WebView, which shares no session and would put an account-password
   field inside the app.

This section specifies *when* to hand off. **`WEBMAIL_HANDOFF.md` covers
*how*** — the launch mechanism per client, the first-party origin guard, why
Android's move to Custom Tabs must not be ported to desktop, and why an
embedded web view stays ruled out everywhere. Read it before touching either
handoff site in any client.

Encrypting needs only the recipients' public keys, not the sender's private
one. `POST /api/pgp/recipients/resolve` and `POST /api/mail/send-pgp` are both
`withMailAuth`, so an encrypt-only (unsigned) send built on device is possible
with no account password and no private key on the phone. Not built: it costs
an OpenPGP stack in two clients and produces silently unsigned mail. Recorded
so the option is not rediscovered from scratch.

`kypost-android` implements 1-3 and the read deep link (8). Native
`server`-custody send, the two 409 shapes, the `recipients/check` preflight,
and the `client`-custody draft handoff (4, 5, 6, 7) are new to this branch and
not yet wired up in any mobile client. `kypost-Linux` / `kypost-for-Mac` still
need all of it.

### Superseded: the original port-the-crypto plan

Retained for the analysis, not as instructions.

Both apps need the same three capabilities. Neither can keep using the
server-side decrypt path once its user migrates, because there will be
nothing on the server to decrypt with.

### Shared contract

1. `GET /api/pgp/bootstrap` on every launch — see Cold start above. This
   replaces the older advice to call `/api/pgp/identity/wrapped` directly;
   that endpoint still exists for a re-unlock after an explicit lock, where
   pulling the whole address book again would be wasteful.
2. If `protection == "client"`, unwrap locally with the account password:
   PBKDF2-HMAC-SHA256, iterations and salt from the envelope, AES-256-GCM.
   The envelope is self-describing; do not hardcode 600,000.
3. Messages arrive with `pgpEncrypted: true` and an empty `pgpDecryptError`.
   The ciphertext is **not** inlined in the inbox row — fetch it per message
   from `GET /api/mail/pgp-payload?mailbox=&messageId=<opaque-reference>`, which also
   returns `signerKeys` for verification. An earlier version of this
   document said the payload arrived inline; it never did.

   **A signature is verified only by a key the ADDRESS BOOK binds to the
   sender.** Each entry in `signerKeys` is `{addresses, publicKey}` (plus
   `source`, `verified` and `conflict`), where
   `addresses` are the owning contact's own email addresses and the key has
   been checked against that contact's TOFU fingerprint pin. Offer them all to
   the OpenPGP library so the actual signer can be identified, then report
   "verified" only when the key that produced the signature is bound to the
   sender you are displaying.

   **A key that arrives in the message never makes that message verified.**
   Anyone can sign with their own key and attach it, so the reader never
   verifies against an `Autocrypt:` header or gossip key from the message it
   is reading. The server pins an `Autocrypt:` key only when a DKIM signature
   from the From domain covers `Autocrypt` and `Date`; without that, the key is
   not in `signerKeys` and the signature reads "could not be checked". A
   pinned Autocrypt key is still only the domain's word: its entry carries
   `source: "autocrypt"` and no `verified: true`. A good signature from such a
   key, bound to the sender, must render as "signed by a key you have not
   confirmed", not as "verified", until the user confirms the key with
   `POST /api/contacts/{id}/pgp-key/confirm` (`{fingerprint}` plus step-up),
   which sets `pgpKeyVerified: true` only for the pinned fingerprint. Removing
   such a key and pasting the same key back keeps it unconfirmed
   (`pgpKeyRemovedAutocrypt` remembers its fingerprint).

   Do **not** re-derive that binding from the keys themselves. A User ID is
   free-form and self-certified, and a key may carry arbitrarily many, so "this
   key claims the sender's address" is forgeable with one extra User ID — that
   defeated two successive versions of this check. It is also parser-dependent:
   openpgp.js (the browser's engine until #748) and go-crypto disagree on
   adversarial User IDs in both directions, so a client deriving its own answer
   can vouch for a key the server's binding rejects. The server ships the binding precisely so no
   second parser participates in the trust decision.
   A contact with a v4 and a v6 key yields **two** `signerKeys` entries with
   the same `addresses`, each checked against its own pin; try each. Opening a
   message (`pgp-payload`) ships only the keys bound to `resolvedSender`;
   bootstrap ships every contact's.
4. Sending encrypted: build the ciphertext on device and POST to
   `/api/mail/send-pgp` with one delivery per recipient group, BCC recipients
   each in their own. Each delivery must be a **complete RFC 5322 message** —
   From, To, Subject, Date, MIME-Version, Content-Type — because the server
   relays the bytes verbatim and synthesizes nothing. It now rejects a
   delivery missing any of those rather than sending malformed mail. Put the
   real subject inside the encrypted part as a protected header and use the
   build profile's placeholder (ky-ui `strings.encryptedMailSubject`) outside,
   matching both other send paths: `[Encrypted] Email Sent by KyPost` in a Ky
   build (also what mail from before the rename carries), `[Encrypted] Email
   sent by Krotri Mail` in a Krotri build (ky-ui README "Mail vectors").
   Anything that recognises the placeholder must accept both in either build. The client owns `Message-ID` too: server-built messages
   get one (and `Date`) on the outer envelope, never inside signed or
   encrypted content, but client MIME is never rewritten.

### kypost-android

- **KDF/AEAD:** `javax.crypto.SecretKeyFactory` with
  `PBKDF2WithHmacSHA256`, then `Cipher.getInstance("AES/GCM/NoPadding")`.
  Both are in the platform; no new dependency.
- **OpenPGP:** Bouncy Castle (`org.bouncycastle:bcpg-jdk18on`), which the
  Android ecosystem already uses widely. Do not attempt to reuse OpenKeychain
  via intents — that puts the key in another app's custody and reintroduces
  the same "who actually holds it" question.
- **Key storage at rest:** keep the wrapped envelope in app-private storage.
  The unwrapped key should live in memory only, cleared in `onTrimMemory`
  and on logout. Do *not* put the unwrapped key in the Android Keystore
  "for convenience" — that makes it recoverable without the password, which
  is the property being removed.
- **Unlock UX:** prompt at first PGP operation after app start, not at
  launch, so users who never touch encrypted mail never see it. Optionally
  gate a short-lived in-memory cache behind `BiometricPrompt`.
- **Push:** already generic by default; nothing to change. The notification
  carries only `messageId`, so tapping it syncs and then decrypts on device —
  which is the correct flow anyway.
- **Order of work:** wrapped-key fetch and unwrap → decrypt on read →
  encrypt on send → migration prompt.

### kypost-Linux / kypost-for-Mac (Qt)

- **KDF/AEAD:** Qt has no PBKDF2 primitive worth using here; link OpenSSL
  directly (`PKCS5_PBKDF2_HMAC` with `EVP_sha256`, then
  `EVP_aes_256_gcm`). Both desktop targets already ship against OpenSSL for
  TLS.
- **OpenPGP:** GPGME via `gpgme++`, or Sequoia's C API. GPGME is the lower
  friction path on Linux; on macOS it means bundling GnuPG, so Sequoia may
  be the better single choice for both.
- **Key storage:** the wrapped envelope goes in the app config dir. Do not
  put the *unwrapped* key in the platform keychain (Secret Service /
  Keychain Access) — same reasoning as the Android Keystore note.
- **Unlock UX:** a modal on first PGP operation, with an explicit "this
  is your account password, not a separate PGP passphrase" line, because
  users who imported a passphrase-protected key will expect the old one.
- **Order of work:** identical to Android.

### Migration for existing mobile users

A user who migrates on the web will find their phone unable to read encrypted
mail until the app is updated. The apps should detect `protection == "client"`
with no local unwrap support and show a clear message ("this account's key is
end-to-end protected; update the app to read encrypted mail here") rather
than surfacing a generic decryption failure. Add that check first, ahead of
the crypto work, so an old app fails legibly.

## Planned multi-key lifecycle

[PGP_KEY_LIFECYCLE.md](PGP_KEY_LIFECYCLE.md) defines the proposed Tier 5 design,
not the current wire format. The preparatory browser reader validates complete
versioned rings for historical decryption; P4 adds v6 beside v4, and legacy
single-key writes still refuse ring plaintext. Native clients report codecs separately from envelope support. Unknown or old clients block v6 storage until they upgrade and acknowledge the current complete ring. Retirement remains separate. Mac is now Swift; the earlier Qt/mobile
implementation guidance above is historical, not evidence of current storage.

Direct MX transport preserves each client-prepared wire body and independently encrypted Sent copy. Each recipient has its own durable claim; splitting a delivery group does not grant keys, replace MIME, change enrollment or turn uncertain acceptance into permission to resend. Existing aggregate wire/Sent quota bounds apply per copied wire delivery. See [direct mode](DIRECT_DELIVERY.md) for the additive response counts and unchanged primary-acceptance contract.

## Browser PQ upgrade (Spec A P4)

After unlocking, Security → Encryption offers **Prepare post-quantum upgrade**.
The browser generates an unprotected v6 ML-DSA-65+Ed25519 primary (30) and
ML-KEM-768+X25519 subkey (35), one User ID per suggested account address. Private
packets stay unprotected inside the password/recovery/device sealing, matching
native clients. It retains the public v4 certificate and all historical members.
Save the new recovery file and secret, then confirm Complete upgrade.

`POST /api/pgp/identity/pqc` is session-only, step-up protected (derived `authSecret`
or exact-request KySignOn), body ≤2 MiB. Fields: `expectedRevision`,
`expectedFingerprint` (the retained v4 primary), `publicKeyV6`, `wrapped`,
`recoveryEnvelope`, `keyring` (`version:2`, full inventories, generation). The
server derives the v6 fingerprint, validates the 30/35 profile and current account
UID set, and commits both sealed envelopes atomically. Individual envelopes remain
≤512 KiB, 16 primaries/256 fingerprints. Initial generation is 1; adding to an
existing ring increments it. Response: `{ok:true, pgpRevision}`. Stale revision
returns 409 `pgpStateChanged`. Existing identity/recovery/password legacy-writer
refusals still apply. The route cannot retire v4 or overwrite an installed v6 key.

Bootstrap adds `publicKeyV6`, `fingerprintV6`, and boolean `v6Ready`. Readiness is
computed from all paired devices on each use, requiring `openpgp` v6+rfc9980 and
confirmed X-Wing delivery of the current complete ring. For a hosted account it
counts only phones that can currently be used, leaving out those an hour or more past
their end time (`state.HostedNativeDeviceBounds`): they are refused until they sign in
again. A phone that signs in again with an app too old for v6 cannot open mail
encrypted to v6 meanwhile. It must update the app and set up encrypted mail once
more, and can then read all of it. Self-hosted phones always count, and so do all phones
except one that [signed in and has no mail keys yet](#phones-that-signed-in-natively).
No-device accounts are ready; failed state reads are never readiness. A v6 certificate that is expired,
revoked or cannot encrypt now is never ready. Until ready, incoming encryption,
Sent, drafts and autosaves use v4. The browser validates its unlocked ring against
a fresh snapshot before self-encryption; missing or changed inventories refuse.
Device delivery refuses the PQ ring to a device without the required codecs or
v6 transport. Device-local old keys and pairing remain intact during conversion.

Browser recipient resolution prefers usable pinned v6 certificates and eligible
same-organization KyPost accounts, preserving both TOFU pins. An account owns an
address for internal discovery only through its native mailbox or a DKIM
domain-proven send-as alias, never its self-declared IMAP login; an address two
accounts prove yields no internal key. While the addresses of one active account of the
organization can't be read, nobody knows whose an address is, so `check` and `resolve` answer
its colleagues `503` for every address. The log names the account by its ID: restore its data
from a backup, or deactivate it until then. Masked addresses and shared mailboxes have no
key of their own to look up, here or over WKD, and mail from them carries no
`Autocrypt` header (`hasOwnKey`). For every address in this server's ledger the current
state is read first (`keyless`): one without a key of its own gets none from a contact, a
pin or WKD either. WKD and the keyserver are never asked about it (`mayAskOutside`, the first step
of both lookups). If that state can't be read, `check`, `resolve` and the server's own
encryption answer `503`, never "no key", and nothing is sent. `check` and `resolve` take `acceptsV6`:
only a client that sends `true` gets a v6 key. The web app does; the Android, Apple and
Linux apps send only the addresses and get the v4 key of a contact, a colleague or a WKD
answer, or none where there is only a v6 key. They also take `sign`: a signed
send by a sender without a v6 certificate keeps v4 keys, since a v6 delivery needs
a v6 signing certificate. Server-custody senders keep their existing v4 resolver. To/Cc are partitioned by actual key version and
selected encryption algorithm; every Bcc remains alone. Each copy retains identical
visible To/Cc headers and uses the matching active signing certificate, never dual
signatures. Sign-only mail uses v4. The WASM engine independently refuses mixed
v4/v6 keys. No delivery contains both v6 and v3 PKESKs.

**Hosted cells** (`internalAccounts`, `keyOwnerOf`). `check` and `resolve` classify an address on
one of the cell's configured mail domains first, in every organisation, and that answer
is final: no contact, pin or WKD key replaces it. The account's key is v6 or v4 by the rules
above. "No key" is a closed list, and each entry gets the same answer after the same
reads: the address is unknown, disabled, released, masked, refused or a shared mailbox's,
or its account is deactivated or has no key yet. Everything else is `503` for the whole
request, never "no key", and a client must then send nothing. That covers a failed read,
a state the ledger never holds on purpose (an address in use without a mailbox, storage,
account or user record), a mail domain that is configured but not verified, and a change
to the domains during the lookup. The log has one line a minute per
account and address, and at most five a minute per account.

New hosted addresses are limited per member (200 a rolling day) and per organisation; past
that the answer is `429 {"code":"key_lookup_limit"}`. After 50 addresses without a key,
another one without a key answers `429` too and still counts towards the 200, while those
with a key are found as before. An address answered in the last day is free. The count
holds a keyed hash of each address for a day (`tenancy.key_lookups`). One request takes at
most 100 addresses.

On `429` a client keeps the draft, says that too many new addresses were looked up today,
and lets the sender try again later. It never sends readable mail instead. A client looks
up an address once it is complete, never while it is being typed.

Compose marks classical recipients **Not quantum-safe**. The encrypted Sent entity
carries `X-KyPost-Classical-Recipients` inside its protected content, so a PQ Sent
copy still names classical deliveries without exposing Bcc on the wire. The web
reader instead shows provenance as described below. Existing archives remain as
received until P6; outside v6 publication remains P5.

### Compose on a hosted server

There is no Encrypt switch (`nativeOnly` on `/api/auth/me` says the server is hosted).
Whoever has a key gets an encrypted copy. An address of this server without one can't be
sent to. Everyone else gets a readable, signed copy, which the server can read while
delivering it. Compose names everyone by what they get before
Send: "Encrypted for: anna@example.com. Readable copy for: name@example.net." If a readable copy would go to someone it
hasn't named yet, Send stops once and names them.

- **Keys** (`resolveHostedRecipients`, `recipientKey`): `check` marks addresses on the
  server's own domains with `hosted`; only for those is the key fetched. A key saved in
  Contacts can't replace that answer, only stop the send: when it differs, or when the
  server has no key any more. If any saved key is confirmed, only confirmed ones count. If
  only the v6 key is new, the confirmed v4 key stays in use: compose asks the server for its
  v4 key too, and uses that one if it is the confirmed key. If it isn't, the send stops.
  Fingerprints are computed from the keys, not taken from the answer.
  The server's copy must be valid by itself: not expired, not revoked. If it is, it may stand
  in for a confirmed key whose saved copy has expired. A revocation in a saved copy of the
  same key always stops the send, also when the server's copy doesn't carry it.
  Outside addresses get an encrypted copy only with a confirmed key in Contacts.
- **A confirmed key that can't be used** (expired, revoked, damaged; `brokenKey`) is not "no
  key" either. Compose asks: get the new key, or go on without it. Only that answer, given
  for this message, sends a readable copy or a one-time link. Pressing Send again doesn't.
  If the server has a new key for that person, the send stops until the contact is updated.
- **An address of this server without a key** gets nothing, neither a readable copy nor a
  link: compose says so, and Send keeps the message. `encryptedOnly` in the `check` answer
  turns this on. A server that only counts (`KYPOST_INTERNAL_ENCRYPTION=report`) doesn't
  send it, and such an address is then treated like an outside one. The reason isn't
  known: setup not finished, a masked address and no such address look alike.
- **Nobody on the hosted service's mail domain (`HOSTED_MAIL_DOMAIN`, set by the Krotri build) or
  on the person's own mail domains gets a readable copy,** whatever the server answers
  (`resolveHostedRecipients`, `ownDomains`): neither `hosted: false` nor a missing `encryptedOnly`
  changes that. Without a usable key such an address can't be sent to, also while the server
  only counts. Nothing is remembered in the browser, so it can be written to as soon as it has
  a key. Domains match exactly. Staging's domain is covered by the account's own addresses.
- **Unknown is not "no key":** if a lookup fails or leaves someone out, nothing is sent.
- **One form for each recipient** (`mailAddress`, the same as the server's and shared as
  `testdata/recipient-addresses.json`): the chip, the lookup, saved contacts, the own domains and the
  deliveries all use it. What gives no clean `local@domain` can't be sent to, and compose names it.
- **While a message is saved or sent** its recipients and Sign are locked.
- **Copies:** one encrypted copy for To and Cc per key type, one for each Bcc; one readable
  copy for To and Cc, one for each Bcc. All go in one `/api/mail/send-pgp` request. Each
  shows the full To and Cc, and none names a Bcc recipient. All of them, the Sent copy and
  a held draft count towards the size limit; past it compose points to KyDrive.
- **Unsigned:** `send-pgp` takes no unsigned readable copy, so without a signature (always so
  from a masked address) a message goes to people with keys or to people without, not both.
  Compose names those without, says why it isn't signed and what helps, and offers **Split
  into two messages**: a draft for them, while the window keeps the others. It isn't offered
  when one of the two would have nobody in To. Nothing is sent by it.
- **`encryption_required`:** someone got or changed a key since the lookup. Compose looks again
  and sends once more, then keeps the message and says so.
- **One-time links** are offered instead of the readable copy, never to someone with a key.
  The server delivers the mail with the link and its key, so the Sent copy lists those people as
  readable copies.
- **Sent copy:** `X-KyPost-Encrypted-Recipients` and `X-KyPost-Readable-Recipients` inside the
  ciphertext record who got what. The reader shows "Partly encrypted" or "Not end-to-end
  encrypted" from them. A message sent without any signature and without any key has no such record.
  The headers hold bare addresses. Whether a header is there decides the label, not whether its
  entries can be shown: what isn't an address is never shown, and still counts. They count only in
  the Sent folder, since anybody can write them into a message of theirs.
- **A readable message sealed for storage:** the server writes `X-KyPost-Readable-Recipients` with To,
  Cc and Bcc into its own ciphertext when it seals a Sent copy (`EncryptOwnCopyMIME`), so the reader
  says "Not end-to-end encrypted" there too. Copies sealed before that have no record and read as
  encrypted without saying by whom.
- **What no app takes, though the server would:** quoted local parts, IP addresses after the `@`, and
  zero-width joiners in a domain. The app names the entry, and nothing is sent.

### Phones that signed in natively

Each native sign-in adds a device row, before the phone holds any mail key. The
server-owned `native_devices.native_signin` says where such a phone stands. It is
never in an API response, and no request can set it directly.

| Value | Meaning | `v6Ready` |
|---|---|---|
| 0 | every other phone: paired, enrolled at any time, or written by an older server | counts |
| 1 | signed in natively, no mail keys yet | left out |
| 2 | got the keys without a delivery and proved it | counts |
| 3 | may hold keys nobody delivered, not proved yet | counts |
| below 0 | is making the account's keys now, or such a write ended unclear; -1 is one write, -2 two | counts |

| Event | Value |
|---|---|
| native sign-in adds the row | 1 |
| the server is about to hand an iPhone the account's `keyring/1:` copy (`GET /api/pgp/bootstrap`, `GET /api/pgp/identity/wrapped`) | 1 or below 0 to 3. Android opens no such copy and stays |
| the phone writes the account's keys with its setup token | 1 to -1 just before the write, one lower for each further write at the same time. Written: 3. Failed with the account unchanged: one higher, and from -1 back to 1. Failed in any other way: stays |
| browser delivers a sealing to the phone | 0; it confirms like any enrolled phone |
| the phone proves the current ring on `enrollment-state` | 3 or below 0 to 2; 2 stays. An iPhone also 1 to 2 |
| owner removes the phone's copy | 0. An Android phone at 1 stays: it never had one |
| a delivery record is cleared (key change, `encryptionEnrolled: false`) while the value is 1 | 0: an older server made that delivery |
| pairing again: a new secret under the same ID, or a push token match | 0 |
| any other key change or `encryptionEnrolled: false`; push address, codec report | unchanged |

A failed write takes back only its own part, in one statement. So it cannot undo what another write
by the same phone did in the meantime.

Such a report counts only at 2, 3 or below 0, or at 1 with platform `ios`. It needs envelope version 6,
`v6` and `rfc9980` in the same request, the account's current generation and
fingerprint, a v2 keyring, a stored password envelope framed as `keyring/1:`, and a
`proof`: an armored detached signature by the account's v6 key over the UTF-8 bytes

```text
kypost-signin-keys/v1\n<deviceId>\n<materialGeneration>\n<fingerprint, upper case>
```

with no newline at the end. `testdata/signin-keys-proof.json` is a fixed example that the server
and the iPhone app both test. The proof is needed because nothing was delivered to this
phone, and an enrolled phone may also use the device's PGP send routes: a stolen device
credential alone must open neither. The record never goes back to an older generation,
and the account is read again after the write; if its ring changed, the answer is 409.
Everything else is the usual 409. The certificate must still be able to sign: a proof made
before it expired or was revoked does not count.

A phone at 2, 3 or below 0 holds new mail on the older key until it has proved the current ring. So the
iPhone app sends its proof right after signing in and after every key change.

An Android phone leaves 1 without a delivery only by making the account's keys with its setup token. No released Android
app does that: Android 0.6.1.1 and today's `main` use the token only for
`POST /api/auth/sso/keyring-binding`, and get their keys from a browser. So no Android release sends a
proof, and none needs to. **The first Android release that makes the keys itself must send the proof
in the same change,** or the account stays on the older key until that phone is removed.

#### Hard condition for switching native sign-in on

**Never let a server without `native_signin` run while native sign-in is on.** Such a server clears
a delivery without moving a 1 to 0. New mail could then use a key that phone does not have.
Android sign-in is on when `KY_ANDROID_ASSETLINKS_JSON` names a KyPost package, iPhone sign-in when
`KY_APPLE_APP_ID` is set.

The start check enforces this. While `KY_ANDROID_ASSETLINKS_JSON` or `KY_APPLE_APP_ID` is set, the
recorded value of `SERVER_BASE_URL` also carries the column's name. Every version compares that
value. So a server from before the column, with or without the setting, refuses to start beside
one with sign-in on, and that one refuses to start beside it. The error is:
`this replica's shared settings differ from the deployment's: SERVER_BASE_URL`.

- **Switching sign-in on for the first time is not a rolling change,** and neither is switching it
  off. The first replica with the change refuses to start; the others go on working. Stop every
  replica, run [`accept-replica-config`](RUNNING.md) once with the new setting, then start them.
  After that a replica without the setting refuses to start too. Adding the second platform to
  the first can be rolling: every replica already knows the column.
- **Updating to this version with either setting in place** needs every old replica stopped. A rolling
  update stops at the first new replica, which refuses to start; the old ones go on working. Stop
  every replica, run [`accept-replica-config`](RUNNING.md) once with the new image, then start them.
  This is needed once, not for later updates.
- **Updating with neither setting in place** can be rolling as before.
- **Before switching it on,** check what the start check cannot see: the column must be there. See
  [Commands](#commands-for-native_signin).
- **Before a rollback** to a version without the column, switch it off as above. A rollback with it on
  refuses to start; do not accept the record with the older image.
- **After any time in which both versions ran,** or a rollback, stop the older servers and run the
  repair below once before switching it on again. The phones then count until a browser delivers the
  keys to them, or they sign in again.

#### Commands for native_signin

A database has one of two layouts, and each has its own commands. Today's servers keep one schema per
account; there `kypost_catalog.stores` lists the schemas. The shared tables are `kypost_user_state`.
Run them with `psql`, with every replica stopped for the repair. With Compose that is
`docker compose exec -T postgres psql -U kypost -d kypost -X -v ON_ERROR_STOP=1`; elsewhere use the
role of `KYPOST_DATABASE_URL`. The shared tables need a superuser: any other role sees no rows and
changes none, without an error.

**One schema per account.** Check:

```sql
-- check, one schema per account
SELECT count(*) FILTER (WHERE a.attname IS NOT NULL) AS with_column,
       count(*) FILTER (WHERE a.attname IS NULL) AS without_column
  FROM kypost_catalog.stores s
  JOIN pg_namespace n ON n.nspname = s.schema
  JOIN pg_class t ON t.relnamespace = n.oid AND t.relname = 'native_devices'
  LEFT JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = 'native_signin' AND NOT a.attisdropped;
```

`with_column` must be more than 0. If it is 0, the new version has not run on this database. The server
adds the column when it opens an account, before it reads or writes a phone there, so
`without_column` only counts accounts that nobody has opened since.

Repair. The query writes one `UPDATE` per account and `\gexec` runs them:

```sql
-- repair, one schema per account
SELECT format('UPDATE %I.native_devices SET native_signin = 0 WHERE native_signin <> 0', s.schema)
  FROM kypost_catalog.stores s
  JOIN pg_namespace n ON n.nspname = s.schema
  JOIN pg_class t ON t.relnamespace = n.oid AND t.relname = 'native_devices'
  JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = 'native_signin' AND NOT a.attisdropped
 ORDER BY s.schema
\gexec
```

**Shared tables.** Check; the answer must be 1:

```sql
-- check, shared tables
SELECT count(*) FROM pg_attribute
 WHERE attrelid = to_regclass('kypost_user_state.native_devices') AND attname = 'native_signin' AND NOT attisdropped;
```

Repair:

```sql
-- repair, shared tables
UPDATE kypost_user_state.native_devices SET native_signin = 0 WHERE native_signin <> 0;
```

## Message protection in the web reader

After local OpenPGP decryption, the web reader can distinguish **Encrypted on arrival**
from **End-to-end encrypted by sender**. The lock opens a short explanation and is
not a signature or identity verdict. If the source is ambiguous (for example, an
older locally sealed message), the reader still says it is encrypted without
claiming who encrypted it.

The hosted pre-persistence seal writes `x-kypost-seal="arrival-v1"` as a Content-Type
parameter on the encrypted root `multipart/mixed; protected-headers="v1"` wrapper
with a `pgpmail-` boundary. The complete original message stays intact inside
the wrapper, including originals without a Subject. The marker is not in the
outer envelope, database metadata or API fields. Late imports and backlog seals
do not get an arrival marker, and already encrypted mail is not rewrapped.

Clients inspect the root only after decryption. A recognized arrival marker takes
precedence; absent one, an intact RFC 5322 entity with From, an older app wrapper,
or inline text is ambiguous unless a packet signature verified against the
sender. Ordinary decrypted MIME with an outer sender and no such ambiguity is
sender-encrypted. An encrypted correspondent can imitate an arrival marker, but
it conveys no trust, does not bypass verification and cannot turn arrival-sealed
mail into a sender-encrypted message. Android, Mac and Linux can keep reading the
mail without interpreting the marker.
