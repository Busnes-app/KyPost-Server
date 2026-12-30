# Native outbox storage and qualification

Native sending from the primary or an owned alias, of the primary or an extra mailbox, is available with `KYPOST_NATIVE_MAIL=true` and
an admin-configured operator-owned relay, or explicit [direct MX delivery](DIRECT_DELIVERY.md). Ordinary compose, public-key encrypted
compose and client-prepared PGP use the same durable admission/claim boundary.
API and daemon processes recover due definite-refusal attempts, accepted direct
feedback accounting and accepted Sent obligations; SQLite claims arbitrate competing processes. External IMAP behavior
is unchanged. Native pickup notifications, applicable system/probe mail, and provider readiness UI remain pending; restore-hold release is [opt-in](RESTORE.md#releasing-the-hold).
The local TLS/PGP checks below are qualification, not live AWS/Cloudflare delivery.

## Current admission and client responses

With [outbound scanning](OUTBOUND_SCANNING.md) on (required in hosted builds), the whole message passes safety checks before outbox admission and again before a retry claim. Spam, files to outside recipients and opaque mail over 1 MB are refused before a new job exists. Scanner outages are the exception to pre-admission content scanning: only sealed intent is queued, no SMTP claim is taken, and recovery must obtain a fresh safety verdict before delivery. A `200` with `ok:true`, `queued:true` and `outboxId` means this hold, never successful sending; clients must not resend it. Existing jobs receive the same checks; legacy queued bytes have no exemption.

Before queueing or claiming, perform fresh issuer-bound DNS verification of the
`From` domain, then hold domain, settings, directory and users fences in that
order. Admit the current signed subject, activity, role, primary address,
nonrevoked link and acknowledged existing-only mailbox/source. A forced password
change refuses sends. Relay credentials authenticate the operator; `From` is the
primary or any `active` ledger address of the sending mailbox on a relay domain
(the API answers 403 for any other before queueing).
Legacy IMAP credentials and verified send-as rows grant no native authority.

Each mailbox has its own outbox. `NativeOutbound` methods take the sending
mailbox ID (a primary's is its user ID): the owner is admitted, an extra mailbox
must be `active` and owned by the same subject, and the job, its claims and its
Sent copy live in that mailbox's `mailbox.db`. The API sends from the mailbox
`X-KyPost-Mailbox` selects and reads outbox status there; recovery workers walk
every mailbox of each published native user. Device fences always read the
owner's primary `state.db` under the owner's own source. A disabled mailbox
queues nothing new; its accepted Sent obligations still finish, while its
queued or retryable jobs are quarantined on their next recovery attempt (the
refusal is terminal, like a deactivated owner's) and stay quarantined after
re-enabling. Unprepared mailboxes have no outbox and are not discovered.

Freeze directory revision, `From` address generation (`FromGeneration`), relay
generation, local send-authority epoch, PGP revision/fingerprint and applicable
material generation/device-credential witness into encrypted intent. On queue and
every claim or retry the `From` address must still be `active`, owned by the
sending mailbox and at that generation; release, reassignment, disable and
re-enable change the generation without changing the directory revision, so
such a job ends `ErrNativeOutboundStale` (quarantined) and is never submitted.
Jobs queued before per-address generations carry 0 and pass only from the
primary, still fenced on the directory revision. Local deactivation/reactivation, credential/MFA/role/link
changes advance the epoch even within one second. Re-pairing the same device ID
cannot inherit jobs made with its former secret. Converted client-PGP sends also
require current confirmed device enrollment. Expiry bounds device/mailbox lock
waits and is checked before commit. Device SQLite precedes mailbox SQLite;
release every authority lock before contacting SMTP. A committed claim may finish
after later revocation; its real outcome and historical Sent obligation remain
owed to its frozen owner, even when that user becomes inactive.

Scheduled sends (`sendAt`) are not queued until due: a waiting outbox job would
block restore qualification, pin its domain and be quarantined by any relay or
directory change. When due, the API sweeper calls `Queue` with the job ID of
the scheduled row and the authority frozen at schedule time; `Queue` refuses
a frozen From generation or PGP fingerprint that no longer matches, and binds
the then-current relay generation. Its existing workers deliver it. A Send
delay hold is the same row; when it is queued the sweeper also calls `Recover`
for that job at once, so it does not wait for the worker's next pass (the
claim is the same atomic one, and whatever the attempt leaves queued is the
worker's to retry).

Successful HTTP send responses keep `ok:true` meaning confirmed primary SMTP
acceptance, with existing `sentSaved`/`warning` and additive `outboxId`. A message
that is stored and that the worker tries again by itself (`queued` or `retryable`,
after a temporary refusal) also returns 200 with `ok:true`, `queued:true` and a
`warning` that says not to send it again; clients close compose. A refused or
uncertain primary attempt, or one the server can't look up, returns 503 with
`ok:false`, an outbox ID and an `error` for the sender to read; the ID is absent
from storage if initial admission failed. A new request is a new intent, not a
deduplicated retry. If some recipients' servers refused the message for good and
another accepted it, the answer names nobody. A notice in the Inbox does, usually
stored before the answer ([below](#messages-that-nobody-confirms)).
`GET /api/mail/outbox/{id}` uses existing session/device mail authentication and
returns only the acting owner's delivery sequence/state/attempt/next-attempt and
Sent filing status. It exposes no MIME, recipients, credentials or device witness;
unknown/unreadable jobs return an explicit 503. There is no retry/reconcile route.

Recovery discovers at most 50 due jobs per owner per pass, with four concurrent
owners and a 30-second cadence. Each pass uses a read-only, uncached SQLite
hint to skip mailboxes without due work, avoiding full authority reloads for empty
queues. Positive hints and read errors take the existing validated discovery and
recovery path. The hint grants no permission; a concurrent enqueue after a negative
hint waits until the next pass, as with ordinary discovery. A message there is no memory for
([below](#memory-for-large-messages)) is given back and tried again in a later pass; the rest of
the pass goes on. Relay follow-ons wait for accepted primary evidence; explicit direct recipients have independent claims and progress separately;
blocked/uncertain primary groups cannot starve unrelated work discovery. Definite
authority changes quarantine unclaimed work; transient DNS/storage failures retain
it. Sent failure cannot suppress an eligible delivery or authorize SMTP again.
Cancellation stops fresh work; shutdown joins connection/TLS (45 seconds),
SMTP after connection (another 45 seconds), and local finalization (30 seconds), in addition to ordinary HTTP/backup draining.
These bounds assume healthy local filesystems. Foreground HTTP sends may exceed
the ordinary 20-second drain; process exit preserves their durable claims for
reconciliation rather than authorizing automatic resend. No additional queue service or dependency is used.

## Persistent contract

An immutable job contains its envelope From, frozen relay generation, independent
delivery groups with exact normalized wire MIME and recipients, a separately
prepared Sent copy, and frozen sender-authority/device/material-generation metadata. The
caller must complete MIME/PGP/sender validation before admission. The storage
boundary rejects sender/header mismatches, recipient duplication, Bcc/resent
leaks and noncanonical SMTP bytes; it never rewrites a stored signature body.
Body/key material remains opaque. Each message obeys the mailbox's message cap;
a job allows at most 100 recipients/delivery groups and 64 MiB of wire/Sent bytes.

Server-composed mail gets one `Date` and one `Message-ID: <random@from-domain>`
(130 random bits) when it is built, before admission, so the stored wire MIME,
every retry and the Sent copy carry the same values. Client-supplied MIME
(`/api/mail/send-pgp`) is stored as sent; its client owns those headers. Some
relays replace them: AWS SES overrides both
([header fields](https://docs.aws.amazon.com/ses/latest/dg/header-fields.html)),
so the delivered Message-ID differs from the Sent copy's and replies to
SES-relayed mail do not thread against it. That is a provider limitation.

Use a server-generated UUID job ID. Exact enqueue replay preserves existing
states; a different intent under that ID is refused. One transaction commits all
deliveries and reserves both bytes and a record for Sent, within the same quota
as incoming mail and retained tombstones. Mailbox counters include queued
ciphertext, delivery records and Sent reservations, including reconstruction.
A finished job, every delivery `accepted` or `failed` and its Sent copy filed
(or none), is compacted in that transaction: its ciphertext becomes a sealed
receipt under the same key holding only `From`, relay generation, delivery
count, the intent digest and the Sent copy's digest, so exact replay, status,
Sent retry and snapshot validation still work and no MIME or recipients remain.
`queued`, `submitting`, `retryable`, `uncertain` and `quarantined` jobs, and
jobs whose Sent copy or direct-feedback accounting is unfinished, or whose sender still has to
hear who was refused, stay whole. Jobs finished before compaction
existed are not rewritten. No mail is evicted; representative capacity remains an operating gate.

Wire MIME, envelope addresses and Sent intent are encrypted together using
AES-GCM. A domain-separated HKDF key derives from the retained
`$SECRET_DIR/native-relay.key`, immutable mailbox owner/namespace and job ID.
No extra key file or environment setting is added. Copying ciphertext between
owners, recreated databases or job IDs fails decryption. Preserve the relay
master key; credentials can rotate without replacing it. Missing or corrupt
keys/ciphertext fail explicitly. Shared encrypted readers refuse malformed
nonce lengths without panicking.

Signed-only client MIME remains plaintext on the SMTP wire under its existing
contract; queue encryption uses a server-held key and is not end-to-end
confidentiality. A host/backup compromise exposing both database and master key
can decrypt queued intent. Preserve client key custody and the independently
encrypted PGP Sent copy; never invent a plaintext Sent fallback.

## Memory for large messages

A message of more than 1 MiB takes its memory before it is read, from the limits that opening and
receiving large mail use too (`mailbox/opening.go`), so all of them together stay within what a server
has. It is always taken before a lock, a transaction or a database connection. Code that already holds
one never waits for memory: it takes what is free or gives up, and the caller tries again
outside.

| Path | Takes | Without room |
|---|---|---|
| Request with a message: send, `send-pgp`, draft, re-encryption, pickup (`Server.takesMail`) | 15 times the body, once it is completely received into a file encrypted under a key that only the request has | waits 30 s, then 503 with `Retry-After`; nothing was sent or saved |
| Encrypting one copy per recipient (`handleMailSend`) | 3 times all copies and the one for Sent, before the first is made and before the send is charged | as a request; more than one job may hold (64 MiB) is refused with 413 on a mailbox of this server |
| Queue, claim, complete, file in Sent, return, notices (`mailbox.Sending`) | 3 times the stored job | a request waits 30 s, then as above; the worker gives the message back, no attempt used |
| Submission to a relay (`SendingOut`) | 1.5 times the stored job while the network works | keeps what it has |
| Delivery to a mailbox of this server | as received mail; also a small message with very many lines | given back, no attempt used |
| Forwards (`prepareForwards`, `dispatchForward`) | large ones are kept in the encrypted file of the arrival until they are stored; sending takes 3 times the message | the arrival is tried again as a whole; a due forward stays as it is, no attempt used, and the ones behind it go on |
| Delayed and scheduled mail (`scheduled_send.go`) | as queueing, before the row is written or read | on send as above; when due, tried again every few seconds for an hour, then it returns to Drafts. Only the first large one waits for memory; smaller ones behind it go on with what is free |

No message takes more than 240 MiB of these limits, however large the factor makes it.

Small messages take nothing and wait for nobody. Large ones that are due are worked on by one worker
of their own, beside those for small ones.

A message that a recipient's mailbox on this server can never store is refused when it is sent, with
413 and a text that names the recipient and the size that fits (`NativeOutbound.CheckSize`). That is
the limit for one message, less what encryption adds. It is only refused when that is certain: if the recipient's key or
mailbox can't be read, the delivery decides. These answers are plain text.

## Delivery and Sent states

`queued` or due `retryable` work may receive one durable `submitting` claim with
a unique attempt token. The caller must hold current domain/directory/users and
applicable alias/device/key authority through that claim, then release every
authority lock before network I/O. Relay generation must still match. Discovery
and storage consistency do not authorize a send.

Complete only that claim. A successful acceptance or accepted-then-QUIT failure
becomes `accepted`. A definite 4xx can become `retryable` with exponential
30-second–8-minute waits and at most six total attempts; the sixth refusal is
terminal. Mail whose customer's domain can't send now uses up no attempt. It is tried again after
half the time it has been queued, within the same 30 seconds to 8 minutes
(`DeferOutbound`), so it never keeps newer mail of its mailbox out of a pass.
Definite 5xx becomes `failed`. Lost final evidence and other ambiguous
failures become `uncertain`. Provider error text is never stored in queue state. API and daemon log a failed
relay attempt with its outbox `correlation_id`, zero-based delivery sequence in
`slot`, bounded `reason` (`smtp_400`–`smtp_599` or `transport_error`) and
`result` (`not_confirmed`, `uncertain` or `accepted_teardown_failed`). No provider
response text, addresses, MIME or credentials are logged. This event precedes
local finalization: inspect durable owner-scoped status separately. It identifies
no SMTP command stage and does not prove recipient delivery. Old failures cannot
be reconstructed from this new logging.

On PostgreSQL replicas the recovery loop runs on the one replica holding the
`mail-runtime` role, while request-path sends and held-send recovery run on any replica:
the durable claim (`UPDATE ... state='submitting'` under the schema's writer lock, completion
fenced by its claim token) is what keeps two replicas from submitting one recipient twice.
Scheduled sends record their claimant replica instead (`scheduled_sends.claimant`): only a
row whose replica is no longer live is marked uncertain.

Before a worker reads a due message, it notes in the delivery's `claim` that it starts on it, and
takes the note away again when it stops in order (`StartOutbound`, `StopOutbound`). The delivery stays
`queued` or `retryable`, its attempts are unchanged, and no other worker takes it for the 15 minutes
of `startHold`. A note that is still there afterwards is a server that stopped while it
worked on the message, and it counts:

- After the first such stop, and always for a large message, a process works on one of them at a
  time, so that one message isn't counted for what another did.
- After the third (`stopsToReturn`) the message isn't tried again. It ends as `quarantined`, and the
  sender finds it in Drafts with a notice in the Inbox, as [below](#messages-that-nobody-confirms). If
  somebody has it already, the notice names only the others.
- If the server stops twice more while it does that (`stopsToAbandon`), the message is left where it
  is and never read again, and a notice that needs none of it tells the sender. This waits for neither
  memory nor the turn of a large message. The content stays in the outbox and in the mailbox's quota.
  Before that, accepted deliveries are counted (`outbox_feedback`); if that fails, the message stays due.
  One that everybody was sent and that is in Sent ends without a notice.

If the database can't record an attempt's outcome, the process keeps the outcome in memory and
records it once the database answers, for up to a day; nothing is sent again meanwhile. A killed
submitter remains `submitting`; no lease expiry reclaims it, and there is no automatic retry of it
or of an `uncertain` delivery. Unclaimed work can become `quarantined` after
authority/config changes; in-flight mail cannot be recalled. All three end, see
[messages that nobody confirms](#messages-that-nobody-confirms). On a hosted server a delivery whose recipient takes mail
only encrypted to another key by now ends as `failed`. The same transaction tells the sender in
the Inbox and, if nobody got the message, moves their copy back to Drafts
([contract](E2E_PGP.md#mail-between-members-of-a-hosted-server)).

### Messages that nobody confirms

Once an hour the recovery loop ends what no attempt will end, and tells the sender in their Inbox
(`sso.NativeOutbound.Finish`, `mailbox.Store.ReturnOutbound`):

| Delivery | Ends |
|---|---|
| `quarantined`: this server stopped it | at the next hourly pass |
| `failed` for every recipient, so nobody got the message | at the next hourly pass |
| `failed` although somebody has the message | with the send request, otherwise at the next hourly pass; not before the other deliveries have ended |
| `submitting` or `uncertain`: nobody confirmed it | 24 hours after the attempt |

- A claim notes that time in the delivery's `next_attempt`. A claim from before this rule gets 24
  hours from the first pass that sees it.
- If nobody is known to have the message, the sender's copy moves from the outbox to Drafts. If
  somebody has it or still may get it, the copy goes to Sent as usual and the notice names only the
  others. Without a copy (calendar mail) there is only the notice.
- A refusal that somebody's acceptance would hide is marked in the delivery's `next_attempt`
  (`owedFailed`) by the transaction that would otherwise have shortened the job. Naming the people,
  taking the mark away and shortening the job are one transaction too, so the sender hears it once.
  An older version neither finds nor touches a marked job; the next pass of this one tells it. A job
  that was shortened before has no recipients left to name.
- The notice says that an unconfirmed message may have arrived. So does the one about a stopped
  message, for a server restored from a backup.
- Draft, notice and the smaller job are one transaction. The job then holds no text and no
  recipients.
- If even an empty mailbox couldn't keep the whole copy encrypted, because the account's message limit
  is too small for that, the message ends at the first pass: what fits of it goes to Drafts, a note
  there names what is missing, and the notice says why. This also ends messages that an older
  version kept.
- If the copy can't be in Drafts whole for another reason, or not encrypted although the account's mail is, the outbox
  keeps it for at least 30 days and each pass tries again, at most every six hours. The notice names
  the earliest last day and what helps. The days are counted in the sealed job: one pass adds one at
  most, and only 24 hours after the last, so a clock that jumps or a long stop ends nothing early.
  After 30 counted days a copy without its largest files goes to Drafts if there is
  room for that; otherwise the message is deleted, with a last notice.
- More than three messages in one pass share one notice, up to 50 in each.
- A confirmation that comes after the end changes nothing: it sends nothing, and files no second copy.
- A restored server does none of this before the hold is released. While an account is disabled or
  paused, or its organisation isn't served, its messages wait: nothing ends, nothing is told and no
  day is counted.
- The pass takes memory for a large message before it reads it, and handles large ones one at a time,
  after the others. Without memory a message waits for the next pass.
- Before it reads a message it notes that in the delivery's `claim` (`StartFinish`, `StopFinish`), as
  [the recovery loop does](#delivery-and-sent-states), but only in the first one it has to end: the
  others, some of which may still be waiting to be sent, stay as they are. After the third stop (`stopsToReturn`) the message is left
  where it is and never read again, with a notice to the sender. An attempt that may still be under
  way at that time ends in the same way, 24 hours after it began.
- Small messages are noted one by one, each when its own work begins. Only when more than three
  (`aFew`) are told in one notice, which reads them together, are they noted together, at most 50 at a
  time (`MaxListed`), and only while that notice is written.
- The age of a note is measured with the database's clock, so servers whose clocks differ agree on it.
- A message that somebody else ended meanwhile, for example a server with an older version, isn't
  told a second time.
- One mailbox gets five minutes of a pass; what is left waits for the next one.
- Automatic replies and system mail end without a word. Mail with an end of its own (`ExpiresAt`,
  KyCalendar) keeps it.

Sent filing needs accepted delivery evidence and consumes its reserved capacity
in one transaction with the exact message and immutable filing receipt. Retry
returns the same numeric ID even after move/deletion. Missing Sent folders or
filing failure preserve the accepted job; retry filing never submits SMTP again.
Discovery finds accepted Sent obligations independently of delivery retries.
Tracked direct acceptances additionally commit an `outbox_feedback` marker in
that same completion transaction. It keeps the job discoverable and whole until
the root ledger counts the recipient and the mailbox acknowledges it. This work
survives a root-ledger outage and process restart, including jobs with no Sent
copy and those whose Sent copy is already filed. Accounting retries never grant
another SMTP claim; an acknowledgment lost after counting simply repeats the
idempotent count. Historical snapshots without the additive marker table remain
valid.
No existing client response is changed to mean merely queued. Direct responses retain primary acceptance and add per-recipient counts; see [direct API semantics](DIRECT_DELIVERY.md#recipient-outcomes-and-api-semantics).

## Backup and restore

The existing SQLite snapshots carry job ciphertext, claims, statuses and Sent
receipts together with committed WAL rows. Collection/drills decrypt the actual
snapshot, validate historical owner/domain bindings, bounded job/state shape
(whole jobs and compacted receipts, which must have only `accepted`/`failed`
deliveries), Sent digests, foreign keys and quota accounting. Partial outbox schemas and orphan
claims are refused. Old databases with neither queue table remain compatible.
A nonempty queue requires version-1 recipe evidence
`outbox:encrypted-jobs-claims-and-sent` plus the relay config and matching key.

Snapshots preserve historical generations and interrupted claims. This evidence
must never enable replay. After historical validation and persistence of the
whole-stack hold, offline restore changes queued/retryable deliveries to
`quarantined` and clears their retry timers before publishing recovered data.
Frozen ciphertext, claims, attempts, accepted/Sent and submitting/uncertain
states remain intact. After the release they [come back to their senders](#messages-that-nobody-confirms). This prevents old queue entries from becoming sendable
if live authority is restored later; no automatic unquarantine exists.
A failed per-mailbox update leaves private staging unpublished and held;
repeating restore quarantine is safe. Native restores retain the whole-stack hold;
fresh identity/domain/provider and stale-ID reconciliation is still required
before [releasing the hold](RESTORE.md#releasing-the-hold). Per-store consistency, backup size limits, power-loss
qualification and current authority remain separate [restore gates](RESTORE.md).

## Runnable checks

From `backend/`:

```sh
GOTOOLCHAIN=go1.27.4 go test -p 2 -race ./internal/mailbox ./internal/backup ./internal/cryptutil -run 'TestNativeOutbox|TestOpenRefusesMalformedNonce' -count=1 -timeout=5m
```

Add the runtime check:

```sh
GOTOOLCHAIN=go1.27.4 go test -p 2 -race ./internal/api ./internal/sso ./internal/mailbox ./internal/app -run '^TestNativeOutbound|TestNativeOutboxDiscovery' -count=1 -timeout=5m
```

Runtime checks exercise authenticated native HTTP over actual trusted loopback
TLS, AUTH/From separation, hidden BCC, signed encrypted recipient and independent
Sent decryption/signature verification, lost ACK retention, authority revocations,
settings/device contention, Sent-only failure with follow-on delivery, and actual active-worker SMTP cancellation/finalization without claiming the
next job. They use synthetic accounts/messages and a process-specific CA,
without weakening production TLS or contacting a provider.

The `device-plain` and `device-pgp` cases additionally join signed-directory
native allocation to the real pairing/register handlers, close/reopen a private
holding store, import exact MIME into that same owner's mailbox, and read body,
binary attachment and keyword changes through device credentials before sending.
No IMAP configuration or mail-client injection is used. They reject wrong secrets
and offboarded device reads. Ordinary Bcc isolation, client-prepared PGP recipient
and independent Sent verification reuse the actual TLS relay fixture. The incoming
bridge uses trusted-local ingress APIs; app/Maddy authority and SMTP admission
have separate checks. Test DNS, simulated device HTTP and loopback relay evidence
do not establish physical Android/Linux/iOS behavior or live provider delivery.

The storage checks cover encrypted signed-only-shaped wire intent, owner/namespace/key
isolation, exact replay conflicts, competing SQLite claims, a real killed
submitter, lost acknowledgments, bounded definite-refusal retry, independent Sent
recovery, shared quota, malformed/corrupt snapshots and sealed restore. Actual
loopback TLS tests preserve exact bytes and hidden envelope recipients; these
fixtures do not prove live PGP signature verification or provider delivery.

Next integration must route pickup notifications and applicable system/probe mail through current admission and this durable boundary. Preserve existing external IMAP behavior,
all PGP/device gates and the send-success meaning. Live tests need an operator
account, authorized sender and controlled recipient; use the
[provider matrix](TURNKEY_MAIL_STACK_PLAN.md#operator-owned-relay-test-matrix).

## Same-cell local delivery

A recipient on an established native domain whose address resolves to an active
mailbox in this install's ledger is delivered by a direct handoff into that
mailbox, with no SMTP hop and no `native-relay.json`. Each local recipient is its
own outbox slot (`OutboundDelivery.Local`); external recipients keep the relay
path, so a send mixing both still needs the relay and fails closed without it.

- Sender authority, send quota and the paid-before-external-send rule run
  unchanged at enqueue. Local slots spend no cell external-send budget.
- The recipient side re-checks a fresh domain proof, directory, active mailbox,
  recipient org receiving status, cell membership and the org storage pool
  (`tenancy.Gate.ReceiveLocal`), the mailbox quota, incoming PGP sealing and
  sender blocks (`MailBlockScopes`, as for mail from outside: a shared mailbox has only its
  organisation's, and on a hosted server a recipient without one is refused). Refusals are bounded SMTP-equivalent codes: 4xx retries, 5xx ends.
- Replays are idempotent through the `native-local` receipt gateway
  (`<outbox id>:<sequence>`), checked before the pool is charged.
