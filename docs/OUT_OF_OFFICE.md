# Out-of-office reply

Design written 2026-11-15 (the brief's `docs/superpowers/specs/` path is gitignored in this repo, so the design lives here and becomes the contract as it ships).

Owner request, 2026-11-15: an Outlook-style automatic reply, with separate replies for
people inside the organisation and for everyone else, optionally shown in KyCalendar.
This doc covers deliverable 1 (KyPost server and web) and deliverable 2 (the KyCalendar
tie). Native clients are out of scope.

## Threat model

An automatic reply is mail the user's account sends without the user looking. So it can
be abused in these ways:

1. **Backscatter.** A spammer forges a victim's address as the sender, and the reply goes
   to the victim. The reply also confirms that the mailbox is live.
2. **Loops and storms.** Two responders answer each other, or one answers a mailing list
   or a bounce.
3. **Information leak.** The text tells an outsider that the user is away and until when.
   The remote reply is the outsider-facing part.
4. **Reflection.** Someone triggers replies that carry text they control. They cannot:
   the reply body is the user's own text, and the original body is never quoted.
5. **Agent misuse.** An MCP agent with a token turns on a reply to strangers.
6. **Duplicate sends** when a message is processed more than once (retries, deferrals,
   a second pod).

## Mitigations

- **RFC 3834.** No reply is sent when any of these hold:
  - `Auto-Submitted` is present and is not `no`.
  - `Precedence` is `bulk`, `list`, `junk` or `auto_reply`.
  - Any `List-*` header is present.
  - `X-Auto-Response-Suppress`, `X-Autoreply` or `X-Autorespond` is present.
  - `Return-Path` is `<>`.
  - The sender's local part is `mailer-daemon`, `postmaster`, `noreply`, `no-reply`
    or `donotreply`, or contains `noreply` or `no-reply`.
  - The sender is one of the user's own addresses.
  - None of the user's own addresses is in To or Cc. A plus address of an own
    address (`you+tag@`) counts as that address; a masked address never counts,
    because the reply comes from the account address and would reveal it.
  - Native mail whose delivery receipt names a masked address, with a plus tag or without, whatever To/Cc say.
  - Native mail without a delivery receipt, such as an import, when the account has masked addresses: nobody can
    tell whether it came to one.
  - There is no single From address, or no well-formed `Message-ID`.

  Every reply carries `Auto-Submitted: auto-replied`. The single-tenant reply
  includes threading headers and a sanitized, at most 200-character original
  subject. A hosted reply to mail sealed at receipt uses `Automatic reply` and
  copies no subject, body or thread headers from the original.
- **Junk.** No reply when any of these hold:
  - One of the user's filter rules would mark the message as spam, delete it, or move it to Junk
    or Trash.
  - `X-Spam-Flag: YES`, or `X-Spam` / `X-Spam-Status` starts with `yes`. These are an
    upstream provider's verdict. A sender can forge the header, but forging it only
    suppresses a reply, so it is safe to trust.

  Native mail that rspamd rejects never reaches INBOX. Hosted mail it tags as
  suspect goes straight to Junk and never gets a reply.
- **DMARC.** KyPost records no per-message DMARC verdict: IMAP accounts have none, and
  native mail does not keep rspamd's. So "failed DMARC" is enforced the strict way: KyPost
  replies only when a DKIM signature whose `d=` equals the From domain verifies and covers
  From. This is the same check (`imapadapter.DKIMAlignedFrom`) that KyCalendar invitation
  forwarding uses, and the reply goes to that authenticated address. Unsigned or
  misaligned mail gets no reply. This is stricter than "not failed": an SPF-only DMARC
  pass gets no reply. That is chosen because it is the one check that proves the sender
  address is real, which is what stops backscatter. Major providers DKIM-sign everything.
  For hosted owner-key mail the receiver checks the original before sealing. A
  single aligned signature must cover From, Message-ID and any To, Cc and Date
  headers present.
  Only the eligibility verdict, tied to the active settings period, follows the copy; after import commits the worker
  rechecks current settings, same-org membership and send admission before
  queueing to From (never Reply-To or MAIL FROM). It does not open ciphertext.
  Like other automatic replies this is best effort: a stop after import but
  before queueing may lose the reply, but does not undo delivery.
- **Rate.** Each sender gets one reply per 4 days, or one per out-of-office period if the
  period is shorter. Addresses that differ only in their `+tag` are one sender; the reply goes to
  the address used. A new period starts whenever the user turns the reply on or changes
  its start or end. Every reply is also charged to the user's normal send quota (one
  recipient); a refused charge means no reply.
- **Once per message.** Before sending, the reply claims the original's `Message-ID` in
  the user's state store. The claim and the sender check are one transaction, so a retry,
  a deferral or a second worker cannot send twice. If sending then fails, the claim
  stands: missing one reply is better than risking two.
- **Remote is opt-in twice.** An administrator switch (Admin → Application, "Allow
  out-of-office replies to outside senders") is off by default. While it is off, the
  remote reply is never sent and the web hides it. The user's remote setting itself
  defaults to `off`.
- **Agents.** MCP read tokens may read the setting. Turning it off needs `mcp:organize`.
  An agent can only turn the reply off with every other field unchanged (matching the
  web's unconfirmed Turn off). It may never turn the reply on or change its period, time
  zone, local text, remote mode or remote text: those take the user's own confirmation in
  KyPost, which an agent token cannot give.
- **Logs** carry the user ID, the mailbox UID and a reason code only. They never carry an
  address, subject, name or the reply text.

## Data

**Settings**, in the user's existing settings file (`config.UserSettings.OutOfOffice`,
served only by its own route, like signatures):

| Field | Type | Default | Rule |
|---|---|---|---|
| `enabled` | bool | false | |
| `start`, `end` | RFC 3339 instant or empty | empty | `end` after `start`; either may be empty. The browser converts the user's local date and time. |
| `timeZone` | IANA name | empty | Checked with `time.LoadLocation`, at most 64 bytes. The browser's zone; used for display and for KyCalendar all-day events. |
| `localMessage` | text | empty | Plain text, at most 4000 characters, no control characters except newline and tab, no bidi controls. |
| `remote` | `off`, `on` or `contacts` | `off` | `contacts` replies only to senders in the user's own contacts (key-discovery contacts excluded). |
| `remoteMessage` | text | empty | As `localMessage`. |
| `period` | server-set token | | Renewed when the reply is turned on or `start`/`end` change. Never accepted from a client. |

Turning the reply on with an empty text for a reply that would be sent is refused.

**State**, in the primary mailbox's `state.Store` (SQLite or Postgres):

- `ooo_messages(message_key PK, at)`: one row per original `Message-ID`, hashed with the
  mailbox. Rows older than 30 days are pruned.
- `ooo_senders(sender PK, period, at)`: the last reply to each address. Rows older than
  4 days are pruned. The table is capped at 20000 rows. A full table sends nothing more
  until rows age out.

## Who counts as local

The sender's DKIM-aligned From is local when either holds:

- its domain is an established native mail domain (`sso.NativeDomainStore`), and the
  polled mailbox is native. Retired and unproven domains do not count: a retired domain
  may now belong to anyone; or
- KyIdentity's suite directory resolves it to a person (`suitedir.Resolve`) under the
  user's linked subject.

Everyone else is remote. A failed directory lookup counts as remote. The remote reply is
the more guarded one, and usually off.

## Where it runs

In `processor.processBatch`, for each new INBOX message, beside the KyCalendar invitation
forwarder. That one loop serves both external IMAP accounts and native mailboxes. It runs
only for the user's primary mailbox, never an extra (shared) mailbox, and only while the
reply is on and inside its period. Only then does it fetch the raw message.

**Sending:**

- **Native mailbox:** the reply is queued in the native outbox (`sso.NativeOutbound.Queue`)
  with an ID derived from the original. The outbox delivers it, retries it and files it
  in Sent. It may wait for an hour, or until the absence ends if that is sooner; then it ends
  unsent and without a notice (`oooExpiry`).
- **External account:** the reply goes through the account's SMTP server, and a copy is
  appended to Sent, as the poller's existing oversize notice does.

**Between people on a hosted server** the message never leaves the server, so the outbox itself
offers it once it is stored and every lock is released (`sso.NativeOutbound.Arrived`,
`processor.LocalReplies`). The sender doesn't wait for it. What waits keeps only the header of an
encrypted message, or a readable one within the limits of sorting at delivery (64 KiB); a larger
readable message gets no reply.

- **Who gets one:** somebody in the same organisation, read when the reply is sent. The outbox has
  proved the sender's address, so no DKIM signature is asked for. People of other organisations are
  outside. Blocked senders never get this far.
- **The absence it came in:** if the reply was switched off, or on again for another period, before
  its turn, there is none.
- **Loops:** nothing the server writes itself is offered (`OutboundJob.AutoReply`, `System`). The
  headers can't say so here, because encryption hides them.
- **Once per message** counts the delivery's own number, since the apps show no `Message-ID`.
- **No reply** also for mail to a masked address, to a mailbox others read too, or that a rule would
  delete or put in Junk, and none from a disabled person or an organisation that isn't served.

**On a hosted server a reply to anybody on the same server is encrypted** to the key they use now, or
isn't sent (`api.MemberKeys`, `Poller.oooWire`): no key, a key that can't be read, and a masked or
shared address, where a reply would show that somebody here owns it. The outbox checks the key
again before each attempt. `Auto-Submitted` stands inside the encryption; outside, the reply looks
like any other mail. "Only my contacts" is refused
there, since the server can't read them; one saved earlier counts as off.

Like the other automatic replies this is best effort. At an ordinary stop the server first answers
what still waits, for ten seconds at most, after its last delivery and before the stores close. A
crash between storing the message and queueing the reply loses it, and at most 64 messages wait in
each process. If the stop
comes after the sender was noted as answered, they get no reply for up to four days.

## Routes

| Route | Auth | Notes |
|---|---|---|
| `GET /api/mail/out-of-office` | session or paired device (`withMailAuth`) | `{settings…, active, remoteAllowed, contactsAllowed}`. `no-store`. |
| `PUT /api/mail/out-of-office` | session + CSRF (`withAuth`), confirmed (`withSettingStepUp`) | Whole document, 32 KiB body limit, unknown fields refused. Needs the account credential (`authSecret` in the body) or, for a KySignOn session, an action-bound KySignOn confirmation (`403 sso_step_up_required`, replay with `X-Kypost-Step-Up`). Exception: a save that only turns a live reply off, with every other field as stored when the save runs (the inbox Turn off), needs none; any other difference needs the confirmation. A change is queued with the save (coalesced to one pending notice per setting kind, keeping the newest change time) and the poller puts a notice in the user's own inbox, retrying for up to 7 days and logging an error if it expires undelivered. Answers the stored document. |
| MCP `get_out_of_office` | any agent token | |
| MCP `set_out_of_office` | `mcp:organize` | Rules above. |

The administrator switch is a field of the existing server settings document
(`outOfOfficeRemote`). It adds no route.

## Web

- **Settings → Mail → Out of office:**
  - On/off, start and end (`datetime-local`), and the local message.
  - Saving asks for the account password, or confirms with KySignOn for a KySignOn session.
  - The remote reply as a select (off / everyone / my contacts only) with its message.
    Shown only when the administrator allows it.
  - The time zone in use is shown.
- **Inbox:** while a reply is on, a bar reads "Out of office is on", with the period
  when there is one, and a "Turn off" button that saves `enabled:false`.

## KyCalendar tie

Built under the existing pair; the wire contract is in [KYCALENDAR.md](KYCALENDAR.md) ("Out of
office").

- Two more settings, shown only when KyCalendar takes this user's period: `calendarAway` ("Show
  me as away in KyCalendar") and `calendarTentative` ("Answer new invitations Tentative while
  I'm away", which needs `calendarAway`). KyCalendar takes the period when it is paired, the
  user's KyCalendar switch is on, and the account has a live SSO link. `GET` reports this as
  `calendarAvailable`.
- **Every save sends the whole state** (`kypost.ooo.set`): `away` is true only while the reply
  is on, both dates are set and `calendarAway` is ticked. Saves come from the web, the inbox
  Turn off and the MCP agent. The PUT answer's `calendarSync` is `synced` or `failed`, and the
  web says so. The next save sends again; nothing retries in the background.
- **KyMessages status:** the same saves also tell a paired KyMessages whether the user is out of
  office and for when (`kypost.presence.ooo`, [KYMESSAGES.md](KYMESSAGES.md#status)): `away` while
  the reply is on with both dates, independent of `calendarAway`. Never the reply text. Colleagues
  then see "Out of office until <date>" unless the user turned status sharing off in KyCalendar.
- KyCalendar keeps one integration-owned `TRANSP:OPAQUE` out-of-office event and, when asked,
  answers new invitations TENTATIVE with `comment_local`, or with `comment_remote`. KyPost
  sends `comment_remote` only while its remote reply goes to everyone and the administrator
  allows it. KyCalendar never turns out-of-office on.
- Turning the administrator switch off resends every calendar-tied state without the remote
  comment, and a REPLY KyCalendar asks KyPost to mail loses any `COMMENT` that is an outside
  reply KyCalendar may still hold, unless the reply is on and active with both calendar boxes
  ticked and the remote reply goes to everyone with the administrator's permission
  (`stripRemoteOOOComment`). Those texts are the server-only `calendarRemoteTexts`, each with the
  revision of the newest sync that carried it. They are added before each send. An `applied`
  answer for revision R marks superseded those last carried before R, and they are forgotten 25
  hours later (`config.OOORemoteRetention`, past KyCalendar's 24-hour outbox give-up), so a REPLY
  it retries meanwhile is still refused. At most 32 are kept; past that, a sync with a new text
  is refused, not sent.
- An agent's save keeps the calendar settings as they are.

## Not built

- Replies from extra (shared) mailboxes.
- HTML replies, per-sender exceptions, and forwarding while away.
- A per-message DMARC record for native mail.
- Rescheduling replies that the outbox gives up on.
- Native clients (Android, Linux, Mac). They read `GET /api/mail/out-of-office` once
  their follow-ups land.
- Sieve `vacation` import.

## Owner questions (defaults in force)

1. Reply only to DKIM-aligned senders. The default is yes. The alternative would reply to
   unauthenticated mail and invite backscatter.
2. The remote reply is behind an administrator switch that defaults to off. The default
   is yes, per the rule for outsider-facing features.
3. Primary mailbox only. The default is yes; shared mailboxes have no personal "away".
