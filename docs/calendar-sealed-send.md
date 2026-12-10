# KyCalendar end-to-end encrypted scheduling: KyPost's contract

Server-to-server contract between KyPost and an end-to-end encrypted KyCalendar (KyCalendar spec
`docs/superpowers/specs/2026-11-29-calendar-client-e2ee-design.md`, rows EE10, EE20 and EE23,
build step P5). It adds to [KYCALENDAR.md](KYCALENDAR.md), whose pairing, signing, replay guard,
`(sub, issuer)` naming, `org_id` rule and refusal shape (`{"error","code"}`) apply unchanged.
Both sides change together; this file is the one copy of the contract.

Status: **draft, 9 Dec 2026.** KyPost's half is being built; KyCalendar's half is P5.

Two flows:

1. **Sealed send (EE10).** The organizer's client seals an iMIP object to KyPost's sending key.
   KyCalendar stores the ciphertext, which it cannot open, and hands it to KyPost. KyPost opens it
   in memory only to send it.
2. **Inbound iTIP (EE23).** KyPost seals an invitation that arrives by mail to the recipient's
   inbox key at its edge. For an account with no inbox key yet, it holds the invitation and
   delivers it when the account enrolls, or tells the recipient it failed when retention ends.

All bytes on the wire are base64 (standard alphabet, padded) inside JSON. `bind` is EE20's:
each field is a 4-byte big-endian length, then its bytes. Integers are decimal ASCII with no
leading zeros. Addresses are lower-case addr-specs with no `mailto:`.

## 1. Sending keys

Each cell has KyPost **sending keys**: X-Wing key pairs (ky-primitives `xwing`). Their public
halves are published only as `kypost-key` records (KyCalendar spec, Signed records) signed by
the offline **KyPost release-signing key**, and reach clients only in releases (KyCalendar's
`kypost-pins.json`). KyCalendar's server never serves one. A release carries the current and the
next key, with overlapping `not-after`.

KyPost reads the private halves from the file named by `KYPOST_CALENDAR_SENDING_KEYS_FILE`
(in the secret directory, never an environment value, never logged):

```json
{"format":"kypost-sending-keys/1",
 "cells":{"us-east-2":[{"version":3,"seed":"<32-byte X-Wing seed>","not_after":1830000000}]}}
```

- Unset: the sealed-send route answers `404 sealed_off`, and nothing else changes.
- Set but unreadable or malformed: startup is refused.
- KyPost accepts a key version until `not_after` plus 24 hours (the longest a payload sealed just
  before `not_after` can wait). After that it refuses the version (`bad_seal`), and the operator
  deletes the seed from the file. Deleting the seed makes every copy of a payload sealed to it
  that survives in a KyCalendar backup unreadable.
- KyPost never holds the release-signing key, and never signs a `kypost-key`.
- **This repository holds test keys only, generated inside tests.** Production keys come from
  the owner's key ceremony before P8.

## 2. Sealed payload (client → KyPost)

One payload is one message to **one recipient**. The organizer's client builds it in a verified
client, from the pinned sending keys of the org's cell (newest valid version first):

| | |
|---|---|
| Plaintext | The iCalendar object, UTF-8: exactly one `VCALENDAR` whose single `METHOD` equals `method`, passing KYCALENDAR.md's `bad_ics` rules. Nothing else: KyPost builds the mail from its template. |
| Suite | `xwing.Seal(sending key, info, aad, plaintext)`: X-Wing, HKDF-SHA256, AES-256-GCM. |
| `info` | `kycalendar/e2ee/v2/kypost-mail` |
| `aad` | `bind(cell, org_id, sender account, from, recipient, method, message ID, key version, expires)` |
| `message ID` | 16 or more random bytes from the client, base64url without padding (22 to 64 characters of `[A-Za-z0-9_-]`). Never derived from content. The dedupe key. |
| `expires` | Unix seconds, at most 24 hours after the client sealed it. |

`sender account` is KyCalendar's account ID for the organizer. KyPost binds it but doesn't
interpret it. A KyCalendar server that changes any bound field makes the payload fail to open.

## 3. `POST /api/calendar/itip/sealed` (KyCalendar → KyPost)

Event type `kycalendar.itip.sealed`, signed with `syncauth` under the pair secret. The event ID
is `kycal-sealed-` plus the message ID, the same on every retry.

```json
{"sub":"…","issuer":"https://id.example","org_id":"…","cell":"us-east-2",
 "sender_account":"…","from":"alice@example.com","recipient":"bob@example.net",
 "method":"REQUEST","message_id":"q0Zx…","key_version":3,"expires":1797000000,
 "sealed":"<base64>"}
```

`org_id` is required in every mode here (it is bound in the AAD). In multi-tenant mode it must
also be the account's org, as for every body KyCalendar signs (KYCALENDAR.md, Multi-tenant mode).
Bodies are at most 4 MiB.

Checks run in this order:

| Status | Code | When |
|---|---|---|
| 404 | `kycalendar_off` | KyPost is not paired. |
| 401 | `bad_signature` | Wrong event type or signature. |
| 200 | `duplicate` (as `outcome`) | Verified replay of the event ID. |
| 404 | `sealed_off` | No sending key for `cell` on this KyPost. |
| 400 | `bad_body` | Malformed JSON, a missing field, a field outside the rules above, `method` not `REQUEST`, `CANCEL` or `REPLY`, or `expires` more than 24 hours and 5 minutes ahead. |
| 410 | `expired` | `expires` has passed. |
| 404 | `no_user` | As KYCALENDAR.md send. |
| 409 | `sending_off`, `no_mailbox`, `bad_from` | As KYCALENDAR.md send: `from` must be the user's own address. |
| 422 | `bad_seal` | Unknown or retired key version, or the payload doesn't open under the bound fields. |
| 422 | `bad_ics` | The opened object breaks the `bad_ics` rules or its `METHOD` isn't `method`. |
| 409 | `bad_recipient` | `REQUEST`/`CANCEL`: `from` is not the `ORGANIZER`, or `recipient` is not an `ATTENDEE`. `REPLY`: `from` is not an `ATTENDEE`, or `recipient` is not the `ORGANIZER`. |
| 409 | `no_invitation` | `REPLY` only: no recorded invitation (KYCALENDAR.md, Provenance). |
| 503 | `unavailable` | Multi-tenant: the org is not served now (suspended, or its status unknown). |
| 403 | `external_send_blocked` | Multi-tenant: the org hasn't paid, so it may send only to addresses on Krotri (paid-before-external-send). |
| 200 | `duplicate` (as `outcome`) | KyPost already took this message ID. Nothing is sent. |
| 429 | `rate_limited` | The user's sending quota; `Retry-After` set. Charged once per message ID. |
| 422 | `too_many_recipients`, `suppressed`, `send_safety` | As KYCALENDAR.md send. |
| 403 | `send_paused` | As KYCALENDAR.md send: the account's sending is paused for review. Retryable (below). |
| 503 | `unavailable`, `smtp_failed` | Retry. |
| 202 | `sent` (as `outcome`) | Delivered, or accepted into KyPost's outbox, which finishes it. |

**KyCalendar keeps the payload**, unchanged, and retries the same body until `expires` on:
`429`, `5xx`, network errors, and refusals that come from either server's configuration or
sync state and clear on their own: `401 bad_signature` (a pair-secret rotation or re-pair),
`404 kycalendar_off`, `404 sealed_off` (sending keys unset or mid-deploy), `404 no_user` (the
account's sync is behind) and `403 send_paused`. Nothing was claimed or sent for any of them,
so a retry can't send twice.

**KyCalendar deletes the payload** on `202`, on either `duplicate`, on `410`, and on every
refusal about the payload or the message itself, which a retry of the same body can't change:
`400 bad_body`, `409 bad_from`, `409 sending_off` (the user turned KyCalendar off), `422
bad_seal`, `422 bad_ics`, `409 bad_recipient`, `409 no_invitation`, `403
external_send_blocked`, `422 too_many_recipients`, `422 suppressed` and `422 send_safety`. A
code not listed in either rule is treated as retryable. At `expires` it deletes it whatever the state, including while delivery is paused (a
suspended org answers `503 unavailable`, a paused account `403 send_paused`). It never re-seals a
payload.

**What KyPost does with it:**

- It opens the payload in memory and never writes the plaintext, the sealed bytes, the subject
  or the recipient to a log, a metric or an error answer. Logs carry the event ID and the result
  code only.
- It files **no Sent copy**.
- From an IMAP account it sends synchronously and keeps nothing.
- From a native mailbox the message goes through the native outbox, under the same admission,
  outbound scanning, quota and relay rules as any send. The outbox keeps the message encrypted
  under its server-held key (NATIVE_OUTBOX.md) only until it finishes. At delivery the job is
  compacted to a receipt with no MIME and no recipients. Within five minutes after `expires`
  an unfinished job is ended and compacted the same way, whether delivery is queued, retrying,
  held for a suspended org, quarantined or uncertain. A submission already in flight gets 15
  minutes to finish first; the outbox never starts one after `expires`.
- The dedupe record is one row in the state store's `calendar_sealed_sends`: the message ID,
  the outbox job and `expires`, with no content. It is written just before sending and removed
  again only when KyPost refused before anything could go out, so a retry after an uncertain
  answer is a `duplicate`, never a second copy. After `expires` the row goes, and KyPost answers
  `410` from then on.
- Every refusal's `error` text is a fixed sentence per code, never a parser's or relay's text.

The recipient gets the same template KYCALENDAR.md describes: From the user, To the recipient,
the Subject from `SUMMARY`, a one-line body and the object as `text/calendar`.

## 4. Inbound iTIP for an end-to-end encrypted KyCalendar

The poller finds an invitation exactly as KYCALENDAR.md "Inbound" says (a DKIM-aligned
`text/calendar` part with `METHOD` `REQUEST`, `REPLY` or `CANCEL`). For a KyCalendar that answers
the inbox-key route below, KyPost never sends that object in plaintext.

### 4a. `POST {KyCalendar}/api/kypost/inbox-key` (KyPost → KyCalendar)

Event type `kypost.calendar.inbox_key`, a fresh event ID each time. Body `{"sub","issuer","org_id"}`
(`org_id` in multi-tenant mode, as for every body KyPost signs).

| Answer | Meaning |
|---|---|
| 200 `{"enrolled":true,"cell":"…","org_id":"…","account":"…","inbox_key_version":4,"inbox_key":"<X-Wing public key>"}` | Seal to this key (4b). |
| 200 `{"enrolled":false}` | The account has no inbox key yet: defer (4c). |
| 404 `no_user` | No KyCalendar account: nothing is sent, as today. |
| 404 `e2ee_off` | This KyCalendar runs without end-to-end encryption: the plaintext forward of KYCALENDAR.md applies. |
| 404 with any other body | A KyCalendar from before this contract has no such route, so the plaintext forward applies, **but only until KyPost has once seen this route answer** `200` (`enrolled` true or false). KyPost records that install-wide (`kycalendar-e2ee.json` in its config directory); from then on such a 404 is a proxy, a half-done deploy or a fault and is treated as the row below. Only an operator removing the file undoes it. |
| anything else | Hold the invitation as in 4c, marked due, and try again on the next tick. An end-to-end encrypted KyCalendar never gets the plaintext while it fails. |

The key comes from KyCalendar's server, so a server that substitutes it could read inbound mail
invitations. That is accepted: mail from outside is plaintext on the wire and KyPost reads it
anyway, and clients treat every mail envelope as untrusted (EE4, EE8). It is listed under
Residual risks in the KyCalendar spec.

### 4b. Sealed inbound body: `POST {KyCalendar}/api/itip/inbound`

Event type `kypost.itip.inbound` (unchanged), event ID `kypost-inbound-…` as today.

```json
{"sub":"…","issuer":"…","org_id":"…","from":"alice@example.com","dkim_aligned":true,
 "method":"REQUEST","skeleton":"BEGIN:VCALENDAR…","inbox_key_version":4,"sealed":"<base64>"}
```

- `skeleton`: the object cut down to KyCalendar's readable set (EE3, `readableV2` at
  `internal/skeleton/v2.go`), without the `X-` properties: `VCALENDAR` keeps `VERSION`, `PRODID`,
  `CALSCALE`, `METHOD`; `VEVENT` and `VTODO` keep `UID`, `DTSTART`, `DTEND`, `DUE`, `DURATION`,
  `RRULE`, `RDATE`, `EXDATE`, `RECURRENCE-ID`, `SEQUENCE`, `DTSTAMP`, `CREATED`, `LAST-MODIFIED`,
  `STATUS`, `TRANSP`, `CLASS`, `PRIORITY`, `COMPLETED`, `PERCENT-COMPLETE`, `ORGANIZER`,
  `ATTENDEE`; `ORGANIZER` and `ATTENDEE` keep only `PARTSTAT`, `ROLE`, `RSVP`, `CUTYPE`,
  `SCHEDULE-AGENT`, `SCHEDULE-STATUS`; `VTIMEZONE` keeps `TZID`, `LAST-MODIFIED` and its
  `STANDARD`/`DAYLIGHT` rules (`DTSTART`, `TZOFFSETFROM`, `TZOFFSETTO`, `RRULE`, `RDATE`). Every
  other component (`VALARM` included), property and parameter is dropped. KyCalendar validates it
  with `ValidateV2` and stores it as the envelope's readable skeleton.
- `sealed`: `xwing.Seal(inbox key, "kycalendar/e2ee/v2/kypost-inbound", aad, the whole object
  as mailed)`, with `aad = bind(cell, org_id, account, from, event ID, inbox key version)`. The
  client opens it, splits it with `SplitV2(…, "mail")`, and treats a skeleton that differs from
  the stored one as the server's, not the sender's (untrusted, EE8).

KyCalendar answers as KYCALENDAR.md "Inbound" lists, plus 409 `stale_key` when
`inbox_key_version` isn't the account's current inbox key. KyPost is done with an item on a
2xx, `404 no_user`, or a `400`/`422` refusal of its content. Every other answer (`401
bad_signature` during a secret rotation, `403`, any other `404`, `409 stale_key`, `429`, `5xx`)
holds it as in 4c, marked due for `409`/`429`/`5xx`: the next tick asks for the key again and
re-seals. An item held to the end of retention gets the recipient notice.

### 4c. Deferral for an account that hasn't enrolled

When 4a answers `enrolled:false`, or KyPost can't deliver it sealed now (4a or 4b failing),
KyPost holds the invitation for that account.

- **What it holds**, per item, in the user's state (`kycalendar-deferred.json`): the event ID,
  the DKIM-aligned From address, the iTIP method, the time it arrived, the time it expires, and
  the object as mailed, encrypted with AES-256-GCM under
  `HKDF-SHA256(scheduled-send.key, "kypost/kycalendar-deferred/v1\x00" + user ID)` with the event
  ID as associated data. `scheduled-send.key` is the server key already provisioned on every
  replica for scheduled send; the label keeps the two uses apart. **Readable where:** the object
  is readable to whoever holds both KyPost's state and its secret directory, as the mail it came
  in is, which stays in the mailbox under that mailbox's own encryption setting. The event ID,
  From address, method and times are readable in the state file. Nothing goes to logs beyond the
  user ID, the event ID and the result. The org purge deletes the file with the user's state.
- **Bounds:** 30 days per item; at most 200 items or 8 MiB (encrypted) per user, and at most 20
  items or 2 MiB (encrypted) from one sender domain (the From's domain, case-folded), so one
  sender can't take the queue by count or by size. A full queue keeps the older items and refuses the new one; the recipient is told at
  most once a day: "Some invitations couldn't be kept for your calendar because too many are
  waiting for you to set up KyCalendar. The original messages are still in your mailbox." That
  notice names no sender. An event ID already held is kept once.
- **Delivery:** at enrollment KyCalendar calls the hand-off route (4d). KyPost then asks for the
  inbox key (4a), seals each held item (4b) and posts it, oldest first, deleting each item when
  KyCalendar is done with it (4b). As a safety net it also asks 4a
  for each user with held items at most every 15 minutes on that user's primary mailbox poll tick.
  If KyCalendar answers `404 e2ee_off` (or, before the marker above, a bare 404) or the account is
  gone (`no_user`), held items are handed over as a new arrival would be (plaintext forward, or
  nothing).
- **Retention end:** an item still held after 30 days is deleted, and KyPost puts a notice in the
  recipient's inbox: "An invitation from alice@example.com couldn't be added to your calendar
  because you hadn't set up KyCalendar within 30 days. The original message is still in your
  mailbox." The notice names nothing from the invitation, and names the sender only as KyPost can
  vouch for the text: the address when it is plain (an unquoted dot-atom local part of at most 64
  bytes and a host name, 254 bytes in all), else "a sender at <domain>", else "an outside
  sender". A quoted local part can carry any words the sender likes. The outside sender is
  not told (owner decision, 9 Dec 2026: the failure is visible **to the recipient**; the
  KyCalendar spec's EE23 says "to the sender" and needs the same edit).

### 4d. `POST /api/calendar/enrolled` (KyCalendar → KyPost)

Event type `kycalendar.account.enrolled`, event ID chosen by KyCalendar, stable across its
retries. Body `{"sub","issuer","org_id"}`. KyCalendar sends it when an account's first inbox key
is accepted (first-device enrollment), and may send it again; it carries no key.

| Status | Answer | When |
|---|---|---|
| 404 | `kycalendar_off` | Not paired. |
| 401 | `bad_signature` | As always. |
| 400 | `bad_body` | Malformed, or a field missing. |
| 404 | `no_user` | No active account for `(issuer, sub)` (and, multi-tenant, `org_id`). |
| 200 | `{"outcome":"none"}` | Nothing held for this account. |
| 202 | `{"outcome":"delivering"}` | Held items are delivered on the account's next poll tick. |

The route only marks the account due. It never takes a key from the request, so a forged or
replayed call can at most make KyPost ask 4a sooner.

## What each side tests

KyPost: the sealed route refuses every row of section 3's table; a sent payload leaves no
plaintext in the state store, the mailbox database, the outbox or the logs; an unfinished
native job is gone at `expires` even while its org is suspended; dedupe holds across a retry
after an uncertain send; an unpaid org can't send outside Krotri; inbound deferral delivers at
enrollment and fails visibly to the recipient when retention ends.

KyCalendar: the client seals with the pinned key and the AAD above; the outbox deletes on the
answers and at `expires` as section 3 says; it opens 4b's `sealed` and treats it as untrusted;
it sends 4d at enrollment.
