# KyCalendar sealed scheduling, version 2: guests outside

**Status: agreed with KyCalendar on 25 Dec 2026. KyPost's half is built and off.**
Section 4 starts when a server has the key of 4.6 and KyCalendar answers with an
`inbox_key_hash`; sections 2, 3, 6 and 7 when it has the sending keys too and KyCalendar uses them. What
runs today is version 1, [calendar-sealed-send.md](calendar-sealed-send.md). Version 2 replaces its sections 2 to 4 and adds
sections 6 to 8; the numbers match. Its section 1 (sending keys), its section 5 (booking mail) and
the pairing, signing and refusal rules of [KYCALENDAR.md](KYCALENDAR.md) stay. When version 2 is
live, this file is folded into version 1's and removed.

- Multi-tenant servers only. Self-hosted servers keep version 1 and the plain routes.
- `bind` is version 1's: each field as a 4-byte big-endian length and its bytes; an empty field is
  `00000000`.
- "The browser" is KyCalendar's web client. It builds, seals, opens and compares; KyCalendar's
  server never holds the title, place, notes or a guest's comment.
- Shared examples: [`testdata/calendar-sealed-send-v2.json`](../testdata/calendar-sealed-send-v2.json)
  (section 9).

Mail to a guest outside is ordinary mail. It is not end-to-end encrypted, and the page says so
before anything is sent.

## 2. Sealed payload (browser → KyPost)

One payload is one message to **one** recipient, sealed with `xwing.Seal` (X-Wing, HKDF-SHA256,
AES-256-GCM) to KyPost's sending key from the release.

| | |
|---|---|
| `info` | `kycalendar/e2ee/v3/kypost-mail` |
| `aad` | `bind("2", cell, org_id, sender_account, from, recipient, class, method, message_id, key_version, expires)` |
| Plaintext | `bind(object, record)`: exactly two fields |
| `class` | `outside` or `krotri`: what the organizer's browser showed for this person when they pressed "Send" |
| `record` | For `outside` empty, or exactly `changed`, which is allowed only with `REQUEST`; anything else is `bad_seal`. `changed`: this guest was sent an invitation to the event before, and no cancellation after it. It only chooses the words of the mail (3d), no limit looks at it. The content for `krotri` comes with guests in other Krotri organizations |
| `message_id` | At least 16 random bytes from the browser, base64url without padding, never derived from content |
| `expires` | Unix seconds, at most 24 hours ahead. KyPost allows 5 minutes of clock difference there, and none once it has passed |

**Sizes, the same on both sides:** the object is at most 40,960 bytes, `sealed` at most 45,056 bytes
before base64, so 25 of them fit one 2 MiB request of the browser. The browser checks before it
saves, KyCalendar checks `sealed`, KyPost checks both.

### 2a. The object

One `VCALENDAR`. KyPost refuses everything not named here with `422 bad_ics`, so nothing but this
event for this one person leaves: no other guest, no alarm, no category.

| | `REQUEST` | `CANCEL` | `REPLY` (a member answers an invitation from outside) |
|---|---|---|---|
| `VCALENDAR` | `VERSION:2.0`, `PRODID`, `METHOD` once each; `CALSCALE:GREGORIAN` or none | the same | the same |
| `VEVENT`, once each | `UID`, `SEQUENCE`, `DTSTAMP`, `DTSTART`, `ORGANIZER`, `STATUS` | the same | `UID`, `DTSTAMP`, `ORGANIZER` |
| at most once | `DTEND` or `DURATION`, `TRANSP`, `SUMMARY`, `LOCATION`, `DESCRIPTION`, `URL`, `CONFERENCE` | `DTEND` or `DURATION`, `SUMMARY` | `SEQUENCE`, `DTSTART`, `DTEND` or `DURATION`, `SUMMARY`, `COMMENT`, `RECURRENCE-ID` |
| repeating events | `RRULE`, `RDATE`, `EXDATE`, more `VEVENT`s with `RECURRENCE-ID` | the same | |
| `STATUS` | `CONFIRMED` or `TENTATIVE` | `CANCELLED` | none |
| `ATTENDEE` | **exactly one, equal to `recipient`**, with `ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE` | exactly one, equal to `recipient` | exactly one, equal to `from`, with `PARTSTAT` `ACCEPTED`, `TENTATIVE` or `DECLINED` |
| `ORGANIZER` | equal to `from` | equal to `from` | equal to `recipient` |

- **A cancellation keeps the title,** because some calendar programs show an empty entry without it.
  Its `SEQUENCE` is higher than anything sent before.
- **Parameters:** on times `TZID` and `VALUE`; on `CONFERENCE` `VALUE`; on `ORGANIZER` `CN`; on
  `ATTENDEE` `CN`, `ROLE`, `PARTSTAT`, `RSVP`, `CUTYPE`. All others are refused, `ALTREP`,
  `SENT-BY`, `DIR`, `DELEGATED-FROM`, `DELEGATED-TO` and `X-…` among them.
- **Time zones:** exactly the `VTIMEZONE`s that a `TZID` names, each with `TZID` and its `STANDARD`
  and `DAYLIGHT` rules (`DTSTART`, `TZOFFSETFROM`, `TZOFFSETTO`, `RRULE`, `RDATE`).
- **Every time says where its clock stands:** `DTSTART`, `DTEND`, `RECURRENCE-ID`, `RDATE` and `EXDATE`
  are UTC with a `Z`, have a `TZID`, or are a day with `VALUE=DATE`. The one exception is
  `RECURRENCE-ID` in a `REPLY`, which repeats what the invitation said; the mail then names no zone.
- Two or more `ATTENDEE`s are `bad_ics`. One `ATTENDEE` or `ORGANIZER` who is somebody else is
  `409 bad_recipient`.

## 3. `POST /api/calendar/itip/sealed` (KyCalendar → KyPost)

The body is version 1's plus `"version": 2` (a JSON number) and `"class"`. Unknown fields are
refused. A multi-tenant KyPost refuses a body without a version, or with another one:
`400 bad_body`.

### 3a. Who is on Krotri

**Krotri is every domain on the suite's list (`send_domains`), together with this server's own
domains.** For calendar mail:

- No list, or one that is older than its limit: `503 directory_unavailable`. Never "outside".
- An address on this server: as the key lookup answers.
- An address on another Krotri server: no usable key, until guests in other organizations are built.

| KyPost finds | `class` is `outside` | `class` is `krotri` |
|---|---|---|
| Outside | goes on | `409 now_outside` |
| On Krotri, usable key | `409 encryption_required` | goes on. Until guests in other organizations are built: `409 krotri_no_key` |
| On Krotri, no usable key, or an address on our domains that nobody has | `409 encryption_required` | `409 krotri_no_key` |
| It can't tell | `503 directory_unavailable` | the same |

This happens after opening and before anything is charged or stored. The send queue checks the class
again before each delivery; a message that no longer fits ends as `failed`. A message sealed with one
class is never sent as the other.

### 3b. All answers

These tables are closed. Every row is in the shared examples, and each side has a test that goes
through all of them.

**Final: KyCalendar deletes the payload.**

| Status | Body | Meaning |
|---|---|---|
| 202 | `{"outcome":"sent"}` | The next mail server took it |
| 202 | `{"outcome":"queued"}` | KyPost keeps it and tries by itself. Section 7 tells what becomes of it |
| 200 | `{"outcome":"duplicate"}` | KyPost has this message already |
| 400 | `bad_body` | |
| 403 | `external_send_blocked` | The organization hasn't paid yet. A grant to send mail before the first payment doesn't include calendar mail: only the cancellation of an invitation that reached its guest goes |
| 409 | `now_outside`, `encryption_required`, `krotri_no_key`, `encryption_failed` | 3a; `encryption_failed` comes with guests in other organizations |
| 409 | `bad_from`, `bad_recipient`, `sending_off`, `no_invitation` | As version 1 |
| 409 | `too_many_open`, `too_many_changes`, `address_limit` | 3c |
| 410 | `expired` | |
| 422 | `bad_seal`, `bad_ics`, `too_many_recipients`, `suppressed`, `send_safety` | As version 1 |

**Again, with the same body, until `expires`.**

| Status | Code |
|---|---|
| 401 | `bad_signature` |
| 403 | `send_paused` |
| 404 | `kycalendar_off`, `sealed_off`, `no_user` |
| 409 | `no_mailbox` |
| 429 | `rate_limited`, `invite_limit`, with `Retry-After` |
| 503 | `unavailable`, `smtp_failed`, `directory_unavailable` |
| | No connection, a body that isn't JSON, every other 5xx |

An answer in neither table is tried again until `expires` and counted as `unknown_answer`.

**`duplicate` means "stored".** A request that is repeated after a crash must not lose the message:

1. The replay guard alone never answers `duplicate`. KyPost looks at the row of the `message_id`.
2. The row holds the job's ID and a mark `queued`, set once the job is stored. With the mark:
   `duplicate`.
3. Without the mark, after 2 minutes, a repeat takes the row over under **the same job ID**, so the
   outbox never holds two.

**A newer message replaces an older one** only if organization, person, `UID` and guest are
all the same: anybody can use a `UID` they have seen. If such an earlier message still waits and no
attempt is running, KyPost ends it as `failed` with `superseded` in the transaction that stores the
newer one. If an attempt is running, the newer one waits for its end. So a cancellation never
overtakes its invitation. Another person's message about the same `UID` to the same guest neither ends
this one nor waits for it.
KyPost takes the order in which messages arrive. So KyCalendar's server drops an older one that it hasn't
handed over yet when the same person's browser gives it a newer one about the same event for the same guest.

### 3c. Limits

Counted in KyPost, per guest, with keyed hashes (4.6):

| | |
|---|---|
| Person | 25 new invitations in 24 hours, 100 open; to the same address 3 new in 24 hours, 10 open. 100 changes in 24 hours |
| Organization | 100 new in 24 hours, 5 of them to the same address. 200 changes in 24 hours |
| One address, across all senders | 20 new in 24 hours, then `409 address_limit` with a general text |
| One open invitation | 3 changes in 24 hours, 10 over its life. Then `invite_limit` for the day, `too_many_changes` for good |
| Cancellation of an open invitation | Free, never refused by a limit, one for each |
| Cancellation without an open entry | A count of its own for a person: 25 in 24 hours, 5 to the same address. For the organization and for one address across all senders it counts as a new invitation, within the same limits |

- **New** is a `REQUEST` with no open entry for person, event and address. **Open** ends when the
  cancellation was handed over, or when the event ends.
- **When an event ends:** a single event at its end, but at least 24 hours and at most 400 days from
  now. A repeating one 90 days after the last message about it, in either direction. KyPost reads
  this from the opened object.
- A limit for 24 hours answers `invite_limit`, except the one for an address across all senders; the
  number of open invitations answers `too_many_open`.
- What KyPost refused, or what ended without leaving, isn't counted.
- A new invitation and a cancellation without an open entry count when KyPost takes them, a change when
  it has left. So a change that a newer one replaced (3b) never counts. For the 100 and 200 changes
  of a person and an organization, the ones that still wait count too, until they end.
- **Hourly limits don't apply to calendar mail,** neither the person's nor the organization's: a list
  has up to 25 guests. New invitations, answers and cancellations without an open entry count towards
  the day's recipients. Changes and cancellations of open invitations don't.
- **A tenth of the installation's daily budget is reserved:** ordinary mail, new
  invitations, changes and cancellations without an open entry stop at 90 %; only cancellations of
  open invitations go on to 100 %. Beyond that, mail waits until it expires, a
  cancellation too. The page then shows *Not sent* and offers "Try again".

### 3d. The mail

From the organizer, To the one guest, a fixed text built from the object, and the object as
`text/calendar; charset=utf-8; method=…` in a `multipart/alternative`, without an attachment. Subject
`Invitation: …`, `Changed: …`, `Cancelled: …`, or for an answer `Accepted: …`, `Maybe: …`,
`Declined: …`. Whether a `REQUEST` is an invitation or a change, the browser says in `record` (2). Times
stand in the text as they are written in the object, with the name of their zone, and nothing is
converted; only a rule's `UNTIL`, which is in UTC, is shown as the day on the event's own clock. At most
ten different dates are listed. When there are more, each kind (not on, also on, is now) keeps at least
its first one, and the longest list is cut. Calendar sends the most recently cancelled and the most
recently changed date first. The Message-ID is an ordinary one, made by KyPost and not from `message_id`. The
page's preview and the mail share one set of examples. The outbound check reads the finished mail.

When the queue ends a waiting mail, KyPost puts **no notice** into the sender's inbox; the state of
section 7 tells them.

## 4. Mail from outside: from arrival to KyCalendar

KyPost uses this section only for accounts whose inbox-key answer has an `inbox_key_hash` (4.5), so
an older KyCalendar never gets a body it doesn't know.

### 4.1 Where and when

In the **receiving process**, inside the SMTP transaction: after the scan and the authentication
check, in the step that seals the mail for each mailbox, before the mail is accepted. No other process
gets the readable bytes for this.

### 4.2 What it does, for each mailbox the mail is for

Only a person's own mailbox counts, with all its aliases. Shared and extra mailboxes bring nothing to a
calendar this way.

1. **Skip** if the person has no KyCalendar or has it switched off, or if the mail goes to Junk or is
   blocked. If KyPost knows no calendar key for them, it notes only "ask for this account's key" and
   skips.
2. **Find** the object (4.2a).
3. **Check** the sender (4.2b).
4. **Cut the skeleton** (4.4).
5. **Seal** the object to the person's calendar key (4.5) and **sign** the sealed part (4.7).
6. **Store** the sealed part in the same database transaction as the mailbox's copy of the mail. Both
   are there or neither is.

**Nothing here delays, changes or refuses the mail.** Any fault, limit or crash in steps 1 to 5 means:
the mail arrives as always, without a part for KyCalendar. Together the steps have 2 seconds, DNS
included. At most 4 mails are searched at a time in one process; with no place free the mail goes on at
once (`busy`). A search is ended, not left running, when its time is over.

**Looked at or not is written down with the mail.** The receiving process marks each copy it has done
steps 1 to 6 for, taken or not, and the old way (version 1) leaves marked mail alone. Without the mark
the old way applies. So nothing is handed over twice or forgotten while servers of two versions run
side by side.

#### 4.2a Finding the object

- The mail's own header: at most 256 KiB and 1,000 fields, names in ASCII. Beyond that there is no part.
- Walk the MIME tree directly: at most 10 levels, 100 parts, 1 MiB of decoded calendar data. Never
  into `message/rfc822`, `message/global` or a signed or encrypted container. A calendar part or a
  container whose `Content-Type` can't be read, or a part that is cut off: `unreadable`.
- Collect every part of type `text/calendar` and every `application/ics`. At least one
  `text/calendar` must have a `method=`, and it must equal the object's `METHOD`.
- Bring each into one form, **the plain form**: decode the transfer encoding; charset `utf-8`,
  `us-ascii`, `iso-8859-1`, `iso-8859-15` or `windows-1252` to UTF-8 (none given: `utf-8`), others count
  as `unreadable`; a byte order mark goes; all line ends become CRLF; empty lines at the end go. Whether
  it is valid UTF-8 is judged once folded lines are joined, because a fold may lie inside a character;
  what isn't valid is `unreadable`.
- Many programs send the object twice, inline and as an attachment. If all are the same in the plain
  form, they are one. Otherwise none is taken: `two_parts`.
- `METHOD` counts wherever it stands directly in the `VCALENDAR`, also after a component.
- At most 256 KiB, 4 levels, 500 components, 1 KiB for a parameter value. `REPLY`: exactly one
  `VEVENT`. `REQUEST` and `CANCEL`: 1 to 100, with one `UID` and one `ORGANIZER`. A task or anything
  else isn't taken.
- `REPLY`: exactly one `ATTENDEE`, counted **as written**, before anything is parsed away. It must be
  a `mailto:` and equal From. An address has at most 254 bytes, all ASCII; anything else counts as "not
  a `mailto:`". Two of them, one that isn't a `mailto:`, or another address: not taken.
- What isn't taken by the rules of this section has the code `not_a_meeting`, unless another is named.

#### 4.2b Checking the sender

In KyPost's own code, not from what the spam filter reports.

- Exactly one `From` with one mailbox. Its display name isn't decoded, so any character set may stand
  there; a list, a group or an empty entry is refused. One `Content-Type`, at most one `MIME-Version`
  and one `Content-Transfer-Encoding`, counted as the verifier reads names.
- Up to 10 DKIM signatures are checked, those with `d=` equal to the From domain first. More than 10
  don't spoil a valid one among them. One that fits is enough, wherever it stands, and a tag KyPost
  doesn't know changes nothing.
- A signature with `l=` never counts. One with an `i=` counts only if that has exactly one `@`, the
  domain after it equals `d=` (a subdomain doesn't), and the part before it is empty or From's.

| `proof` | When |
|---|---|
| `sender` | A valid signature of exactly the From domain covers From, Content-Type, MIME-Version (which must be there) and, if present, Content-Transfer-Encoding |
| `sender_partly` | The same signature covers From, but not all of the others |
| `provider` | No valid signature of the From domain, but one from the provider's own domain that covers From: `<From domain with hyphens for dots>.<date>.gappssmtp.com`, `<name>.onmicrosoft.com`, or `icloud.com` for `@me.com` and `@mac.com` |

Without one of the three the part isn't taken, and not when DNS doesn't answer in time either.
`provider` is a company at such a provider without a signature of its own. It says nothing about the
person, so it never counts by itself (section 8).

- **Checked once, at arrival, and kept.** Some signatures are void after 7 days. So `proof` is bound into
  the sealed part (4.5), and neither a retry nor a restore nor the page checks the mail again.
- **Nothing rests on To, Cc, Reply-To or In-Reply-To.** Outlook doesn't sign them. Whom a message is about
  comes only from the calendar object, and whom it is for from the mailbox that got it.

### 4.3 Who hands it over

KyPost's main process posts the sealed part to KyCalendar (4.5) and deletes it when KyCalendar is
done with it. It never holds the readable object.

### 4.4 The skeleton, in one exact form

Both sides build it from the readable object by the same rules and compare bytes.

**What is in it:**

| | `REPLY` | `REQUEST`, `CANCEL` |
|---|---|---|
| `VCALENDAR` | `METHOD`, `VERSION` | the same |
| `VEVENT` | `UID`, `ORGANIZER`, `DTSTAMP`, `SEQUENCE`, `RECURRENCE-ID` | also `DTSTART`, `DTEND`, `DURATION`, `RRULE`, `RDATE`, `EXDATE`, `STATUS`, `TRANSP`, `ATTENDEE` |
| `VTIMEZONE` | none | those named by a `TZID` above: `TZID`, and of its rules `DTSTART`, `TZOFFSETFROM`, `TZOFFSETTO`, `RRULE`, `RDATE` |
| Parameters | `TZID`, `VALUE` on times; none on `ORGANIZER` | the same; on `ATTENDEE` `CUTYPE`, `PARTSTAT`, `ROLE`, `RSVP` |

An answer's skeleton needs no time zone: KyCalendar's server only sorts it by `UID`, and the browser
reads the full object.

**How it is written:**

1. Start from the plain form (4.2a). Join folded lines (CRLF and one space or tab go).
2. Names of components, properties and parameters in capitals. Values stay byte for byte, still
   escaped.
3. `VERSION:2.0` always, whatever the object says. Never `PRODID` or `CALSCALE`.
4. In each component: the properties by name, in byte order; several with one name in the order of the
   object. Then its components in the order of the object.
5. Parameters by name, in byte order; their values in the order of the object, without quotes unless a
   value contains `:`, `;` or `,`.
6. `ORGANIZER` and `ATTENDEE` values: `mailto:` and the address, all in small letters. An `ATTENDEE` of
   an invitation that isn't a `mailto:` is left out; with such an `ORGANIZER` the part is
   `not_a_meeting`.
7. `BEGIN:`, `END:`, lines ended by CRLF and folded at 75 bytes, never inside a character; the next
   line starts with one space, which counts.
8. A property that isn't in the table is left out, however often it stands there: programs write
   `COMMENT`, `CATEGORIES`, `CONTACT` or `DESCRIPTION` twice. From the table only `ATTENDEE`, `RDATE`
   and `EXDATE` may stand more than once in one component. Another one from the table that stands
   twice, or in a property from the table a parameter that stands twice or a value with a control
   character other than a tab: `unreadable`. All parameters of such a property are judged, also those
   that are left out, and also `METHOD`, `VERSION` and an `ATTENDEE` that isn't a `mailto:`. The finished
   skeleton is at most 64 KiB.
9. A `VTIMEZONE` belongs to a `TZID` parameter when its own `TZID`, with the text escapes (`\,` and the
   like) undone, is the same. The parameter itself is taken as it stands, nothing in it is undone. A name
   without a `VTIMEZONE` stays as it is. Two `VTIMEZONE`s for one name that is used, or two `TZID`s in
   one `VTIMEZONE`: `unreadable`.

### 4.4a What stays readable, where, and for how long

| What | Where | How long |
|---|---|---|
| The whole object | Memory of the receiving process | Until the SMTP transaction ends |
| **Skeleton of an answer.** Not the answer itself, `ATTENDEE`, comment or time of the event | KyPost's database, inside the encrypted row. Then KyCalendar's inbox, readable for its server | In KyPost until handed over: normally seconds, at most 30 days. In KyCalendar until the browser has filed it, at most 90 days |
| **Skeleton of an invitation or cancellation:** times, repeats, status, addresses of organizer and guests with their answers. **No** title, place, notes, links or names | The same | In KyPost the same. In KyCalendar's inbox at most 90 days; once filed, as long as the event |
| The sender's address, method, `proof`, times of arrival and expiry, and the signature with the main address of the mailbox (4.7) | KyPost's database, inside the same encrypted row | As the row |
| In the open: a random row ID, organization, account, size, next attempt, expiry, keyed hashes of the sender's address and domain | KyPost's database | As the row |
| Keyed hash "this person got this invitation" (4.6) | KyPost's database | The newest 2,000 for each person, at most 400 days, 1,000,000 for the server |

**The key of that row** is the organization's data key, as for mail to people without a mail key, with
`bind("calendar-part/1", org_id, account, event_id)` bound in. The receiving and the main process can
open it, and so can whoever holds both the database and KyPost's secrets. The title and the answer
aren't in it: they are sealed to the person.

**Logs, metrics, error reports:** a random ID for each part, one code from a fixed list
(`handed_over`, `no_key`, `not_signed`, `two_parts`, `too_large`, `unreadable`, `not_a_meeting`,
`stale_key`, `refused`, `queue_full`, `expired`, `busy`, and for a part that goes without a signature
`unsigned_no_key`, `unsigned_own_domain`, `unsigned_no_domain_list` or `unsigned_failed`) and counts of
these codes. Never an address, a domain, a `UID`, a method, a time of the event, a parser's or DNS
server's text, or a hash made from them.

### 4.5 The bodies

**4a. `POST {KyCalendar}/api/kypost/inbox-key`**, as version 1, with one more field:

```json
{"enrolled":true,"cell":"us-east-2","org_id":"…","account":"…",
 "inbox_key_version":4,"inbox_key":"<base64>","inbox_key_hash":"<64 hex>"}
```

`inbox_key_hash` is SHA-256 of the key's bytes, in small hex letters. KyPost computes it itself and
refuses a mismatch. It keeps key, version and hash in its database for the receiving process. It asks
again after 4d, before the first send of an account it has no key for, after a part arrived for such
an account, and when 4b says so; at most every 15 minutes for one account, `"enrolled":false`
included. The row goes with the person or the organization.

**4b. `POST {KyCalendar}/api/itip/inbound`**, event type `kypost.itip.inbound` as version 1:

```json
{"version":2,"sub":"…","issuer":"…","org_id":"…","from":"alice@example.com",
 "method":"REPLY","proof":"sender","skeleton":"BEGIN:VCALENDAR…",
 "inbox_key_version":4,"inbox_key_hash":"<64 hex>","sealed":"<base64>",
 "signed":{"key_version":1,"mailbox":"bob@example.org","arrived_at":1798280105,"signature":"<base64>"}}
```

- `info`: `kycalendar/e2ee/v3/kypost-inbound`. `aad`:
  `bind("2", cell, org_id, account, from, method, event_id, inbox_key_version, inbox_key_hash, proof)`.
  Plaintext: the object in the plain form.
- `event_id`: `kypost-inbound-` and 128 random bits, made at arrival and kept for all attempts.
- `proof` replaces `dkim_aligned`. Unknown fields and other values are refused.
- `signed` is the signature of 4.7, about 4.6 KB. It is optional: a part without a signature has no such
  field. One with a part missing, an unknown field inside or a signature of the wrong length is
  `400 bad_body`.
- The browser cuts its own skeleton from the opened object and compares. A difference is shown as
  "changed on the way" and never applied.

| | Answer | KyPost |
|---|---|---|
| 200 | `{"outcome":"pending"}`, `{"outcome":"duplicate"}` | Done. With `"refresh_key":true` it also asks 4a |
| 400 | `bad_body` | Done, counted as `refused` |
| 404 | `no_user` | Done. KyPost deletes the key it kept for this account; the next part for it asks 4a |
| 409 | `stale_key` | Done; KyPost can't seal again. Asks 4a |
| 422 | `bad_itip`: the skeleton has more than 4.4 allows, or somebody other than the organizer speaks for the meeting | Done, counted as `refused` |
| 401, 403, 429, 5xx | | Again, with pauses from 1 minute to 1 hour, up to 30 days |
| 409 | `inbox_full` | The same |
| 404, 409 | any other code | The same |

**The previous key counts for 7 days.** KyCalendar accepts a part sealed to the key before the current
one for 7 days after the change, if both belong to the same signed chain of the account, and adds
`"refresh_key":true`. After somebody reset their encryption the old key is lost, so that is
`409 stale_key` at once.

**What couldn't be handed over** (`stale_key`, `refused`, `queue_full`, `expired`) is counted for each
account, and section 7 tells the number. KyPost puts no notice of its own into the inbox for this; the
mail itself is there.

**4c. Bounds while waiting:** 30 days; for each person 200 parts or 8 MiB; from one sender address 10;
from one domain 100, because all guests of an event may use one provider; for each organization
16 MiB, for the whole server 256 MiB, all counted in the transaction that stores the part. So one
organization whose parts can't be handed over never uses up the room of the others. When full, the new
part is dropped and counted; the mail arrives as always. These tables have their own bounds and never
count towards the room for mail.

**An outage is one wait, not many:** the first call that gets no usable answer (none in time, 401, 5xx, a
404 without a known code, or no JSON) ends the pass. While an organization is suspended its parts wait,
and no key is asked for.

**4d. "Key set or replaced"** (KyCalendar → KyPost): as version 1, but at every key change, not only
the first. It carries no key.

### 4.6 One secret for keyed hashes

Used for keyed hashes only, with a separate label for each use:

1. "This person got this invitation": account, `UID`, organizer. Written only for a `REQUEST` with
   `proof` `sender` or `sender_partly` whose `ORGANIZER` is the From address, both in small letters.
   One that names another organizer is handed over but never recorded, so nobody can aim a person's
   answers at a third address. Without the record KyPost refuses the answer (`no_invitation`).
2. The sender's address and domain, to count waiting parts (4c).
3. In the main process: organization, person, address and event, to find an older message (3b) and for
   the limits of a person and of an invitation (3c). The address alone, under a label of its own, for the
   limits of an organization and of all senders.

It lies in KyPost's secret store, never in the database or its backups. It opens nothing. KyPost reads it
from `calendar-hash.key` (32 random bytes, base64, the same on every replica and in the receiving process)
and never creates it. Without it this section is off.

**The sending keys stay away from the receiving process.** The file named by
`KYPOST_CALENDAR_SENDING_KEYS_FILE` is mounted into the main process alone, and the receiving process
refuses to start when that variable is set. It gets neither the pair secret nor a private calendar
key. The keys of 4.7 are the other way round: the receiving process alone has them.

### 4.7 The signature made at arrival

The receiving process signs each sealed part once, right after sealing it, with a key that does nothing
else: ML-DSA-65 and Ed25519 together (`ky-primitives/hybridsig`), one set for each cell. The browser
checks it with a public key that is part of its own build (section 8).

- **Label:** `kycalendar/e2ee/v3/kypost-arrival`. **Message:** `bind("1", signing key version, cell, org_id,
  account, mailbox, from, method, event_id, proof, arrived_at, inbox_key_version, inbox_key_hash,
  sealed_hash)`. Numbers are decimal digits without leading zeros.
- `mailbox`: the main address of the mailbox the copy is for, in small letters. `arrived_at`: Unix seconds
  of the receiving process. `sealed_hash`: SHA-256 of the sealed bytes, 64 small hex letters.
- The signature lies in the encrypted row beside the sealed part and goes out unchanged with every
  attempt. The main process never signs.

**The keys** come from the file named by `KYPOST_CALENDAR_ARRIVAL_KEYS_FILE`, mounted into the receiving
process alone. The main process refuses to start when that variable is set.

```json
{"format":"kypost-arrival-keys/1","cells":{"us-east-2":[
 {"version":1,"mldsa_seed":"<base64>","ed25519_seed":"<base64>","not_before":1796083200,"not_after":1827619200}]}}
```

- A key is valid from `not_before` up to, but not at, `not_after`. If several are, the one with the lowest
  version signs.
- A key that has ended never signs. The process forgets it within a minute of its end and warns once a
  day while the file still holds it, and also once a day while no key is valid. The file is read at the
  start.

**A part goes without a signature**, and the mail and the part arrive as always, for one of these reasons.
Each has its own code in the line `calendar part`, with the part's ID, beside the code of what became of
the part:

| Code | When |
|---|---|
| `unsigned_no_key` | No key is valid for the cell at that second, also because there is no file or it can't be used. This is the one to alert on |
| `unsigned_own_domain` | The From address is in a domain that this KyPost serves or served before |
| `unsigned_no_domain_list` | The list of those domains can't be read, or there is none |
| `unsigned_failed` | A key is valid, but signing failed, for example because the mailbox has no usable main address. Not expected |

**The list of domains** is the set KyPost keeps for receiving. Every domain with an address here is in it,
those of customers and of masked addresses included, and one that is taken out of service stays in it as
retired.

**Order:** KyCalendar must know the field `signed` before KyPost gets a key file.

## 6. `POST /api/calendar/recipients` (KyCalendar → KyPost)

While the organizer types guests. Event type `kycalendar.recipients`, a fresh event ID each time.

```json
{"sub":"…","issuer":"…","org_id":"…","recipients":["bob@example.net"]}
{"recipients":[{"address":"bob@example.net","class":"outside"}],"left":18}
```

- 1 to 25 addresses, bare and in small letters, answered in the same order. `class` is `outside`,
  `krotri` or `krotri_no_key`, by the rules of 3a.
- `left`: how many new outside guests this person can invite now, the smallest of the limits in 3c
  for person and organization. Not the limit of an address. 0 while only a grant opens outside mail.
- Counts towards the existing limit for key lookups, and 60 calls for each person and hour.
- Errors: `400 bad_body`, `401 bad_signature`, `403 external_send_blocked`, `404 kycalendar_off` or
  `no_user`, `409 sending_off`, `429 rate_limited` or `key_lookup_limit`,
  `503 directory_unavailable` or `unavailable`. A 404 without a known code is an older KyPost: outside
  guests aren't possible yet.
- It is a hint for the label. Section 3 decides.

**The browser asks its own list first.** An address that belongs to somebody in its checked list of
members is a member, whatever KyPost answers. Only the others are asked about.

## 7. `POST /api/calendar/itip/states` (KyCalendar → KyPost)

Event type `kycalendar.itip.states`, a fresh event ID each time.

```json
{"sub":"…","issuer":"…","org_id":"…","message_ids":["q0Zx…"]}
{"states":[{"message_id":"q0Zx…","state":"failed","code":"suppressed"}],"missed":2}
```

| `state` | Meaning | End? |
|---|---|---|
| `waiting` | KyPost has it and tries | no |
| `handed_over` | The next mail server took it. Not "received" | yes |
| `failed` | It didn't go out. `code`: one from 3b, `superseded` or `refused_by_server`. Only with `uncertain` can nobody tell | yes |
| `expired` | 24 hours are over | yes |
| `unknown` | Not this person's, or older than 30 days | yes |

- 1 to 100 IDs, only the sender's own. `missed`: the parts of 4b that couldn't be handed over in the
  last 30 days.
- Kept 30 days as message ID, account, state and code. No address, no content. **The end is written
  there before the row that prevents duplicates is deleted**, in one transaction.
- Errors: as in section 6, without `external_send_blocked`, `sending_off` and `key_lookup_limit`.
- **KyCalendar's server** asks every 5 minutes for messages that KyPost has and whose end isn't known.
  That stops by itself, because every message ends about 24 hours after it was sealed. The browser
  gets it over the existing `/api/e2ee/v1/outbox/states` with one new state, `with_mail`, and writes an
  end into the sealed event, so nothing changes on the page when the 30 days are over.
- A later "couldn't deliver" from the guest's server arrives as ordinary mail. KyCalendar isn't told.

## 8. What KyCalendar does with an arrived part

**`proof` counts only together with a valid signature (4.7).** The browser checks that a key of this cell
with this version is in its build, that the arrival lies in the key's time and the key ended less than
120 days ago, and that `mailbox` is the account's own address. If anything is missing or wrong, the part
is treated as if its `proof` were `provider`.

**An answer.** The browser opens it and compares the skeleton. Then the first line that fits:

| | |
|---|---|
| `ORGANIZER` isn't the organizer address of the stored event, in any mix of capitals, or is missing; or the event isn't the account's own | Shown as history, whatever its `proof`. Never counts and is never offered: every guest knows the `UID`, and an answer to somebody else, passed on, is still signed as it was |
| Not on the list, or removed | Shown as history |
| `RECURRENCE-ID` in it (until single dates are built) | "Answered for one date. Open the mail." |
| `proof` is `sender`, version known, time, repeats and place unchanged since | Counts: "answered by e-mail" |
| `proof` is `sender`, and no `SEQUENCE`, or 0 while the guest has a higher version (some programs do this) | Counts only if time, repeats and place never changed since this guest's first invitation |
| It names a start (`DTSTART`) that isn't the start of the event, or of the date it is for. The instant is compared, for an all-day event the date | Offered: "answered about another time" |
| Everything else, and always with `sender_partly` or `provider` | Offered with "Accept as current answer", beside the sender's address as it arrived and "Nobody has proven who sent this answer." |

- **Order:** by `SEQUENCE`, then `DTSTAMP`. A `DTSTAMP` later than the arrival counts as the arrival,
  so a wrong clock can't block later answers. The arrival is the signed `arrived_at`;
  without a valid signature it is the moment KyCalendar's server took the delivery.
- **What the organizer set isn't overwritten by an older mail.** "Set by you" and "Accept as current
  answer" are filed with the newest version and the present time. An answer written before that goes to
  the history. A newer one counts again, and the page says what it replaced.
- The same mail twice changes nothing, by the same order.

**An invitation** is shown as "not confirmed", blocks no time, and never replaces an event from a
signed invitation without a question.

**A change or a cancellation** counts for an event that is already there only if all of this holds:

1. `proof` is `sender`. With `sender_partly` the signature doesn't say how the mail is divided into
   parts, so text that the organizer only passed on could pass for their own.
2. The invitation came from the same organizer address by mail.
3. One of its `ATTENDEE`s is the account's own address. Somebody else's mail, passed on, is still signed
   as it was.
4. It isn't older than the newest message about this event that counted: `SEQUENCE` first (none is 0),
   then `DTSTAMP`, capped at the arrival as above. An old cancellation that arrives again never ends a
   meeting that was set up anew since.

- **A change** that meets all four is offered, not applied: the person takes it over with a click.
- **A cancellation** that meets all four marks the event, or only its date, without a question. The page
  says "cancelled by e-mail" and by whom. Nothing is deleted, and one click undoes it.

An older one is shown as history, any other as "not confirmed" beside the event, which stays as it is.
If only 1 is missing, the page offers to apply it, beside "Nobody has proven who wrote this." If
the calendar never had the event, a cancellation is still shown, with its time and without a title.

**Inbox entries that came by mail end after 90 days**, filed or not.

## 9. Shared examples

[`testdata/calendar-sealed-send-v2.json`](../testdata/calendar-sealed-send-v2.json) is the same file,
byte for byte, in KyCalendar (`internal/clientitip/testdata/`). A change goes to both repositories. All
keys in it are test keys.

| Part | Content |
|---|---|
| `payload`, `inbound` | A payload and a hand-over that open. Changing any bound field alone must make them fail |
| `limits` | The sizes of section 2, for a test at the edge and one byte over |
| `objects` | One good object for each method, and changes to them with the answer each must get |
| `classes` | Each class against each finding in 3a |
| `answers`, `inbound_answers`, `states` | Every row of 3b, 4b and 7 |
| `mails` | Object and `record`, and the exact subject and text of the mail (3d), or the answer |
| `senders` | Signed mails with their DNS records, and the `proof` each gives (4.2b) |
| `skeletons` | Mail parts and the exact skeleton cut from them |
| `arrived_mails` | Two whole mails as Outlook and Gmail build them: the calendar part is that of the skeleton named in `calendar_of`; `signatures` in their order, for a test that signs with keys of its own |
| `invitations` | Which arrived ones are recorded (4.6) |
| `arrived_answers` | What becomes of an arrived answer (8). `event` is the stored one; `unchanged`: the version is known, and time, repeats and place are the same since |
| `arrivals` | Test keys, which key signs at a given second, the exact signed message, what a browser makes of an arrival, and malformed forms of `signed` (4.5, 4.7) |
| `cancellations` | Which arrived ones mark the event (8). `held` is the newest message that counted |

In `mails`, `changes` are applied to the named object one after the other, each `find` standing
exactly once by then. The mail's lines are joined with CRLF and end with one. `answer` stands in place
of `subject` and `text` where the payload is refused.

In `senders`, `dns` are the TXT records of the test keys. A mail without a `proof` proves nobody.

Each side's tests go through the parts it builds.

**Before the feature is switched on**, invitation, change, cancellation and the answers Yes, Maybe,
No and a second answer are tried with real accounts at Gmail and Outlook.com. Every other program that
wasn't tried is named as not tested.
