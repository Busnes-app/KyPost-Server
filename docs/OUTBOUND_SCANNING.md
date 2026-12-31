# Native outbound safety checks

Hosted builds require them. Self-hosted native mail can opt in, and they are off by default. They cover the native outbox (compose, client-encrypted send, scheduled, calendar, Pulse and out-of-office), not external IMAP/SMTP accounts or dedicated forwarding. Hosted mode already refuses those profiles.

## Policy

"Local" means a recipient domain this install has established. A recipient's MIME or a client flag can't make a domain local. Everyone else is an outside recipient.

- **No files to outside recipients.** Mail to outside recipients carries links, not files. Visible MIME may contain only body parts in `multipart/mixed`, `alternative`, `related` or `signed` containers (`multipart/digest` and other types are refused): `text/plain`, `text/html`, a `text/calendar` alternative, OpenPGP detached signature data (only as the second part of a two-part `multipart/signed` with `protocol="application/pgp-signature"`, at most 16 KiB each, permitting standard detached-signature disposition and `.asc`/`.sig` basenames, validated as strict ASCII-armored or binary tag-2 OpenPGP detached Signature packets; CMS/PKCS#7 signature parts remain classified as files) and protected headers; calendar, header and signature parts together carry at most 256 KiB. A calendar part may carry no iCalendar `ATTACH` at all, links included. Any other part with a file name, an attachment disposition, an unparsable or repeated `Content-Type`/`Content-Disposition`/`Content-Transfer-Encoding`, a transfer encoding other than 7bit, 8bit, binary, base64 or quoted-printable, or another type is refused (`ErrFiles` or `ErrMetadata`). The type checked is the MIME type, not a file extension. `/api/mail/send` refuses attachments before the server encrypts anything, and Krotri's web client refuses them before it encrypts.
- **Files inside the text** count as files: a `data:` address in an HTML part, as a pasted picture is one (`htmlFile`). The web client counts them before it encrypts, reading the text without building a page from it (`filesInText`; `testdata/files-in-text.json` has the cases both sides share), and takes no pasted or dropped picture during warm-up. Pictures in mail that arrives are not touched.
- **Opaque end-to-end mail to outside recipients is capped at 1 MB** per delivery (`ErrOpaqueSize`). The server can't see inside OpenPGP, so the client enforces links-only there. **Accepted residual:** a modified client can still send up to 1 MB of opaque data, including a small file.
- **Warm-up:** until the sender's organisation is 7 days past its first completed payment, no files go to anyone, Krotri recipients included. Visible attachments are refused, and the 1 MB cap applies to opaque mail for every recipient. From then on files may go to local recipients; the rules for outside recipients stay. The same holds while a grant (`external_send: granted`) runs, before any payment.
  - **One answer:** `sso.FilePolicy` gives it to the send route, the check before storing, every attempt of the outbox and the clients (`outboundFiles` in `/api/auth/me` and `/api/pgp/bootstrap`). The date is `tenancy.ExternalSend.Since`, or a grant's end `Until`, from KyIdentity's feed, and the database's clock counts the days, so no two servers differ (`Gate.FilesAllowed`).
  - **"No" is only for an organisation that is known and served:** too early, no payment date, or the staff organisation.
  - **Nobody can tell** while the organisation isn't served, the feed is too old or the date can't be read. That refuses nothing for good: a first send gets `503`, stored mail waits, and clients allow no files.
  - **Mail that waits** is judged when it goes out. If the payment was taken back, it is refused.
  - Self-hosted servers have no warm-up.
- **What counts as encrypted:** one OpenPGP message in `multipart/encrypted`, with nothing readable around its parts. Before the first boundary only the exact line our apps write is allowed, `This is an OpenPGP/MIME encrypted message (RFC 3156).`, or nothing; after the closing boundary only blank space. Anything else is checked like readable mail, and its parts are files. `testdata/pgp-mime-web.eml` is built by the web app's own code and read by the scan's test, so the two can't drift apart. `pgp-mime-android.eml` (Bouncy Castle), `pgp-mime-apple.eml` (GopenPGP) and `pgp-mime-linux.eml` come from those apps' own writers.
- **Encrypted mail's visible headers:** mail that skips content scanning because it is end-to-end encrypted must carry an empty or placeholder outer `Subject` (the encrypted-mail placeholder of the KyPost or the Krotri Mail apps, whichever flavour the server is, or `...`) when it goes to outside recipients or during warm-up; anything else is refused (`ErrMetadata`), and its whole header block, with any line endings (display names, Reply-To and the rest, never the ciphertext), goes through Rspamd with the same verdict and strike path, so unscanned plaintext can't ride in the headers.
- **Order:** the hosted payment gate runs first, so a trial org's outside mail is refused before it reaches Rspamd. Then this check runs, before queue admission. Every path (immediate, scheduled, out-of-office, the outbox worker's retries) runs both.
- **Content scanning:** every distinct plaintext delivery with an outside recipient goes to Rspamd before any delivery is admitted. That includes a plaintext copy in a mixed list. Rspamd scores spam and URL blocklist hits. A score at or above the reject threshold, or Rspamd's own `reject` action, refuses the message and records one strike. Rspamd's `greylist` action below the threshold is not a refusal. A malicious link scores as spam, so it uses the same strike path. Strikes pause the account through the existing staff-lifted pause. An out-of-office reply that scores as spam is refused but records no strike, because its subject echoes the incoming message, which an outside sender controls.
- **Encrypted to every recipient, with no plaintext copy:** the content isn't scanned. With five or more recipients, only metadata checks apply: the 1 MB cap, at most 100 recipients, the account's sending rate and quota (every recipient counts), and the suppression list and pause. Those checks also apply below five.
- **Local-only mail** isn't content-scanned.
- **Fail closed:** a down, slow, skipped or misconfigured scanner never authorises SMTP. The message's existing sealed outbox intent is queued without a claim, and each retry checks it again. The client gets `200 {ok:true, queued:true, outboxId, warning}`, so the composer clears the message and it can't be sent twice. An ERROR log line, `outbound safety scanner unavailable`, is the alert source.

Definite refusals return `422 {"ok":false,"code":"send_safety"}` with a message that says what to do and nothing about scanner internals. A refusal on retry quarantines the job.

## Configuration

| Variable | Default | Contract |
| --- | --- | --- |
| `KYPOST_OUTBOUND_SCAN` | off in public builds; required in hosted builds | `true` or `false`; hosted `false` refuses startup. Setting the Rspamd URL enables scanning. |
| `KYPOST_OUTBOUND_RSPAMD_URL` | empty | `http://<private-service>:11333/checkv2`. The host must resolve to private or loopback addresses; no credentials, query, proxy or redirects. |
| `KYPOST_OUTBOUND_REJECT_SCORE` | 15 | Greater than 0, at most 1000. |
| `KYPOST_OUTBOUND_SPAM_STRIKES` | 3 | 1–1000 refusals within 30 days pause the account. |
| `KYPOST_OUTBOUND_SCAN_TIMEOUT_SECONDS` | 10 | 1–30 seconds per check, including waiting for one of four scan slots. |

The API and the daemon need identical settings. Replicas fingerprint them in multi-tenant mode. The ky-kubernetes `cell/scanners/` profile runs pinned Rspamd replicas inside the cell with no egress. ClamAV isn't needed, because no outside mail carries files.

## Privacy

Rspamd receives plaintext MIME in memory only, with message logging and history disabled. KyPost logs only the account ID, correlation ID, verdict and upstream rule IDs. It never logs content, subjects, addresses or file names. Strike rows hold opaque IDs and expire after 30 days. Nothing is decrypted.

Privacy page: "We check outgoing mail that isn't end-to-end encrypted for spam and harmful links, in memory, and keep only the verdict. We never decrypt end-to-end encrypted mail. For that mail we check only what we can see: its size, its recipients and how much the account is sending."

## Rollback

Self-hosted: unset `KYPOST_OUTBOUND_RSPAMD_URL` and `KYPOST_OUTBOUND_SCAN`, then restart the API and daemon. Waiting jobs then send unchecked. Hosted builds refuse that; restore the scanner instead.

## Checks

```sh
cd backend
go test -race -count=1 ./internal/outboundscan ./internal/config ./internal/state
go test -race -count=1 ./internal/sso -run TestNativeOutboundSafety
go test -race -count=1 ./internal/api -run 'TestOutboundScan|TestMailSendRefusesOutsideFiles'
```

These use protocol fixtures. The ky-kubernetes image check proves that the pinned Rspamd rejects GTUBE and listed URLs.
