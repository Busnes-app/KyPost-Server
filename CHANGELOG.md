# Changelog

Versions are dotted-numeric (`MAJOR.MINOR.PATCH`) and published as GitHub
releases tagged `v<version>`. The tag must match
`backend/internal/appversion/VERSION`, the only version source —
`release-image.yml` refuses to publish a release where it does not. The agent
skill's `version` (`backend/internal/agentskill/kypost/SKILL.md`) follows
`VERSION`; `TestAgentSkillMatchesTheTools` fails until it does.

Dependabot changes ship as `MAJOR.MINOR.PATCH.N` releases (`v0.4.2.1`,
`v0.4.2.2`, …), at most one a day, published by `dependency-release.yml` with
generated release notes and no entry here.

Each release publishes an immutable `ghcr.io/<owner>/kypost-server:<version>`
image, and `<version>-slim` without Ollama. `:stable` (and `:stable-slim`) is
moved to that image only after its build attestation has been published *and*
verified, and only when the release is the newest published non-prerelease
version.

## Unreleased

### Before you update

- **Stop every old replica before the first new one starts, and the same when going back to an older version.** An old replica answers KyIdentity's "Revoke sessions" as done without telling a phone whose sign-in had already ended, doesn't store which sign-in a phone belonged to, and records a password change or a two-step reset as a removal for good, on which the phone erases its mail. Nothing checks this for you: an old replica starts and runs beside a new one, and `accept-replica-config` doesn't look for it either. See [why a paired device is refused](docs/CLIENTS-AND-PUSH.md#why-a-paired-device-is-refused).
- **Hosted servers with phone sign-in switched on cannot take this update one replica at a time.** This applies when `KY_ANDROID_ASSETLINKS_JSON` or `KY_APPLE_APP_ID` is set. A new replica refuses to start and names `SERVER_BASE_URL`, whose record now also says whether phone sign-in is on, and the old ones go on working. Stop every replica, run `kypost-server accept-replica-config` once with the new image, then start them. Without these settings that command is not needed. From this version on, switching phone sign-in on for the first time or off again needs the same stop. Before going back to an older version, switch it off that way first. See [the steps](docs/E2E_PGP.md#hard-condition-for-switching-native-sign-in-on).

### Fixed

- **Encrypted mail opens from search and from older pages.** Opening a message or a draft now asks the server whether it is encrypted or signed and has files, so it is decrypted, checked and shown wherever it was found. An encrypted draft that this browser can't decrypt stays closed and says why.
- **Shared mailboxes stay open for their members.** Members can read them on the web again. Search, folders, flags and other changes are shown only to the owner; a member's replies and new mail go from their own mailbox. Its folders are listed as in an own mailbox, without a second inbox.
- **Replies, forwards and prints of encrypted mail carry its real subject** instead of the placeholder.
- **Choose the name people see beside your address.** Settings → Mail → Sender name: the name from your sign-in, one of your own, or none. Encrypted mail carries it only inside the encryption. Masked, plus and shared addresses never show it. If the name changes while you write, nothing is sent until you have checked the message.
- **The opened message names its sender like the list does.** For encrypted mail that is the name inside it, and only when it belongs to the address that sent it. Names with quotation marks are read correctly.
- **Replies, forwards and drafts keep the whole text.** The editor no longer leaves out the quoted text of plain-text and many HTML messages, or parts of a draft another mail app wrote.
- **Filter rules no longer judge encrypted mail by its outside.** A rule such as "subject does not contain …" matched every encrypted message, because the server sees only a placeholder subject and no text. Such conditions now match nothing on encrypted mail, on arrival and with "Run rules now", and the same holds for a message that couldn't be read. "Run rules now" says how many it couldn't judge, and changes nothing if the mail storage can't be reached. Rules about the sender, recipients and labels work as before.
- **A personal block no longer keeps mail from a shared mailbox.** For mail between people on the same hosted server, only the organisation's blocks now count there, as they already did for mail from outside.
- **A restore clears old phones and app passwords for every account that signs in through KyIdentity.** On a self-hosted server it did so only for accounts with a mailbox on the server. Accounts without one now also pair their phones again and set a new password for calendar and contacts apps after a restore. Local accounts keep theirs, as documented.
- **A confirmation belongs to the sign-in it was given for.** Changing the password, signing out everywhere or an administrator's reset now also ends an earlier "Confirm it's you" and every pairing code already on screen: pairing a phone, approving one, creating an agent token or linking KySignOn asks for a fresh confirmation. After this update each signed-in browser is asked once more; during a rolling update a confirmation given to an old replica is asked for again by a new one. Turning on a second factor also ends the confirmations other browsers gave without it, a sign-in that was under way during a reset has to start again (in the browser, with a password or a code, and in the app), as has one that was under way during this update, and an agent token ended by a reset stays ended even when it could not be deleted.
- **A restored server with more than 256 people can be put back into service.** Before, its restore hold could not be released. KyIdentity now signs who has access in parts of 1,000, up to 10,000 people, KyPost brings each person up to date in the background, and the status shows how far it is and how much time is left. Hosted servers always use this way, and it also finds people who joined after the backup. Somebody KyIdentity cannot confirm is paused, not removed, and nothing of theirs is deleted. If the last step breaks off, it can simply be sent again. Until the release, nobody can change the role, access or password of accounts linked to KyIdentity here. It needs a KyIdentity version with evidence version 2. See [the steps](docs/RESTORE.md#releasing-a-hosted-cell-or-more-than-256-people).
- **A restored server that waits for its release no longer tries to create every mailbox again and again.** Each try failed and wrote a line to the log. The log now says once that mailboxes wait for the release, and the first check after it creates them.
- **A phone is recognised by every server of a hosted install.** Right after sign-in or pairing, whichever server answers it. A QR code shown by one server can be used at any other. After the update the servers list the paired phones once in the background; until that is done, usually within a minute, a phone that is not listed yet is asked to try again.
- **A message deleted right after a search stays gone.** Enter started the search, and the search-as-you-type timer started the same one again up to 300 ms later, so a result deleted in between came back until the server had answered. Enter now searches once.
- **Tab and Enter add the address that was typed.** In To, Cc and Bcc, a complete address stays as typed with Tab, Enter, a comma or on leaving the field, also when a contact's longer address contains it. An address that is exactly a contact's is added with the contact's name. An arrow key or a click still picks a suggestion.
- **The daemon's log no longer gets a line for each idle check of each mailbox.** `user poll tick summary` is written only when a check processed mail, failed or was rate-limited, so other lines stay in the log longer. The health page still shows the last check.
- **Signing in on a phone no longer puts a hosted account back on the older encryption key.** A phone that has just signed in holds no mail keys yet, so new mail goes on using the post-quantum key until that phone gets them.
- **Mail opens at once after the encryption setup.** On hosted servers the page could send a request every few milliseconds when setup had finished, until one failed, and then say that Mail was temporarily unavailable. It now asks once and waits for the answer.
- **Somebody without a mailbox is told so when they sign in.** The page used to say only that single sign-on did not complete and to offer another try, which led back to the same page. It now says that the account has no mailbox yet, that an administrator can add one, and offers to sign out instead. The server's log has one line for each such refusal. A phone gets the code `no_mailbox`.
- **A phone that expired long ago no longer keeps a hosted account on the older encryption key.** New mail now uses the post-quantum key once every hosted phone that can currently be used is ready for it; phones at least an hour past their 14-day idle or 30-day limit no longer hold it back. A phone that signs in again with an older app shows that mail as not readable until the app is updated and encrypted mail is set up on it again. Self-hosted phones have no such limit and count as before.
- **Account updates from KyIdentity get a clear answer during a database fault.** KyPost now answers `503` and when to try again, within 4 seconds, instead of `500`. KyIdentity then sends the update again, which is always safe.
- **An update from KyIdentity that ends somebody's access needs only their ID and its revision.** A name or address in it that KyPost can't use is ignored. An active person still needs a valid name.
- **Encrypted mail from our own apps is no longer refused as if it had files.** With the outbound safety checks on, encrypted mail from the web, Android and Apple apps to outside recipients, and from new accounts to anyone, was answered with "files can't be attached". The check now knows the one explanatory line these apps write above the encrypted part. The fix is on the server; no app needs an update.
- **Encrypted mail from either flavour of the apps passes the outbound checks.** A self-hosted KyPost server with these checks switched on refused encrypted mail from the Krotri Mail apps because of its placeholder subject. The checks are off by default on self-hosted servers.
- **Seal every stored copy for encrypted accounts.** For an account whose mail is end-to-end encrypted, the Sent and Drafts copies the server stores are now encrypted to that account's key whatever route wrote them, as received mail already was. A copy too large to keep encrypted leaves out its largest files, each named by a short note. If the account's key cannot be used, a send is refused before anything goes out and the message says what to do. No app update is needed.
- **Older Sent and Drafts copies of encrypted accounts can be sealed too.** Off by default. `KYPOST_SEAL_STORED_COPIES=count` says how many there are; `on` encrypts them in place, a few at a time, and keeps each original for 30 days. Run it only when every replica encrypts new copies. See [E2E_PGP.md](docs/E2E_PGP.md#copies-stored-before).
- **A draft marked Encrypt is never saved as readable text.** With Encrypt ticked and no key of your own (or an old key held by the server), Save Draft used to store the message readable without saying so. It now saves nothing, says that the draft can't be saved encrypted until you set up a key, and offers "Set up a key" and "Turn off Encrypt"; the message stays open, and reopening it after a reload keeps Encrypt on. While a draft is being saved, Encrypt can't be changed and the window can't be closed, and closing it right after typing no longer loses the last second of text. With Encrypt ticked and no key of your own, the unsent text is kept readable in this browser tab only, never on the server; it goes when you sign out, when another account signs in, or after 24 hours. An unsent message this tab kept from before you had a key is encrypted the next time you unlock the key. Text typed before the page has loaded your key, or while the key is locked, is now kept (encrypted) as soon as the key is open, without waiting for another edit. Closing a message that can't be kept (the key hasn't loaded or is locked, or storing it failed) no longer drops the text without a word: the window stays open, says why, and offers to unlock the key or to close and lose the text. An old unsent message that can't be opened never takes a newer one with it, or replaces what you typed meanwhile. Opening a new message before the page has loaded your key no longer deletes an encrypted copy that is waiting. If your session expires while you write, the message is there again when you sign back in, and is gone from the tab once a different account signs in. Signing in as another account in the same tab always starts with a locked mail key. A held or scheduled send, whose copy goes back to Drafts if it isn't sent, offers the same choice. `POST /api/mail/draft` takes the choice as `encrypt` and answers 409 `encrypted_draft_required`; clients that don't send it work as before.
- **Turning the app off in KyIdentity pauses people instead of deactivating them.** Their sessions, phones, agent tokens, addresses and mail stay and work again when it is turned back on. Until then they are refused with `403 org_not_active`, new mail waits at its sender (`451`), and mail accepted before is still stored; their rules, sorting and forwarding wait. **When upgrading several replicas:** don't turn the app off until every replica runs this version. **Before going back to an earlier version:** turn it on again everywhere. See [ACCOUNTS.md](docs/ACCOUNTS.md#when-the-app-is-turned-off-in-kyidentity). **Update every KyPost to this version before a KyIdentity that sends `ky_reason`, self-hosted too,** and don't turn the app off in between. If KyIdentity's logout arrives before the update that pauses somebody, their sign-in ends as expired and nothing is erased.
- **A new password or a two-step reset asks phones to sign in again.** Phones used to be told that they were removed, or nothing at all. They now keep their mail and ask for a new sign-in; on a self-hosted server they are paired again. All phones and AI agent tokens and the other sessions still end at once. A phone still erases its copy when its person is disabled or removed, also afterwards, or when the phone itself is removed. On a hosted server it does so too when its sign-in is revoked in KyIdentity only after the password was changed, as after losing a phone. A phone past its sign-in that gives up its place to a new one hears the same. **When upgrading several replicas,** stop the old ones first: see "Before you update".
- **A phone paired with a QR code is told when it was removed.** When its account is disabled or removed, or the phone is removed in the web app, it now gets `401 device_revoked` for 100 days, as signed-in phones do, instead of a plain 401. Apps that act on it erase their copy of the mail.
- **A phone learns that its account was erased, also when it connects later.** On hosted servers a phone that was offline until after a person's data, or their organisation's, was erased used to get a plain "not signed in" and kept its mail. For 100 days it now hears that its account is gone. The server keeps only the hash of the phone's random secret and the day for this.
- **Browser notifications end with their sign-in.** On hosted servers a browser stops getting them when KyIdentity ends the sign-in they were turned on in, and 30 days after it. A password change or reset and a deactivation end them everywhere, and they stop when somebody else signs in to the same browser. Regular use renews them without asking. Members of a suspended organisation, deactivated people and hosted phones past their sign-in get no notifications.
- **"Sign out other sessions" in KyIdentity ends AI agent tokens too.** So do a password change and an administrator's "Revoke sessions" there. An ordinary sign-out leaves them alone, and nothing else ends with them. The token page says so. It needs a KyIdentity version that sends this; either server can be updated first.
- **Database time limits hold behind PgBouncer (hosted and PostgreSQL installs).** KyPost asks PostgreSQL to end a statement after 60 seconds (hosted mode), a lock wait after 5 and an idle transaction after 30, but sent that only when connecting, and PgBouncer drops it. A running server now also sets the limits on each connection. A shorter limit on the database role stays. A start that waits for a restore step, and a sign-out that waits for a pairing in progress, now wait as long as they are meant to instead of 5 seconds. Restores, migrations and other commands keep their own limits. This needs PgBouncer's session pooling, which KyPost requires already.
- **The mail server no longer slows down once a minute when many people without a mailbox, or many deleted organisations, are on record.**
- **A hosted phone ends 30 days after its sign-in.** The 30 days used to count from the pairing, so a phone paired with a QR code could stay about a day longer. Phones already paired follow the same limit. A hosted phone stored without a sign-in is asked to sign in again. Phones keep their mail in both cases; self-hosted installs are unchanged.
- **A phone can tell a suspended organisation from its own removal.** A phone of an organisation that is suspended (or otherwise not served) used to be told that the device was revoked, and had to be paired again afterwards. It now gets `403 org_not_active`, keeps its credential and goes on once the organisation is active again. When only the sign-in ended because the sign-in settings changed, the answer is `401 session_expired`: sign in again. `401 device_revoked` now always means that the person was deactivated, removed or unlinked, that the organisation was deleted, or that this device was removed or signed out. KyIdentity also signs out every member of an organisation it suspends; once it marks those sign-outs, KyPost reads the organisation's status instead of removing the phones. Restoring KyIdentity from a backup ends every sign-in; once it marks those too, phones are asked to sign in again and keep their data. **When upgrading several replicas:** don't restore KyIdentity from a backup until every KyPost replica runs this version; an earlier one records those phones as revoked for good. Older apps show an error and keep their data.
- **End sessions together with role and status changes.** Changing an account's role, up or down, from the directory or the admin page, ends its browser sessions and AI agent tokens; paired devices and CardDAV keep working. Re-enabling an account first ends every sign-in it had before. An administrator who changes their own role stays signed in on the page they used. A running mail export stops when its session ends.
- **A KyIdentity outage no longer signs people out of the web app.** In hosted (multi-tenant) mode, once the organisation list was more than 15 minutes old, the next request of every web session deleted that session, so everyone had to sign in again after the outage. The server now answers `503` ("temporarily unavailable; you have not been signed out") and keeps the session, which works again as soon as the list is fresh. The same holds for export-only sessions, native setup sessions and a restore-hold marker that cannot be read. Sign-in during such an outage answers `503` instead of `403`, and so does sending: mail is held back with "try again" instead of "sending is paused" or the payment message, and scheduled and Send delay mail waits up to 6 hours past its send time without a "paused" note, then returns to Drafts saying it could not be sent on time (mail that a quota, a known pause or any other failure held up at any time keeps the one-hour limit). A calendar invitation KyCalendar cannot take yet is now tried again for 6 hours with growing pauses, instead of three times within a few minutes; this also applies to self-hosted installs, which lost invitations the same way. Sign-in, the second factor, the session check, paired devices and AI agent tokens refuse everything known about the account first (deactivated, a revoked link, a restore hold, no organisation, an organisation known not to be served), so an outage never turns such a refusal into "try again". A restore-hold marker that cannot be read answers "try again" at sign-in, MFA, MCP and key links instead of refusing, and an approved push sign-in is no longer used up by that answer. An organisation that is known to be suspended or deleted, and a restore hold that is in place, still end sessions as before.
- **Sealed backups are off in hosted (multi-tenant) mode.** The backup commands already refused there; now the admin page's actions (`run`, `drill`, `export-capsule`, `pair-remote`, `pairing`, `pin-key`, `schedule`) answer 409 `capsules_off` with the reason, and no scheduled capsule starts. The operator backs up the database and the object storage. The page says so and keeps the recent activity. A self-hosted server is unchanged.
- **No second copy after a database failover.** When PostgreSQL stored a message but the connection broke before it said so, KyPost reported a failure: a sending server delivered the message again, and a person saved a draft or scheduled a message twice. KyPost now asks the database for up to ten seconds what became of it. Message bodies were never deleted in this case.
- **Object storage that supports HTTP/2 works again.** KyPost speaks HTTP/1.1 to the bucket but still offered HTTP/2 while connecting. A bucket that chose HTTP/2 closed every connection, and a server storing message bodies there did not start. Not in any release.
- **A message sorted as it arrived is never announced twice.** If the server could not remove its internal sorting note after recording the message, it also logged the message as failed and sent a second new-mail notification. The message now keeps its one record and one notification, and the leftover note is removed later.
- **Signing out says so only once it has happened.** If the server cannot confirm a sign-out (it is unreachable or answers with an error), the page now says "Not signed out yet." with Try again, instead of showing the sign-in page over a session that may still be active. The mail and the unlocked key close in that tab the moment you sign out, with "Signing out…" shown, and a sign-out with no answer gives up after about 10 seconds; the saved key, an unsent draft and anything another tab relies on stay until the sign-out is confirmed. Other open tabs of the same sign-in close their mail when you return to them. Reloading, or another tab of the same sign-in, finishes it, and never signs out a later sign-in, yours included; an answer about one sign-out never cancels another tab's. After signing out, the page removes the saved key and any half-finished sign-in before it moves on (waiting at most about 3 seconds, and finishing on the next page if that is not enough), then starts afresh, so nothing you had open, such as an unsent draft and its attachments, stays for whoever signs in next. A signed-out page checks again when you return to it and reloads if the browser is signed in, so it cannot stay up while you are signed in. Signing out no longer waits on removing push notifications when the server is slow.
- **A tab left open from an earlier sign-in no longer saves into another account.** When a second tab in the same browser signs in as someone else, the first tab's writes (Save Draft, moving or deleting mail, settings, contacts) are refused with "this tab is now signed in as a different account; nothing was sent or changed" instead of landing in the new account. Sending was already protected this way. Its reads are refused too, so it never shows the other account's mail. The tab also stays with the account it was opened for: it says it is now signed in as a different account, keeps what is on screen so it can be copied, loads and saves nothing more, and offers Reload. Signing out from it no longer signs the other account out. Canceling a held send from such a tab says only the sending account can cancel it, rather than "too late". Downloads, attachments, contact photos and the contacts export opened from such a tab are refused the same way, and the export-only page's sign-out now also clears the saved draft.
- **The encryption engine downloads only when first needed again, and a failed download says so.** The web app's OpenPGP engine had been folded into the main script; it is a separate download again, fetched on first use. If that download fails (offline, or a tab opened before an update), the app shows "The encryption engine could not load. Check your connection and reload the page." and tries again on the next use. A hosted sign-in waits for the engine before it uses its one-time handoff, so a failed load no longer spends it, and the retry button finishes that sign-in. Signing out now also removes an unfinished sign-in's temporary key from the browser, and one left by an abandoned sign-in is removed once it expires. CI now also runs the tab-strip and engine browser checks on every pull request.
- **The inbox list shows the real subject of end-to-end encrypted mail.** A client-protected (hosted) inbox listed every encrypted message as "[Encrypted] Email sent by Krotri Mail" with a bare address until it was opened. With the vault unlocked, the web app now decrypts the rows on screen and lists the real Subject, a snippet and the sender's name (a protected From name for the same address, else the sender's own name, else your contact's name). Decryption stays in the browser and in page memory: the server still holds only the placeholder, nothing is stored, and locking the vault or switching mailbox forgets it. Listing a message loads none of its remote images. A row keeps the placeholder while decrypting, if it cannot be decrypted, and, for ciphertext over 2 MiB, until it is opened. Sorting and search are unchanged.
- **Signed-in people keep working for 24 hours while KyIdentity cannot be reached.** In hosted (multi-tenant) mode the web app, paired devices and sending used to stop 15 minutes after the last successful check of the organisation list. They now go on for 24 hours, then answer `503` and keep the session. New mail could no longer be sent or saved after 15 minutes either, with "your organisation's storage is full", because the storage allowance was not renewed; the last allowance now counts for the same 24 hours, up to its limit. A suspension, removal or other change that KyIdentity delivers still applies at once.
- **Long or right-to-left sender names and subjects no longer disturb an inbox row.** They are shortened and kept in their own reading direction, and screen readers hear the sender's address after the name.
- **One lost message body no longer stops a mailbox for good (hosted only).** If the content of a message was gone or damaged in object storage, the server waited at that message for ever: later mail was stored and visible, but no rules, sorting, automatic replies or notifications ran for it. After about an hour of failed tries, and only while an older body of the same mailbox can still be read, the server now steps over the message, notifies the person, and goes on. The message keeps its sender, subject and date and says that its content was lost; if the operator brings the object back, it opens again. Staff see the number in `/api/status`, and the log has an error every hour while there are any. A search says how many messages' text it could not look at for that reason (`lostNotSearched`), and the encryption of older mail goes on past a lost message and catches up on it when it is back. A lost message is never deleted. An outage loses nothing, and another bucket, endpoint or prefix is refused at start as before, now also when the prefix was not set before or is removed; a mailbox without an older readable message waits for the operator, with an error in the log every hour. Each mailbox database gets two new columns when it is next opened.
- **A message or search that storage could not fully answer says so (hosted only).** A message whose content cannot be read at the moment shows "This message couldn't be loaded." with Try again. A search past such a message, or one that reaches its time or size limit (self-hosted too), shows the matches it found and says that there may be more, instead of failing.
- **Inbox loads no longer re-read every encrypted message.** On a client-protected account the server holds no plaintext for encrypted mail, and the inbox's full listing treated that empty body as "not fetched yet". Every full listing therefore fetched and parsed each encrypted message in the 500-message window again: every load of a hosted (native) mailbox, including the web app's 15-second refresh, and every first load of an IMAP one. With ~300 encrypted messages that took about 6.7 s. Classified encrypted mail now counts as already fetched, so only new mail is read.
- **Provisioning two databases of one PostgreSQL cluster at once no longer fails (KyPost database redesign; not used at runtime yet).** `kypost-server shared-v2 provision` sets up roles that belong to the whole cluster. If another database's run changes the same role at that moment, it now rolls back and runs again, at most 10 times, instead of stopping with `tuple concurrently updated`.
- **An organisation added after a backup reports its storage again after a restore.** In hosted (multi-tenant) mode such an organisation has no row in the restored database, so its usage reports counted from 1 again. KyIdentity ignored them as older than the ones it already had, and the organisation could store nothing new until the count caught up. The count now starts at the current time in milliseconds.
- **A restore hold kept in the database can be seen and released.** On a hosted (table-mode) install the hold is a database row, but the status page and the release looked for a file, so they reported that there was no hold while sign-in and mail stayed closed. Both now look where the hold is kept, and so does `kypost-server restore status`, which stopped there because it wanted the accounts in a file. `apply-setup` and `setup-status` work on settings kept in files, so they now refuse such an install instead of missing its hold.
- **Hosted: monitoring sees a failing sync with KyIdentity in time.** When no server has synced for 5 minutes, `GET /readyz` still answers 200 and adds `"tenancy_sync":"failing"`. Before, only the log said so until, after 24 hours, everybody was refused.
- **On hosted servers mail to an address of the server is accepted only encrypted to its key.** Without a key it is refused. This holds for every way to send, for scheduled mail also when it is due, and for the copies kept in Sent and Drafts. Otherwise the answer is `409 encryption_required` and nobody gets anything. Mail that waited to be sent is checked again before it goes; if a recipient's key has changed by then, the sender gets a notice saying who didn't get it, and a message nobody got is back in Drafts. Automatic replies are the only exception. Invitations, changes, cancellations and answers go by mail only to people on other servers. A hosted server needs `KYPOST_INTERNAL_ENCRYPTION` to start: `enforce`, or `report` to count what would be refused and send it. Self-hosted servers are unchanged.
- **On hosted servers compose finds the key of every member, in any organisation.** Members with only a v4 key are found too. Addresses without a key all get the same answer, new lookups are limited per day, and when a recipient's state can't be read the server says so instead of answering "no key". `/healthz` then says `degraded` for at least 15 minutes, without naming anybody, so monitoring sees it.
- **Mail from a masked address is never PGP-signed.** The web app turns Sign off for it and says why, and the server refuses signed mail from one, and a Sent copy or draft that shows a key or another sender. Apps other than the web app must say `"signed": false` to send encrypted mail from a masked address; until an app does, it can send unencrypted mail from there.
- **Encrypting from the Android app to a colleague with a quantum-safe key works.** The server handed every app that newer key (OpenPGP v6), and an app that can't encrypt to it could not send. `/api/pgp/recipients/check` and `/resolve` now answer with the recipient's v4 key unless the app says `"acceptsV6": true`, as the web app does. Someone who has only a v6 key counts as having none for such an app. A colleague who has only a v4 key, or whose v6 key isn't ready yet, is now found with the v4 key by every client. While one colleague's addresses can't be read, the lookup answers 503 to try again, and the log names the account to restore or to deactivate.
- **Masked addresses have no key of their own to look up.** The same goes for the address of a shared mailbox. A saved contact key does not change that, and no key directory or keyserver outside is asked about them. When the state of an address can't be read, the lookup and encrypted sending answer 503 to try again, not "no key". Mail from them carries no `Autocrypt` header. Mail to them is encrypted when it arrives, as before.

### Changed

- **On hosted servers the web app encrypts mail by itself.** Everyone who has a key gets an encrypted copy, without a switch to forget. An address of the server without one can't be sent to. People on other servers without one get a readable copy, and compose names them before you send. A Sent copy shows who got which. If a recipient's key differs from the one in your Contacts, or can't be checked, nothing is sent. If a key you confirmed has expired, was revoked or is damaged, compose asks before that person gets a readable copy. A message that isn't signed can't go to people with and without a key at once: compose says why and can split it in two. Self-hosted servers keep the Encrypt switch. Nobody on the service's mail domain or your own gets a readable copy, whatever the server says about them.
- **A suspended organisation is paused, not signed out.** On hosted servers a suspension or a scheduled deletion used to end every web session of the organisation. Its people are now refused with `403 org_not_active` everywhere, and the same browsers, phones and AI agents go on once it is active again. Only a completed deletion ends them. A phone can't be paired meanwhile, and its pairing code isn't used up. One-time links to its messages, its QR codes for a PGP key and KyPulse confirmation links wait too, unused and until their own end date, as they do while the app is turned off for one person. A message, attachment or contacts export that was being fetched at that moment is no longer handed out. When an update runs one replica at a time, a suspension that an older replica applies still ends the sessions.
- **Download your data while the organisation is not active.** The page that says Mail is turned off now offers a sign-in for the mail export while the organisation's deletion is scheduled. It also does while the organisation is suspended, when KyIdentity allows the export (`"export": true` in its organisation list). Either server can be updated first. The confirmation before the download works in this sign-in now.
- **Repairing accounts after a restore no longer has to finish in 30 seconds.** With many native accounts or a slow database the repair could run out of time halfway, and then needed new evidence from KyIdentity. It now stops only when 30 seconds pass without progress or when the evidence expires, a failure for one account no longer keeps the others from being cleaned up, and it does less work: sessions and AI agent tokens of all accounts end at once, and each account's data is opened once instead of twice. A proxy in front of KyPost should allow `/api/admin/native-recovery/repair` 11 minutes.
- **On hosted servers an answer to an invitation carries only the answer.** `calendarReply` on `POST /api/mail/send` goes to the event's organizer alone and without attachments; KyPost writes the calendar reply and the text itself, from the event's ID, its recurrence, the organizer, the attendee and the answer, and keeps the event's title from the subject. Answers from the web, Android, Apple and Linux apps work as before. Self-hosted servers are unchanged.
- **Idle mailboxes no longer write to the database.** Every pass over a mailbox with nothing new rewrote its last-poll record, its checkpoint and its held marker. A pass that finds nothing now writes nothing, and the last-poll record is refreshed at most once an hour. The health page's "Last Poll" takes the poller's own cycle time from its 30-second report instead, and falls back to the stored record for an account whose mailbox that cycle did not poll or could not read. `/api/health` also reports a poll that hangs on one mailbox for over 15 minutes instead of repeating the last finished one's verdict. In hosted mode, the organisation poll writes one row a minute instead of one for every organisation (for this release, each organisation's own row is also refreshed every 5 minutes, for a rolling update). While a rolling update runs, a server still on the old version may show the last poll as up to about an hour old.
- **Shared-table poller wake loop and durable new-mail notifications (KyPost database redesign, Part B; not used at runtime yet).** On the shared-table layout a mailbox stays due from any change until a clean pass that began after it settles it, so mail that commits late, changes during a pass, or arrives while the poller is restarting is never skipped and no position is kept in memory; work goes to a free worker at once, organisations take turns, the walk starts again from the oldest mailbox at least every 10 seconds so none waits behind new mail, and nothing is settled when the database cannot answer. A slow safety-net pass still visits every mailbox, about five hours a pass, never pausing more than a minute between mailboxes. A message's decision and its new-mail notification are now recorded together, so a worker that stops between them no longer loses the notification. A notification that one browser or phone did not get is tried again for that one only, for up to two hours, and never once the message was read, moved or deleted; it shows the message's sender and subject as they are when sent, and keeps no copy of them. A repeat reuses the same notification ID and web tag, and does not add a second entry to the queue that phones poll, so repeats never push out other messages' notifications. A worker checks before every phone or browser that no other worker has taken the notification over. A failure to record an import's sorting no longer counts as a clean pass.
- **Hosted MX IPv6 readiness.** The MX helper's DNS blocklist check can ask IPv6 lists by RFC 5782 nibble name (a per-list `ipv6` flag; `receiving dnsbl-check` asks such a list's `::ffff:7f00:2` test entry). No list is marked IPv6, so IPv6 peers stay unchecked until an IPv6 feed is approved (shared MX design, Owner decision 8). `TestMXProxyDualStack` proves the shared MX's `[::]:2525` socket hands IPv4 senders to Maddy as `PROXY TCP4` and IPv6 senders as `PROXY TCP6`, and that the per-peer cap counts an IPv6 /64 as one peer. The shared MX design gains the owner's IPv6 DNS checklist: PTR on both families before any A/AAAA, the exact records, and a forward-confirmed PTR check at step 10a.
- **Searching and opening encrypted mail takes much less CPU.** Recognising an encrypted message ran a slow pattern match over all of its text; it now looks for the start and end markers directly, with the same answer. In a test mailbox of 375 encrypted messages a search went from 1.9 s to 0.3 s. This applies to every install.
- **A lower object threshold no longer means one slow read after another (hosted only).** On an install that keeps larger message bodies in object storage, loading new inbox mail, searching, the conversation view and the mail poller now read up to four stored bodies at once instead of one at a time, within 8 MiB, and a server reads at most four large bodies at once. A read that stalls is asked again after about a second, and a server keeps its connections to the bucket open between reads. A message whose body cannot be read at the moment no longer empties the inbox page: it is listed without its body and asked for again on the next load, and a search fails on it only if it gets that far. A sent message's Sent copy is uploaded before the database transaction that files it, so a slow bucket no longer holds the mailbox's lock and a database connection. If the bucket refuses a write, nothing is stored and nothing is lost: received mail and the Sent copy stay queued and are stored on the retry. A `KYPOST_BODY_OBJECT_THRESHOLD` below 64 KiB is now an information line at start, not a warning. The default (128 KiB) and self-hosted installs are unchanged, and mail already stored stays where it is.
- **Native Android sign-in starts store nothing on the server.** `POST /api/auth/native/oidc/start` seals the flow (OIDC nonce, PKCE challenge, `SHA-256(keyring_pk)`, issued-at, an expiry of at most 18 minutes) under AES-256-GCM with a key derived from the replica-shared `PAIRING_SECRET`, bound to the callback URI, issuer and client, and returns it as the OAuth `state`, which the app already carries to the exchange. Nothing is written, so no number of networks can fill a table and block other sign-ins: the per-address flow ledger, network quotas, replica shares, table cap and reserve are gone. The start allows 300 a minute per IPv4 address or IPv6 /64 (was 20), in memory, as CPU protection only. `POST /api/auth/native/oidc/exchange` opens and checks the state (`404 flow_not_found` if it is tampered, foreign, expired or already used), and, only after KyIdentity has redeemed the code, records it spent once across replicas for the flow TTL. The exchange stays at 20 a minute and keyring binding at 10 a minute per credential. `sso_native_flows` is no longer written: rows an older replica stored are still exchanged until they expire and are deleted each minute; their address prefixes are blanked at upgrade, and the table refuses any prefix an older replica tries to write during a rolling deploy. No client change is needed.

### Added

- **A hosted server can name the iPhone app allowed to receive its sign-in callback.** Set `KY_APPLE_APP_ID` to serve Apple's association file. Off by default.
- **The server is ready for signing in on an iPhone (hosted only).** With `KY_APPLE_APP_ID` set, the native sign-in routes accept `platform: "ios"` and return to `/auth/ios/callback`. The iPhone appears as an iPhone in the device list and gets Apple notifications. Android and iPhone sign-in are switched on separately. The iPhone app itself does not use this yet.
- **Pushes to Android phones name the pairing they are for.** The push data carries the phone's own opaque device ID, so the app can drop a push that arrives after the phone was paired with another account. When a long sender or subject would exceed what Firebase takes, the preview is shortened to fit.
- **`kypost-server fence-restored-database` knows the progress file of stored-mail encryption.** It refused a database that held one, and every account whose stored mail was being encrypted has one. The file is kept; the encryption goes on from it. Not in any release.
- **`kypost-server fence-restored-database` makes a restored hosted database safe to start.** A hosted cell's database is restored by PostgreSQL's own backup, after which mail already sent was queued again and removed devices, sessions and permissions were valid again. The command, run with every KyPost process stopped, first only reports; with `--confirm <cell> --reason <text>` it stops queued mail, ends old sign-ins, devices and passwords, removes shared mailboxes' members and gateways (listed in the report as candidates: each is added again only once it is confirmed as valid today) and holds native mail until a staff administrator releases it. The release checks the data itself, not only the command's marker. It refuses beside any other database session (named by user, age and, if known, application), for another cell, on a table, document or key it does not know, and on a damaged address ledger. Until the command has finished, hosted KyPost refuses to start on a restored database: the database and the bucket hold a mark that goes up about every five minutes, and a database behind the bucket was restored. The receiving and maintenance commands that write to the database refuse there too. A running process checks that on every new database connection, so it does nothing on a database that is restored underneath it, and stops. A restore of less than about five minutes is not noticed. See [OPERATIONS.md](docs/OPERATIONS.md#after-restoring-a-hosted-database).
- **Sender names (server side).** Mail from your own primary address can carry a display name: by default the name from your sign-in, or one you choose (`GET|PUT /api/mail/sender-name`; "" sends the address only). Names are at most 64 characters, with no addresses, angle brackets, control or direction characters, and at least one visible character; zero-width joiners only between letters. On hosted mailboxes a new name passes the same reserved-name check as send-as labels. The sign-in name, and a name you chose, are checked again in the background at every sign-in, which never waits for it: a new or changed sign-in name is used only once approved (the address goes bare until then), a name refused later stops being used and Settings says so, and a check that cannot be reached keeps an approved name. Masked, plus-tagged and shared addresses never carry it. Mail the server builds in the clear gets it in From. Encrypted mail keeps the outer From bare; this now includes a send-as alias's display name, which earlier releases put outside the encryption. Client-built mail (`send-pgp`) may name only the primary address, with the current name, in signed mail. It carries one From and no `Sender` or `Resent-*` header, its `Reply-To` holds plain addresses, and From and Reply-To have no comment or group form; an encrypted message's outer From is exactly the bare address, as every released client writes it; its Sent and draft copies carry no name outside the encryption; a name changed meanwhile, or a name on an address that no longer carries it, answers a retryable `409 senderNameChanged` with the current name and address, and nothing is sent. `GET /api/mail/sender-name` answers that `address`, the one From that may carry the name. Scheduled and held mail keep the name they were composed with, unless that name has been refused since: then the message is not sent and returns to Drafts saying why. The longest allowed name beside the longest address now fits on one header line for mail servers. Background name checks run one at a time per account, a few at most across the server, and stop when the server shuts down. A check that answers after an account was erased no longer leaves a settings file behind. Automatic replies and forwarding are unchanged. The name is never logged. Saving it asks for your password or a KySignOn confirmation, like signatures, and puts a notice in your inbox. Rolling back to an earlier release drops the saved name the next time settings are saved there; mail then goes out with the address only.
- **A log line when native mailbox provisioning stays stuck.** A directory event is acknowledged once its desired state is stored, and the provisioning worker then creates the mailbox. If that keeps failing for 15 minutes, each worker pass now logs `native mailbox provisioning stuck` with how many accounts are waiting (`deferred`) and the oldest one's wait in seconds (`unhealthy_for_seconds`), never who they are. Until now only the individual retry errors were logged. The wait is counted from the first failure this process saw, so a restart starts it again.
- **Configurable object threshold for hosted message bodies.** `KYPOST_BODY_OBJECT_THRESHOLD` sets the smallest body a hosted (multi) install keeps in object storage: a whole number of bytes from 8 KiB to 4 MiB; unset or empty keeps 128 KiB as before. `0` or any other value refuses the start, and a self-hosted install refuses a non-empty value. Below 64 KiB the start logs a warning naming the 64 KiB billing floor and the bucket's 750 requests per second. It applies to bodies stored from then on; replicas should use one value, but one that differs only places new bodies differently, since every body is found through its own row. `kypost-server body-size-histogram`, which the hosted build runs, measures stored body sizes and models each candidate threshold (8 to 256 KiB): share moved, billable bytes, database bytes left, request rate and days until a 75 GB or 160 GB disk fills. It refuses bad flags before connecting, runs the database startup check (`dbbackend.Check`, which creates the `citext` extension and the catalog if missing), then measures in read-only transactions; a database error is reported without its text, which can name a mailbox, and fails rather than report a mailbox that changed mid-run as measured. It prints aggregates only and requires a `synthetic` or `real` corpus label. See [OPERATIONS.md](docs/OPERATIONS.md#body-size-histogram).
- **Shared-table threading tokens (KyPost database redesign, PR 4b; not used at runtime yet).** On the shared-table layout each stored message keeps its Message-ID, In-Reply-To and References as 16-byte keyed tokens derived from the organisation's data key, so the conversation listing groups mail without reading message bodies; the database holds no message IDs in clear in those columns. A key version can be advanced per mailbox; writers wait for an advance in progress, and a resumable backfill (found by one indexed query) rewrites older rows without waking the mail poller, so a listing that mixes versions groups exactly as header parsing does. Advancing the version changes the tokens only; it does not replace the organisation's data key. Deleting a message clears its tokens. Message IDs are now read the same way everywhere: as conversation grouping always read them (with or without `@`), with the domain's letters A-Z matched case-insensitively (other characters exactly), each ID at most 512 bytes and each message bounded (64 KiB of these headers, 64 parents, keeping In-Reply-To, the thread root and the newest References). A message whose stored body is confirmed lost or does not parse as mail is listed as a message without IDs instead of failing the listing or holding up the backfill; a temporary storage error is retried and never recorded as a loss, and a confirmed loss is logged once by IDs only. One conversations request lists all its folders at one key version, and on the shared-table layout a Sent folder that fails to list fails the request instead of silently dropping replies (IMAP accounts still skip a Sent folder that will not list). The backfill's mailbox list returns at most 1,000 mailboxes a call.
- **Shared-table background sweeps (KyPost database redesign, PR 3c; not used at runtime yet).** On the shared-table layout the background work finds what to do with one indexed query each, however many mailboxes there are: storage usage per organisation, mail waiting to be sent (including Sent copies still to be filed and delivery feedback still to be sent), expired message bodies, due snoozes and mailboxes with new mail, plus device and push routing by identifier. Receiving's expiry sweeps run through two database functions that can only remove what retention already allows. Out-of-office and relay feedback find the owning organisation of an address or relay message without seeing anything else. Message claims use the shared state store, and a shared-layout account without a local state directory now fails closed with an error naming it. A burst-and-idle benchmark checks 1,000 concurrent mailbox preparations and the idle query rate.
- **Shared-table sign-in and mailbox admission (KyPost database redesign, PR 3b; not used at runtime yet).** On the shared-table layout a session token or sign-in identity is resolved to its organisation and account by two narrow database functions that return nothing else and bind the request to that account alone, and only for a caller that proves it holds the server's capability key; the server cannot bind such a request to any other account, and a key that matches more than one record resolves to nothing. Request authentication then takes two database round trips, and mailbox admission takes one transaction with no per-mailbox state held in memory. Mailbox preparation during a directory-sync burst waits at most 3 seconds for its mailbox and then answers 503 with Retry-After. Platform documents (such as the domain set) are readable on the shared layout, but the runtime role cannot write them, nothing at a user, mailbox or pickup path counts as one, and document paths must be canonical (a plain-ASCII first segment). Replicas now compare the shared-layout capability key once it is provisioned, and on the shared layout a replica without it is refused.
- **Shared-table user-state store (KyPost database redesign, PR 3a; not used at runtime yet).** The per-user state store (poll checkpoints and settings, processed messages, sorting decisions and corrections, deferrals, snoozes, out-of-office replies, push subscriptions, pull notifications and native devices) now also works on the shared-table layout, opened only for an active user scope and with the same checks as today's store. Sorting decisions there sit in weekly partitions: a system function creates the coming weeks and drops whole weeks older than 30 days, and a second one removes the remaining expired rows in chunks, so expiry is exact at 30 days without scanning the table.
- **Shared-table mailbox store, rest of the port and retention (KyPost database redesign, PR 2b; not used at runtime yet).** The native outbox, junk reports, shared mailbox reads, import verdicts, export, incoming encryption, re-encryption, the body sweep and quota reads/changes now work on the shared-table layout too, with the same checks as today's store. On that layout the body sweep also removes, 30 days after deletion, a deleted message's remaining row with everything personal in it, and finished outgoing-mail records; only the delivery's opaque gateway ID and the message's folderless change events stay, so a late retry of that delivery is still recognized and not stored twice. Deleting a message there clears every personal field at once.
- **Shared-table mailbox store (KyPost database redesign, PR 2; not used at runtime yet).** The mailbox store can now keep mail in the shared-table layout: one `mailboxes` row per mailbox carries its message and change counters and its usage, kept by triggers; bodies sit apart from the listing rows (inline bodies LZ4-compressed), so flag changes rewrite no body and listings read no body; a body search skips OpenPGP-encrypted messages without fetching them (an "all" search still matches their headers) and fetches the other bodies of a page in batches of at most 8 MiB; preparing a mailbox is three inserts in one transaction. Label edits take the mailbox's write lock, so one racing a delivery never deadlocks. A trigger records which mailboxes changed so the poller can skip the rest. `KYPOST_BENCH_SHARED=1` runs the redesign's growth and backend-memory benchmarks. Nothing opens the layout until the cutover release.
- **Shared-table PostgreSQL foundation (KyPost database redesign, PR 1; not used at runtime yet).** `kypost-server shared-v2 provision --database-url-file <superuser URL file> --purge-verify-keys <file>` sets up a PostgreSQL 18 database for the coming shared-table layout: the `kypost_owner` / `kypost_sysfn` / `kypost` / `kypost_receiving` / `kypost_purge` roles (the runtime role cannot bypass row-level security and is held to 15 s idle-in-transaction, 30 s statement and 60 s transaction timeouts), the `kypost_mail`, `kypost_user_state` and `kypost_rls` schemas with forced row-level security bound to short-lived HMAC capabilities (`SECRET_DIR/rls-scope.key`), Ed25519-signed purge authorization, and least-privilege grants on the existing fixed schemas. `kypost-server shared-v2 check` proves, as the runtime role, that it is contained and that a forged capability is refused. Provisioning refuses a database that still holds per-user schemas, and this release's server refuses to open a provisioned database, so existing installs are unaffected. Data migration and cutover come in later releases.
- Shared MX host profile (hosted, multi-tenant only): `docker-compose.mx-host.yml`, a standalone host-network file with no published ports and a digest-pinned hosted image, plus `docker-compose.mx-host-feedback.yml`. A hosted MX now checks Maddy against `KYPOST_MADDY_SHA256` from the release pins; self-hosted receiving keeps the built-in 0.9.5 hash and refuses the variable. `receiving gateway list <id>` prints an ID's live pins and expiry, read-only. The MX proxy gives mailbox and feedback listeners separate session budgets and logs count-only admit, refuse and release lines; `scripts/mx-proxy-metrics.py` turns one window of them into node_exporter gauges and skips malformed lines. An MX host without the feedback listener renders no feedback partition.
- Hosted MX DNS blocklists (multi-tenant only): the MX helper looks up IPv4 senders on Barracuda BRBL and SpamCop SCBL. It refuses one before DATA only when both lists name it, and passes a single listing to the cell's Rspamd as `KRT_RBL_BRBL` or `KRT_RBL_SPAMCOP`. The lookups ask only the host's loopback resolver (`KYPOST_DNSBL_RESOLVER`, `127.0.0.1:53` in `docker-compose.mx-host.yml`), once per transaction at RCPT and again at accept. A failed lookup counts as not listed. Self-hosted receiving is unchanged.

### Fixed

- Capacity for shared office addresses: SSO sign-in starts (the sign-in route, the browser's domain-routing check and the email-first route) now have their own per-address limit, `KYPOST_SSO_START_PER_MINUTE` (default 300 a minute per IPv4 address or IPv6 /64, per replica), instead of sharing password login-params' 30, so an office of 200 behind one address signs in within a minute. Each address may hold at most twice that many sign-ins in flight and the server 20,000; past either, new starts get 429 or 503 with `Retry-After`, and no sign-in in flight is dropped (previously a full table stopped recording states and their callbacks were charged). The address is counted only as an in-memory rotating keyed hash. Password sign-in, native sign-on, the native exchange and keyring binding keep their limits.
- Native encrypted contact photos now share the address book transfer limits. Busy clients receive a retry interval.

- The replica proxy now allows 11 minutes for native encrypted address-book
  and photo requests, covering the server’s 10-minute upload deadline.

- Native PostgreSQL server and daemon startup refuse process pools below six connections before opening runtime stores (default 16 remains recommended). Restore-marker read failures now retain their storage cause and fail closed without claiming an actual restore hold; existing markers still block access.

### Security

- Store limiter keys as rotating hashes. Every per-address lockout and rate limit (sign-in, step-up, MFA confirm, device credentials, login-params, proof-of-work, MCP, WKD, push polls, SES and TLS-pin) keys on the in-memory `iphash` bucket token (IPv4, or IPv6 by its /64), which rotates every 24 hours. The PostgreSQL shared table no longer holds a SHA-256 of a client address, and the schema purges the windows earlier versions wrote. On PostgreSQL each replica hashes under its own key, so per-address windows count per replica; the instance sign-in budget and per-account lockouts stay shared.
- Slow down password guessing across servers per account. Ten failed sign-ins on one username, from any address and any replica, put that name's sign-in check at the hardest proof-of-work level for 15 minutes; the right password with that check still signs in, and unknown names behave the same. Step-up, MFA confirmation and password change count failures per session or paired device instead of per address.
- Expire the receiving probe budget's stored sending-server prefixes within 30 days, and sweep expired shared windows on SQLite too.

- Update the standalone IMAP module to golang.org/x/net v0.64.0 for GO-2026-7051 and GO-2026-7052. The server already used that version.

### Added

- Relay-profile DKIM signing: hosted cells sign relay mail with each sending domain's own key (custom domains included), so an outbound gateway such as `out1` needs no customer key; self-hosted relays opt in with `signDKIM:true`. Key rotation works as for direct delivery, and a hosted relay profile without signing holds mail instead of relaying it unsigned.

- Reserve masked relay code `7z` for the throwaway `uat-1` cell; retire the cell after UAT and never reassign its code. Document the unimplemented `77[a-z2-6]{2}` third tier (961 codes), reserving `777` prefixes for later; the parser is unchanged.

- Hosted MX: `receiving config --check-profile` checks the selected profile and limits offline before startup. `KYPOST_RECEIVING_PROFILE` is now **required** on a hosted MX host (`KYPOST_RECEIVING_REMOTE` set), `16gib` or `8gib`; unset refuses startup. `docker-compose.mx.yml` sets `16gib`, so Compose installs are unaffected, but a `16gib` host's limits are now exact too (an explicit value above 64 sessions, 8 per peer, 6,000 or 600 a minute is refused). Self-hosted single-tenant installs ignore it. `KYPOST_RECEIVING_PROFILE=8gib` selects a second qualified profile for an 8 GiB host (Compose: add `docker-compose.mx-8gib.yml`, which pairs it with the 6 GiB no-swap container limit; 24 sessions, 4 per peer, 2,250 messages a minute, 225 per peer); a session or transaction limit below or above the profile is refused at startup, and an unknown profile refuses it too. The `8gib` profile is [unproven](docs/RECEIVING_SETUP.md#hosted-mx-sizing) until a real-path run under a 6 GiB cgroup.
- Mark as Spam and Not Spam for signed native mail, personal Junk senders in Settings and a separate report grant for shared mailboxes. Batch actions and historical mail support folder moves only. Shared members who lose the report grant can still withdraw their own report from Junk. Unavailable mailboxes and permanent peer rejections no longer block unrelated reports.
- Hosted cells attribute internal complaints to the original direct delivery. Before enabling a second cell, [provision the dedicated peer listener, pins and encryption keys](docs/RECEIVING_SETUP.md#cell-complaints). Database changes are additive. Keep all replicas on the same version while enabling the new routes.
- **Hosted native Android keyring sign-in (Wave 3 server routes).** Multi-tenant installs now expose `POST /api/auth/native/oidc/{start,exchange}`, fail-closed `GET /auth/android/callback` (strict SHA-256 CSP, clears `#kh=`, sets no session), and `GET /.well-known/assetlinks.json` (served from `KY_ANDROID_ASSETLINKS_JSON` in hosted multi-tenant mode, 404 otherwise; hosted/multi startups refuse invalid values). Pending flows (`sso_native_flows`, 18-minute TTL, storing only `SHA-256(keyring_pk)`) enforce hierarchical prefix quotas (IPv4 `/32` 100 / `/24` 500; IPv6 `/64` 100 / `/56` 400 / `/48` 1,000; 20/min per leaf on start and exchange) with fair eviction at 10,000 rows and a 60-second age floor. Exchange mints a paired native SSO device (`X-Kypost-Device-Id` / `X-Kypost-Device-Secret`, 14-day idle renewed on use / 30-day hard cap) plus a narrow 5-minute `Authorization: Bearer kyp_setup_…` token accepted only on `POST /api/auth/sso/keyring-binding` (10/min per credential) and the insert-only two-stage `POST /api/pgp/identity/{client,pqc}` first key write. Back-channel logout, SSO config changes, and device removal revoke native SSO devices and record 100-day tombstones (`revoked_native_devices`) so verified requests distinguish `401 device_revoked` vs `401 session_expired` vs generic `401` (and `503` on database or SSO-storage faults). Self-hosted installs and legacy paired devices are unchanged (404 on native routes).

- **Signatures and the out-of-office reply need a step-up, and a change is noticed.** `PUT /api/mail/signatures` and `PUT /api/mail/out-of-office` now take the account password (`authSecret`) or, for a KySignOn session, an action-bound KySignOn confirmation, because both put the user's words into mail other people receive. The inbox's one-click Turn off still needs none, but only while it changes nothing else. A change is queued with the save (coalesced to one pending notice per setting kind, keeping the newest change time) and delivered to the user's own inbox, retrying for up to 7 days and logging an error if it expires undelivered. AI agents may only turn the reply off (enabling it or changing its period, time zone or text is done in KyPost). The settings pages ask for the password when needed.
- **Hosted mail feedback.** A configured cell signs native direct and Krotri-to-Krotri deliveries with its own feedback DKIM key. Its MX accepts authenticated bounce and complaint reports for that cell and rejects reports over 256 KiB with a warning. See [hosted enrollment](docs/DIRECT_DELIVERY.md#hosted-per-cell-enrollment).
- **Receiving receipts.** Hosted key rotation commits the old key's verification cutoff before deleting its seed and retries incomplete cleanup. Hosted verification requires a direct database login, and single-container installations can verify receipts using their local key. Incoming encryption can read near-limit stamped copies. An upgrade can resume unfinished deliveries whose existing mailbox copy contains a legacy inbound receipt header.
- **Hosted Mail web app: key-page protections.** The hosted (Krotri) web app is one script and one stylesheet, each with a SHA-384 `integrity` attribute, and the hosted server sends `Integrity-Policy: blocked-destinations=(script)` with the app page, so the browser refuses any script without a matching hash. The OpenPGP WebAssembly module is checked against a SHA-384 in that script before it runs. Every hosted page footer says "Code not verified: you're trusting Krotri's server for this page." The one-time pickup page for client-sealed messages and the KySignOn confirmation page get the same pinned script, policy and notice, and the hosted build refuses `CAPTCHA_PROVIDER=turnstile`, whose script cannot be pinned. The hosted first load is larger because it no longer code-splits. Self-hosted builds are unchanged.
- **KySignOn step-ups need a second factor.** Every action confirmed through KySignOn (PGP identity create, replace and delete, AI agent tokens, device pairing, the Security page gate, admin and backup actions) now asks KyIdentity for `acr_values=urn:kysignon:acr:mfa` and accepts only a sign-in that proved a passkey, authenticator code or push approval. A fresh password alone, or a recovery code, is refused. A KySignOn user with no second factor must enrol one in KyIdentity first. Password accounts and other SSO providers keep confirming with the account password. KySignOn is now detected by the MFA ACR in its discovery document.
- **Hosted mail encryption sets itself up from the suite keyring.** A hosted member signs in with a browser-made X-Wing key (POST only, never in a URL); KyIdentity hands the browser the mail subkey in the URL fragment, and the browser wraps the OpenPGP keyring under it as `keyring/1` envelopes. On first open the browser writes the v4 identity and then the v6 post-quantum certificate (`wrapped` and `recoveryEnvelope` over both) under a 60-second, single-use allowance the server grants only for a handoff KyIdentity proved it delivered; no passphrase, recovery file or import remains for hosted members, and a failure between the two writes leaves the session on a retry-only `/setup/encryption`. New: `POST /api/auth/sso/keyring-binding`, a `keyring` scope in `/api/auth/me`, and `aad` on the WASM `xwingSeal`/`xwingOpen`. Self-hosted installs are unchanged. See `docs/E2E_PGP.md`, "Hosted keyring".
- **Hosted accounts send only as their account address.** Send-as create and confirm answer 403 in multi-tenant mode, and sending (immediate or scheduled) refuses any other From, even if a verified alias record is present. A hosted verified alias cannot exist, because verifying one needs the user's own SMTP. Self-hosted is unchanged.
- **Booking mail from a fixed template for an end-to-end encrypted KyCalendar.** `POST /api/calendar/booking/sealed` sends the confirm, reschedule and cancel mail for a hosted booking page. The visitor's browser seals only their name, note and manage link to KyPost's sending key. KyPost checks those against the booking and writes the whole message from its own template, so a booking page can't make it send anything else. A KyMessages guest link is added only when it matches the cell's console, which is named in the sending-keys file's new `rooms` map. Sealed-send handling applies: opened in memory only, one send per message ID, no Sent copy, nothing readable after expiry, and the paid-org and quota rules. See `docs/calendar-sealed-send.md` section 5.
- **Sealed calendar invitations from an end-to-end encrypted KyCalendar.** `POST /api/calendar/itip/sealed` takes an invitation the organizer's client sealed to KyPost's sending key, opens it in memory only and sends it once per message ID, from the user's own address, with no Sent copy. From a native mailbox it goes through the outbox under the usual checks, and an unfinished job is ended and compacted within five minutes of the payload's expiry (at most 24 hours), even while its org is suspended. Hosted orgs that haven't paid send these only to Krotri. Off unless `KYPOST_CALENDAR_SENDING_KEYS_FILE` names the sending keys; a set but unusable file refuses startup. See `docs/calendar-sealed-send.md`.
- **Step-up window closes itself; the setup card says why a mailbox is missing.** The KySignOn confirmation page is styled and closes through a same-origin script (`/stepup-done.js`). `GET /api/pgp/bootstrap` adds `mailbox` (`ready`, `pending`, `none`, `administrator`, `unavailable`); an older server omits it, so clients treat it as `pending`.
- **Direct FCM push, and a relay-free hosted build.** `KYPOST_FCM_SERVICE_ACCOUNT_FILE` names a Firebase service-account key; with it set, Android pushes go straight to FCM HTTP v1 with the relay's exact data-only message (messaging scope only, access token cached per replica, RSA keys under 2048 bits refused, `404 UNREGISTERED` removes the device), limited to 300 per org per hour and 20,000 per install per day across replicas. The hosted build refuses `PUSH_RELAY_URL` and `APNS_RELAY_URL`, so hosted push is direct or none. Unset, nothing changes: self-hosted servers keep the Cloudflare relays. See `docs/CLIENTS-AND-PUSH.md`.
- **Invitations for an end-to-end encrypted KyCalendar.** When the recipient's KyCalendar has an inbox key, an invitation that arrives by mail reaches it sealed to that key, with only the times, recurrence, organizer, attendees and their scheduling status readable beside it. If the account hasn't set up KyCalendar yet, KyPost holds the invitation for up to 30 days, encrypted at rest, and delivers it when KyCalendar says the account enrolled (`POST /api/calendar/enrolled`). If 30 days pass first, the recipient gets a message in their inbox saying which sender's invitation couldn't be added; an address with unusual characters is named by its domain only. One sending domain can hold at most 20 of a user's 200 places, and 2 of its 8 MiB, and a full queue tells the recipient at most once a day. A KyCalendar without end-to-end encryption still gets the invitation as before; once a KyCalendar has answered the new inbox-key route, only an explicit `e2ee_off` answer switches back to plaintext (remembered in `kycalendar-e2ee.json` in the config directory). See `docs/calendar-sealed-send.md` section 4.
- **Krotri footer line; ky-ui 0.19.1.** The hosted (Krotri) build's footer now reads "Krotri, built on Ky Technologies." instead of naming the operating company. The Ky build, legal links and legal pages are unchanged.
- **Brand gallery in CI for both builds; ky-ui 0.19.0 profiles (ky-launch#11).** The vendored and backend brand profiles now name their flavour (`ky`, `krotri`) instead of `zentri`; nothing user-visible changes. `frontend/browser/brand.spec.mjs` checks and screenshots sign-in, inbox and Appearance for the Ky and Krotri builds (title, operator line, own theme pair and default), uploaded as the `brand-gallery` artifact.

- Hosted outside sending unlocks for every org member after the first completed payment, with a seven-day10-message/hour,50-outside-recipient/day ramp. Outside limits then remain10/50 for Personal/Couple/Family or rise to30/200 for Business, beneath unchanged overall limits. Krotri destinations remain available; mixed lists are refused explicitly without partial sending. Compose keeps refused drafts and links to billing. Hosted messages cap at100 recipients (self-hosted500); an operator-only500/day cell-wide outside budget durably queues/retries (a message larger than the whole budget is refused, not queued) with staff metrics and80/100-percent warnings. Each public sending IP must belong to exactly one cell, so the cell aggregate also bounds that IP; a second cell needs a different IP. Operators must compare all cell allocations/routes and qualify receiver-observed SMTP sources before rollout; local tests do not prove live ownership. Receiving and self-hosted billing behavior are unchanged.
- The private hosted build (`-tags kyhosted`) now accepts only the Krotri identity provider, `https://id.krotri.app` and the qualification cell `https://id.staging.krotri.app`, matching KyIdentity. The old Zentri issuers are refused. Public and end-to-end test builds are unchanged.
- Sending suppressions, account/org/cell pauses, management APIs and retention no longer depend on SES configuration. Native direct mail can bind an explicit source IP and feedback domain; server-stamped per-recipient attribution and enrolled, DKIM-authenticated DSN/ARF intake feed the existing policy. Historical records, strict TLS and uncertain-delivery safeguards are retained. Public delivery and provider enrollment still require operator qualification.

- Outbound safety checks for native mail, required in hosted builds and off by default when self-hosted. Mail to outside recipients can't carry files (share them with Drive), opaque end-to-end mail to them is capped at 1 MB, and plaintext is scored by a private Rspamd before it enters the outbox. Spam refusals count toward the account pause. A scanner outage queues mail rather than sending it unchecked. Hosted accounts can't add files at all until the first-payment signal is wired in. See `docs/OUTBOUND_SCANNING.md`.

- The private hosted image gets the Krotri Mail web app. The Dockerfile's frontend stage takes a `KY_BRAND` build argument, which is empty (KyPost) in every public build, and the hosted pipeline sets it to `krotri`. A hosted server refuses to start with any other web app. Public images are checked to serve KyPost. Self-hosted installs need no change.

- The public build is KyPost again: page title, install name, notifications and server mail name KyPost, and new encrypted mail carries `[Encrypted] Email Sent by KyPost`. Only our private hosted build is Krotri Mail. Either build recognises both encrypted placeholders. The theme picker follows ky-ui 0.17.0: Keystone replaces Ocean and Damson replaces Ky, and a saved Ocean or Ky choice moves to its replacement.

- Update the lint minimatch override to 11.0.8 and the push Worker ws overrides to 8.23.1 for published dependency advisories. Prepare application version 0.6.2; no account, key, database or configuration migration is required.
- The web reader now explains whether a message was end-to-end encrypted by the sender or encrypted on arrival. Older mail with uncertain origins keeps a generic encrypted indicator. The hosted arrival marker stays inside the ciphertext.

- Hosted Mail settings support organization-wide sender blocks with account-holder approval through a configured customer portal. Matching new deliveries to org mailboxes are silently discarded; other orgs are unaffected. The feature remains off until the portal is configured.
- Hosted receiving: a slow SMTP sender cannot renew its connection indefinitely, and key holds, recipient admission and mailbox imports count against the recipient org’s shared PostgreSQL budget. The hosted MX profile now has a 14 GiB no-swap limit; use a 16 GiB host. Self-hosted receiving is unchanged.
- Hosted MX: an unreachable recipient cell is deferred at `RCPT TO`. The message body goes only to cells for accepted recipients, and replaying the same internal transaction does not deliver twice. Single-tenant reception is unchanged.
- Hosted incoming mail now applies Junk, mailbox rules and classification before encryption. Out-of-office can answer newly sealed mail with a valid From-aligned DKIM signature without copying the original subject or body.

- Deleting, archiving, moving or marking many messages on the web is fast. The selected rows leave the list at once and come back with a message if the server refuses. On an IMAP account the server now sends one command for the whole selection instead of two to five per message: 20 deletes at 30 ms to the mail server took 1.4 s and now take about 0.14 s. A native mailbox checks access once per request instead of once per message.
- Multi-tenant mode (test build only): `receiving init` now works on a replica. It reads the PostgreSQL-held accounts as `receiving serve` does, and running it again, or after a crash halfway, reuses the cell's buffer. A replica with fresh local state recreates its owner-only receiving directory once init has run. Before then, startup with receiving on refuses and names `receiving init` (Run 6a P3).

- Every image is also published without Ollama, as `-slim` tags (`:main-slim`, `:<version>-slim`, `:stable-slim`): about 400 MB unpacked instead of about 4.3 GB, with the same signing, attestation and SBOM. Existing tags keep Ollama, so upgrades change nothing. Without Ollama, and with `OLLAMA_BASE_URL` on loopback, AI sorting is off instead of failing against the missing Ollama, and Server → Application → AI sorting says what the server can sort with.
- Mobile sync: `GET /api/inbox?present=<id>,...` reports which of those messages are still in the mailbox. A phone could otherwise never learn that older mail it had paged in, or that newer mail pushed out of its sync window, was deleted or moved on the web.
- The web app is now Krotri Mail. Names come from ky-ui 0.15.0's `brand.json`: the page title, install name ("Mail" under the icon), sign-in, About ("Built on Ky Technologies."), push and test-notification titles, the send-as, self-probe and forwarding confirmation mail, and the CardDAV book. New encrypted mail carries the outer subject "[Encrypted] Email sent by Krotri Mail"; mail with the old "[Encrypted] Email Sent by KyPost" subject reads as before. Suite apps show as Krotri Drive, Calendar, Chat and Account in user-facing copy. The server, its admin panel, headers, environment variables, TOTP issuer and backup name and identity stay Ky. `npm test` runs ky-ui's `check-brand` against `brand-allow.txt`.

- PostgreSQL: unrelated hosted orgs no longer share an exclusive writer lock for send-quota checks. Session creation, SES feedback, and receiving settlement also use narrower locks; the shared buffer limits and global revocation and purge gates stay serialized.

- Self-hosted SSO keeps the password form and manual sign-on link when KyIdentity has no suite email domains or its domain list is unavailable. Hosted sign-in still opens SSO directly.

- On PostgreSQL account stores, retries wait for in-flight account writes before rechecking the last-active-admin rule. If the retry budget runs out, the API reports account update contention, not a credential verification backlog.

- Multi-tenant mode (test build only): KyPost runs on a versioned bucket that ignores conditional writes, as Hetzner Object Storage does. Message bodies are written with a plain PUT under fresh random keys; the database receipt decides "already stored", and every read checks the row's size and SHA-256. The start probe no longer needs `If-None-Match`; it checks put, read back, a delete marker over the kept version and erasure, and refuses an unversioned bucket. CI's S3 fixture is now MinIO with a versioned and an unversioned bucket.
- Qualified self-hosted forwarding now supports copy-only filter and Sieve redirects, shows 30-day outcomes, and restores saved settings without rearming old mail or backing up queued copies.

- Add opt-in [automatic forwarding](docs/FORWARDING.md) for qualified dedicated local SMTP installations, with separate destination verification, encrypted dispatch, acceptance-only no-copy settlement and authenticated relay feedback. Hosted forwarding remains off.
- Web: native mail users can block an exact sender address or domain from the reader, review 30 days of drop counts and unblock in Settings → Mail. Matching future mail to their own personal mailboxes is discarded without a bounce. Shared mailboxes and the installation-wide block controls are unchanged.
- Multi-tenant mode (test build only): every send, out-of-office replies included, passes one admission that charges the account and its org together, on the database's clock. Accounts send at most 20 messages an hour and 100 recipients a day, which an override can lower but not raise, and an org without send caps gets 200 and 1,000. Out-of-office "internal" text goes only to senders in the replier's own org.
- Add SES bounce and complaint handling, off unless `KYPOST_SES_SNS_TOPIC_ARN` and `KYPOST_SES_CONFIGURATION_SET` (the cell's own topic and configuration set) are set. A verified SNS endpoint (`POST /api/ses/sns`) maps each bounce or complaint to the sending account through the SES message ID from the relay's `250` reply. Hard bounces and complaints go on that account's suppression list, and every send path refuses suppressed addresses. An account above 2% hard bounces, or 0.1% complaints from at least two distinct recipients, over 30 days and at least 50 recipients, is paused until an admin lifts it with step-up; org and cell breakers pause on the org's and the cell's totals. Notices from another cell's configuration set are dropped unstored. Users see their list and remove bounce entries; staff remove complaints. Add `KYPOST_SEND_MESSAGES_PER_HOUR` and `KYPOST_SEND_RECIPIENTS_PER_DAY` to set the install-wide send quota from the environment (the hosted install: 20 and 100).
- Multi-tenant mode (test build only): an account without a key keeps no plaintext in its mailbox rows. Its received and imported mail goes to object storage whatever its size, and the subject column is sealed, both under the org data key. Clients see the same subject and body as before.
- Encrypt native incoming mail before it is stored. Every received, released or imported message for an account with a usable key is sealed to that key before the mailbox row or object body is written, on every receiving path and for mbox/EML/IMAP imports; there is no user opt-out, and the admin Encrypt incoming mail policy now defaults to Required (Off stores mail as received). The receiving buffer zeroes payloads after import (SQLite `secure_delete` and WAL truncation). Mail for an account without a key is stored as received and encrypted by a resumable background sweep once a key exists. Mail too large to store encrypted is quarantined. Encrypted users lose server-side body search, previews, body caching and KyCalendar invitation forwarding for new mail. See [incoming mail encryption](docs/E2E_PGP.md#native-mail-encrypted-at-import-required).
- Multi-tenant runtime wiring (test build only; release builds and public images still refuse multi mode): each mailbox's large bodies go to object storage under its org's cell and per-org key, created only under the account owner guard; the deployment's object store backs the purge; an hourly elected sweep runs the deleted-body cleanup; hosted masked addresses carry their cell's relay region code for MX routing. The suite's e2e cells use throwaway test relay codes in kye2e builds only.
- CI: the cell promotion rehearsal waits for PostgreSQL over TCP. The image's first start runs a temporary server on the Unix socket only, then restarts it, so the socket readiness check could pass just before the socket disappeared.
- Offer X25519MLKEM768 on inbound SMTP STARTTLS: the pinned Maddy 0.9.5 build turns Go's hybrid off (`tlsmlkem=0`), so `start-receiving.sh` turns it back on, keeping any operator `GODEBUG` such as `fips140=on`. Classical senders still connect. Cap the hosted MX container at its measured 768 MiB with no swap.
- Multi-tenant fairness on shared capacity (not startable yet; ordinary installs are unchanged). One org's requests hold at most half of the database transaction and fence slots; a request that cannot get a connection or its share within 10 s is answered 503 with `Retry-After`; every statement has a 60 s timeout unless the database URL sets its own. The hosted MX host defaults to 64 sessions (8 per IP) and 6,000 messages a minute (600 per IP), and its container limits are raised to an estimate for that profile. In the cell's receiving buffer one org holds at most half of the records and bytes, staged deliveries that never sent DATA expire after an hour, and tombstones after 30 days.
- Add Spec A P4 browser upgrades: generate an unprotected category-3 v6 certificate alongside the active v4 identity, save a complete v2 password/recovery keyring, and require every paired device to confirm v6 capability and the current X-Wing ring before new stored mail uses v6. Split encrypted deliveries by certificate version and PQ capability, keep each Bcc isolated, and mark classical recipients in compose **Not quantum-safe**. Public v4 publication and existing stored mail remain unchanged.
- Add Spec A P3 reads: OpenPGP v6 and RFC 9980 reader compatibility in the server/browser (server key admission stays category 3), v1/v2 keyrings with v4/v6 active slots, 512 KiB sealed envelopes and 2 MiB recovery files. Track device `openpgp` codecs on enrollment-key and enrollment-state, including already-enrolled upgrades, with additive SQLite/PostgreSQL migration and inventory exposure. Preserve v4 generation/outbound defaults and release multi-tenant refusal.
- Bound uncompressed browser-decrypted plaintext as well as decompressed packets; repeat WASM rebuilds now replace the toolchain's read-only runtime copy safely.

- Add post-quantum device enrollment v6 (X-Wing HPKE, KEM 0x647A) and SAS v2 in the server and browser. Keep v4/v5 delivery and opening for P-256 devices while native clients upgrade; validate full X-Wing keys and encapsulation sizes. No existing identity or mail is rewritten.

- Let a hosted MX host (not startable yet) forward relay-domain mail to the cell its region code names, over the pinned receiving transport. A message to several cells is answered `250` only when every cell holding recipients committed it, and `451` otherwise. Ordinary installs and single-cell MX hosts are unchanged.
- Add the masked relay region code table and the cell disaster-recovery runbook ([CELL-RECOVERY.md](docs/CELL-RECOVERY.md)), rehearsed in CI on throwaway containers. A multi-tenant start (not startable yet) now refuses a cell without a region code; no cell has one until the launch cells are named. Ordinary installs are unchanged.
- CI: the PostgreSQL 17 → 18 test reads each log whole before matching it. Piping a live log into `grep -q` could fail a check whose marker was there (SIGPIPE under `pipefail`); a self-test without Docker now covers that.
- Refuse a new OpenPGP key unless it is a v4 Ed25519/Curve25519 or RSA-2048+ key (ML-KEM-768+X25519 subkeys allowed) or a v6 Ed25519/X25519 or ML-DSA-65+Ed25519 / ML-KEM-768+X25519 key, on every way a key enters: identity upload, contacts, vCard and CardDAV, WKD, the keyserver and Autocrypt. The error names the algorithm; stored keys keep working. See [key strength](docs/STRONG-CRYPTO.md).
- Send a minimal Autocrypt key (the From User ID and the current encryption subkey), and neither send nor read an Autocrypt header over 10 KiB.
- Add shared OpenPGP v6 and post-quantum (RFC 9980) test fixtures in `testdata/openpgp-v6/`, and pin incoming encryption to v4 keys byte for byte. No user's keys or mail change.
- Fix the enrollment code length (14 characters, 70 bits) and the advertised envelope versions in the device-enrollment contract.
- Add the `kye2e` end-to-end test build gate: only a binary built with `-tags kye2e` (the suite end-to-end run, which also accepts only a `.test` issuer) passes the multi-tenant startup refusal. CI and the publish workflows now fail on an image built with that tag or one that starts in multi-tenant mode. Every release build still refuses multi-tenant mode.
- Add `KY_CELLS`, the KyIdentity home regions a multi-tenant deployment serves (not startable yet). A multi-tenant server caches only its own cells' orgs and answers an org of another cell as an unknown one everywhere; directory events for it are refused, and those for an org not yet polled wait for the next poll. Replicas must agree on `KY_CELLS`. Ordinary installs are unchanged and refuse the variable.
- Contacts hold one v4 and one v6 OpenPGP key, each with its own pin and source (`pgpKeyV6*`). A correspondent adding a v6 key no longer reads as a key change; a different v4 key still does. Old contacts read unchanged. WKD lookups read every certificate in the answer and prefer v6 post-quantum, then v4 with an ML-KEM subkey, then v4. `recipients/resolve` and `recipients/check` report each recipient's `capability` (`pq`, `v6`, `v4`); mail is still encrypted to the v4 key. Opening a message checks only the sender's keys, and contact key fingerprints are cached by key bytes.
- Move the Reading pane setting from Settings → Mail to Settings → Appearance.
- Shared-mailbox members can read new mail sealed to their key through the multi-tenant API. Membership does not grant backlog access or owner actions.
- In table mode (not startable yet), skip the one-host boot-ID and volume-ID checks and refuse to start instead while any store still lives on the host's disk; refuse a plain listener, a database URL without `sslmode=verify-full` or with unbounded dead-connection keepalives off loopback, cleartext Ollama, push relays or KyIdentity, and `ALLOW_INSECURE_SMTP`. Ordinary installs are unchanged.
- Move the replica overlay's database to PostgreSQL 18. An install on 17 moves by itself on the next `up`: a one-shot dumps the 17 volume, which is kept for rollback, and 18 restores it once before starting. Needs about twice the data in free space; see [PostgreSQL 18](docs/RUNNING.md#postgresql-18). CI now tests on PostgreSQL 18.
- CI now runs the poller and health tests on PostgreSQL, and fails when a package whose tests use the database is left out of the PostgreSQL job. The quiet-mailbox tests now check that PostgreSQL mailboxes are polled on every pass, as documented, instead of expecting the SQLite-only skip.
- Share the proof-of-work escalation across table-mode replicas, and run one mail import or export per organization at a time across replicas on a multi-tenant server. Single installs are unchanged.
- In table mode, claim each incoming message across hosts before the poller works on it, so a daemon resuming after a freeze and the new owner never both label, record and push one message; the own-address send-as probe is mailed once. Ordinary installs are unchanged.
- Release PostgreSQL named locks (`backup-run`, daemon roles, pairing, replica config) with an explicit unlock before closing their session, so a backup straight after another is no longer refused as already in progress while the server reaps the old session.
- Count the MFA push, send-as and KyPulse confirmation, notification test, relay check, deliverability, proof-of-work challenge and login-parameter meters once across replicas in table mode; ordinary installs keep them per process.
- Require every key to be provisioned in table mode: startup names a missing key, nothing creates one at runtime, each host's key files are compared against the deployment's record by digest, and a re-pin on one host replaces another host's stale `recovery.pub` from the sealed record. Ordinary installs still create keys on first use.
- Replace the table-mode domain, directory, per-user settings, receiving-quota and mailbox-preparation file locks with PostgreSQL fences shared across hosts, held on one session per request; a fenced masked-address save now refuses settings changed since its read. Ordinary installs keep their file locks.

- Preserve a scheduled message's quota/held reason when either database-clock read fails; keep its sealed contents and database retry delay intact.

- Use database statement time for table-mode outbox retry backoff, claim admission and discovery; preserve immutable claims, retry limits, ordinary-mode timing and hosted startup gates.

- Stop table-mode outbox enqueue/completion from depending on a host-local idle lock; preserve shared claim/Sent fencing and ordinary single-mode hints.
- Fence table-mode backup operations across hosts with ownership probing and bounded busy refusal; preserve ordinary-mode file locking and existing run/pin guards.

- Serialize table-mode SSO settings saves with authority commits across hosts, propagate fence ownership context and refuse unreadable authority; preserve ordinary file behavior and hosted startup gates.

- Refuse table-mode local backup copies and select table/account authority before backup CLI operations; retain sealed export, scheduler backoff, historical-account safety and hosted startup refusal.

- Keep table-mode photo cleanup from deleting a newly referenced photo and refuse contact publication after pending bytes were swept; preserve ordinary file behavior and hosted startup gates.

- Base hosted receiving import leases on database time so a replica clock cannot steal a live mailbox lease; keep multi startup gated.
- Fence table-mode directory deletion with atomic catalog tombstones and stale schema-writer refusal; keep normal single-mode removal and hosted startup gates.

- Preserve the staff-org customer-cache exemption behind org fences, scope table recovery identities by issuer, and refuse historical file accounts before a table authority switch until explicit offline migration.

- Keep signed directory subjects behind org admission before helper dispatch. Row-writer transactions retain requested/server isolation; deterministic overlapping-admin and foreign-org MFA/update regressions cover the boundaries.

- Multi-host accounts (MH3): table-mode account rows, issuer-scoped uniqueness, fresh snapshot reads, bounded serializable mutations, document owner-row guards and late-member purge rechecks. Account backup/restore stays in `volumes.db`; ordinary single-tenant files and hosted startup refusal remain unchanged.

- Multi-host document groundwork (MH2): catalogued `volumes.db`, per-org sealed per-user documents/photos, CAS store adapters, owner-based purge and authenticated sealed restore. Table-mode documents have the owner's 64 MiB cap; oversized files will refuse the later migration. Ordinary single-tenant files remain unchanged, and hosted startup remains refused while the remaining multi-host/region/object-storage gates are built.

- Hosted incoming mail: reserve every organisation's DATA copies atomically against its cached pool/grace budget, including concurrent deliveries to different mailboxes. RCPT and accepted replays do not spend storage headroom.

- Hosted org storage: reserve cached headroom atomically for each new write, without rescanning mailboxes or photos per imported message. Periodic reports read only the org's member mailboxes and preserve concurrent reservations; deletions release room at the next report.

- Native device hardening: multi-mode registrations use server-minted IDs, retaining an owner’s existing ID only after device-secret verification. Single-mode ID compatibility is preserved. Failed device authentication uses a uniform source-address budget.
- Directory sync: hosted mailbox allocation uses the separate `type:"mailbox"` email on a suite-listed, locally proven domain; profiles without it remain pending. Single-mode primary-email selection is unchanged. Signed `user.mfa_reset` events now revoke sessions and application credentials through the existing directory ordering and org-binding checks. The post-cleanup token fence also rejects same-second and accepted clock-skewed pre-reset tokens.

- Web app accessibility: the compose To, Cc and Bcc fields are now combobox fields (Base UI): screen readers announce the suggestions and the highlighted one, Backspace in an empty field (or on a chip reached with Left) removes a recipient, and typing, comma/semicolon, Tab and Enter work as before. Settings tabs (Mail, Email Labels, Server, Diagnostics, Account) move with the arrow keys and open on Enter or Space, and each section is named by its tab. The inbox and contact page buttons are page navigation (the current page is marked) rather than tabs. Adds the `@base-ui/react` 1.9.0 dependency (about 45 kB gzipped on the main bundle).
- `KYPOST_TENANCY` (default `single`) and `KYPOST_STAFF_ORG_ID` are read at startup for the coming hosted mode. `multi` is refused, as is a staff org set without it; a self-hosted install writes nothing new and upgrades unchanged ([configuration](docs/CONFIGURATION.md)).
- **Replicas on one host (PostgreSQL).** `docker-compose.replicas.yml` runs several KyPost containers on one Docker host, sharing the three data volumes and one PostgreSQL behind HAProxy, so one can restart or be killed without an outage (an upgrade stops every replica: a short full outage, 14–21 s measured). Sessions, one-time sign-in steps, lockouts, replay guards and mail-import links, grants and status are shared through the database; the daemon's loops, the API's sweepers and outbox recovery run on one replica at a time. This is restart continuity, not database or host high availability. Maddy receiving stays single-container. `update-host.sh` refuses replicas and names the upgrade commands. See [Replicas on one host](docs/RUNNING.md#replicas-on-one-host).
- New `GET /livez` and `GET /readyz`. At shutdown `/readyz` turns 503 first and new backups, drills and exports are refused; on PostgreSQL the API keeps serving 5 more seconds. Every ordinary request now answers `503 {"code":"request_timeout"}` at 14 seconds instead of waiting on a hung database; mail, import, export, backup and other long routes keep their budgets (the proxy timeouts are in RUNNING.md). A database error on a session lookup is now `503 {"code":"unavailable"}` (DAV and MCP add `Retry-After`) instead of signing the user out, and the web app shows "KyPost is temporarily unavailable" with Try again. An undecidable KyCalendar or suite-pair replay check is now 503 instead of a bad-signature 401.
- `migrate-to-postgres` checks every table's content digest before it commits, has `--check`, refuses while KyPost runs (a new `server-instance.lock` in `STATE_DIR`), refuses a database URL on the command line, and keeps its working copies in `STATE_DIR/backup-scratch`. A PostgreSQL restore clears the old deployment's sessions and replica records.
- **Upgrade impact.** A new `$SECRET_DIR/imap-import.key` (created at the first IMAP import, on SQLite too) seals a provider password between the folder listing and the start; sealed backups include it. Secret keys, the VAPID key and the first `admin.env` are now created exclusively (racing processes keep one file; no change for one container). supervisord's socket and pid file move from `/kypost/state` to `/run/kypost` inside the container. The entrypoint no longer re-owns a data root that is already `kypost:kypost` 0700. On PostgreSQL every start now writes `replica-volume.id` into `/kypost/config`, `/kypost/private` and `/kypost/state` and records a fingerprint of the shared settings, and refuses: another host's or volume set's replica, `KYPOST_NATIVE_RECEIVER`, a proof-of-work key it cannot keep, and settings that differ from the record (`kypost-server accept-replica-config` after a deliberate change). `--mode all` refuses PostgreSQL. A pin of the pinned recovery key with another custodian topology is now refused (409) instead of overwriting it, and an unreadable backup status answers 503.

- Encryption setup: each step shows done as soon as it completes, the key comes before incoming mail, the incoming-mail text is short with the details behind "Details", and a user with no mail account can connect it inside setup. Storing the server recovery copy closes the recovery-secret box, and its two buttons now read "I saved the secret — store server copy" (primary) and "Close without a server copy". Sending with the key locked shows only the unlock prompt and sends once unlocked (with a Send delay, the countdown starts). Success notices, such as "User … created", are green instead of the error-like accent tone.
- Paired apps can read the Conversations setting (`GET /api/settings/mail` takes device credentials, as `GET /api/mail/send-delay` does), so they follow a user who turned grouping off on the web. Changing it still needs a web session.
- Fixed: turning on Encrypt incoming mail right after storing a server recovery copy (first sign-in setup or Security → Encryption) failed with "PGP state changed; reload before enabling" until the page was reloaded. Admin → Server → Security, Single Sign-On, Office networks and Mail addresses now put each hint on its own line instead of beside the control.
- Conversation view (#662): the web inbox groups replies into one row, with your replies from Sent shown inline and list actions applying to the whole conversation. On by default; turn it off under Settings → Mail → Conversations. New opt-in `GET /api/inbox/conversations` and per-user `GET|PUT /api/settings/mail`; `/api/inbox` is unchanged, so existing clients are unaffected.
- **First sign-in encryption setup, required by default.** Users create or import a PGP key in the browser, store a recovery copy and choose incoming encryption (on by default) before their mail opens. Admin → Server → Security sets Encryption key (Required, the default, or Optional) and Encrypt incoming mail (Required, On by default, Off by default); Manage Users gains "Require key setup". **Upgrading admins:** with no saved policy, every user without a client-protected key and recovery copy, existing users included, is sent through setup at their next sign-in, and their paired phones and AI agent tokens get `403 encryption_setup_required` on mail until they finish (incoming mail is still received). Sessions already signed in are not cut off. To keep the old behaviour, set Encryption key to Optional before users sign in again. Installs whose SSO provider is not KySignOn keep the Required default for password users; that provider's SSO-only users are skipped, and the admin page asks you to choose Optional. Saving Required, or switching SSO to a provider that is not KySignOn while anything is Required, is refused. Update native clients so they show the setup message instead of a generic error. See [E2E_PGP.md](docs/E2E_PGP.md#first-sign-in-setup).

- Hosted mailboxes get plus addressing (`you+tag@domain` reaches `you@domain`, replies send from the tagged address, rules can test the tag; an existing address that itself holds a `+`, such as a KyIdentity primary, keeps matching exactly, and only new aliases, masked addresses and administrator-created mailboxes refuse `+`) and user-made masked and disposable addresses (Settings → Mail → Masked & plus addresses). Masked addresses stay off until an administrator ticks a domain under Admin → Server → Mail addresses. Cloudflare receiving operators redeploy `receiving-worker/continuous.mjs` for plus addressing; until then tagged mail is refused there as before, and a user turning plus addressing off makes the older Worker refuse new routing tables. No data migration.

- Keep SQLite `v1.62.0` with its upstream-required libc `v1.80.1` and memory `v1.12.1`; defer independent updates of those runtime dependencies.

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.

- Refresh compatible dependency versions and lockfiles. Rebuild or install the updated application; no database, configuration, account or key migration is required.

### Fixed

- Table-mode scheduled mail now uses the shared database clock for execution, retry and draft-return windows, preventing fast replicas from claiming future mail and slow replicas from hiding due work. Clock-read refusal keeps the prior quota/held reason and sealed mail. Ordinary single-tenant timing is preserved.

- Preserve document contention (503) and size refusal (413) when a contact has no photo references; verify publication and cleanup share the existing PostgreSQL writer transaction through commit.

- Enable Rspamd's settings module so Cloudflare receiving's request-level SPF,
  DMARC and ARC exclusions take effect with Rspamd 4.3.0. Direct SMTP keeps its
  authentication checks; content and DKIM scanning remain enabled for both.

- Failure of the optional receiving accelerator leaves the API, daemon and SMTP
  receiver running with in-process checks after bounded retries; core program
  failures still restart the container. After repairing the cause, restart
  `receiving-server` through Supervisor. No data or configuration migration.

- The mailbox cleanup regression waits for asynchronous handle closure as well
  as the final reference release, avoiding a race in the CI leak assertion.

- **The bundled SMTP receiver's rate and concurrency limits are configurable.**
  Set `KYPOST_RECEIVING_RATE_PER_MINUTE` and `KYPOST_RECEIVING_IP_RATE_PER_MINUTE`
  for expected mail volume; `KYPOST_RECEIVING_CONCURRENCY` and
  `KYPOST_RECEIVING_IP_CONCURRENCY` separately bound active work. Positive integer
  ranges are enforced before startup/profile output. Defaults remain 4/2 active
  transactions and 30/10 per minute; existing installations keep their limits.
  Recreate the container with its existing overlays after changing them. Size
  memory before raising concurrency; this change makes no staff-capacity claim.


### Upgrading: encryption setup, native apps and the Cloudflare Worker

Encryption setup, plus and masked addresses, conversation view and send delay
already shipped in the `v0.6.1.2` dependency release; its release notes carry
this same warning.

- **Native apps lose mail until each user finishes setup on the web.** Under the
  default Required policy, paired phones and desktops get
  `403 encryption_setup_required`. Apps released before they handle it show a
  generic error. To avoid this, set Admin → Server → Security → Encryption key to
  Optional before users sign in again.
- **Cloudflare receiving:** redeploy `receiving-worker/continuous.mjs` before
  anyone turns plus addressing off; until then tagged mail is refused as before.

### Upgrading: behind a reverse proxy or Cloudflare Tunnel, set a pin source

**Deployments where KyPost does not terminate TLS itself lose the pairing-link
certificate pin and signed TLS pin rollover until you set one of these.** Without
one, new pairings fall back to trust-on-first-use and paired phones need a new
pairing link after each certificate renewal. Nothing else changes and nothing is
lost.

- **Reverse proxy (Caddy, Traefik, nginx-proxy-manager):** mount the certificate
  the proxy serves read-only and set `KYPOST_TLS_CERT_FILE` to its absolute path
  (see the commented `front-tls` volume in `docker-compose.yml`).
- **Cloudflare Tunnel, or no certificate to mount:** set
  `KYPOST_TLS_PIN_PROBE=true` and read its trade-off in
  [certificate pinning](docs/CLIENTS-AND-PUSH.md#certificate-pinning-in-the-pairing-qr).
- **KyPost terminates TLS** (`TLS_CERT_FILE`) with a certificate naming the
  `SERVER_BASE_URL` host: nothing to do. With a self-signed hop behind a front
  (cloudflared topology D), set one of the two above; the hop certificate is no
  longer pinned.

### Security

- The certificate pin in pairing links and the pin the relay identity key signs
  for TLS pin rollover now come only from a certificate the operator vouched
  for: the one KyPost serves, `KYPOST_TLS_CERT_FILE` (which must name the
  `SERVER_BASE_URL` host and be within its validity, re-read on each use), or,
  with the new opt-in `KYPOST_TLS_PIN_PROBE=true`, the leaf a verified outbound
  connection to `SERVER_BASE_URL` is shown. Previously that outbound probe ran by
  default and outranked everything, so a certificate this server's outbound
  path was shown could be signed and published. A relative
  `KYPOST_TLS_CERT_FILE` or a non-boolean `KYPOST_TLS_PIN_PROBE` refuses
  startup; the opt-in without a file logs a warning.

### Documentation

- Link the published KyPost mdBook server/client manual from the README.

### Added

- Send delay (Settings → Mail → Send delay): Off by default, or 10, 20, 30, 60
  or 90 seconds. Send holds the message on the server for that long, and
  the web app shows "Sending in Ns" with **Cancel sending**, which returns it to
  Drafts uncharged to the sending quota. Built on scheduled send, so the hold
  survives a closed tab or a restart. API: `GET|PUT /api/mail/send-delay` and
  opt-in `sendDelay` on the send routes; clients that do not send it are
  unchanged. Scheduled mail is now released within 5 seconds of its time
  (was 30).

- Open mail attachments in Euro-Office, like Outlook on the web: a received
  docx, xlsx, pptx, odt, ods, odp, csv or pdf attachment whose type matches its
  name has **Open** (read-only, through a 24-hour KyDrive viewing copy only the
  user sees) and **Edit in KyDrive** (saved to `Mail attachments`, then opened in
  the editor). Needs KyDrive with Euro-Office; never offered or allowed for
  encrypted mail. `POST /api/kydrive/view-attachment`; `save-attachment` takes
  `edit`.

- Out-of-office reply (Settings → Mail → Out of office), Outlook style: one
  text for people in the organisation (KyIdentity suite members and the native
  mail domains in service) and one for everyone else, which an administrator must allow
  first (`outOfOfficeRemote`, off by default) and the user can limit to their
  contacts. Optional start and end. RFC 3834: never to lists, bulk, automated
  or junk mail, or a sender whose DKIM does not align with From; once per
  sender per four days or per period; `Auto-Submitted: auto-replied`, threaded,
  body never quoted, charged to the send quota and saved in Sent. An inbox bar
  turns it off in one click. MCP agents can read it and, with the organize
  level, change the in-organisation reply but never the outside one.
  Contract: `docs/OUT_OF_OFFICE.md`.
- Out-of-office in KyCalendar: "Show me as away in KyCalendar" keeps one busy
  out-of-office event over the period, and "Answer new invitations Tentative"
  has KyCalendar answer new invitations Tentative (never Decline) while away.
  KyPost sends its whole state on every save (`kypost.ooo.set`,
  `docs/KYCALENDAR.md`); KyCalendar never turns it on.

- Postgres backend, one instance per database. `KYPOST_DATABASE_URL` or
  `KYPOST_DATABASE_URL_FILE` keeps every store in one Postgres 16+ database
  (UTF8, C locale), one schema per SQLite file; unset keeps SQLite unchanged.
  Startup refuses both variables, a bad URL or file, an older server or another
  locale before writing, and never logs or returns the URL. `kypost-server
  migrate-to-postgres -from <state dir>` moves a stopped install in one
  transaction and verifies every table's count. Backups, the drill, restore
  and capsules work on both backends. `/api/health` and `/api/status` report
  `databaseBackend`. Docs: `docs/RUNNING.md#postgres`.
- KyMessages pairing (`KYPOST_KYMESSAGE_URL`, `KYPOST_KYMESSAGE_SECRET_FILE`,
  `KYPOST_KYMESSAGE_ALLOW_PRIVATE`, or automatic through KyIdentity). **Chat**
  beside a message's sender and in a contact's menu, for people in the
  organisation, opens their direct chat in KyMessages through the signed
  `kypost.chat.open`. Server → KyMessages shows the pairing. Contract:
  `docs/KYMESSAGES.md`.
- KyDrive pairing (`KYPOST_KYDRIVE_URL`, `KYPOST_KYDRIVE_SECRET_FILE`,
  `KYPOST_KYDRIVE_ALLOW_PRIVATE`, or automatic through KyIdentity). Compose
  uploads files over the attachment limit, or any attachment, to KyDrive and
  inserts an organisation-only link, checking first that every recipient is
  in the organisation; the reader saves attachments to KyDrive. The CSP's
  `connect-src` names the paired KyDrive only while paired. Server → KyDrive
  shows the pairing. Contract: `docs/KYDRIVE.md`.
- Recipient autocomplete lists people in the organisation under an
  "Organisation" heading after your own contacts, from KyIdentity's suite
  directory through `GET /api/suite/people?q=`. Contract: `docs/SUITE-PEOPLE.md`.
- New meeting (compose, contacts) and Reply with meeting (reader) open
  KyCalendar's event editor prefilled with the subject and people, when
  KyCalendar is in your suite apps.

- KyCalendar can send invitations, cancellations and replies from a
  KyPost-hosted (native) mailbox. They go through the native outbox and domain
  relay with the same checks, sending quota and Sent copy as an IMAP account;
  `native_unsupported` is gone.
- The invitation card asks again when an invitation you answered is
  updated, naming what changed (time, place, title). It shows "Cancelled" for a
  cancellation, and a Join meeting button for an `https:` meeting link.

- Direct delivery signs every message with DKIM. Saving a direct profile
  creates one RSA-2048 key per sending domain, sealed with the relay profile;
  keys survive mode switches, and `migrate-native` adds them to direct profiles
  saved earlier. A message whose domain has no usable key is refused (451) and
  never sent unsigned. Server → Mail domain shows the DKIM, SPF and DMARC
  records to publish and a **Check DNS** button
  (`GET /api/admin/mail-relay/deliverability`) that checks them and reverse DNS
  for the EHLO host, with a notice for every check that would get mail rejected
  or filed as spam. The check reads DNS only and sends no mail.
- DKIM key rotation for direct delivery, always started by an administrator
  with step-up: **Rotate DKIM key** prepares a new selector, **Check and switch**
  moves signing once its record is live, the old key stays published for 7 days
  and is then destroyed. From 180 days the panel recommends rotating (M3AAWG);
  KyPost never rotates on its own. **Emergency: rotate now** replaces an
  exposed key at once after an explicit acceptance of the DKIM gap.

### Changed

- Pairing a device no longer asks for the password (or a KySignOn confirmation)
  a second time: the confirmation that unlocked Settings → Account counts for
  five minutes. After that, pairing asks again.

### Fixed

- KyAuth sign-in (`POST /api/auth/native/signon`) now requires proof of an
  ephemeral app key the KyIdentity token names (`cnf`), so a token read off
  the wire cannot be redeemed by anyone else; a failed proof does not
  spend the token. Deploy after KyIdentity, KyAuth and the KyPost apps;
  until they update, KyAuth sign-in fails closed. QR pairing is unaffected.

- An invitation card answer from someone with no KyCalendar account no longer
  ends in "KyCalendar could not record the answer; try again" with no way out:
  KyCalendar's `no_user` now answers 409 `kycalendar_off`, so web and native
  clients mail the answer after the usual confirmation.
- Built with Go 1.27.4, which fixes an HTTP/1 server crash from a
  `MaxBytesReader` header race in `net/http` (GO-2026-6859). The API server
  is reachable from the affected code.

- Security: an image-map `<area>` or SVG `<a xlink:href>` in a message kept the
  sender's `rel="opener"` or named `target`, so the page it opened held a
  `window.opener` into KyPost, which COOP no longer severs while KyDrive is
  paired. Every link in a message now opens with `noopener noreferrer` in a new
  tab, and those elements get the same `[Blocked link]` scheme check as `<a>`.

- Show an actionable invalid-recipient explanation for external-account sends when SMTP reports a missing mailbox, unknown domain or invalid address. Return HTTP 422 JSON so proxies preserve it, name the rejected recipient, and retain compose for correction; plain and client-encrypted sends share the behavior.

### Performance

- Hosted API replicas skip unchanged configuration bodies, start scheduled-send workers only when mail is due, and read org membership once per storage report. Delivery checks, grant renewal and replica election are unchanged.

- Native authority (the SSO lifecycle and the native mailbox ledger) moves into
  one SQLite database, `native-authority.db`, so each mail-client operation reads
  only its own account's rows instead of the two whole JSON files: admission
  cost no longer grows with the number of accounts. Every operation still reads
  current committed authority; nothing is cached. `migrate-native` converts
  existing installs at the next start (keeping `*.v2-migrated` copies; delete
  them after the first backup on this version), for every SSO install. If it
  fails, native mail and SSO sign-in stay refused until it is fixed, while
  password logins and external IMAP keep working. Older binaries refuse the
  converted files; roll back by restoring the pre-upgrade backup. See
  docs/NATIVE_AUTHORITY_PER_ACCOUNT.md and docs/RESTORE.md.

- Bound the API's mail-client cache to 64 entries, like the daemon's, so open
  files no longer grow with every mailbox used since startup.

- The web inbox refreshes every 30 seconds instead of 15, and only while its tab is
  visible; a hidden tab refreshes as soon as it is shown again.

- Check an open mail client's own storage on handles it keeps open instead of
  reopening both mailbox databases for every operation. Every check still runs,
  and deleted or replaced storage is still refused on the next operation.

- Read the native ledger once per mail admission and per ordinary storage or
  ownership validation: the format check and the assignment lookup share one
  fresh read. All checks are unchanged.

- Reuse exact-current decoded native authority contents for ordinary storage and
  ownership checks, retaining fresh reads, restore holds and prepared-storage
  validation without caching permission decisions.

- Avoid retaining API state stores opened only by periodic device-index
  maintenance. Preserve fresh native storage validation, unreadable-owner hints,
  collision reservations, live holders and legacy migration fallback.

- Bound daemon state-store and native mailbox-client cache retention to64 entries
  each. Eviction preserves live callers and existing reachability cleanup;
  authorization, rate limits and mail durability remain unchanged. Long workload
  resource/capacity qualification is separate.


- Native format guards reuse only the version predicate of freshly read ledger
  bytes already fully validated by the bounded admission view. Migration files
  remain freshly checked; changed inputs keep the original header decoder and
  refusal behavior. No new cache or retained raw copy.

- Native mailbox admission reuses bounded private decoded directory and primary
  assignment contents only after freshly reading identical file bytes. Current
  authorization, storage and restore checks still run for every operation;
  mutations and historical readers remain uncached.

- Native ledger reads validate fresh file bytes without a redundant successful
  JSON RawMessage scan and copy. Failed parses retain the prior syntax-error
  behavior; initialization, ownership, restore and authorization checks remain.

- Current native mailbox ledgers decode directly into their version-2
  representation before full ownership/address/history validation, avoiding a
  separate version-only JSON scan. Historical migration and malformed-input
  behavior retain their compatibility path; authority reads remain fresh.

- Cold device-owner discovery reads existing state through temporary read-only
  handles rather than loading native authority and caching writable stores for
  every account. Authentication retains fresh storage, ownership, restore and
  credential checks; older storage uses the existing validated migration path.

- Native provisioning discovers pending repairs with one lifecycle/ledger snapshot
  per pass instead of reloading full authority for every acknowledged account.
  Actual repairs retain fresh validation, restore/release fences and local revocation.

- Native outbox recovery skips empty/not-yet-due queues using a read-only SQLite
  hint before loading full account authority. Due work and failed probes retain
  existing storage, ownership, revocation and durable-claim checks.

- Native mailbox ledger reads avoid decoding current accounts into a discarded legacy
  representation before validating the current format. Admission, revocation and
  exclusive-lock behavior remain unchanged. The same fenced admission also reuses its
  format validation instead of decoding the ledger header again for the domain read.

- Native mailbox admission reuses its validated assignment and lifecycle snapshot within
  the existing directory fence, avoiding duplicate JSON reads without retaining access
  between operations. Cancellable exclusive file-lock retries wait 1 ms instead of 10 ms;
  this reduces contention latency at a small measured CPU cost.

- Mobile contact imports may opt in to `omitUnusableKey:true`: import a kept
  contact without a revoked, expired, mismatched or otherwise invalid new key.
  The existing validator decides on the relay; ordinary writes remain strict.
  Android Bring needs its coordinated client update. Wire contract: `docs/API.md`.

### Added

- Office networks can skip the per-address sign-in limits. Staff behind one NAT
  address share the proof-of-work challenge budget, the sign-in parameter and
  SSO start bucket and the failed-sign-in address lock, and a Monday morning
  trips them. An administrator lists the office's networks under Server →
  Office networks (step-up confirmed, logged), or the operator sets
  `RATE_LIMIT_EXEMPT_CIDRS`; the two are combined. Per-account lockouts, the
  instance-wide sign-in budget, the CAPTCHA, MFA and SSO checks still apply.
  Listed networks draw on one shared office budget per limit (300 a minute for
  challenges and the sign-in parameter bucket; for failed sign-ins, the
  instance sign-in budget's size); once it is spent the per-address limit
  applies again, so one office host cannot make unlimited attempts.
  Empty by default; ranges broader than /16 or /48 and loopback are refused at
  save and at startup. New admin routes `GET|PUT /api/admin/rate-limit-networks`.
  `ky-primitives` moves to the revision that adds `netallow`. See
  [SECURITY.md](SECURITY.md#office-networks-rate-limit-allowlist).

- Opt-in native direct recipient-MX delivery through the protected profile API, using verified STARTTLS and the existing encrypted outbox. Per-recipient claims preserve uncertainty, independent retries and one Sent copy; relay settings remain the default. Public deliverability and workforce capacity remain unqualified; see `docs/DIRECT_DELIVERY.md`.

- Email signatures (#440). Settings → Mail → Signatures holds up to ten plain-text
  signatures, a default, a choice per sending address, and whether replies and forwards get
  one (both on by default). They are stored on the server (`GET|PUT /api/mail/signatures`)
  and inserted by the web app; the Android and iOS/Mac apps keep their own signature on the
  device. Compose adds the signature below the line you type on and above any quoted
  message, swaps it when you change From unless you have edited it, and never adds one to a
  saved draft. Signatures are plain text only: markup typed into one is shown as text, never
  run. Client contract: `docs/SIGNATURES.md`.
- `POST /api/notifications/native/refresh`: a paired device replaces its push token with its
  own device credential, no pairing token. Only that device changes; nothing is granted.
  Clients fall back to re-pairing on 404.
- Contact details offer "Confirm key" for a key learned from a correspondent's mail
  (Autocrypt): compare the fingerprint with them, enter your password, and their
  signatures then read as verified (`POST /api/contacts/{id}/pgp-key/confirm`). Removing
  such a key and pasting it back no longer confirms it silently.
- `POST /api/mail/send-pgp` threads replies: `replyToMessageId`/`replyToMailbox` as on
  `/api/mail/send`, with the outer `In-Reply-To`/`References` added by the server.

### Changes

- A tab left open across an upgrade now says so: "KyPost was updated. Reload to use the new version.", with Reload and Dismiss (ky-ui's update notice; it never reloads by itself, so a draft stays). It checks at most every five minutes, on focus or when the tab becomes visible, by re-reading `index.html`, and stays quiet offline. `index.html` and the SPA fallback are sent with `Cache-Control: no-cache`, so a reload or a new tab always gets the current build; `assets/` keeps its year-long immutable caching.

### Security

- A signature made by an Autocrypt key that nobody has confirmed no longer reads as
  "signature verified" (#450). Such a key came in mail, and a key that arrives in a message
  cannot vouch for that message's sender. The reader now says "signed by a key you have
  not confirmed" until you confirm the key. `docs/E2E_PGP.md` states the rule for clients.

### Fixed

- Daemon health publication runs independently of long mail scans and housekeeping,
  retaining observed failures and joined shutdown. A busy scan no longer blocks
  the heartbeat until the API incorrectly reports a stale daemon; heartbeat
  freshness does not establish scan throughput or user capacity.

- Hostile-review pass 2 fixes. Generating a CardDAV app password takes the account password
  (or a KyIdentity confirmation). An AI agent's search is charged per page it walks, and a
  refusal says how long to wait. Finished native sends shrink to a small receipt instead of
  counting their full size against the mailbox quota. An admin reset that lands during a
  password change is no longer undone by it, and a pending two-factor sign-in no longer
  survives a credential revocation. Delete in Trash now really removes the message on servers
  that do not expunge by themselves; a server without UIDPLUS gets a clear refusal instead. Labels apply to the message in the folder it was opened
  from, and drag and drop moves the dragged message when the default folder is not INBOX. A
  message the relay accepted before a failed QUIT counts as sent. Drafts folders are
  recognised by their role. A draft that loads late no longer replaces a message being
  written. An encrypted draft with attachments that cannot be
  read is not reopened without them. An approved re-pair stays readable for five minutes after approval.

- Hostile-review pass 1 fixes. Native receiving refuses (`554 5.6.0`) mail whose From,
  To, Cc, Bcc, Subject or Date header is over 64 KiB, and quarantines such mail already
  accepted, instead of retrying it forever in the shared receiving buffer. A sign-in that a
  password change or other credential revocation overtook no longer keeps a session.
  `scripts/update-host.sh` keeps the compose overlays the container runs with, moves the
  local image tag to the deployed digest so a later `docker compose up -d` cannot
  downgrade, and recognises an already-current image. Re-pairing a device by push token no
  longer inherits the sign-in approver right. `/mcp` refuses JSON-RPC batches and labels the
  requested label. Search uses the account's configured
  folder. The entrypoint no longer follows a symlink when
  it chowns `ollama-models`. Webmail: reopened drafts keep their attachments; notification
  links survive the first load; tab changes clear the selection; Delete in Trash (by its server role) asks
  first; bulk Print prints bodies; invitations KyCalendar
  never received can be answered by mail.

## 0.6.0 — 2026-11-02

### Added

- Suite app rail. Accounts signed in through KyIdentity get icons for the other suite apps
  at the foot of the sidebar; each opens through the existing KyIdentity session. Backed by
  `GET /api/suite/apps`. Shared UI assets move to ky-ui 0.9.0.

### Security

- New devices must be approved (#516). A device that pairs with the QR code or the web
  pairing link is now pending. It gets no mail, push or App Pull access until you approve it
  on the page that showed the code, which shows the device model, OS, request address and a
  code that the device also shows. Deny removes it at once; an unanswered request expires
  after five minutes. Before this, whichever app redeemed a leaked pairing link first got
  full mail access. Devices paired through KyIdentity sign-on or review pairing are not
  affected, because their token goes straight back to the app that signed in. There is no
  setting to turn approval off. Apps that predate this show a failed pairing until they
  are updated. Client contract: `docs/device-approval.md`.
- The frontend lint toolchain (`frontend/lint`, development only, not shipped) forces `minimatch`
  11.0.3, past the denial-of-service advisory GHSA-g3hv-75wg-m249 that ESLint's dependencies
  still pin below. Lint covers the same 269 files with the same results.
- SSO-only accounts can use email encryption. An account that signs in only through KySignOn has
  no password, so it could neither create a PGP key nor unlock one. It now chooses a separate
  encryption passphrase that seals the key in the browser, and every key change (create, import,
  recovery copy, restore, delete, device delivery, incoming encryption) is confirmed with KySignOn
  instead of a password. Accounts with a password are unchanged; SSO-only accounts on a generic
  OIDC provider are told encryption setup needs KySignOn.

- A failed sign-in is padded to what a current-cost password check takes now, re-measured in
  the background every few seconds, not to one measurement taken at startup. Under rising load
  the stale floor let an account whose password hash predates the last cost raise answer
  faster than every other account.
- A failed sign-in against a password hash that predates the last cost raise now also runs one
  current-cost check, so it takes at least as long as any other failure under any load. The
  re-measured floor alone still lagged behind load changes.

### Changes

- Web: the Settings gear opens a menu of the Settings sections (Account, Phones & apps,
  Appearance, Mail, Notifications, Email Labels, then Status, or Server and Diagnostics for an
  administrator) instead of going straight to Account, so it no longer asks for the password
  every time. A bare `/settings` now opens Phones & apps. Shared UI assets move to ky-ui 0.11.0.
- Web: Settings moves out of the sidebar to a gear button beside Sign out in the account
  footer (and the phone header); Sign out is now an icon button. Settings tabs follow the
  suite's order: Account (was Security, unchanged and still behind re-authentication), Phones &
  apps (was "Get the apps"), Appearance, then Mail, Notifications, Email Labels and Status.
  `/settings` opens Account; `/settings/security` redirects to `/settings/account` and `/apps` to
  `/settings/apps`, keeping their query. Shared UI assets move to ky-ui 0.10.0.
- KyPost pairs with KyCalendar through KyIdentity on its own: with SSO pointing at KyIdentity
  and `KYPOST_KYCALENDAR_URL`/`KYPOST_KYCALENDAR_SECRET_FILE` unset, it asks KyIdentity's suite
  directory for KyCalendar's address and shared secret, re-checks every 15 minutes and after a
  bad signature, and follows SSO changes without a restart. The environment variables still win.
  Users with no stored choice are on by default when KyIdentity paired it; any stored off is kept,
  including the `kyCalendar: false` earlier versions saved for everyone who changed a setting.
  Server → KyCalendar shows how it is paired, or why not.
- Web reader: a calendar invitation card with Accept, Maybe and Decline. It answers through
  KyCalendar (`POST /api/calendar/rsvp`) and, when KyCalendar is not in use, mails an iTIP REPLY
  through `calendarReply` after the user confirms sending it unencrypted.
- Push relays keep key records in their `RelayCoordinator` Durable Object instead of the `API_KEYS` KV namespace. Registering no longer writes KV, whose free-plan quota of 1,000 writes a day ran out on 2026-10-26 and stopped Android push. Each relay keeps its own keys, so the KyPost and KyIdentity Android relays no longer share one key per public IP. Existing keys keep working: a relay copies a key out of KV the first time it is used. Operators list and revoke keys with SQL in the dashboard's Durable Objects Data Studio (object `relay-keys`); see the relay READMEs. (#487)
- Native push recovers by itself when the relay refuses this server's self-registered key as superseded or unknown: KyPost re-registers once (at most once a minute, and reusing a key the other KyPost process already renewed) and retries the send. Before, it kept the refused key until someone deleted the key file and restarted. A revoked key or an operator-set `PUSH_RELAY_KEY`/`APNS_RELAY_KEY` is never replaced.
- The push relays accept each device token in one canonical form only: APNs tokens are hex (folded to lowercase), FCM tokens no longer accept `.`. The same rule KyIdentity's relays already applied.

### Fixed

- `GET /api/inbox` without `since` no longer serves messages that were expunged on the mail
  server. The warm cache only ever gained messages, so expunged ones stayed listed, across
  restarts, until `mailcache.json` was deleted (#449). Each such call now checks the cached
  messages against the server's UID list (one `UID SEARCH`) and, only when one is gone,
  re-reads the envelopes and drops it. An unchanged mailbox is still served from the cache.

## 0.5.0 — 2026-10-28

### Security

- RSA keys below 2048 bits are refused in an OIDC provider's JWKS (sign-in,
  step-up and native sign-on fail until the provider rotates), for server-side
  OpenPGP encryption and signing (the error names the key; stored keys and mail
  are unchanged), and for the `TLS_CERT_FILE` and receiving certificates (startup
  or `receiving config` refuses; a renewal to a weak certificate keeps the
  current one). Optional `docker-compose.strong-crypto.yml` sets
  `GODEBUG=fips140=on`, restricting KyPost's TLS clients to RSA-2048+, P-256+
  and Ed25519 chains. CI runs the backend suite under both modes. See
  [key strength](docs/STRONG-CRYPTO.md).
- Native-device key delivery is RFC 9180 HPKE only for new enrollments:
  mode_base, DHKEM(P-256, HKDF-SHA256) 0x0010, HKDF-SHA256 0x0001,
  AES-256-GCM 0x0002, with `info` binding the version, device ID and OpenPGP
  fingerprint. The browser no longer seals the custom v2/v3 envelopes, the
  server refuses v2/v3 uploads, and a device that does not advertise v4/v5,
  including one with no claim (no longer read as `[2]`), is told to update
  KyPost on that device. Stored deliveries, keys and history are unchanged.
  **Upgrade order:** KyPost-for-Android supports only v2/v3 until its v4/v5
  release; install that before this server, or new Android enrollments are
  refused. Current Linux and Mac clients already take v4/v5.
- Browser OpenPGP operations now enforce a literal RSA-2048 minimum instead
  of the library's RSA-2047 default. New encryption and signing refuse weak
  keys, including selected subkeys; weak signatures remain unverified.
  Imported and retained keys still open historical mail, drafts and autosaves.
  Compose warns when autosave cannot encrypt or store new typing, preserving
  the previous snapshot without a plaintext fallback.

### Added

- **HPKE device envelopes (v4/v5).** The browser seals device enrollments with
  RFC 9180 HPKE (`@hpke/core` 1.9.0; P-256, HKDF-SHA256, AES-256-GCM) when the
  device advertises it: v5 for a converted account, v4 for a legacy one. The
  server accepts their `{v, alg, enc, ct}` framing. Devices advertising only
  v2/v3 (Android) keep getting those. Shared vectors:
  `testdata/hpke-cfrg-p256-aes256.json`, `device-envelope-hpke.json`,
  `device-envelope-hpke-browser.json`.

- FCM relay assertions require an actual RSA modulus of at least 2048 bits,
  including byte-boundary cases that workerd reports as 2048. Undersized keys
  refuse before OAuth requests; strong signing and valid cached-token delivery
  remain available. The regression runs the locked native Worker runtime with
  an isolated provider fixture.

### Changes

- Label the sign-in page's SSO button "Continue with Single Sign On".

## 0.4.3 — 2026-10-23

### Added

- `GET /api/pgp/bootstrap` returns `accountAddresses`: the account's sending
  address, then its verified send-as aliases. Clients use it to leave the
  account's own addresses out of Reply All when the IMAP login is not an email
  address (#452). `suggestedUserIDs` is unchanged.

- AI agent access over MCP at `/mcp` (Streamable HTTP, bearer token). Users
  create tokens under Security → AI agents (`GET/POST /api/agent-tokens`,
  `PUT/DELETE /api/agent-tokens/{id}`; create and widen need step-up) with
  Read only or Read and organize access. Tools search, list and read mail and
  threads, list folders and labels, apply and remove labels, move, archive and
  save drafts; nothing sends or deletes. Encrypted mail is metadata only. The
  agent skill is served at `/agent/skills/kypost/SKILL.md`. Tokens unused for
  90 days, and all tokens on a sealed-backup restore, are revoked. `/mcp`
  refuses any request with an `Origin` and sends no CORS headers; token
  changes need the session, its CSRF token and KyPost's own origin.

- `KYPOST_DISABLE_AI_SORTING=true` turns off automatic labels instance-wide
  and keeps the bundled Ollama and its model pull from starting. Filter rules
  still run, and other new mail gets the fallback label.
- Docker build arg `INSTALL_OLLAMA=false` builds the image without Ollama.
- KyCalendar pairing (`KYPOST_KYCALENDAR_URL`, `KYPOST_KYCALENDAR_SECRET_FILE`,
  `KYPOST_KYCALENDAR_ALLOW_PRIVATE`; off by default). With a user's opt-in
  (Settings → Mail → KyCalendar), KyCalendar sends invitations, cancellations
  and replies from their own mailbox through the signed
  `POST /api/calendar/itip/send`, and receives the DKIM-aligned invitations
  that arrive there. New `POST /api/calendar/rsvp` answers an invitation
  through KyCalendar from the server-side copy; clients fall back to
  `calendarReply` when it answers `kycalendar_off`. Contract:
  `docs/KYCALENDAR.md`.

### Fixed

- Built with Go 1.27.3, which distrusts compromised intermediate certificates
  in `crypto/x509` (GO-2026-6809). Outbound SMTP over TLS verified server
  certificates with the affected code.

- Remove the pre-launch README’s obsolete Busnes-app owner-move upgrade section.

- Correct the PGP documentation: server-protected key custody is retired, not
  a selectable mode. Describe the retained legacy migration path and distinguish
  it from client-sealed recovery and pickup copies. No key-handling code changes.
  `SECURITY.md` and `CONTRIBUTING.md` now say the same, and name the legacy
  master key by its real file, `pgp-private-key.key`.

- Server → Backup no longer renders a blank page before the first local copy:
  the status API answered `localCopies: null` for an empty or missing
  `KYPOST_BACKUP_DIR` and now answers `[]`; the page also tolerates `null`.
- A failed Save Draft is shown as `Draft not saved: …` instead of
  `Send failed: …`.
- Launch-video bugs:
  - The phone-layout mailbox nav no longer repeats folders. It hid rows by
    exact name only, so "Sent Items" and the Scheduled heading showed beside
    the quick nav. It now uses the server's special-use role and the usual
    alias names, and its Drafts/Junk/Sent/Trash links open the account's
    real folders.
  - A keyless account's forced first-login password change no longer warns
    that PGP recovery status is unavailable.
  - Security → Encryption asks for the account password in a masked page
    dialog instead of the browser's clear-text `window.prompt`.
  - The read and compose PGP unlock dialogs no longer share the input id
    `pgp-unlock-password`.
  - `GET /api/imap/config` and the admin per-user IMAP config no longer return
    the server's on-disk `path` and `keyPath`, and Mail settings no longer
    show them.
  - With automatic labels off, mail that already carries one of the account's
    labels keeps it instead of also getting the fallback label.
  - The classifier warm-up no longer pulls a model Ollama already has. The
    pull wrote into the models directory, so a pre-populated cache the
    container could not write failed every warm-up and stalled
    classification.

### Changes

- Dependabot updates now ship on their own: once a day, if any merged, a
  `v0.4.3.N` release and image are published and `:stable` follows it. The
  version lives in `backend/internal/appversion/VERSION` alone; release images
  report the full four-part version, source builds the three-part line.

- Admin → Single Sign-On: the **KySignOn Preset** button no longer fills in a
  specific issuer address. It still enables SSO, sets the client ID to
  `kypost` and turns on auto-provisioning; enter your own KySignOn issuer URL.
  The issuer placeholder is now `https://auth.example.com`.

- Docs: the README quick start pulls the published image instead of building
  from source, and names the Ollama memory cap (`KYPOST_MEM_LIMIT`, now in
  `docs/CONFIGURATION.md`). `docs/Reverse_Proxy_Networking.md` covers starting
  KyPost when KyIdentity or KyNotes already created `kypost-net`.
  `docs/INSTALLER_SETUP.md` points to secret file references and the directory
  webhook needed for offboarding.

## 0.4.2 — 2026-10-16

0.4.0 was never published, so this is the first release after 0.3.0 and
includes everything listed under 0.4.0 below.

### Upgrading from 0.3.x

Do these before or right after the upgrade:

1. **Back up first**, including all of `SECRET_DIR` (it now holds
   `scheduled-send.key`). Rolling back to 0.3.x needs that backup.
2. **Check `.env` and `config.yaml`** against
   [Configuration](docs/CONFIGURATION.md). Variables compose used to drop now
   apply, and a bad value or misspelled key now stops startup instead of
   falling back to the default. `MFA_CLEAR_ALL` and `ALLOW_INSECURE_SMTP` take
   exactly `true` or `false`.
3. **Fix the proxy settings.** Behind cloudflared, set
   `TRUSTED_PROXY_HEADER=cf-connecting-ip`. Behind Cloudflare's proxy in front
   of nginx, have nginx restore the visitor address. A same-host proxy reaching
   `127.0.0.1:5866` needs `TRUSTED_PROXY_CIDRS=10.89.0.1/32` (the `kypost-net`
   gateway) instead of `127.0.0.1/32`.
4. **Reset passwords that can no longer sign in.** Accounts on an old hash
   (scrypt, or pre-derived-auth) are refused until an admin resets them in
   Admin → Users; they show "needs password reset" and are listed by a startup
   WARN. Users regenerate old CardDAV app passwords and recovery codes.
5. **Update every client.** The server no longer accepts the account password,
   only `authSecret`. Android must be 0.4.2 or newer (Android #240): older
   builds send the password to review pairing and are refused. Reload cached
   web bundles and update API scripts.
6. **Re-pair old devices.** UnifiedPush devices without WebPush keys, and native
   devices paired before the SHA-256 device-secret format, must pair again.
   Devices paired before push approval stop receiving approvals until you tick
   **Can approve sign-ins** under Security → Devices.
7. **Review pairing:** `REVIEW_PAIRING_USERNAME` now matches one account exactly;
   a trailing `*` matches nothing.
8. **LAN mail servers:** add the hostname of any external IMAP/SMTP server on
   your LAN, tailnet or this host to `SANDBOX_PRIVATE_HOSTS`.
9. **Sending quota:** every account is limited to 60 messages an hour and 1000
   recipients a day. Raise it under Admin → Application if needed.
10. **SSO with Authentik or Keycloak:** a shared `admins` group no longer makes
    administrators. Review your administrators and set Admin → Server → SSO →
    **Administrator group** if you want SSO to create them.
11. **Native mailboxes over 64 MiB:** set `KYPOST_BULK_BACKUP_REPOSITORY`, or
    backups fail.

### Changes

- Docs: start-to-finish guides for [native mail](docs/guides/NATIVE_MAIL.md), [external IMAP](docs/guides/IMAP.md) and [Cloudflare Tunnel](docs/guides/CLOUDFLARED.md). The Cloudflare receiving profile is started with `docker-compose.rspamd.yml` but without `docker-compose.receiving.yml`, which starts Maddy and makes the daemon refuse to run; the docs and the Rspamd overlay comment said otherwise. Restore-hold release, alias sending and the quarantine admin UI are no longer described as missing, and README UI names match the current settings pages. `receiving-worker/wrangler.toml` is now git-ignored.
- Main-image publication checks the live remote main tip as well as the checkout and tested commit, so rerunning an old workflow cannot republish stale code after main advances.

**Before upgrading:** every account now has a sending quota of 60 messages an hour and 1000 recipients a day; raise it under Admin → Application, or per account under Admin → Users, if your users send more.

**Before upgrading:** reset the password of every account flagged "needs password reset" in Admin → Users (or listed by the startup WARN); those accounts cannot sign in after the upgrade until you do. Update every API client and cached web bundle.

**Before upgrading:** behind cloudflared, set `TRUSTED_PROXY_HEADER=cf-connecting-ip`; behind Cloudflare's proxied DNS in front of nginx, have nginx restore the visitor address (see `docs/Reverse_Proxy_Networking.md`), since `CF-Connecting-IP` is no longer read by default; behind a proxy on the same host reaching `127.0.0.1:5866`, change `TRUSTED_PROXY_CIDRS=127.0.0.1/32` to the `kypost-net` gateway, `10.89.0.1/32` by default. A malformed `TRUSTED_PROXY_CIDRS` entry now refuses startup.

**Before upgrading:** if any user's external mail account (IMAP or SMTP host, or the `SMTP_HOST` fallback) points at a server on your LAN, tailnet or this host, add its hostname to `SANDBOX_PRIVATE_HOSTS`, or it stops connecting. An account configured with an IP address needs a hostname first.

- **BREAKING: the server never accepts the account password.** Login, step-up, MFA, device pairing and approval, password change, admin step-up, backup, mail import/export, mail-domain/relay admin, native-recovery, quarantine, sender-block and review-pairing routes accept only the browser-derived `authSecret`. Removed fields: login `password`, `loginSalt` and `loginIterations` (body is now `{username, authSecret, captchaToken?}`); `adminPassword` (use `adminAuthSecret`); password-change `oldPassword`/`newPassword` (use `oldAuthSecret`, `newAuthSecret`, `newLoginSalt`, `newIterations`). A login carrying `password` fails as a wrong credential; strict native-recovery routes answer 400. `GET /api/auth/login-params` no longer returns `derivation`.
- **BREAKING: accounts with a pre-derived-auth password hash no longer convert on sign-in.** They are refused exactly like an unknown user until an admin resets the password (Admin → Users or `POST /api/users/{id}/reset-password`); the user then signs in with the temporary password and must change it. Find them: startup logs "accounts hold a legacy or retired password hash and cannot sign in…" plus one WARN per `user_id`; Admin → Users shows "needs password reset" (`needsPasswordReset` in `GET /api/users`). Admin-set and bootstrap passwords are stored derived immediately; `--mode bootstrap-admin` now also writes `ADMIN_LOGIN_SALT` and `ADMIN_LOGIN_ITERATIONS`, and an older `admin.env` hash without them needs a reset.
- **BREAKING: review pairing takes `authSecret` and an exact username.** `POST /api/notifications/review-pairing` takes `{username, authSecret, captchaToken?}`; `REVIEW_PAIRING_USERNAME` matches one account exactly (the trailing-`*` wildcard is gone, so `demo*` matches nothing) and the route now shares login's CAPTCHA/PoW, per-IP lockout, KDF budget and restore hold, with a per-account lockout table of its own.
- **Security: SSO admin from a generic provider needs a named group.** Authentik/Keycloak tokens no longer make a new account an administrator by carrying a shared group such as `admins`, `administrator` or `authentik default admins`. Admin > Server > SSO has a new **Administrator group** (empty by default: no account becomes an administrator through SSO). Existing administrators are not demoted. KySignOn's `kypost.admin` app role is unchanged. **Operator action:** if you used a generic provider with auto-provisioning, review your administrators, and set the group if you want SSO to create them.
- **Security: SSO links are bound to their provider.** An account is claimed by issuer and `sub`, not `sub` alone, so after changing providers the new provider's `"1"` can no longer sign in as the old provider's `"1"`. Saving a different issuer URL revokes links made at any other provider; those users sign in with their password and link again from Security (an SSO-only account needs an administrator password reset first). Links made before this release are bound to the configured issuer at startup. Changing the issuer, client ID or administrator group, or disabling SSO, signs out every SSO session (password sessions stay), and a revoked or unlinked SSO link ends the sessions it signed in.
- **Security: replayed Autocrypt mail no longer rolls back a contact's key.** The harvest now orders keys by the message's DKIM-signed `Date` (capped at now) and ignores mail that is not strictly newer or has no Date. A newer, different Autocrypt key is shown as a key change (reader warning, send refused as `keyChangedRecipients`) instead of being pinned silently. Contacts harvested before this release are treated as dated zero.
- **Security: contact keys are validated on every write path and stored public-only.** `POST`/`PUT /api/contacts` and mobile sync now refuse, with a 400, a key that does not parse, is revoked or expired, does not carry one of the contact's addresses, or is a private key. Resending the stored key unchanged is still accepted. Any private key already stored is replaced with its public part when the address book is first opened. The contact editor shows the refusal inside the form.
- A CardDAV `PUT` that omits `KEY` (as many phone clients do) or carries an unusable one keeps the stored key and its pin instead of deleting them. Editing a contact no longer drops its key's source and verified flag.
- **Redaction beyond US formats.** The default patterns that strip personal data before mail reaches the classifier now catch international phone numbers (`+44 20 7946 0958`, `030 12345678`), Unicode email addresses (`jürgen@münchen.de`), lowercase and spaced IBANs, and SSNs written with spaces or, after the word "SSN", without separators. A spaced IBAN is no longer half-eaten by the card rule. Everything the old defaults removed is still removed, including US numbers with a bare country code (`15551234567`). An install whose saved list is still exactly an earlier default list is moved to the new defaults at startup. That covers the 0.3–0.4 list and the list written before 2026-07-17, whose doubled backslashes matched nothing, so those installs were sending mail to the classifier unredacted. The change is written back to `config.yaml`. An edited list is never touched; see [redaction patterns](docs/CONFIGURATION.md#redaction-patterns) to adopt the new defaults by hand.
- **Operator note: bad configuration now stops startup.** Previously a malformed number (`WEB_PORT=8o80`, `SMTP_PORT`, `POW_MAX_NUMBER`, `UNHEALTHY_RESTART_SECONDS`, `CLASSIFY_CONCURRENCY`, `CLASSIFY_PACE_MS`) silently ran on the default. So did an on/off switch other than `true` (`ALLOW_INSECURE_SMTP=1` stayed off; `KYPOST_NATIVE_RECEIVER=yes` read as off), and so did a misspelled `config.yaml` key (`redacton:` left the default redaction in force). All of these now stop the api and daemon with a log line naming the variable or key. `MFA_CLEAR_ALL` and `ALLOW_INSECURE_SMTP` now take exactly `true` or `false`; `TRUE` or `1`, which some of them accepted before, now refuse startup. Before upgrading, check `.env` and `config.yaml` against [Configuration](docs/CONFIGURATION.md). Rolling back to this release from a later one that added a `config.yaml` key refuses startup and names that key; delete the key and restart.
- Client-prepared PGP batches reject repeated recipients across delivery groups before sending or scheduling, preserving distinct Bcc delivery groups.
- **Security: sending quota.** Every account may send 60 messages an hour and 1000 recipients a day by default, across the web, the apps and scheduled mail; the only limit before was 500 recipients per message, so a stolen session or device had no hourly or daily limit. Over the quota a send gets 429 with the wait time; scheduled mail waits up to an hour past its send time, then returns to Drafts. Admins set the quota under Application and override it per account with `PUT /api/users/{id}/send-quota`. The count lives in the install-wide `state.db`, so a restart does not reset it.
- **Security: client address from one header.** A trusted proxy's client address now comes only from `TRUSTED_PROXY_HEADER`: `x-forwarded-for` (default, nginx/Caddy) or `cf-connecting-ip` (cloudflared). `CF-Connecting-IP` used to win over `X-Forwarded-For` from any trusted proxy, so behind nginx, which passes it through, a client chose a fresh address per request and reset every IP-keyed lockout. Unknown values and malformed CIDRs refuse startup instead of being skipped. Every `X-Forwarded-For` header line is read, so a proxy adding its own line after the client's is honoured.
- **Security: junk CAPTCHAs can no longer block sign-in.** Login checks the CAPTCHA before writing lockout state, and a full lockout table evicts its stalest unlocked entry instead of refusing every new caller. Before, failed CAPTCHAs cost nothing yet filled the table, after which every new sign-in got 429. A wrong CAPTCHA counts against the address only, and a locked address is refused before the CAPTCHA provider is called. Review pairing has its own lockout table.
- **Security: a stolen session can no longer pair a device or add a second factor.** Showing a pairing code, turning push sign-in approval on or off, and letting a device approve sign-ins now ask for the account password (or a KySignOn confirmation). The pairing route is now `POST /api/notifications/pairing`. A newly paired device is not an approver until you tick **Can approve sign-ins** for it. Devices paired before push approval existed, and never ticked, stop receiving approvals: tick them on Security → Devices. Your authenticator app keeps working throughout.
- **Security: external mail servers are held to the outbound guard.** IMAP and SMTP connections for external mail accounts now refuse private, loopback, link-local, CGNAT/Tailscale and reserved addresses at connect time, resolving once and dialling only the checked address. Before, any user could aim the server at internal services, including cloud metadata. `SANDBOX_PRIVATE_HOSTS` lists the exceptions. The guard also now covers `0.0.0.0/8`, `240.0.0.0/4` and `64:ff9b:1::/48`.
- **Security: an IMAP server can no longer exhaust memory.** The IMAP library allocated whatever literal size the server declared and read lines and responses without limit, so one hostile account server could kill the process for every user. Literals are capped at the inbound message limit plus 1 MiB, lines at 64 MiB and one command's response at about 105 MiB (one page, now 4 messages instead of 16); past a cap the command fails, and its error quotes at most 128 bytes of the response. go-imap is now a patched copy in `backend/third_party/go-imap`.
- The inbox's live-fetch fallback lists messages over the 25 MiB inbound cap from their headers, without a body, instead of fetching them.

## 0.4.0 — 2026-10-13

0.4.0 was never published; its changes first ship in 0.4.2.

**Before upgrading:** find accounts and credentials still on retired scrypt hashes (they stop signing in; see the BREAKING entry below), read your `.env` (variables compose used to drop now apply), and back up the new `$SECRET_DIR/scheduled-send.key`. UnifiedPush devices without WebPush keys must pair again.

- **Folder roles.** `GET /api/inbox/folders` reports a folder's RFC 6154 role as `special` (`sent`, `drafts`, `trash`, `junk`, `archive`) when the IMAP server publishes one for exactly that path, so clients find a localized Sent or Drafts folder (#392). A folder with a role lists as `deletable: false`, and rename and delete refuse it; before, a localized Sent folder under INBOX could be deleted. Native mailboxes report no roles.
- **Inbox paging.** `GET /api/inbox` takes `before=<messageId>` for the next page of older mail, and answers with `hasMore` and `nextBefore` (#348).
- **Cursor deltas keep mail.** A message pushed below a full window by newer mail is reported in the new `agedOut` array instead of `removed`, so the Android app no longer deletes it locally; a delta with more new mail than the window carries `hasMore`/`nextBefore`; and the web (500) and app (50) windows no longer reset each other (#349).
- `POST /api/inbox/actions` accepts `unread`, the inverse of `read` (#350).
- **Inbox previews.** Opt-in `preview=1` on `GET /api/inbox` adds up to 200 characters of plain text for rows whose body is already in hand. No extra IMAP work, and never for an encrypted message (#351).
- **Reply threading.** `POST /api/mail/send` takes `replyToMessageId` and `replyToMailbox` and sets `In-Reply-To`/`References`, so replies stay in the recipient's conversation (#352).
- **Calendar invites.** An undisposed `text/calendar` part (Google and Outlook invites) is listed as an `invite.ics` attachment with `calendarMethod`, after the real attachments; invite-only mail lists `hasAttachments: true`; `text/calendar` is downloadable (#353). IMAP attachments now go through the same MIME parser as native mail, so malformed MIME now returns an error instead of a partial attachment list.
- **Calendar RSVPs.** `POST /api/mail/send` takes `calendarReply` (an iTIP `METHOD:REPLY` calendar, structurally checked) and sends it as a proper iMIP reply part; the response reports it, so clients know an organizer's calendar will process it (#354).
- Web appearance now defaults to Busnes light/dark according to the OS; existing theme choices remain available.
- **Scheduled send** (#380). Compose has **Schedule…**; `POST /api/mail/send` and `/api/mail/send-pgp` take `sendAt`, and `GET /api/scheduled` / `POST /api/scheduled/{id}/cancel` list and cancel. The message is frozen when scheduled and goes back to Drafts, unsent and with a reason, if account security, PGP keys, the sending device or the From address change before its time. Pending mail is sealed under the new `$SECRET_DIR/scheduled-send.key`: back it up with the rest of `SECRET_DIR` (sealed backups already include it), because losing it makes pending scheduled mail unrecoverable. A restore returns waiting scheduled mail to Drafts instead of sending it, since the original server may already have sent it.
- **Snooze.** Snooze an email until a chosen time; it moves to a `Snoozed` folder and comes back to the inbox unread, with a notification, at the top of the list for 30 days. Works for IMAP accounts and native mailboxes. The top-of-list placement is KyPost-only: other mail apps sort it by its original date. Wake time is accurate to within one poll interval (90 seconds by default).
- **UnifiedPush never sends plaintext.** A device without WebPush keys, or a server whose VAPID key fails to load, is sent nothing; the failure shows as `unencrypted` in health. Registration now requires `p256dh` and `auth`. Current Android and Linux clients already send keys and drop unencrypted pushes; devices registered by older builds must pair again.
- Security: push sign-in approval over UnifiedPush (the Linux client) is never sent in cleartext. A device that registered WebPush keys receives it RFC 8291-encrypted; if the server cannot encrypt (VAPID key unreadable) the challenge is not sent to that device and sign-in falls back to the authenticator app. The device-list and enable-push messages now say a keyless UnifiedPush device must update and re-pair, instead of claiming UnifiedPush cannot carry approvals.
- `docker-compose.yml` now passes the variables `.env.example` documents but compose dropped, so setting them in `.env` takes effect: `POW_SECRET`, `POW_SECRET_FILE`, `POW_MAX_NUMBER`, `MFA_CLEAR_ALL`, `ALLOW_INSECURE_SMTP`, `PAIRING_SECRET_FILE`, `SANDBOX_PRIVATE_HOSTS`, `CLASSIFY_CONCURRENCY`, `CLASSIFY_PACE_MS`, `CLASSIFIER_ENGINE`, `EMBED_MIN_CONFIDENCE`, `EMBED_MODEL_DIR`, plus `SMTP_HOST`, `SMTP_PORT`, `OLLAMA_API_KEY`, `OLLAMA_GENERATE_PATH`, `KYPOST_RESTIC_BINARY` and `UNHEALTHY_RESTART_SECONDS`. Check your `.env` before upgrading: a value that used to be ignored now applies.

- FCM push relay: a send whose network request fails now keeps its daily-budget charge, as APNs already did.

- README: the environment-variable reference, endpoint list and full feature list moved to `docs/CONFIGURATION.md`, `docs/API.md` and `docs/FEATURES.md`.

- Security: a successful sign-in (or CardDAV authentication) no longer resets its address's per-IP failure budget, so one valid account can no longer be used to keep guessing other accounts' passwords from the same address.

- Security: user-management changes (create, role, reset password, deactivate/reactivate, clear MFA, assigned IMAP and CardDAV credentials) and SSO settings now need the acting admin's account password, or a KySignOn confirmation, for each change. API clients send it as `adminPassword`/`adminAuthSecret`. The SSO client secret is no longer returned by `GET|PUT /api/admin/sso` (`clientSecretSet` instead); leaving it blank keeps the stored secret only for the same issuer and client ID.

- **BREAKING: scrypt credential hashes are retired; Argon2id is the only supported password hash.** An account whose password hash predates Argon2id (it never signed in after the Argon2id release, so it was never upgraded) can no longer sign in with a password: the correct password is refused exactly like a wrong one. Nothing is deleted or rewritten automatically. An administrator must reset each such password in Admin → Users (`POST /api/users/{id}/reset-password`); as with any admin reset, a browser-held PGP key wrapped under the old password becomes inaccessible. To find them: startup logs a WARN, "accounts hold a retired (pre-Argon2id) password hash…", with `count`, then one WARN per account with its `user_id`; each refused attempt logs a WARN with its `user_id`; or search `$CONFIG_DIR/users.json` for `"passwordHash": "scrypt$`. The same retirement applies to other credentials still stored in the `scrypt$` format: CardDAV app passwords (`$CONFIG_DIR/users/<id>/carddav-auth.json`; regenerate in Settings), recovery codes issued before keyed digests (regenerate), and native devices paired before the SHA-256 device-secret format (re-pair). Argon2id hashes written at an older cost are still upgraded on the next successful sign-in.

- Update the pinned Go compiler and matching builder digest to 1.26.9 for standard-library security fixes; keep Sender Blocks test expiries relative to the test run.

- Settings → Mail → Storage uses compact mailbox rows with usage beside the address and a full-width meter, replacing nested cards. Figures and quota warnings are unchanged.

- Native mail: the outbound worker no longer logs "native outbox discovery deferred" when the API and daemon check the same idle mailbox (typically a disabled extra mailbox) at the same moment, such as at startup. Mailbox validation now waits up to five seconds for the other process's lock instead of treating the mailbox as unprepared. Disabled mailboxes still refuse new mail and new sends.

- Admin → Server → Mail domain lists domains as a compact table, one row each with status, DNS state and actions, domains needing action first. TXT records show only for domains awaiting verification, with copy buttons; established domains keep theirs under "TXT records to keep". On phones each domain is a short card.

- Import Mail and Export Mail moved from Settings → Mail to Security, behind its page re-authentication; each import and export still asks for its own confirmation. Export refusals now return to `/settings/security?tab=export`.

- The KySignOn "Confirm it is you" dialog uses the app's modal frame instead of an unstyled browser dialog; it and the PGP unlock dialog stay a card on phones instead of filling the screen.

- Webmail layout: "Your mailboxes" in the sidebar is a dropdown, and the radio buttons and folder checkboxes in Export Mail and Import Mail sit beside their text instead of above it.

- Webmail: a user with additional native mailboxes now chooses between them from the "Your mailboxes" dropdown in the sidebar and can read, search, file, draft and send from each, sending from that mailbox's addresses. The choice is kept for the browser tab; a mailbox that is disabled or removed falls back to the primary with a notice. An autosaved unsent message goes back to the mailbox it was written in, and is kept rather than restored elsewhere while that mailbox is unavailable. Settings → Filters says which mailbox Run rules now uses.

- KySignOn confirmation of a sensitive action (export, import, PGP, backup and the rest) now works in real browsers. KyPost's Cross-Origin-Opener-Policy made the sign-in window look closed as soon as it opened KySignOn, so the confirmation was cancelled within a second and the finished sign-in was refused with "restart the action". The page now waits for the sign-in until it is confirmed, cancelled with Cancel, or five minutes pass.

- A wrong password or two-factor code when confirming a sensitive action (sender blocks, mail addresses, quarantine, mail domain, relay, backup, recovery, export/import, PGP, SSO link) is now refused with 403 and shown on the page. It was a 401, which the web app took for an expired session and silently reloaded the page. Sign-in and password change keep their statuses.

- Native receiving: mail to a disabled extra mailbox is now refused as an unknown recipient (`550 5.1.1`), like a released or disabled address, instead of `451 4.3.0 Receiving storage unavailable`, which made senders retry for days. Hosted pickup quarantines such mail instead of leaving it waiting.

- Native mail: parallel deliveries, sends and account allocations no longer fail with a spurious "mail domain proof missing, expired or changed" error when another request refreshed the same domain proof at the same moment. Only a changed DNS challenge is refused.

- `POST /api/admin/native-recovery/release` releases a qualified, repaired native restore hold when `KYPOST_NATIVE_RESTORE_RELEASE=true` (default off). Only an unlinked local administrator on a password session with step-up may release; every precondition is rechecked under the fences with a fresh DNS proof, and the bundled receiver requires `"confirm": "original-host-decommissioned"`. The release deactivates non-native accounts the evidence shows inactive and demotes non-native administrators it shows without the administrator role, writes those directory rows inactive, records release floors and token fences, and renames the hold to `native-restore-released.json`. Status then reports `released` and the KyIdentity resync still needed. Do not downgrade below this version after a release.

- `kypost-server restore status` and `GET /api/admin/native-recovery/status` report, read-only, whether a held native restore meets each release precondition and why not, with next steps.

- Native restores now record `state/native-restore-qualification.json` as their last step (hold epoch, each mailbox's new reference generation). A read-only checker reports every reason a restore is not yet qualified for hold release; holds from older versions must be restored again with this version.

- Native restore: durable release floors in `sso-lifecycle.json` stop the provisioning worker, native allocation and the directory webhook from recreating, allocating or reactivating a subject from directory state older than, or contradicting, the evidence a hold release consumed; unchanged active subjects and deactivations still apply. The hold release writes them (design in `docs/NATIVE_RESTORE_RELEASE.md`).

- Native mailboxes now hold real mail: each has a 5 GiB quota (5 × 2^30 bytes; set `KYPOST_MAILBOX_QUOTA_BYTES`, 256 MiB to 1 TiB, for the whole deployment), a 25 MiB message limit and 1,000,000 records, up from 32 MiB, 5 MiB and 10,000. `migrate-native` raises existing mailboxes, primary and extra, at the next start (the ledger first, then each mailbox's database and preparation file, so a crash or a quota changed in between finishes at the following start), and migrates a restored older backup the same way. A quota lowered below a mailbox's usage never locks it: its mail stays readable, movable and deletable and backups still validate; only new mail is refused until it is back under. The receiving buffer is raised in place to 25 MiB per message and 512 MiB held (Maddy now accepts 25 MiB messages, matching Cloudflare). A full mailbox answers `452 4.2.2 Mailbox full` at RCPT and DATA, and new mail is refused with `452 4.3.1` before the state drive fills, keeping 10% of it or 5 GiB free, whichever is larger; both are temporary, so senders retry and nothing is lost. Hosted pickup leaves a full mailbox's mail in R2 and stops at the drive reserve. Imports refuse uploads that would cut into the reserve (checked up front for the declared length plus other uploads in flight, and every 4 MiB while streaming) and stop before the message that would; uploads may now take two hours. A zip whose central directory is over 8 MiB or 10,000 entries, whose headers do not end exactly at the (zip64) end record, or whose zip64 end record does not sit right before its locator, is refused before it is parsed, so the larger upload cap cannot turn into tens of GiB of memory. Settings → Mail → Storage shows each of your mailboxes' usage, warning at 80% and 95%; Server → Mail addresses shows every mailbox's usage and warns when unused quota passes 80% of the free space beyond the reserve. `GET /api/mailboxes` and `GET /api/admin/mail-addresses` carry `usedBytes`/`quotaBytes`, the latter a `storage` summary. Without `KYPOST_BULK_BACKUP_REPOSITORY`, backups fail once a mailbox passes 64 MiB: set it before mailboxes grow. Mail waiting in the receiving buffer counts against its mailbox's quota, and RCPT refuses a mailbox with less room than one 25 MiB message (for that recipient alone; Maddy gives no size at RCPT). Draft saves, appends, imports and outgoing mail are refused at the drive reserve by the mailbox store itself, so a quota larger than the free space cannot fill the shared drive; delivered mail, replays and filing a Sent copy after sending are never refused. An invalid `KYPOST_MAILBOX_QUOTA_BYTES` stops only native mail. `migrate-native` names any mailbox that could not take the limits and leaves the others working. A quota change during a native recovery repair voids its evidence; start a new challenge. Rolling back to an older image needs the pre-upgrade backup: older images refuse the raised receiving-buffer limits.

- Mail bulk backup: set `KYPOST_BULK_BACKUP_REPOSITORY` to a restic repository outside the data volumes (compose: mount it at `/kypost-bulk`) and every mailbox and receiving database is backed up there, streamed to disk rather than memory, instead of inside the sealed capsule, so mailboxes are no longer limited to 64 MiB each and 256 MiB together. The capsule seals the full snapshot ID and each file's SHA-256, and a new `private/bulk-backup.key` (created with the repository, sealed in every capsule) is the restic password. `private/bulk-backup.repo` records the repository ID: a different repository, or an empty directory where the key says one existed (an unmounted share), is refused rather than initialized. `rest:https://` repositories are accepted and recommended with an append-only rest-server, because a local repository is writable by KyPost; the URL is redacted wherever shown. Runs back up from a fixed path under `--host kypost`, so restic retention groups them. Each run first deletes scratch a killed run left behind and refuses to start unless the scratch filesystem keeps 10% or 5 GiB free after a copy of the mail (`KYPOST_BACKUP_SCRATCH_DIR` moves scratch elsewhere). Runs, drills and exports get 16 minutes plus 10 minutes and a minute per 2 GiB of mail (at most 4 hours more). Restore and drills restore exactly that snapshot with `--verify` and `--no-lock` (a read-only mount works), check the repository ID, re-hash every file and refuse missing, extra or altered files before any other check; restore needs the same repository and, when the capsule's recipe says so, refuses before shares are entered. Any restic failure fails the backup. Server → Backup shows the snapshot of the last delivered capsule. Nothing is pruned automatically; see [mail bulk backup](docs/RESTORE.md#mail-bulk-backup) for retention. Without the variable, mail stays in the capsule as before and a backup over the limits fails naming it. The image now includes Debian's `restic`.

- Admin → Server → Sender blocks manages sender blocks from the web UI: the blocks in force (kind, value shown as plain text with hidden characters as code points, source, level, expiry and creation in local time with zone, reason), with automatic domain blocks called out in words because one can cover a whole mail provider; the automatic-evidence status (damaged or reset evidence, when automatic domain blocks start, automatic blocking full, protected-domain record full); adding an address or exact-domain block with optional expiry and reason; and removing a block, which also suppresses automatic re-blocking for 30 days. Each change is confirmed and needs the account password or KySignOn; server refusals (own domain, list full, invalid value) are shown as returned. Adding names the block it replaces and says a full list evicts the soonest-expiring automatic blocks (the notice counts any removed); removing says whether a domain block or address blocks still refuse the sender. Past expiries are refused before sending.
- Untrusted names on the Quarantine, Sender blocks and IMAP import screens now show non-ASCII spaces (such as U+00A0 and U+3000) and the full-width and small @ lookalikes as code points, so a sender like `billing[U+FF20]partner.com` padded with U+3000 cannot pass as another domain.
- Maddy receiving with the Rspamd sidecar now blocks abusive senders automatically. A spam rejection counts against a sender only when the envelope sender equals the message's From address, SPF passes for it on the scanner's own check from the real connecting IP, and a DKIM signature verifies for exactly that domain; `Authentication-Results` headers in the message are ignored. Five counted rejections in an hour block the address for 1 hour, then 24 hours, then 7 days; 30 clean days reset the level. A domain is blocked only after 5 of its addresses were blocked within a day, only if no authenticated mail was ever accepted from it, and only after 30 days of collecting that history. Automatic blocks use at most half of the block list and are evicted, soonest-expiring first, before an administrator's block is ever refused; an automatic block never evicts another, so past that share new ones are refused and the block list reports `automaticFull`. Domains recorded as good are never evicted (at most 50,000, and 50 per parent domain); a full record stops recording and reports `goodFull`. Your own domains, the null sender and senders under a manual block are never blocked automatically; unblocking stops automatic re-blocking for 30 days and always removes the block, with a warning if that suppression cannot be recorded. Evidence (`STATE_DIR/receiving/sender-evidence.json`: block IDs, counts and times only, under 6 MiB) is sealed in backups when valid; a damaged copy is set aside and counting restarts, and the block list response reports it. Evidence work never delays an SMTP reply by more than 2 seconds. The CLI now audits with the API's action names (`block_sender`, `unblock_sender`). The Cloudflare profiles collect no evidence.
- Sender blocks: every sender either receiving profile accepts can now be blocked (non-ASCII local parts, underscores and other characters in domains), and both profiles accept the same senders: Maddy now refuses quoted local parts, domain literals and internationalized sender domains at RCPT with `550 5.1.7`, as the Cloudflare Worker already did. Blocks compare after lowercasing A-Z only, identically in KyPost and the Worker; the Worker no longer lowercases non-ASCII in sender domains, so a sender domain with the Kelvin sign is refused instead of read as `k`. The block list's size is measured exactly as the routing table encodes it, and blocks that no longer fit beside the routes are left out of the Cloudflare table (manual before automatic, newest first) with an error in status, so routes always publish. Maddy answers `451 4.3.0 Sender blocks unreadable` (rather than a storage error) while the list is damaged. Adding a mail domain that a block matches is refused until you unblock it, and backups refuse a malformed block list.
- Administrators can block abusive senders by address or by domain in both native receiving profiles: `kypost-server receiving blocks list|add|remove` (the value repeated after `--confirm`) or `GET|POST /api/admin/receiving/blocks` and `DELETE /api/admin/receiving/blocks/{id}` (account or KySignOn confirmation; the URL carries the block ID, never the address). Maddy refuses a blocked sender at RCPT with `550 5.7.1 Sender blocked` before storing anything; the Cloudflare Worker rejects it from the signed routing table, which is republished within seconds of a change. A block can expire at a set time (`--until`, or `until` in Unix ms) and carries a reason code (`spam`, `phishing`, `abuse`, `other`), never free text. Domain blocks match exactly, not subdomains; internationalized domains are given as A-labels. Your own mail domains and addresses on them cannot be blocked, and bounces (the null sender) are never blocked. Already accepted mail is unaffected. If the block file becomes unreadable, Cloudflare routes keep publishing with the last published blocks (status shows the error), so a damaged file can never let the routing table age out. Blocks live in `STATE_DIR/receiving/sender-blocks.json`, are sealed in backups and are audited with a block ID, never the address; at most 5000. Automatic blocks and an admin screen are later changes.
- Continuous Cloudflare mail that waited through a restore and takeover is no longer stuck: it arrives quarantined as "original owner unknown" (captured under a routing table the restored server never published, so its owner cannot be proven), and Server → Quarantine offers Release to current owner…, which delivers it to the recipient address's owner today, at its current generation and only while the address is active, after a confirmation saying that owner is not proven to be the original. The release names the mailbox the administrator reviewed and is refused if the address moved to another owner since. API: `{"toCurrentOwner": true, "currentMailbox": "<as listed>"}` on release, audited separately; CLI: `receiving quarantine release-to-current-owner <gateway> <id> <currentMailbox> --confirm <id>`. An ordinary release of such mail now explains this option instead of asking to resync. Pickup isolates stuck mail: a message refused for a passing reason (domain proof, admission, scanner) waits from one minute up to an hour before it is fetched again, so it no longer crowds out newer mail, and a message too large for its mailbox is quarantined with its bytes instead of stopping pickup; only a full receiving store stops it. The Worker now refuses envelope senders KyPost cannot hold (quoted or malformed local parts, domain literals, over 320 bytes), so the sender gets a bounce. Refused provider objects are counted separately in status and no longer trigger the oldest-mail warning. A corrupt credential file shows as an error in status.
- Continuous Cloudflare receiving, KyPost side (offline tests only; not qualified live). Set `KYPOST_CLOUDFLARE_RECEIVING_ORIGIN` to the Worker and the daemon publishes, every 30 seconds and within seconds of an address change, a table of every admitted active address on a proven mail domain, signed with KyPost's own Ed25519 key, re-signed at least hourly and always at a revision above both its own and the Worker's last one. An address whose domain proof or admission fails for a moment keeps its route; only a release, disable, reassignment, offboarding or domain removal drops it. Pickup reads the whole queue each cycle, checks every message against the owner and address generation frozen when Cloudflare accepted it (a mismatch, or a table revision this instance never published, is quarantined with its bytes and never delivered to the address's current owner), scans it with the local Rspamd sidecar (a reject verdict files it to Junk, because Cloudflare already accepted it; scanner failure or soft reject retries later) and imports it. The provider copy is deleted, by its digest, only after the local receiving store holds it imported or quarantined; a lost delete is retried. A lapsed domain proof leaves that domain's mail waiting in R2, and a full receiving store stops fetching. Credentials (bearer and signing key) live owner-only in `SECRET_DIR` and are sealed in backups together with the pickup ledger and published tables; a host-local marker that is never backed up makes a restored copy start fenced, contacting nothing. `kypost-server receiving cloudflare init` creates them and prints only the bearer's SHA-256 and the public key to deploy as Worker secrets; `rotate` replaces both; `takeover --confirm move-receiving-here` moves receiving to a restored host, and the previous host is refused on every route, stops and reports itself fenced. Status: `kypost-server receiving cloudflare status` and `GET /api/admin/receiving/cloudflare` (counts and times only). Mail waiting over an hour is flagged. Abuse blocks, the takeover screen and removing the pilot are later changes.
- Continuous Cloudflare receiving, Worker side only (`receiving-worker/continuous.mjs`; KyPost does not use it yet and nothing is deployed). It accepts mail only for addresses in a routing table signed by KyPost's Ed25519 key, refuses blocked senders and unknown addresses before reading the message, enforces each address's size cap and stops accepting once the table is 14 days old. Accepted mail is stored in private R2 under a time-ordered key with a frozen envelope, never overwritten; a storage failure is not a bounce. KyPost picks up over HTTPS with a dedicated bearer secret checked before any mail is read: list, fetch, delete only on digest match, read and install the table (newer revisions only) and rotate the bearer and signing key, which immediately locks out the previous holder. Signing keys must be valid prime-order Ed25519 points and a rotation must replace both the bearer and the key; addresses must be ASCII (internationalized domains as A-labels). Running it needs Workers Paid. The one-message pilot is unchanged. Wire contract: [continuous receiving](docs/CLOUDFLARE_CONTINUOUS_RECEIVING.md#wire-contract).
- Users can import from another mail account over IMAP into their own native mailbox under Security → Import Mail → From another mail account: server, port and security (TLS on 993 or STARTTLS on 143, certificate always verified), username and password or app password. After the account or KySignOn confirmation (which never carries the provider password) the server signs in, lists the folders (Gmail's All Mail and Starred start unchecked, since they repeat other folders) and copies the chosen ones under `Imported/<host>` as a background job with folder progress and cancel. The provider is opened read-only (EXAMINE, BODY.PEEK; nothing is changed or deleted there); each message keeps its exact bytes, received date (INTERNALDATE), read state and flag (as starred). The password is held in memory only until the job signs in and is never stored, logged or shown; the audit names the host but never the username. Only public addresses are dialled: a name resolving to any loopback, private, link-local, CGNAT or reserved address is refused, and the validated address is the one connected to. Messages announced over the per-message limit are skipped without downloading, and a message larger than announced, a folder announcing more messages than the job may handle, or a session reading more than twice the mailbox's storage (every byte from the server counted) stops the job, which runs at most 4 hours. Failed sign-ins are limited per user, across confirmations: six in an hour, then listing is refused for an hour; at most four listings connect at once server-wide. Duplicates are skipped, so importing again resumes. Same limits and incoming-encryption refusal as file import. API: `POST /api/import/imap`, `POST /api/import/imap/{token}/folders`, `POST /api/import/imap/{token}/start`.
- Users can import mail into their own native mailbox under Security → Import Mail: an mbox file (mboxrd or mboxo, CRLF or LF; Thunderbird's extensionless folder files work), one EML, or a zip of EML files, into an existing folder or a new one (default `Imported`). Starting needs the account password or a KySignOn confirmation and gives a single-use upload link for that browser session; the upload shows progress and goes to a temp file under the state directory, at most the mailbox's storage quota (32 MiB today). A background job then stores each message as parsed from the file, marked read and never processed by the poller even if later marked unread, dated by its `Date` header; it survives the browser leaving, shows imported, duplicate and skipped counts, and can be cancelled. Messages already in the folder are skipped as duplicates, so re-importing after a restart (which loses the job; its temp file is removed at startup) is safe. Empty, header-less and oversized messages (over the mailbox's 5 MiB message limit) are skipped and counted without stopping the import; a zip with more than 10,000 entries or expanding beyond the quota is refused, and an entry inflating more than 100-fold is skipped. A job handles at most 20,000 messages (counting duplicates and skipped ones) and an upload at most 20 minutes, so floods and trickling uploads cannot hold a slot. mboxo files lose one `>` from a genuine `>From ` line, and an unquoted body line `From ` after a blank line splits a message. Imported mail is not scanned for spam, not run through rules and sends no notifications. Import is refused while incoming encryption is on or pending, and stops if it is turned on mid-import, because imported mail would be stored unencrypted. One import runs per user and two per server; each is audited without subjects or addresses. Users whose mail stays on an external IMAP server, and administrators, cannot import. API: `POST /api/import`, `POST /api/import/{token}`, `GET /api/import`, `POST /api/import/cancel`.

- Users can export their own native mailbox, or one folder of it, under Security → Export Mail, as an mbox file (mboxrd) or a zip of EML files. Both hold the exact stored bytes, so encrypted messages stay encrypted; flags and labels are not included. Exporting needs the account password or a KySignOn confirmation and gives a single-use download link valid for five minutes in that browser session only. One export runs per user and two per server; each is audited without subjects or addresses. The screen shows how many messages are being downloaded; a refused download returns to the screen with the reason, and Retry when another export was still running. mbox needs HTTP/1.1 between a reverse proxy and KyPost (nginx: `proxy_http_version 1.1;`), because over HTTP/1.0 a cut-off download looks complete; choose the EML zip otherwise. A slow connection gets time in proportion to each message's size, and a stalled one gives up its slot. Windows device names (`CON`, `NUL`, `COM1`…) among folder names are prefixed with `_` in the zip. External IMAP accounts are told to use their provider's export, and administrators cannot export anyone's mail. API: `GET /api/export/folders`, `POST /api/export`, `GET /api/export/{token}`.

- Server → Quarantine reviews quarantined native mail: received time, envelope sender, recipients with the mailbox and user each was frozen to, size and gateway/ID, 100 at a time with Load more, and never the body or subject. The sender and every other field render as plain text, with control, bidi, zero-width and blank-letter characters and stacked combining marks shown as `[U+XXXX]` (a run of one code point as `[U+XXXX ×N]`); a hostile sender wraps inside its own column and cannot squeeze or paint over the rest of the table. A recipient with no user reads "mailbox gone or owner changed; release will be refused". Times show their time zone. A cancelled KySignOn or local credential failure says nothing changed and keeps the screen usable. Release confirms the frozen mailboxes and that the mail never goes to an address's current owner; Discard confirms the bytes are deleted for good and that an interrupted release may leave it partially released, which is shown as a warning. Both need account or KySignOn confirmation. Refusal reasons are shown as returned and the list re-read; an unanswered or mismatched answer locks the screen until reload; with native mail off the tab says so.

- Quarantined native deliveries can now be released or discarded instead of waiting forever. Administrators list them with `GET /api/admin/receiving/quarantine` or `kypost-server receiving quarantine list` (envelope sender, recipients, frozen mailbox and owning user, received time and size; never the body, subject or headers), then release or discard each one with account or KySignOn confirmation (API) or the delivery ID repeated after `--confirm` (CLI). Release goes only to the mailbox the mail was frozen to, never to an address's new owner, and only while that mailbox exists, is active and still belongs to the same KyIdentity subject; otherwise it is refused with the reason and discard remains. Release reuses import, so an interrupted attempt never duplicates or loses mail. Discard removes the bytes and keeps a tombstone so a replayed receipt or re-pickup cannot bring it back. Both are audited without message content and refused under a restore hold. Receiving tombstones now record whether a delivery was imported, released, discarded or partially released (discarded after an interrupted release that may already have reached some mailboxes); stores from before this change gain the field on open. Release refusals say whether the frozen mailbox is durably gone, disabled or offboarded (discard remains) or only not admitted right now (resync and retry). Accepted mail waiting for a disabled mailbox, or for an owner KyIdentity offboarded or promoted to administrator, is now quarantined instead of retried forever, so it no longer holds the receiving budget; re-enable the mailbox and release it if it is still wanted. The CLI must run as the state owner (`docker compose exec --user kypost kypost-server kypost-server receiving quarantine ...`), logs its actions as `cli:<uid>` to the terminal only, and leaves the tombstone and mailbox receipt as the durable record.

- Native receiving no longer stops after 10,000 imported messages. Once every recipient's mailbox has committed a delivery, the acknowledgment replaces its receiving record with a small tombstone in the same transaction; the 10,000-record limit now counts only waiting (staged, pending and quarantined) mail. Tombstones keep an exact receiver or pickup replay from delivering the message again; sealed backups carry them while `ingress.db` stays under the 64 MiB per-file cap (about 360,000 typical tombstones). Receipts acknowledged by an earlier or downgraded version are converted when the receiving store opens. Tombstones are not pruned yet: typically 190-210 bytes (about 2 million in the receiving storage budget), but a flood to many aliases with long senders fits about 170,000, and a full budget stops reception, so pruning remains a public-MX gate. Backups now snapshot the receiving store before any mailbox, so a message imported while a backup runs is never restored as a tombstone without its mail. Receiving audit lines record `replayed` for an already archived delivery.

- Server → Mail addresses manages additional mailboxes: New mailbox creates one for a user, and each additional mailbox offers Disable or Enable, with account or KySignOn confirmation. Creating confirms that the address is held permanently and the mailbox cannot be deleted, that the user selects it in their mail client and that incoming encryption is unavailable to them while it is active (disabling it restores the option); disabling confirms that delivery and sending stop at once, mail is kept, the user cannot open it until it is enabled again and queued outgoing mail is quarantined for good. Each mailbox shows its kind and state; an unfinished one shows how to finish it and offers no actions, and primary mailboxes offer none either. Server refusals (such as an owner with incoming encryption on) are shown as returned, and every answer is validated before display.

- Extra native mailboxes (backend): administrators give an everyday user further mailboxes, each with its own primary address on an established domain, through `/api/admin/mailboxes`, and disable or re-enable them; administrator and `legacyMixedUse` subjects get none. Each mailbox has its own storage under `$STATE_DIR/mailboxes/`, its own classification state, outbox and Sent folder; devices, notifications and sorter learning stay with the user's primary mailbox. Disabling a mailbox stops its delivery, sending and access and keeps its mail; deactivating or promoting the KyIdentity subject disables all of its mailboxes. Clients list their mailboxes with `GET /api/mailboxes` and select one with the `X-KyPost-Mailbox` header; without it every route serves the primary, so existing clients are unchanged, and an unknown, foreign or disabled mailbox answers one 404. Native notifications carry the mailbox ID. Sorter learning covers the primary mailbox only, and incoming encryption and extra mailboxes exclude each other: an extra mailbox cannot be created or re-enabled while its owner has incoming encryption on (or a replacement pending), incoming encryption cannot be enabled while the user has an active extra mailbox (the Security page shows why; an administrator disabling every extra mailbox lifts this); both checks are made under the user's settings lock, so concurrent requests cannot leave both on, and the poller never polls an extra mailbox past that rule. `POST /api/rules/run` honours the mailbox selection. Disabling an extra mailbox quarantines its queued outbox jobs for good. A creation interrupted before its storage exists is skipped by polling and outbox recovery until it is repeated. Backups carry extra mailboxes; restore validation refuses device or notification rows in one and rotates its message references, and the recovery authority digest includes them, so creating, disabling or re-enabling one needs a new recovery challenge.

- Server → Mail addresses lists native mailboxes with each address's kind, state and generation, filterable by user, and adds, releases and reassigns aliases with account or KySignOn confirmation. Adding, releasing and reassigning ask first and name the consequences (an added address is held permanently); primary addresses offer no actions. A change saved while its receiving route is still pending shows the server's warning beside the success; server refusals are shown as returned and the list is re-read; only a request that never got an answer locks the screen until reload. The list and every answer are validated before display. Here and on Mail domain, a change that was saved but whose follow-up read failed now says so instead of showing only the read error.

- Native aliases: administrators add aliases to an everyday user's mailbox, release them and reassign released ones through `/api/admin/mail-addresses`; administrator and `legacyMixedUse` subjects get none. Mail to an alias lands in the owning mailbox (once per message, however many of its addresses it names), and native compose and client-PGP sends accept an owned active alias as `from`; anything else stays 403. Every address now has its own generation, changed only on release, reassignment, disable and re-enable: ordinary KyIdentity edits no longer quarantine accepted mail, while deactivation, reactivation and promotion disable or re-enable a subject's addresses inside the directory update itself (a failed ledger or route write fails the webhook and KyIdentity retries). Mail and queued outbox jobs frozen against an older generation are quarantined, never delivered to a new owner. Released addresses stay reserved, never deleted. Restore validation checks routes and bindings against each address's history, and the recovery authority digest includes every address, so an outstanding recovery challenge needs a new one after upgrade. Existing ledgers are switched over safely: generations are raised once to the directory revision their routes carried.

- Add `Date` and `Message-ID` to server-composed mail (compose, Sent copies, drafts, pickup and system notices, send-as probes). Each message is stamped once, so the delivered bytes, native outbox retries and the Sent copy share one Message-ID; PGP envelopes carry them outside the signed/encrypted part. The plaintext IMAP Sent copy is now the delivered bytes plus Bcc rather than a rebuild, so it also keeps the sent From. Client-supplied PGP MIME is unchanged. AWS SES replaces both headers, so the delivered Message-ID differs from the Sent copy there.

- Support several verified native mail domains under one KyIdentity issuer (backend; the admin screen still manages the founding domain). New admin routes list, add, verify and retire domains (`/api/admin/mail-domains`); the existing `/api/admin/mail-domain` routes keep serving the first configured domain. Each domain keeps its own DNS proof: re-verifying or a lapsed proof on one domain never blocks allocation, receiving or sending on another. A primary address may sit on any configured domain. Retiring a domain is refused while an address on it is active or a queued/retryable outbox job sends from it; its address records are kept. The relay accepts a `domains` set: adding or removing a domain alone keeps the relay generation, removal is refused while queued/retryable jobs use it, and removed domains stay valid for backup validation of older jobs. The generated Maddy profile lists every configured domain; regenerate it and restart the receiver after a domain change. A version-1 or phase-1 binary refuses a set with several domains. Retirement is also refused while accepted (pending) incoming mail is bound to the domain, while the relay still sends for it (remove it from the relay first) or under a restore hold. A retired domain can be re-added: it starts with a new challenge and carries no mail until verified again, then its kept addresses resume for their recorded mailboxes and it can rejoin the relay without changing the relay generation; until then a subject whose primary is on it cannot be provisioned. Relay updates need fresh DNS only for newly added domains (retained ones prove when they can; at least one must), so one lapsed domain no longer blocks a credential rotation. Queued mail whose sending domain was retired or removed from the relay is quarantined instead of retried forever, and a deactivated owner's queued mail is quarantined even while DNS is down. A primary address on an unconfigured domain is recorded as a provisioning failure instead of being retried.

- Server → Mail domain manages the verified domain set: each domain shows whether it is established, awaiting verification (with its TXT record and expiry), lapsed or retired, the founding domain is marked, and domains can be added, verified, re-challenged, retired and re-added with the usual account or KySignOn confirmation. Retiring asks first and names what refuses it, and is unavailable while the relay sends for the domain; adding a domain already in service is refused instead of silently replacing its challenge. Server refusals and migration errors are shown as returned and the screen re-reads status; only a request that never got an answer locks the screen until reload. Retiring under a restore hold now returns the hold remediation instead of a generic refusal. The relay section picks its sending domains and saves a domains-only change without re-entering relay credentials. Against an older server the screen keeps the single-domain view.

- Support several verified native mail domains under one KyIdentity issuer. New admin routes list, add, verify and retire domains (`/api/admin/mail-domains`); the existing `/api/admin/mail-domain` routes keep serving the first configured domain. Each domain keeps its own DNS proof: re-verifying or a lapsed proof on one domain never blocks allocation, receiving or sending on another. A primary address may sit on any configured domain. Retiring a domain is refused while an address on it is active or a queued/retryable outbox job sends from it; its address records are kept. The relay accepts a `domains` set: adding or removing a domain alone keeps the relay generation, removal is refused while queued/retryable jobs use it, and removed domains stay valid for backup validation of older jobs. The generated Maddy profile lists every configured domain; regenerate it and restart the receiver after a domain change. A version-1 or phase-1 binary refuses a set with several domains. Retirement is also refused while accepted (pending) incoming mail is bound to the domain, while the relay still sends for it (remove it from the relay first) or under a restore hold. A retired domain can be re-added: it starts with a new challenge and carries no mail until verified again, then its kept addresses resume for their recorded mailboxes and it can rejoin the relay without changing the relay generation; until then a subject whose primary is on it cannot be provisioned. Relay updates need fresh DNS only for newly added domains (retained ones prove when they can; at least one must), so one lapsed domain no longer blocks a credential rotation. Queued mail whose sending domain was retired or removed from the relay is quarantined instead of retried forever, and a deactivated owner's queued mail is quarantined even while DNS is down. A primary address on an unconfigured domain is recorded as a provisioning failure instead of being retried.

- Separate administrators from native mailboxes: with native mail enabled, a KyIdentity subject holding `kypost.admin` now gets an ordinary mailbox-less KyPost account (no address reserved, no storage prepared), and native mail access, sending and receiving refuse administrator subjects. Administrators who already held a mailbox at migration keep it through `legacyMixedUse` until the mixed-use migration ships; demotion clears that flag for good. Promoting an everyday user refuses their mailbox from the next request and keeps all mail; demotion restores it. Outgoing mail queued before a promotion is quarantined and does not resume after demotion, and a mailbox reservation not yet published when its owner was promoted stays orphaned (kept, never delivered to). Demoting an administrator never turns their account into a mailbox. Refused requests answer 403 with `administratorIdentity: true` and "administrator identities have no mailbox; use your everyday identity", never 401, so clients keep their session and device pairing. With native mail enabled, administrators also cannot save or test personal IMAP settings; IMAP-only deployments are unchanged, and IMAP settings saved earlier are kept until the mixed-use migration.

- Move native mail storage to the addressing v2 formats (domain set `native-domains.json`, ledger version 2 with mailboxes and per-address generations, relay version 2 with a domain set) and convert existing deployments at container start with `kypost-server migrate-native`, run as the runtime user. Migration is crash-safe and idempotent, keeps the relay generation, queued jobs, receiving bindings and restore holds, and fails closed: half-migrated state and version-1 binaries refuse native mail while IMAP keeps working. Backups accept both formats. Configuring a mail domain now initializes an empty native ledger, so restoring a deployment with a configured domain but no native accounts is held like a relay-only restore, with no release path yet. Still one domain and one mailbox per user. Roll back by restoring the pre-upgrade backup.

- Add controlled one-message Cloudflare Email Worker/R2 capture and private manual HTTPS pickup, with frozen native ownership, exact bytes and durable replay receipts. Require local content scanning without invented SMTP peer provenance; retain provider bytes on refusal and after import. No continuous receiving, automatic provider cleanup or client contract changes.

- Add optional pinned local Rspamd sidecar and bounded pre-commit native SMTP filtering; defer scanner failures, preserve accepted replay and mailbox bytes, and keep existing IMAP/client behavior.

- MIME-encode non-ASCII subjects in generated messages and stored copies for SMTP relays that require seven-bit headers; preserve header sanitization and client-encrypted PGP/MIME.

- Retain bounded native SMTP rejection codes and outbox correlation IDs in shared API/daemon logs without provider replies, credentials or correspondence; preserve delivery, retry and client-response semantics.

- Restore private data-root permissions during startup under restricted Kubernetes capabilities without requiring CAP_FOWNER, and remove that capability from Compose; preserve retained mail and descendant modes.

- Add opt-in Android emulator native-mail qualification using real pinned HTTPS registration, Keystore pairing preferences, Room/native references, bodies, labels, attachments and ordinary TLS relay sending/Sent. Preserve production interfaces and keep PGP enrollment, physical devices and provider delivery as separate gates.
- Fence pre-restore browser/device ID tokens for historically qualified published native accounts with durable directory issuance cutoffs, including accepted future clock skew. Preserve higher floors, legacy authority and the native hold.

- Join actual SMTP receiving and daemon import to the production HTTPS native mail API, checking both frozen owners, exact binary attachments and cross-owner reference refusal without IMAP. This adds qualification only.
- Bound verified ID-token issuance timestamps in the shared browser/native verifier: require positive iat and at most 30 seconds of future clock skew before access grants. Preserve browser expiration and native five-minute token age; no native restore release is enabled.
- Qualify mailbox/receiving backup refusal when committed WAL data exceeds the per-file cap although the main database fits. Check explicit failure, no local capsule or leftover scratch, and retained original rows; backup limits remain unchanged.
- Qualify internal held-native repair planning and an atomic native-only access batch with intent-before-write ordering. Reverify current receipt/storage authority, preserve legacy credentials and PGP data, and retain the hold. Persist native-only repair intent/provenance barriers before account writes and qualify explicit before/after completion, interrupted/repeated repairs and newer-authority invalidation. Expose separately confirmed `POST /api/admin/native-recovery/repair`, retaining the original administrator/session proof through account publication and revoking native sessions, device/push, pairing and CardDAV credentials before completion. Cleanup failure stays held and incomplete. No hold release is supplied.

- Deny held native password/derived, MFA, SSO/step-up, session/admin and QR key-exchange authority independently of native feature flags. Preserve recovery material/nonces and legacy recovery administration; no hold release is introduced.

- Add protected, challenge-bound KyIdentity recovery-evidence storage and durable revision barriers for unpublished reservations in held native restores. Preserve ordinary published-account offboarding/demotion and permit ownership-validated held device/subscriber revocation without mail access. Preserve account state and the hold; fence local admin authority cycles and support bounded large exact-action uploads. Evidence import alone grants no account repair or hold release; separately confirmed held repair is described above.

- Align the contribution template with human-only attestations: record personal verification and trust-boundary explanations separately from agent checks and CI/review evidence.

- Give each offline native restore/quarantine attempt a fresh hold epoch, including retries and failed validation. Preserve holds on entropy/write failure; no restore activation or hold release is introduced.

- Qualify refusal of signed recovery evidence by ordinary directory sync without account, revision or hold mutation; document the available KyIdentity exporter and pending challenge/repair boundary.

- Web reader shows a "Copy code" card with a never-share warning for a verification code in INBOX mail under 15 minutes old; never on `$Phishing` mail. It makes no claim about the sender and no network request. Detects 5-8 digit and evenly grouped codes (`123 456`) near a code word, and 4-digit, alphanumeric and mixed-case codes (`K7P2QX`, `G-123456`, `a7Bx9k`) only after "code is"/"code:"/"is your … code", by bounded pattern matching, never the classifier.

- Revoke restored native CardDAV app-password hashes and deny held native accounts on both cached and fresh CardDAV authentication; preserve legacy/original credentials and contact data.

- Fence native HTTP reads/actions and new notification references with the persisted mailbox reference generation. Reject stale/foreign/bare numeric IDs before mail access, retain internal numeric/encryption identities and legacy IMAP behavior, and qualify actual snapshot ID reuse plus browser body-cache separation. Native restore remains held.

- Revoke restored native device/browser push registrations and outstanding pairing-token authority before publication, atomically per exact-source account. Preserve mail, receiving receipts and wrapped key material; legacy IMAP registrations remain unchanged. Native recovery stays held and will require fresh device pairing/enrollment without disabling MFA.

- Quarantine restored queued/retryable native outgoing deliveries before offline restore publication, preserving encrypted intent, claims and accepted/Sent evidence. Retain the whole-stack restore hold and refuse publication on quarantine failure; no automatic resubmission or hold release.

- Join native signed-directory allocation, real device pairing/registration, durable receiving-store import, device mailbox/attachment/keyword reads and actual TLS ordinary/PGP sending in one regression fixture without IMAP. Physical clients, app/Maddy admission and live provider delivery remain separate checks.

- Add a repeatable host-side controlled-domain setup wizard using the existing protected domain/relay UI and supervised receiver profile. Confirm public configuration/rebuild/init/start changes, protect dotenv writes and retain explicit external delivery/backup checks; no provider secrets or DNS automation.

- Qualify supervised receiving shutdown during incomplete SMTP DATA: retain staged recipient reservations without publishing partial payload, preserve previously accepted mail and import it after restart. The check uses the actual image and pinned engine; stalled storage/helpers and final-ack races remain separate qualification work.

- Add an optional supervised Linux x86_64 direct-receiving Compose profile with explicit SMTP publication, operator-supplied read-only pinned engine/TLS mounts and fresh startup admission. Qualify real-image automatic receiver restart, durable import and idle shutdown; public MX and full turnkey deployment remain gated.

- Protect container config, private-key and state roots with owner-only permissions at build and before bootstrap on every start, including mounted volumes. Preserve existing mail bytes and descendant modes; qualify the real entrypoint in isolated Docker.

- Allow 36 minutes for container shutdown so Supervisor can finish separate API and daemon backup drains sequentially. Add cumulative-budget and real-Supervisor regression checks; individual backup deadlines remain bounded to 16 minutes.

- Generate a controlled TLS-only Maddy receiving profile from verified domain and existing storage, with certificate/path validation and bounded message/transaction policy. Receiver installation and public MX remain explicit qualification steps; the optional supervised profile is described above.

- Refuse new local receiving growth at physical database/WAL and filesystem free-space reserves, with transaction-scoped checks and headroom-gated near-budget checkpoint recovery. Preserve exact receipt retries and accepted-mail import through restricted unchanged-route refresh. These admission estimates do not replace operator volume quotas or enable public reception.

- Add an admin-confirmed saved-relay TLS/AUTH check without submitting mail. Bind it to the displayed generation and fresh domain/issuer/restore authority before and after connection; bound cancellation, suppress provider replies and expose a transient result in Server → Mail domain. Delivery and receiving remain separate qualification steps.

- Add Server → Mail domain setup for issuer-bound TXT proof and operator-owned implicit-TLS relay settings. Reuse account confirmation, derived credentials, CSRF and identical KySignOn step-up replay; clear secrets and stop submissions after account changes/unmount. Require confirmation before challenge rotation and distinguish saved capability from tested delivery or public receiving readiness.

- Add opt-in native primary-address compose/client-PGP relay sending, current identity/domain/device admission, local revocation epochs, durable intent before SMTP, owner-scoped outbox status and joined recovery workers. Preserve confirmed-send and PGP custody/enrollment contracts. Qualify actual local TLS, signed encrypted recipient/Sent verification, uncertainty and independent Sent/follow-on recovery. Native pickup/alias/system sending and live provider readiness remain pending.

- Add encrypted native outbox intent in mailbox.db, owner/namespace/job-bound keys, transactional delivery claims, bounded definite-4xx retries, uncertain/crashed-claim retention and independent quota-reserved Sent receipts. Sealed snapshot checks preserve claims/Sent and refuse missing keys, orphan/partial schemas and quota corruption. Qualify with actual local TLS SMTP and killed submitters; native primary runtime integration is described above; pickup/alias/system paths remain gated. Shared encrypted reads now reject malformed nonce lengths without panicking.

- Add admin-only encrypted operator-owned domain relay settings with fresh issuer-bound DNS proof, account confirmation, redacted reads and generation rotation. Qualify strict TLS/AUTH transport with safe provider errors; sealed backups validate relay ciphertext, its dedicated key and historical domain binding, including relay-only restore quarantine. This does not enable native sending or prove provider readiness.

- Distinguish lost or invalid final SMTP DATA acknowledgments from definite rejection. Preserve encrypted pickup messages when their notification may already have reached the relay; report uncertainty without echoing untrusted relay response text and require provider evidence before retrying. Partial blind-copy and pickup-link warnings describe unconfirmed delivery and warn against duplicate retries, including alongside Sent-copy warnings. Native domain relay/outbox sending remains unavailable.

- Add separate `KYPOST_NATIVE_RECEIVING=true` qualification opt-in: trusted-local RCPT/DATA commands durably bind and accept mail, then the daemon commits frozen-owner mailbox receipts before acknowledgment without IMAP. Existing-only storage, live directory/users fences, pipe deadlines, generation quarantine and partial-delivery recovery refuse unsafe fallback. No bundled public SMTP receiver or native outgoing relay is enabled; public-MX deployment and restore-hold release remain gated.

- Add explicit `KYPOST_NATIVE_MAIL=true` provisioning and native mailbox runtime in API and daemon, preserving linked IMAP accounts. Retained signed directory events prepare accounts before publication and retry pending work; current issuer/activity/role/storage checks guard cached reads and every mail operation. Native IMAP assignment and legacy SMTP/pickup/probe paths refuse access. Reception requires the separate qualification opt-in described above; domain relay/outbox sending remains unavailable and native restores remain quarantined.

- Guard native account state access in API/maintenance and daemon paths before cache returns. Validate acknowledged owner/source/storage and refuse restore holds; open native state as existing-only with source validation before migration, preserving borrowed handles and inactive-account revocation. Runtime provisioning, mailbox selection and mail transport remain disabled.

- Validate native backup ownership across accounts, reservations, namespaces and receiving bindings. Restore privately before publishing an absent native target with a persistent hold; retain failed staging and refuse allocation while held. No automatic release or native runtime activation is enabled; current-authority repair, stale-ID fencing, capacity and power-loss qualification remain gates.

- Snapshot internal mailbox.db and ingress.db during sealed backups instead of copying main files without committed WAL rows. Restore drills check their SQLite integrity; external IMAP mail stays excluded. Whole-stack ownership/freshness reconciliation and mail-sized backup capacity remain gates before native activation.

- Add admin mail-domain DNS challenge/verification with account step-up and an issuer-bound claim. Add disabled native account allocation that prepares/acknowledges storage before users.json publication, retains issuer/source ownership and refuses legacy adoption or native relinking. Bound lock contention and proof lifetime with cancellable contexts. Reception, runtime source selection and provisioning workers remain disabled.

- Add internal revision-fenced native mailbox reconciliation with durable account/address reservations and pending/applied/failed preparation status. Retain ownership through offboarding and failed retries; fail closed on a missing ledger or acknowledged storage. Runtime provisioning and reception remain disabled.

- Retain verified directory resource fields with the access/revision fence for future provisioning repair. Add internal atomic native account preparation with source-bound state, no-replace publication, read-only retry validation and killed-process checks. Existing accounts are never adopted or recreated; production provisioning, source selection and receiver readiness remain disabled. Reuse pinned x/sys v0.48.0 without adding a dependency.

- Document the turnkey domain mail stack implementation plan: durable reception, KyPost-owned mailboxes, KyIdentity provisioning and operator-owned outgoing relay. No runtime behavior changes.
- Add test-only SQLite/MIME API feasibility and pinned receiving-gateway process-crash checks, plus the mail-operation caller audit. Receiver adoption and production storage gates remain open; no native mailbox or mail transport is enabled.
- Add the internal receiving holding store: immutable recipient bindings, atomic MIME/receipt acceptance, bounded admission, quarantined ownership conflicts and fenced importer claims. Pinned Maddy integration checks cover restart/lost-ack recovery and full-spool refusal. Production reception and KyIdentity/mailbox integration remain disabled.
- Add internal permanent mailbox storage and its receiving-buffer importer: exact raw bytes, immutable owners, transactional import receipts, folders, flags, labels, stable IDs and durable changes. SQLite quota counters coordinate writers; crash/retry checks preserve holding bytes until every recipient commits. The complete internal mail Client supports bounded MIME reads, attachments, search, atomic labels/actions, folders and drafts/Sent; authenticated API checks cover owner isolation and signed/ciphertext PGP reads. Malformed MIME fails one message explicitly while retaining raw bytes. Native incoming encryption reuses the ciphertext-only journal/key reservation and atomically commits replacement/tombstone/receipt; namespace and exact-byte guards recover lost acknowledgements without duplicate mail. Immutable account/cache source guards refuse native adoption of legacy state, mode switching and changed database namespaces. Native HTTP returns fresh full snapshots with numeric IDs and cursor 0; durable scoped deltas, verified provisioning and production deployment remain pending.

- **On-device embedding sorter in front of the LLM, learning from your corrections.** A small static embedding model (potion-base-8M, ~30 MB, pinned and baked into the image) labels mail in well under a millisecond; only mail it is less than `EMBED_MIN_CONFIDENCE` (default 0.6) sure about goes to the LLM, so confident mail no longer spends the classification rate limit. Out of the box it scores 85% on `backend/cmd/modeleval`'s corpus (`-embed-model`), and it resisted all 8 injection probes. Changing a message's label in the reader, or in another IMAP client (noticed when the inbox syncs), teaches it, per account; a label you add can be given an optional description in Settings → Email Labels so it is recognised before any corrections. It stores vectors and a hash, never message text, in each account's `state.db`, and the LLM's own answers are not used as training data. `CLASSIFIER_ENGINE=llm` restores LLM-only operation.
- Add per-user opt-in incoming public-key encryption after classification, with verified IMAP replacement, targeted deletion, resumable ciphertext-only recovery, pending-key protection and durable cache-body suppression. Security → Encryption requires backup acknowledgment and fresh password/KySignOn confirmation; existing users remain opted out. Feasibility checks precede classification; permanent size/rule rejections have bounded retries and explicit plaintext-retention failure decisions.

- Shorten the default classification prompt for limited models, preserving the four labels, purpose-based tie-breaks and untrusted-email handling.

- **Pre-sort before the classifier.** Mail from a contact you added is labelled `Primary` without an LLM call and without spending the classification rate limit; mail carrying `List-Id`, `List-Unsubscribe`, `Precedence: bulk/list/junk` or `Auto-Submitted` can no longer be labelled `Primary`. Decisions record the reason. Accounts with a custom label set that has no `Primary` are unchanged. Contacts added automatically (Autocrypt, key discovery) never count as known senders, and now keep their "added automatically" mark when a phone or CardDAV client re-saves them.
- **Filter rules can test any header** (`header :is ["X-Spam-Flag"] "YES"` in Sieve, a "header" field in the builder), so an upstream spam filter's verdict can drive a rule. Every copy of a repeated header is checked.

- **Send-as verification works again.** The probe went out from the account address while the checker demanded a DKIM-signed From equal to the alias, so no alias could ever verify and the UI said no action was needed. The probe is now sent as the alias to the alias through the user's own outgoing server, so an upstream that refuses that From refuses the alias too. The user types the mailed code back in Settings → Mail (`POST /api/mail/send-as/{id}/confirm`, five wrong codes fail the record, 30-minute window). Because the code travels through the user's own SMTP server, it authorizes the From address only; WKD publication and key User IDs still require the DKIM loop-back proof, which the daemon keeps checking for and records as `verifiedBy: dkim`. The alias list no longer returns the verification code.
- **Notifications are always queued for app pull**, not only in pull mode, so a device that stops hearing from the relay can poll `GET /api/notifications/native/pull` and catch up without an admin changing the delivery mode. Each queued notification records the devices it was addressed to and is served only to them, so a push-MFA challenge aimed at approver devices never reaches a device excluded from approval. The queue keeps its 100-entry cap.

- Match the Single Sign On login button to the theme's primary button colors and label it "login with Single Sign On".
- Web appearance now defaults to Busnes light/dark according to the OS; existing theme choices remain available.
- Refresh the paired-device key before opening enrollment, preventing a new Android enrollment code from being compared against the browser's previously loaded key.

- Fix device PGP enrollment after the envelope v3 rollout: browser uploads now include the required identity fingerprint for both v2 and v3, preventing rejection before Android and other paired devices can retrieve their sealed keys.

- **Browser v3 device enrollment.** On a converted account the Security page seals the complete keyring as v3 for a paired device, refuses a device whose app has not claimed v3 before asking for a code, and names the enrollment key and generation on the upload. A device confirmed at an older generation shows as holding retired material with an "Enroll again" action, since the server refuses its sends.
- **Device-envelope v3 delivery contract.** A `device:` slot delivery is bound to the device's published enrollment key, the snapshot revision and the keyring's material generation; the server parses the envelope framing, delivers v3 to a converted account and v2 to a legacy one, and refuses a version the device did not advertise. `GET /api/pgp/device/envelope` returns the version, fingerprint and generation beside the envelope. `POST /api/pgp/device/enrollment-state` takes a generation-aware acknowledgement, refuses a bare or stale one on a converted account, and the owner's device listing shows what each device holds. `POST /api/mail/send-pgp` refuses a stale `materialGeneration` on a converted account and a paired device not enrolled at the current generation. The browser now names the enrollment key and generation when it delivers, and the generation when it sends.

- Only a session signed in through KySignOn itself takes the KySignOn step-up; a session from Authentik or Keycloak keeps the password gate for the Security page and backup actions instead of being refused forever.

- **Action-bound KySignOn re-authentication.** A session signed in through KySignOn now confirms the Security page and backup actions with a fresh KySignOn sign-in in a popup instead of a password it does not have: `403 sso_step_up_required` carries a challenge bound to the exact request, `POST /api/auth/oidc/step-up` starts the round trip, and the request is repeated with `X-Kypost-Step-Up`. The grant is spent once, by that session, for that request. PGP identity operations keep the password.

- **KySignOn app roles.** A KySignOn ID token's `roles` claim is now the only source of admin for its subject: `kypost.admin` grants it, the legacy `role` claim and generic admin groups are ignored when `roles` is present, and the session records the result as a ceiling, so an SSO session acts as admin only when both the account and the token say so. Authentik and Keycloak admin-group mapping is unchanged for tokens without `roles`.

- **Directory sync is now KySignOn's versioned desired state.** `POST /api/sync/webhook` accepts a SCIM User signed with `syncauth` and carrying a `W/"n"` revision; stale, reordered and replayed deliveries are refused (422) by a fence kept in `sso-lifecycle.json`, so it survives restarts. Disabling or deleting a user revokes access and keeps their data; a rehire restores the same account (one with a local password re-authorizes its SSO link afterwards). The last active admin can be neither removed nor demoted. Admin comes only from the `kypost.admin` app role. A sign-in is refused for a subject the directory disabled, or with a token issued before its access last changed. The old `{jti,iat,event,user}` envelope, `X-Sync-Signature`, the bearer-secret form and the `requireFreshEvents` setting are removed.

- OpenID Connect back-channel logout: `POST /api/auth/oidc/backchannel-logout` ends the SSO session the provider names, with durable replay refusal and a fence against a login still in flight. SSO sessions now remember the provider's `sid`. Requires an `https` issuer; verification is `ky-primitives/oidcverify` v0.7.0.

- Devices can publish supported enrollment envelope versions with their sealing key. Preserve claims across token refreshes, default legacy publications to v2, and expose them in device listings. Browser setup refuses incompatible versions; v3 delivery and conversion remain gated.

- Prepare device-envelope v3 with complete-ring validation, device-code verification and a separate authenticated crypto domain. Pin v2/v3 bytes with shared WebCrypto/Go vectors; native delivery and conversion remain gated.

- Save verified complete-keyring recovery copies after saved-secret acknowledgement, with version/revision guards and exact slot confirmation. Preserve password/public material and retain the file/secret on uncertain responses.
- Restore matching complete-keyring backups with explicit version/revision guards and exact stored-ciphertext confirmation, including lost responses. Preserve all history, public metadata and recovery slots; older-backup merging and conversion remain gated.
- Support complete-keyring password changes for already-converted records with explicit version/revision guards. Preserve recovery copies (including absent slots), public identity and material generation; conversion remains gated.
- Add complete-ring recovery-v2 offline export and read-only drills. Preserve original private packets and revocation certificates, enforce sealed size limits, and compare every member/generation plus active public packets against fresh snapshots. Reject legacy backups for converted records; conversion and lifecycle restore/uploads remain gated.

- Prepare atomic whole-keyring storage for password/recovery envelopes, retained fingerprint inventories and credentials. Guard converted records against legacy writers (including plaintext forced password completion) and stale admin resets; expose keyring metadata in authenticated snapshots. No conversion or lifecycle HTTP writer is enabled.

- Bind browser PGP and password writes to the snapshot used for preparation. Preserve prepared recovery revisions across tab switches and upload failures; refuse missing revision support. Add a narrow password-change snapshot so forced resets remain possible while preserving old sealed PGP material for recovery; show that consequence even when the form is reopened. Device enrollment treats fingerprint casing consistently after recovery.

- Add persisted PGP revisions and optional atomic write preconditions to identity, envelope and password APIs. Stale same-key updates are rejected without changing credentials or ciphertext; admin resets advance the revision. Existing clients remain compatible; multi-key transactions follow separately.

- Prepare browser historical-key decryption with a bounded, validated keyring reader for mail, drafts and autosaves. Conversion remains unavailable; existing single-key signing, enrollment, recovery creation and rewrap paths refuse keyring plaintext until lifecycle write support is ready.

- Document the proposed PGP multi-key lifecycle and its native-client upgrade gates, with a runnable crypto feasibility check. No lifecycle behavior ships in this design change.

- PGP recovery now stores a sealed server copy as well as requesting a tested offline download. Restore the current identity without the file using its recovery secret; test a copy with a non-destructive drill and keep its date in this browser. Password changes warn when no server copy is confirmed, and identity deletion warns that it removes server recovery too. Recovery writes refuse a concurrently replaced identity.

- Signing defaults on when an unlocked browser key is available, including after unlocking while composing. Turning Sign off shows `Unsigned` and lasts for that message. Successfully decrypted mail without a signature shows `encrypted but unsigned`; encryption alone never means the sender was verified. Detached MIME signatures inside encryption are detected as signed but unchecked, including nested multipart wrappers.

- Sign without Encrypt now sends a real signed message (RFC 3156 `multipart/signed`) from a browser-encrypted account, to every recipient, without needing their keys. It used to route into the encrypted path and refuse recipients with no key. The Sent copy of any browser-encrypted send is now shape-checked as ciphertext on the server before it is stored, not just flagged by the client.
- An encrypted message no longer makes the whole mailbox load through the live IMAP path. The mail cache records that the server holds no plaintext for such a row and counts it as warm, so mailboxes with encrypted mail take the cache-first path again. Native clients see the same rows as before.
- Drafts saved from a browser-encrypted account are now encrypted to the user's own key before they reach IMAP, and reopen with their recipients, subject, body and attachments. The compose autosave snapshot is sealed to the same key. The reader shows the real Subject of a decrypted message rather than the outer placeholder. The server refuses a plaintext draft from a browser-encrypted account (409 `clientSideNeeded`), and the browser saves nothing until it knows the account's key custody.
- Browser-encrypted mail now carries attachments: they are encrypted inside the message with the body and the Sent copy, and decrypted attachments are offered as downloads and inline images without leaving the browser. Previously an encrypted send silently dropped them. Browser decryption is capped at 25 MiB decompressed, and `/api/mail/send-pgp` accepts up to 64 MiB per request so the per-recipient copies fit.
- Admins can publish default mail server settings (Server > Default Mail Server) and assign or lock a specific user's mailbox and contacts-sync credentials (Manage Users > Mailbox). Locked settings stay visible to the user, read-only. New routes: `GET|PUT /api/mail-defaults`, `GET|PUT|DELETE /api/users/{id}/imap-config`, `GET|PUT|DELETE /api/users/{id}/carddav-client`.
- Allow sealed backups when the optional TUNING_FILE override inside a collected root is absent, as in the default container layout; all external overrides and missing required keys remain refused.
- Compact the Backup page with an at-a-glance status row and expandable setup, schedule and history. Explain why actions require a password and show stored failure reasons in activity history.

### Added

- KyRecovery/local sealed backups with key pinning, admin scheduling, downloads, restore drills and an offline custodian-share restore CLI, using ky-primitives v0.5.1.
- Optional explicit LAN DNS compose override for private KyRecovery deployments.

### Changed

- Preserve declared security/operational log fields and classifier failure context without logging upstream response content; enforce field coverage against production call sites.
- Restrict the extended shutdown drain to active backups, retaining the 20-second grace for ordinary HTTP requests.

- Application and classifier logs use shared JSON stderr; supervisor owns rotation. `KY_LOG_LEVEL` controls verbosity. Raw classifier output is no longer logged.
- Container shutdown allows active backup deposits up to 16 minutes to finish.

- The backend now uses its public GitHub module path so other modules can import it.
- Passwords are hashed with Argon2id (ky-primitives). Existing scrypt hashes keep working and are upgraded on the next successful login. CardDAV app passwords and legacy device secrets verify the same way. This is the ky-primitives suite-wide RFC 9106 profile (64 MiB, 3 passes, 4 lanes); per-guess cost is lower than the previous scrypt setting in both wall time and memory, a deliberate choice so every product in the suite shares one password policy under one memory budget.
- TOTP and recovery codes come from ky-primitives. Recovery codes are stored as keyed HMAC-SHA256 digests under a key in the private volume (`$SECRET_DIR/totp-secret.key`, the same key TOTP secrets are sealed with), so regenerating them no longer costs ten scrypt derivations and a backup of the config volume alone still contains no usable second factor. Codes issued before this release still redeem.
- Removed the stale v1 copy of the KyRecovery pairing spec; the contract lives in kyrecovery-server.

## 0.3.0 — 2026-08-25

### Added

- **Displayed inbox messages now open faster.** Once inbox metadata has
  rendered, the web UI preloads bodies for the current 20-message page and
  reuses those requests when a message is opened. The initial list still omits
  bodies, preserving its small, fast payload, and failed preloads remain
  retryable.

- **The pairing QR now publishes a certificate pin.** The pairing request is
  the one call that carries the pairing token, the push endpoint and the WebPush
  keys, and until now the app sent all of it inside a trust-on-first-use window —
  the certificate was only trusted *after* the secrets were already disclosed. On
  a network with a locally trusted CA (enterprise MDM, a user-installed root, a
  hostile captive portal) an interceptor read the token, registered its own device
  against the relay first, and handed back credentials it controlled. The
  `kypost://native-pair` link now carries `pin=`, the base64 SHA-256 of the
  serving certificate's leaf SubjectPublicKeyInfo, and the app pins the
  registration handshake to that one key before sending anything. Read live from
  the certificate in use at link-generation time, so renewals need no action.
  Reverse-proxy deployments are covered without configuration: the server reads
  the pin from a verified handshake with `SERVER_BASE_URL`, which is the
  certificate the device is actually handed — for the `cloudflared` setup the
  docs describe there is no certificate on disk to read at all, and the probe
  leaves over anycast to the same edge rather than depending on the router
  hairpinning traffic back to itself. Falls back to this process's own
  certificate when it terminates TLS. The chain is verified, so a deployment
  behind a private CA gets no pin and should set `TLS_CERT_FILE` instead; every
  other failure leaves `pin` absent, which keeps today's trust-on-first-use
  behaviour rather than breaking pairing.

  Pinning behind a terminating proxy pins you to that proxy. With Cloudflare in
  front, this closes the hostile-local-network hole — it does not make the
  tunnel end-to-end, and Cloudflare still terminates.

- **Client-protected PGP identities can be backed up and restored.** Security
  now downloads a browser-encrypted recovery file and displays its separate
  secret once. Restoring decrypts locally, verifies the existing fingerprint,
  and uploads only a new account-password-wrapped envelope; the server never
  receives the recovery secret or plaintext private key.

- **Server-held PGP keys can be backed up too.** The recovery backup was wired
  only to client-protected identities, because it is built from the key held in
  the browser and a server-custody account never has one there. That left the
  one group who most needs a file without a way to make it: migrating to
  end-to-end puts the key beyond the server's reach, and from that moment an
  admin password reset destroys it and every message ever encrypted to it. The
  legacy path now offers the same download, through the existing one-time key
  export it already uses to migrate, producing the identical browser-encrypted
  file and one-time secret. A bare `.asc` download is deliberately still not
  offered — an unprotected private key in a downloads folder is what the format
  exists to avoid.

- **The inbox has an encryption column.** Every encrypted message now carries a
  padlock in its own column, in both the inbox and search results, whether or
  not it opened — previously the marking lived inside the Subject cell and
  appeared only when a message could not be read without a further step, so a
  message the server decrypted successfully looked exactly like one that
  arrived in the clear. A failed decrypt keeps the padlock and tints it rather
  than switching to a second symbol, so the column reads as "padlock or
  nothing" at a glance.

- **CI runs the scripts that install and update a deployment.** `scripts/` is
  the supported install and update path and nothing in CI touched it — the
  updater's own self-check existed and was never run. A `ci-scripts` job now
  runs it, the new model-installer self-check, shell syntax across `scripts/`,
  and `docker compose config`, and it is part of the release gate. The container
  smoke test additionally asserts the daemon is reporting its own health, so
  "healthy" cannot mean "the API answered".

### Security

- **No URL that carries a credential is built from the request any more.**
  `externalBaseURL` read `X-Forwarded-Host` from a trusted proxy and otherwise
  fell back to the request's `Host` header, and four things were built from it:
  the native pairing package (`serverBaseUrl`, `registerEndpoint`,
  `pullEndpoint`), the pull endpoint returned after a device registers, the
  desktop pairing `registerEndpoint`, and the OIDC `redirect_uri`. Every one of
  those names an address a secret is then sent to — a 90-second pairing token, a
  device secret, an authorization code — so a deployment reachable through a
  second hostname produced a pairing package aiming the token at that hostname.
  The helper is deleted rather than guarded, so nothing can reach for it again;
  `pairingBaseURL` and `ssoRedirectURI` read `SERVER_BASE_URL` and nothing else.

  **`SERVER_BASE_URL` is now required for mobile pairing, desktop pairing and
  Single Sign-On.** Unset, the pairing panel shows "set SERVER_BASE_URL" and no
  token is minted, `POST /api/notifications/desktop/pair` answers 503 without
  spending one of its five codes per hour, and SSO refuses with the message it
  already had. This is a deliberate breaking change for deployments that never
  set it: there is no safe way to guess where a credential should be sent, and
  the previous guess was whatever hostname the caller happened to arrive on.
  Pickup links and PGP QR key-exchange URLs are unaffected — they never read the
  request, and still fall back to `http://localhost:5866` with a logged warning.

- **A caught value can no longer take out the handler that caught it.** Eight
  `catch` blocks across the two relay Workers and their shared logic formatted
  the error as `String((err as Error).message ?? err)`. The cast is a lie the
  compiler accepts: a `catch` binding is `unknown`, `throw null` is legal
  JavaScript, and reading `.message` off it throws a TypeError out of the
  handler. Every one of those blocks is a fail-closed path — the 429 for a rate
  limiter whose binding threw, the 502 for a provider that never answered — so
  the refusal became the router's generic 500 and the log line described the
  logging bug instead of the outage. One total `errorMessage(unknown)` helper
  now does it everywhere, held by `push-relay-shared/error-message.test.mts`.

- **Every per-user JSON store now fails closed on a read it could not perform.**
  `contacts`, `groups`, `sendas`, `rules` and `mailcache` kept a warm in-memory
  copy of a file the api and daemon processes both write, and their readers
  discarded the re-read error — so once the file became unreadable or corrupt,
  a process answered from that copy indefinitely and indistinguishably from a
  healthy read. Concretely: a cached "signature verified" badge outlived the
  contact key the user removed to retire it; a recipient with a pinned key was
  reported as keyless, which is the bucket the send path offers the plaintext
  pickup fallback for; the contact-photo sweep read "nothing is referenced" and
  deleted every photo on disk; an unreadable `groups.json` erased a contact's
  group memberships on the next save. Readers now return the error and each
  caller fails closed — refusing the operation, discarding the derived trust, or
  answering with the empty set where empty is the safe answer.
- **Compose autosave no longer writes draft plaintext to `localStorage`.** The
  buffer being saved is the plaintext of a message the user may be about to
  PGP-encrypt, and `localStorage` kept it on disk until something deleted it.
  It now lives in `sessionStorage`, which still survives a reload, a crash
  restore and a reopened tab, and dies with the tab otherwise; the startup sweep
  additionally deletes any draft an earlier version left in `localStorage`,
  regardless of age.
- **`POST /api/contacts/carddav-client/sync` no longer answers `200` after
  failing to save its own state.** The write carrying the discovered
  address-book path, timestamp and counters was best-effort, so a failed
  persist left the next sync repeating discovery and re-importing while the UI
  reported success.
- **SSO ID tokens are now cryptographically verified.** The OIDC callback
  base64-decoded the ID token payload and trusted it — no signature, issuer,
  audience, expiry, algorithm or nonce was ever checked — so anything that could
  answer the configured token endpoint could mint `{"role":"admin"}` and be
  granted an administrator session. Verification is now delegated to
  `github.com/coreos/go-oidc` and requires a signature from the issuer's
  published JWKS using an asymmetric algorithm, an exact issuer, an audience
  containing the client ID, unexpired `exp`, `nbf` not in the future, `at_hash`
  matching the access token where the provider publishes one, a non-empty `sub`,
  and a `nonce` bound to the browser that started the login. The hand-written
  token parser is gone. **Anyone running SSO should treat previously
  auto-provisioned accounts as unverified and review them.**

- **An SSO identity can no longer seize an account by claiming its username.**
  When no linked subject matched, the callback fell back to looking the account
  up by `preferred_username` and silently linked whatever it found — so any
  directory user who could set that claim to `admin` inherited the local
  administrator and signed in with its role. Username collision is not proof of
  ownership even when the provider genuinely signs it. An existing account is
  now claimed only through a stored subject, or by linking from a session
  already authenticated as that account; one subject can never be linked to two
  accounts.

- **The SSO state cookie no longer names the account to link.** It carried the
  target user id, and the browser supplies it, so anyone who knew a victim's
  user id could set that cookie, complete the flow with their own identity
  provider account, and bind it to the victim's account. Link mode is now only a
  marker; the account is resolved from the caller's authenticated session at
  callback time.

- **OIDC discovery is held to a transport policy.** The issuer had no scheme
  requirement, no issuer-equality check, no response-size ceiling and no redirect
  restriction, so a typo or a hostile discovery document could send the OAuth
  client secret and authorization code to a cleartext or unrelated endpoint.
  https is now required of the issuer and of every endpoint discovery names,
  discovery must agree about its own issuer, redirects are refused, and bodies
  are bounded. Cleartext `http://` stays available for loopback, and for a LAN
  provider with no TLS via a new `allowInsecureIssuer` setting that an operator
  must turn on deliberately. Invalid settings are refused when saved rather than
  at the next sign-in.

- **Directory replication no longer reports failed writes as successes.**
  `POST /api/sync/webhook` discarded every persistence and credential-revocation
  error and answered `200 {"ok":true}`, so a deactivation that never reached
  disk was recorded as delivered, the identity provider stopped retrying, and a
  removed user stayed authenticated. Errors now reach the sender: a 5xx means
  retry, a 4xx means an operator must intervene, and unknown event types are
  rejected instead of silently acknowledged. Removal also runs unconditionally,
  so a retry after a half-applied deletion still performs the revocation the
  first attempt skipped.

- **Replication events can carry replay protection.** An HMAC proves who wrote
  an event, never when, so a captured `user.updated{role:"admin"}` stayed valid
  indefinitely and re-promoted a user the directory had since demoted. Events may
  now carry `jti` and `iat` (the RFC 8417 Security Event Token fields OIDC
  back-channel logout uses); those inside the freshness window are applied once
  and replays are refused. They are optional until an operator enables
  `requireFreshEvents`, so a sender that does not send them yet keeps working.

- **A short OIDC subject no longer panics the callback.** Provisioning sliced
  `sub[:8]`, and `sub` is whatever the provider chose — `42` is legal — so such a
  provider broke sign-in entirely. Derived usernames now come from a hash of the
  subject and are always valid.

- **`:main` images are no longer published before CI has passed.** The publish
  workflow started from the same push as the test workflow and raced it, so a
  commit that failed authentication, migration, race or frontend tests could
  still become the public `:main` image — with an attestation proving exactly
  which broken source produced it. Publishing is now triggered by the test
  workflow completing, and still refuses to move `:main` unless every required
  job completed successfully for that exact commit **and** that commit is still
  the tip of `main` — re-running an old test run would otherwise walk the
  published image backwards behind a green tick and a valid attestation.

- **The SSO `redirect_uri` no longer comes from the `Host` header.** It was
  built from `r.Host`, which behind a reverse proxy is the internal name — so
  the value never matched what was registered at the identity provider and SSO
  could not work there at all. It now follows the configured server base URL,
  falling back to the same trusted-proxy-aware helper the rest of the server
  uses, which also stops a request header influencing where an authorization
  code is delivered.

- **A rejected sync webhook no longer reads the settings file.** The unauthorized
  path loaded `sso.json` from disk on every request, so an unauthenticated
  caller could drive disk reads. The pairing secret is now checked first and
  alone.

- **A recipient whose PGP key changed no longer gets a plaintext pickup link.**
  The resolver already refused to switch keys when a contact's pinned
  fingerprint stopped matching what discovery served, but the send path threw
  that verdict away and treated the recipient as having no key at all — which is
  precisely the case the "Secure link if no key" fallback covers, by storing the
  message in the clear on this server for seven days. A broken pin is the one
  signal that the key published for an address may have been substituted, so it
  is now refused outright and the checkbox cannot override it. The compose error
  says so, and no longer offers the fallback.

- **Filter rules with an unusable regular expression are rejected when saved.**
  An invalid pattern used to be accepted and only fail while running, where
  "did not match" combined with *Not* inverted into "matched every message" — so
  one mistyped character could quietly sweep an inbox into Trash. A pattern that
  expands to an unreasonable size is refused for the same reason. Existing rules
  are unaffected unless they were already broken.

- **Address books have a size limit, and deleted contacts are now reclaimed.**
  Tombstones from deleted contacts were kept forever because nothing ever ran
  the collector, so a sync client that repeatedly added and removed entries grew
  the file without bound. Deletions past the retention window are now swept
  hourly, and an account is capped at 50,000 live contacts — far above any real
  address book, and a backstop rather than a limit anyone will meet.


- **The poll daemon refuses plaintext mailbox credentials.** The API's reader
  already rejected an unencrypted IMAP config and named the remedy, but the
  daemon's kept a copy of the fallback that had been removed from the shared
  helper — so a legacy config produced a daemon happily polling mail from a
  password sitting in cleartext on disk while the settings page reported the
  file unreadable. Re-save your IMAP/SMTP settings once if you see the new
  error; nothing else is needed.

- **A weak `PAIRING_SECRET` is refused instead of used.** The server generates
  a strong one by default, but an operator-supplied value was taken verbatim
  however short — and one guessable string signs pickup links, device pairing
  tokens and PGP QR key exchange alike. Values under 32 bytes are now
  rejected, with the reason and the remedy logged, and those three features stay
  disabled rather than being signed with something forgeable. Only deployments
  that set the variable by hand are affected.

- **The Security page re-authenticates before it draws.** It lists key
  fingerprints and paired devices and hands out a backup of the private key, and
  a session cookie only ever proved that somebody signed in on this browser
  once. Opening it now asks for the account password and, on an account with
  two-factor auth, a TOTP or recovery code — verified by the server
  (`POST /api/auth/step-up`), on the same throttles and the same per-account
  replay guard as signing in. The confirmation lasts five minutes, is dropped at
  logout, and does not survive a reload. It is a gate on the screen, not a new
  authorisation boundary: every operation behind it still re-verifies for
  itself, so nothing changes for a caller who skips the page.

- **Replacing or deleting a PGP identity requires the account password.** A
  session cookie was enough, and unlike everything else a session authorises,
  the damage outlives it: a replaced public key is published through WKD and
  Autocrypt, so every future correspondent encrypts to it, and a deleted
  identity cannot be recovered at all. Generate, import, client-key upload,
  rewrap and delete now take the same credential the legacy-key export already
  did. First-time setup is not gated — there is no key to redirect yet.

### Changed

- **KyPost is now released under the MIT License, replacing AGPL-3.0.** This is
  a relaxation, not a restriction: everything permitted before is still
  permitted, and the copyleft obligation is gone. If you run a modified KyPost
  as a network service you are no longer required to offer your users its
  source. Downstream consumers who avoided the project because of AGPL's
  network clause no longer have that reason to.

  Contributions are accepted under the same terms — see the Licence section of
  `CONTRIBUTING.md`. `LICENSE.txt` is the authoritative text, and the licence
  link in the sidebar footer now displays it.

- **Device pairing moved into Security, which is now tabbed.** Pairing, the
  paired-device list, and the per-device "can approve sign-ins" switch were
  spread across two nav sections and rendered the same hardware three times from
  two endpoints. Security is now Sign-in / Devices / Mail, and a device is one
  row carrying its identity and what it may do. The `Pairing` nav entry is gone;
  `/notifications` redirects to the new Notifications tab and is kept
  indefinitely, because a service worker cached in a browser or installed PWA can
  still send a notification tap there long after the deploy.

  Two consequences worth knowing. Pairing now sits behind the same step-up prompt
  as the rest of Security — which is what that prompt's own wording always
  claimed to cover ("your key fingerprints and paired devices"). And the pairing
  code is no longer minted just because a page opened: `GET
  /api/notifications/pairing` hands out a live 90-second pairing token as a side
  effect of reading, and the old page called it on load and every ninety seconds
  after, so any forgotten tab was a self-refreshing pairing credential. It is now
  fetched only while the "Pair a new device" panel is open. `GET
  /api/notifications/native/devices` gained a `deliveryMode` field so the Relay
  Push / App Pull toggle can read that setting without minting anything.

  "Encrypted mail on your devices" stays a separate card rather than becoming a
  column: it applies only to a client-protected account, so it would be blank for
  everyone else, and it owns the enrollment ceremony whose security rests on
  refetching when the identity changes.

- **Notification settings moved to Configuration → Notifications.** They were
  sharing a page with device pairing under a nav entry labelled "Pairing" that
  routed to `/notifications` and rendered a heading reading "Notifications and
  Pairing" — three names for two unrelated things. Delivery mode, IMAP keywords,
  content previews, the test notification and this-device unsubscribe are now a
  tab on Configuration, visible to every user because they are per-account
  preferences rather than system config. `/notifications` keeps only pairing for
  now. Configuration's active tab also moved into the URL (`?tab=`), so a link
  can open one and a reload no longer drops you back on the first tab; an
  unrecognised value, or an admin-only tab requested by a non-admin, falls back
  to that user's default rather than rendering a tab strip with no panel. The
  test notification and any push carrying no explicit url now land on the new
  tab.

- **Encrypted mail no longer goes to the classifier.** A PGP-encrypted message
  has no readable body — the poller never decrypts, and the payload is detected
  precisely *because* no MIME part rendered — so every one of them spent an
  Ollama call on an empty body, handed the model the sender and (for
  third-party PGP/MIME without protected headers) the real subject, and was
  then retired unlabeled into Uncategorized. Such a message is now tagged with
  the account's default label and skips the model. It is deliberately not given
  an `Encrypted` keyword: IMAP keywords are stored on the mail server in the
  clear, so that would hand whoever runs that server an index of which messages
  are worth attacking while looking like a security feature — and the published
  contract says keywords are a sorting hint, never a security boundary.

### Fixed

- **A server that cannot open its log file no longer starts anyway.** The
  rotating writer's initial `open` was discarded, so `logging.New` reported
  success whatever happened — and because `slog` drops write errors, the process
  then ran with no durable log and nothing to indicate it. An `app.log` that is
  unwritable or has become a directory (a bad mount, a permission change on the
  volume) meant the security and incident record was simply absent when someone
  went looking for it. The error is now propagated and startup refuses. The
  classifier's three diagnostic logs stay non-fatal but now report the failure
  instead of swallowing it.

- **A notification whose stored payload will not decode is no longer reported as
  delivered.** `PullNotificationsAfterStrict` discarded the JSON error and
  returned the notification with its routing metadata missing; the handler
  answered 200 and the device advanced its cursor past a notification it never
  received, permanently. The read now fails, and the handler already fails closed
  with 503 on it.

- **An expired session settles the caller's promise instead of hanging it.**
  `client.ts` answered a 401 by reloading the page and returning a promise that
  by design never settled, so no caller acted on a dead session — but no caller's
  `finally` ran either, leaving loading flags set and cleanup undone whenever the
  reload was blocked, deferred, or stubbed. It now reloads and throws
  `SessionExpiredError`.

- **Three UI failures are visible rather than erased.** The contact group list,
  the admin log file list, and the Single Sign-On configuration each had a
  `catch(() => {})`, so a failed load rendered identically to "there is nothing
  here" — an administrator opening Logs during the incident they were
  investigating saw no files, and an account with a linked SSO identity lost the
  unlink control entirely. Each now reports the failure.

- **The lock-order check can no longer pass because a mutex was never
  registered.** `TestLockOrderIsRespected` ignores any mutex missing from
  `lockRank`, which meant the suite went green precisely when the step it exists
  to enforce was skipped — `pinProbeMu` had shipped unranked.
  `TestEveryServerMutexIsRanked` now reads the `Server` struct and fails on any
  unranked mutex.

- **Relay tests are discovered, not listed.** CI named eight test files by hand,
  so a new one ran only if whoever added it also edited the workflow, and
  `npm test` failed outright in both Worker packages. `scripts/test-relays.sh` is
  now the single command CI and both packages use.

- **Encrypted Sent copies no longer lose their BCC recipients.** The copy was
  built by encrypting the delivered message, which omits `Bcc` on purpose so no
  recipient can see who else received it — and `SaveSent` ignores the draft's
  recipient fields entirely once it has raw bytes to append. So an encrypted
  send recorded no blind recipients while a plaintext one recorded them
  normally. The copy is now built from its own source that carries them.

- **The attachment listing looks inside real encrypted mail, not just test
  mail.** It required a message to have exactly one MIME part before treating it
  as an envelope, which no real encrypted message satisfies: the MIME parser
  files the ciphertext under both attachments and inlines, so it arrives listed
  twice. The check now asks whether every part is one an envelope could carry.

- **An ordinary message carrying an encrypted file is no longer mistaken for an
  encrypted message.** Detection accepted any bodyless message with an armored
  attachment, so `document.pgp` sent alongside a spreadsheet skipped
  classification, suppressed its own notification preview and showed a padlock.
  Every part must now be one a PGP/MIME envelope could contain.

- **Downloading an encrypted file returns that file.** The download endpoint
  decrypted anything whose bytes began with a PGP armor header, with no check
  that the message was an envelope, and then re-indexed into the decrypted
  contents — so clicking `archive.pgp` in a message that also had other
  attachments returned something from inside it, or a 404, for a file the
  listing said was there. Both endpoints now apply the same test.

- **An encrypted send never stores a readable Sent copy.** When the copy could
  not be encrypted, it was saved in plain text instead — and the argument for
  that ("this server holds the account's key anyway, so a readable copy reveals
  nothing new") missed where the copy goes: it is APPENDed to the account's IMAP
  host, which holds no key at all and now holds the body and real subject of a
  message the sender encrypted. Nothing is saved in that case now, the send
  reports `sentSaved:false`, and the reason comes back as a warning. The
  client-custody path has always refused to save cleartext here; the two paths
  agree again. The sender with no key of their own — previously the one case
  that produced plaintext with no warning anywhere — is included.

- **Whole-message encryption is decided by the message's root Content-Type.**
  Detection inferred it from the shape of a message's MIME parts, because the
  IMAP library does not parse root headers, and a bodyless message carrying one
  armored attachment is indistinguishable from a real PGP/MIME envelope that
  way. A sender could build one deliberately and be rewarded with a padlock and
  a message the classifier skips. The part shapes are now only a candidate
  filter; the real `multipart/encrypted; protocol="application/pgp-encrypted"`
  header is fetched for the few that pass it and decides.

- **The daemon's health reaches the health endpoint.** Under supervisord the
  poller runs as its own process with its own in-memory health, and
  `/api/health` served the API process's copy — so `classifierFailing` and
  `nativePushFailing` were permanently false, because nothing in the API
  process classifies mail or sends a push. A container whose poller had been
  dead for a week answered "healthy" and the health page rendered "Working".
  The daemon now publishes its subsystem health and a heartbeat to shared
  state; the API merges it and treats a heartbeat that stopped as unhealthy.

- **Shutdown actually cancels the work it waits for.** Poll ticks and per-message
  processing ran under `context.Background()` with 8- and 4-minute timeouts, so
  `Stop()` returned immediately, the tick loop exited, and the IMAP, SMTP and
  state writes underneath carried on — while shutdown blocked on exactly those.
  Against Docker's 10-second default grace period, routine updates reached
  SIGKILL mid-write. Both contexts now derive from the poller's own, no new
  message is admitted after cancellation, and Compose and supervisord are given
  grace periods that match.

- **One poll tick cannot exhaust the container's memory.** Every unread message
  past the checkpoint was fetched in a single call that buffers and MIME-decodes
  each one, with a 25 MiB per-message cap and no cap on the count — so the peak
  memory of a tick was a function of how much unread mail happened to be
  waiting, and the poller's rate limit could not help because it applies during
  processing, after the fetch. Fetching is now paged with a byte budget, and
  what it does not reach stays above the checkpoint for the next tick.

- **The model installer no longer gives up.** It exited after five failed pull
  attempts, which under `autorestart=false` was terminal — the program went
  EXITED rather than FATAL, so nothing restarted it and a container that met a
  few minutes of registry trouble at boot ran forever without the model it
  classifies with. It now retries on a capped interval until the model is
  installed, so a cause fixed later is picked up without anyone restarting
  anything.

- **An attachment-only encrypted message no longer tells you to unlock a key.**
  The inbox padlock read "unlock your PGP key to read" whenever an encrypted
  message had no text body — including one the server had already decrypted
  whose plaintext was attachments only, where there is nothing to unlock. The
  locked state now requires client-protected custody, which is the only kind
  that has a vault.

- **An encrypted message's sender and subject no longer reach FCM or APNs.**
  Native push travels to the relay Worker and on to Google or Apple in
  cleartext at every hop, and a third-party PGP/MIME message that does not use
  protected headers carries its real subject in the clear — so turning on
  Content Preview was shipping the subject of end-to-end encrypted mail through
  two third parties, invisibly. Both are now withheld for encrypted messages
  whatever that setting says. Web push is unchanged: RFC 8291 encrypts those
  payloads to the browser's own subscription keys, so Content Preview remains
  the user's call there.

- **The Sent folder now shows that an encrypted message was encrypted.** A
  server-custody encrypted send delivered ciphertext but appended its Sent copy
  as cleartext, rebuilt from the request. The web reader derives its "PGP:
  encrypted" badge by sniffing the stored message, so an encrypted send and a
  plain one rendered identically in Sent — with no indicator on either — and the
  plaintext and real subject of every encrypted message sat on the IMAP store
  regardless. The copy is now encrypted to the sender's own key, matching what
  the client-custody path has done since run-4. A sender who has no key of their
  own (encrypting to recipients never required one) keeps the previous plaintext
  copy: there is nothing to encrypt it to.

- **Attachments on encrypted mail are readable again.** The attachment endpoints
  served a message's outer MIME parts, which for PGP/MIME is only the armored
  payload — so an encrypted message with a file attached listed `encrypted.asc`,
  and downloading it produced armor instead of the file. Both endpoints now look
  inside the ciphertext when the server holds a key that opens it. Unencrypted
  mail is unaffected and still costs a single fetch; a client-protected account
  still receives the untouched ciphertext, since the server cannot read it.

- **Transient failures no longer discard mail-processing work.** A keyword
  write, rule action, or state write that failed after its own retries used to
  mark the message processed and advance the poll checkpoint past it: the
  message was classified correctly, the label was never applied, and no later
  tick would look at it again. These failures are now marked retryable, leave
  the message unprocessed, and hold the checkpoint below it so the next tick
  retries. Errors that are not explicitly marked retryable still retire the
  message, so an unrecognised repeating failure cannot stall a mailbox.

- **A failed rule action is no longer recorded as applied.** An IMAP error
  during "archive and stop" recorded an `applied` decision and permanently
  retired the message, with the failure visible only as extra text in the
  decision's detail. The message is now deferred and recorded as `failed`.

- **Deferrals are bounded.** Holding the checkpoint for a failure that never
  clears would re-fetch a growing batch every tick forever. Attempts are counted
  per message (`deferrals` table in `state.db`); after 120 consecutive deferrals
  — roughly three hours at the default 90-second interval — the message is
  retired with a decision recording that it was given up on.

- **A rule stops at its first failed action.** Remaining actions used to run
  anyway. Since the retry the failure triggers is an unread-inbox search, an
  action that archived or read the message after an earlier one failed put it
  out of reach of the retry it had just been promised: the remaining work was
  lost silently while the audit row recorded a failure. Rule actions also stop
  at a cancelled context instead of running the rest of the list against a
  connection that is going away.

- **Rule actions are validated and bounded at every write.** Creating or
  updating a rule — by form, by API, or by Sieve script — now checks the action
  list, which nothing did before: at most 20 actions, only action types the
  engine can execute, bounded rule names and values, and at most one action that
  changes a message's visibility (read, move, archive, spam, delete), which must
  come last. An unknown action type used to be stored happily and then fail on
  every matching message for three hours before the message was retired
  unlabelled. Rules already saved are checked the same way when loaded; one that
  cannot be executed is skipped with a log line instead of failing per message.

- **A deferral counter that cannot be written no longer discards the message.**
  If the state database failed while recording a retry attempt, the poller
  retired the message and advanced the checkpoint past it — turning a momentary
  database contention into lost work. The message is now kept for retry and the
  poll tick is reported as failed so the database problem is visible.

- **A prerelease can no longer take over `:stable`.** GitHub's `published`
  release event fires for prereleases too, and while the promotion step
  excluded prereleases from the versions it compared against, it added the
  release being published back unconditionally — so the one release whose
  prerelease flag was never checked was the current one. Publishing a
  prerelease tagged with a plain `v<major>.<minor>.<patch>` (the flag is a
  checkbox, independent of the tag) compared as newest and moved `:stable` onto
  it, upgrading every install that follows that tag to code nobody released.
  The immutable version tag is still published, so testers can pull it by name.

- **A malformed release tag now fails the release instead of skipping it.** The
  version check was a job-level `if:`, which does not refuse anything — it
  skips the job, and a skipped job is green. A release tagged `1.0.0` or
  `release-1.0.0` produced no image and no failure. Tag validation now runs as
  the first step, before the checkout that consumes the tag.

- **Contact import accepts the upload the browser actually sends.** The
  frontend posts `multipart/form-data`; the handler read the raw request body
  into the vCard decoder. That did not fail loudly — the decoder reported
  "no BEGIN field found" for the MIME boundary and part headers and then
  decoded every card correctly — so every successful import in the UI reported
  "Imported N contacts. (2 errors)". Multipart uploads are now parsed properly,
  raw vCard bodies are still accepted, and an over-limit upload is refused with
  413 rather than silently truncated mid-card and reported as a partial
  success.

- **The relay no longer logs Google's OAuth response body.** A failed
  service-account token exchange interpolated the whole upstream body into an
  error string that the worker logged as `send.error`. It now reports the
  status and the RFC 6749 error enum — which is the actual diagnostic, since
  `invalid_client` means `FCM_CLIENT_EMAIL` is wrong and `invalid_grant` means
  `FCM_PRIVATE_KEY` is wrong or the clock has drifted — validated against a
  narrow pattern so the field cannot carry free text. The success-path
  `JSON.parse` is guarded for the same reason: V8 quotes the first ten
  characters of its input back in the `SyntaxError` message, and on a 200 that
  input is the access token. Pinned by
  `worker/src/fcm-oauth-redaction.test.mts`.

### Added

- `GET /api/status` reports `deferredMessages` and `oldestDeferredUtc`:
  how much mail is waiting to be retried and how long the oldest has waited.
  `checkpointHeldSinceUtc` says the poller is holding position; these say how
  much is behind that hold.

- Full-tick regression tests (`backend/internal/processor/poller_tick_test.go`)
  drive `tickUser` end to end against a scripted mailbox and assert the
  processed set, the poll checkpoint, and the audit log together. The defects
  above were each invisible to the existing per-piece tests.

- A documented, restore-tested backup procedure (README, "Backup and Restore").

### Changed

- `release-image.yml` publishes the immutable version tag, attests it, verifies
  the attestation, and only then promotes that exact digest to `:stable`.
  Previously both tags were pushed by the same build step, so a failed
  attestation left `:stable` already moved onto an unattested image. The
  workflow also refuses to move `:stable` backward and serializes concurrent
  release runs.

### Documentation

- Corrected the persistent-state paths. The README told operators that mailbox
  state lived in `state.json` and `decisions.json`; it has lived in `state.db`
  since the SQLite migration.

- Recorded the one exception to the relay's "no upstream response bodies in
  logs" rule. `send.fcm_failed` and `send.apns_failed` carry the provider's
  reason clipped to 200 characters, deliberately: since `isStaleResponse`
  stopped retiring devices on the 400s that name a token, that log line is the
  only way an operator learns `FCM_PROJECT_ID` or `APNS_TOPIC` is wrong rather
  than the phones being dead. The rule and the code had disagreed silently;
  `push-relay-shared/AGENTS.md` now states the exception and its limits.

## Upgrade and rollback

| From | To | Path | Rollback |
|---|---|---|---|
| 0.3.0 | 0.4.2 | `./scripts/update-host.sh`, after "Upgrading from 0.3.x" in 0.4.2 | Automatic on failed health check; otherwise pin the previous digest |
| 0.1.x | 0.3.0 | `./scripts/update-host.sh`, or `docker compose pull && docker compose up -d` | Automatic on failed health check; otherwise pin the previous digest |
| Locally built | published images (one-time) | `git pull --ff-only && docker compose pull && docker compose up -d` | `KYPOST_VERSION=<older>`, or rebuild at the previous commit |
| Locally built | a newer local build | `git pull --ff-only && docker compose up --build -d` | Rebuild at the previous commit |
| Any | older release | Set `KYPOST_VERSION=<older>` in `.env`, then `docker compose up -d` | — |

Notes:

- **Schema changes are additive and applied on open.** Every statement in
  `backend/internal/state/schema.go` is `IF NOT EXISTS`, so starting 0.3.0
  against a 0.1.x `state.db` adds the `deferrals` table and changes nothing
  else. An older server started against a newer `state.db` ignores tables it
  does not know about.

- **`scripts/update-host.sh` rolls back by itself.** It records the running
  image's digest before updating, verifies the new image's attestation, and
  restores the recorded digest if the post-update health check fails. An install
  running a locally built image has no published digest, so the updater refuses
  it rather than guessing a rollback target. **Every install predating 0.3.0 is
  in that state**, because 0.3.0 is the first release to publish an image at
  all — see "Moving a locally built install onto published images" in the
  README for the one-time migration.

- **Rolling back the container does not roll back the data.** Restore a backup
  (README, "Backup and Restore") if a downgrade needs the old state too.

## 0.1.0

Initial development release.

### Added

- Container-local installer setup and explicit native-mail configuration status for repeatable KyQuickStart deployment. Existing credentials and DNS challenges are retained on reruns; external acceptance remains required.
