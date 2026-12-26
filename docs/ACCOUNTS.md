# Accounts

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Session Behavior

- Login sessions expire after 24 hours without activity.
- Session expiry slides forward. Each authenticated request extends the TTL by
  24 hours.
- A session also has a hard cap. It dies 7 days after KyPost issued it, whatever
  the activity. A thief cannot keep a stolen cookie alive with their own traffic.
- KyPost sweeps expired sessions every hour. It does not wait for the cookie to
  arrive again.
- Logout invalidates the server-side session and clears the cookie.
- A deactivation or a role change takes effect on the user's next request, not
  at the next login.
- A role change ends the account's browser sessions and AI agent tokens before it is
  written. If they cannot be ended, the role stays as it was and the change reports an
  error; try again. Paired devices keep working: nothing they can reach depends on the
  role. Administrators who change their own role stay signed in on the page they used.
- Signing out of a browser doesn't end AI agent tokens. A password change does. So do "Sign
  out other sessions" and an administrator's "Revoke sessions" in KyIdentity: every token
  created or renewed until then ends, and the agents need new ones. KyPost and KyIdentity
  compare times, so keep both servers' clocks in step (NTP).
- New recovery codes, AI agent tokens and pairing codes are shown only once. If the page fails before you
  see one, make a new one.
- Don't change roles while an update is rolling out. A server still on the earlier
  version changes a role without marking older sign-ins as ended.

## Users and Roles

Accounts live in `/kypost/config/users.json`. The roles are `admin` and `user`.

- Admins manage users from Settings, under Admin. The Server panel creates
  users, changes roles, resets passwords, and deactivates or reactivates
  accounts, alongside runtime settings, updates, verified mail domains and native addresses.
  Diagnostics holds the full health view, the system logs and health repair.
  Default Labels is a Server tab: the label list new accounts start from.
  Email Labels is entirely per-user — each account's own prompt tuning and
  classification decisions — so it is not admin-only.
- Users connect their own IMAP and SMTP account. They read and label their own
  mail, pair their own devices, set their own notification preferences, and tune
  their own prompt.
- Admins can also do the connecting. **Server > Default Mail Server** publishes
  host and port defaults that prefill every new user's Email Settings form; users
  still supply their own username and password. **Server > Manage Users > Mailbox**
  writes a specific user's IMAP/SMTP credentials directly, with
  an optional lock. A locked user still sees the host and username on their
  Settings > Mail tabs, rendered read-only with a "managed by your administrator"
  notice, and the server refuses their own writes. Send-As addresses and Mailbox
  Rules are never admin-managed. Every
  admin assignment is logged with `user_id`, `admin_id`, and `managed`.
- Deactivation is a soft delete. The user can no longer sign in. KyPost keeps
  their data on disk until you remove it manually.
- KyPost does not let you deactivate or demote the last active admin.

### When the app is turned off in KyIdentity

Turning this app off for an organisation, or for everyone, is not a deactivation. KyIdentity
says so for each person (`ky_reason: "org_not_active"`), and KyPost pauses them:

- **Refused everywhere** with `403 org_not_active`: the web app, phones, AI agents and new
  sign-ins. They get no notifications. Signing out still works, also from the page that says
  the app is turned off. A phone's pairing code isn't used up, but pairs only once the app is
  on again.
- **Nothing ends.** Sessions, phones, agent tokens, addresses and mail stay, and work again
  when the app is turned back on. If the organisation is suspended too, both have to be
  lifted.
- **If the update is late,** KyIdentity's logout can arrive first. While neither the
  organisation's status nor a pause refuses the person, that web session, and a hosted phone of
  the same sign-in, end as `session_expired`: they sign in again later, and no app erases
  anything. Self-hosted phones and AI agents go on until the update arrives.
- **New mail waits at its sender** (`451`), also from people on the same server. If the app
  stays off for longer than the sender keeps trying, often a few days, the sender gets a
  bounce. Mail that was accepted before is still stored.
- **Stored mail is left alone.** Rules, sorting, calendar invitations, out-of-office replies and
  automatic forwarding wait until the app is on again. Mail that is encrypted while it is stored
  is sorted at that moment, as always, because its text can't be read afterwards.
- **Changes in the same update** to their name, addresses or role are applied.
- **Mail the person sent before** waits in the outbox. Scheduled mail that comes due goes back
  to Drafts; its entry under Scheduled says that sending was paused.
- **Administrators** see "App turned off" in the user list. Changing the role, password or
  two-factor sign-in, and reactivating, answer `409`: turn the app on in KyIdentity first.
  Deactivating works and ends the person's access.
- **Somebody's own access ending** (disabled, removed, or losing the app themselves) is still a
  deactivation, also while they are paused.

**Update KyPost before KyIdentity,** self-hosted too: first every KyPost to this version, then
KyIdentity to one that sends `ky_reason`. Don't turn the app off before both are done. An earlier
KyPost takes the update for the end of each person's access.

**Upgrading several replicas:** don't turn the app off in KyIdentity until every replica runs
this version. An earlier one deactivates the people instead, ends their sign-ins, and refuses
their mail for good (`550`).

**Before going back to an earlier version, or restoring KyPost from a backup:** turn the app on
again for everybody it is off for, and check that no user is shown as "App turned off". An
earlier version doesn't know the pause and lets those people in. After a restore, somebody whose
app is off can be found deactivated.

### When an organisation is suspended

In hosted (multi-tenant) mode an organisation that is suspended, or whose deletion is only
scheduled, is refused the same way: everything answers `403 org_not_active`, nothing ends, and
the same browsers, phones and agent tokens go on once it is active again. Sign-ins still end by
their own expiry meanwhile. New mail waits at its sender while the organisation is suspended,
and is refused (`550`) once its deletion is scheduled. An administrator can still sign everybody
out. Only a completed deletion, or a move to another cell, ends the sign-ins for good.

What the organisation's people sent to outsiders waits as well: a one-time link to a message, a
QR code for a PGP key and a KyPulse confirmation link answer "try again later" without naming the
organisation, stay unused, and keep their own end date. The same holds while the app is turned
off for the person they belong to. A link that was used, has run out, or whose owner is disabled
or gone for good is dead instead, as any expired link. Published PGP keys (WKD) stay available, so that nobody
falls back to unencrypted mail.

While the deletion is scheduled, or KyIdentity allows it for a suspended organisation, the page offers **Download your data**: a sign-in for the export of
mail and contacts and nothing else, for an hour. The key for the address book is kept only while that page is open. It replaces the browser's sign-in, so the person signs in once more
when the organisation is active again. Phones and agent tokens never get one. If the organisation is
stopped once more, KyIdentity's logout ends this sign-in at once. Once the organisation is active again this sign-in ends too, and an open
download page goes into the app by itself within about a minute, unless it is still making a file.

Per-user data layout:

- `/kypost/config/users/<userID>/`: encrypted IMAP credentials, tuning prompt (`tuning.md`), notification preferences (`config.yaml`)
- `/kypost/state/users/<userID>/`: `state.db` — an SQLite database holding the mailbox checkpoint, the processed set, decision history, push subscriptions, and paired devices. SQLite runs in WAL mode, so `state.db-wal` and `state.db-shm` sit alongside it while the database is open and are part of the state, not scratch files.

Upgrade from a single-admin installation: on the first start, KyPost imports the
legacy `admin.env` account into `users.json`. KyPost also copies the legacy
global mailbox state, IMAP credentials, tuning file, and notification
preferences into that admin's per-user directories. KyPost leaves the legacy
files in place but no longer reads them. There is no automatic rollback. To
reset to a fresh multi-user state, delete `users.json` and the `users/`
directories.
