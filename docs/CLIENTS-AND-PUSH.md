# Clients and push

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Mobile App Pairing (Native)

The backend handles mobile pairing directly. It does not require Novu.

- Nothing to configure: the pairing secret is generated on first start and kept at `/kypost/private/pairing.key`. Set `PAIRING_SECRET` only if you run multiple replicas that must share one.
- Required: set `SERVER_BASE_URL` so that QR code payloads point to the correct public backend URL. Use an `https://` URL: pairing tokens, pickup links and QR key-exchange URLs are all built from it, and each carries a bearer credential in the query string. Unset, the pairing panel reports "set SERVER_BASE_URL" and mints no token — the address a credential is sent to is not something a request's `Host` header may choose, and there is no safe guess. It is also what the pairing QR's certificate pin is read from. See [docs/TLS.md](TLS.md) and [Certificate pinning](#certificate-pinning-in-the-pairing-qr) below.
- Keep all pairing secrets on the server only.

Desktop pairing behavior:

- Security's Devices tab renders a QR code link with `sub`, `hash`, `srv`, `reg`, `pt`, and — when the serving certificate can be read — `pin`.
- Set `SERVER_BASE_URL` in `.env`. Then `srv` and `reg` always point to the deployment address that the mobile app must use. Nobody enters a server URL by hand.
- `pt` is a signed pairing token. It is valid for 90 seconds.
- The UI shows a 4px countdown bar under the QR code. The bar shrinks over 90 seconds and changes from green to red. It is red for the last 15 seconds.
- The mobile app scans the QR code and registers its push token through `reg`. If `reg` is absent, the app uses `srv` plus `/api/notifications/native/register` instead.

### Certificate pinning in the pairing QR

The pairing request is the one call that carries the pairing token, the push
endpoint and the app's WebPush keys. Without a pin the app sends all of it and
only *then* decides whether to trust the certificate it just used. On a network
with a locally trusted CA — an MDM root, a certificate someone installed, a
captive portal — an interceptor reads the token, registers its own device
against your server first, and hands the app back credentials it controls.

So the QR carries `pin`: the SHA-256 of your serving certificate's public key.
The app pins the registration handshake to that one key *before* it sends
anything, and refuses a certificate that does not match.

The same pin is what the relay identity key signs for
[TLS pin rollover](API.md), so paired phones accept a renewed certificate
without a new link. A pin the server publishes or signs makes phones trust that
key, so it comes only from a certificate you vouched for. Set
`SERVER_BASE_URL` to your public `https://` URL, then one of:

1. **KyPost terminates TLS** (`TLS_CERT_FILE`/`TLS_KEY_FILE`) with a
   certificate that names the `SERVER_BASE_URL` host: nothing more to set.
2. **A proxy terminates TLS** (Caddy, Traefik, nginx-proxy-manager): mount the
   certificate it serves read-only and set `KYPOST_TLS_CERT_FILE` to its
   absolute path (PEM, leaf first; `fullchain.pem` works). It is re-read on
   every QR and rollover request, so renewals need no restart. A file whose
   leaf does not name the host or is expired gives no pin.
3. **Cloudflare Tunnel**, or any front with no certificate you can mount: set
   `KYPOST_TLS_PIN_PROBE=true`. The server then makes a verified TLS connection
   to `SERVER_BASE_URL` and pins what it is shown. That trusts this host's
   outbound path and every CA in its trust store: anyone who controls that path
   and holds a certificate it trusts for your hostname gets their key accepted
   by paired phones. The server logs a warning at startup for this reason.

`KYPOST_TLS_CERT_FILE` outranks the probe, and both outrank KyPost's own
certificate, because they exist for a front that re-terminates TLS, where
KyPost's own leaf is never what phones see.

Two things worth knowing:

- **Behind a proxy, you are pinned to the proxy.** With Cloudflare in front,
  this closes the hostile-network hole between the phone and Cloudflare. It does
  not make the tunnel end to end; Cloudflare still terminates TLS.
- **The probe refuses a private or self-signed CA.** Use `KYPOST_TLS_CERT_FILE`
  with that certificate instead.

With none of these, or when the source fails — a refused file, an unreachable
URL, a router that will not route your public hostname back to itself — the QR
omits `pin` and pairing proceeds on trust on first use, and TLS pin rollover
answers 503, so phones need a new pairing link after a certificate renewal. It
never breaks a pairing; it only declines to protect one.
Already-paired devices are unaffected. A missing `SERVER_BASE_URL` is the one
case that is not merely unpinned: there is then no address to put in the QR at
all, so pairing refuses rather than guessing one from the request.

Native registration behavior:

- `POST /api/notifications/native/register` validates the pairing token. A device that pairs from the QR code or web link is **pending**: it has no mail, push or App Pull access until you approve it on the page that showed the code, which lists the device model, OS, request IP and a code the device also shows. Deny removes it at once; an unanswered request expires after five minutes. Devices paired through KyIdentity sign-on or review pairing are stored at once. See [device approval](device-approval.md).
- `GET /api/notifications/native/devices` lists the paired native devices and their reported enrollment envelope versions. Older devices default to v2; webmail refuses setup for devices that require a newer format. V3 delivery and conversion remain gated.
- `DELETE /api/notifications/native/devices` removes one paired native device by `deviceId`.
- `POST /api/notifications/native/unpair` revokes all paired native devices for the signed-in user, and those that had only been asked to sign in again, for example after a password change: they hear `device_revoked` from then on. The device list counts them as `endedDevices`.

Firebase credential guidance:

- A self-hosted backend never holds Firebase credentials. It never reads `google-services.json`. The one exception is [direct FCM](#direct-fcm-hosted), which the hosted install uses.
- A central **push relay** (a Cloudflare Worker) delivers native push. The relay holds the one Firebase service account that the published mobile app is built against. This lets anyone run their own server with the same app, with no Firebase account and no recompile.
- `google-services.json` belongs in the mobile project, usually at `app/google-services.json` in the Android app module. Never commit it.

### When browser notifications end

A browser's push subscription outlives the web session, so notifications go on while nobody
has KyPost open. It ends when:

- the person signs out in that browser, or turns notifications off there. The server removes it
  itself, also when the page could not. While it can't be removed, signing out is refused and
  can be tried again
- KyIdentity ends the sign-in it was stored in: a sign-out, "Sign out other sessions" or an
  administrator's "Revoke sessions" (hosted servers)
- the password is changed or reset, two-factor sign-in is cleared, or the account is
  deactivated
- the person turns two-factor sign-in off or makes new recovery codes in another browser
- 30 days have passed since the sign-in (hosted servers)
- somebody else signs in to KyPost in the same browser

Each visit stores it again under the present sign-in, so a browser in regular use never
notices. One the browser has no record for could belong to several accounts, so the next
visit replaces it without asking; if that fails, **Settings > Notifications** says that they
are off in this browser. Subscriptions from before this version end on 25 January 2027 at the latest, unless
that browser is used before. On a self-hosted server a KyIdentity logout and the 30 days
don't apply.

Before each notification, to a browser or a phone, KyPost checks its recipient. Somebody
deactivated gets none, and neither does a hosted phone past its sign-in. While an organisation
is suspended, the app is turned off for it, or its status is too old or unreadable, its members get none either; their
subscriptions stay.

### Why a paired device is refused

Every route that takes a paired device's credentials answers a refusal the same way, and
names the reason only after the secret was checked. Act on `code`, never on the text:

| Answer | What it means | What the app does |
| --- | --- | --- |
| `401` `device_revoked` | The person was deactivated, removed or unlinked, the account is another person's now, the organisation was deleted, or this device was removed or signed out at KyIdentity | Erase the account's data on the device |
| `401` `session_expired` | Only the sign-in is over: it expired, the sign-in settings changed, the password was changed or reset, the two-step sign-in was reset, or KyPost or KyIdentity was restored from a backup | Keep the data and ask for a sign-in |
| `403` `org_not_active` | The person's organisation is known to be suspended or not served, or this app is turned off for them | Keep the data and the credential, say so, and try again later. No new pairing is needed |
| `503` with `Retry-After` | Not known right now | Keep everything and try again |
| `429` with `Retry-After` | Too many failed attempts from this address | Wait |
| `401` without one of these codes | Unknown device or wrong secret | Ask for a new pairing; not a reason to erase |

In hosted (multi-tenant) mode every paired device ends 14 days after its last use and at
the latest 30 days after the sign-in it came from, QR-paired ones included; use never moves
the second limit. A device stored without a sign-in is `session_expired` too. Self-hosted
QR-paired devices have no such limit.

The person comes first, also for a phone whose sign-in is already over: told
`session_expired`, it hears `device_revoked` once its person is deactivated, removed or
unlinked or their organisation is deleted, and `org_not_active` while the organisation is
suspended. On a hosted server it also hears `device_revoked` once KyIdentity revokes its sign-in
afterwards: somebody loses a phone, changes the password first and presses "Revoke sessions"
later. KyIdentity then sends a logout for the same sign-in again, without a reason. An answer
given because a sign-in was revoked, or because the phone was still paired when its person or
organisation lost their access or it was removed, never changes back. A phone whose sign-in had
only expired hears `device_revoked` while its person has no access, and `session_expired` again
once they have it back; if it didn't ask in between, it keeps its data. This needs a phone that
was signed out by this version or a later one; an earlier one didn't store which sign-in it was.

"Revoke every paired device" in the web app does the same for all phones of the person, on a
self-hosted server too, where the password is changed in KyPost itself. It stays available after
the change, for as long as an ended phone is remembered.

A new password, and a reset of the two-step sign-in, end every phone and AI agent token of the
person and their sessions, but no app erases anything for it: the phones hear `session_expired`. That
holds for a change here, by the person or an administrator, and for KyIdentity's
`user.mfa_reset` and any logout with `ky_reason: "sign_in_again"`, in either order. A logout
without that reason still revokes the phone, also when it comes later. One that was told
`device_revoked` before keeps that answer. KyIdentity's update can arrive late: if it says when the
reset took place, a phone or browser whose person signed in with KyIdentity again after that stays
signed in. On a self-hosted server a phone paired by code names no KyIdentity sign-in, so it has to be
paired again.

**Upgrading a server with several replicas:** stop every old one before the first new one starts,
and do the same when you go back to an older version. The two don't mix, and nothing checks that:
an old replica starts and runs beside a new one, and `accept-replica-config` doesn't look for it.

- An old replica accepts "Revoke sessions" from KyIdentity with `200`, so it isn't sent again,
  but doesn't tell a phone whose sign-in had already ended. A lost phone would keep its mail.
- It doesn't store which sign-in belonged to a phone it signs out, so a later "Revoke sessions"
  doesn't find that phone either.
- It records phones it signs out for a password change, a reset of the two-step sign-in or a
  restore of KyIdentity as revoked for good. They stay `device_revoked`, also after the update,
  and their apps erase their data.

A device paired with a QR code gets `org_not_active` too. On a hosted server it belongs to the
KyIdentity sign-in of the browser that showed the code, and gets the same answers as a
signed-in device. On a self-hosted server it hears `device_revoked` when its account is
disabled or removed, or when the phone itself is removed, and `session_expired` when the
password was changed or reset or two-factor sign-in was cleared: pair again, keep the data. A
pairing left over from an earlier deactivation ends as `session_expired` when the person gets
their access back.

The server remembers an ended phone for 100 days, counted again from the day its sign-in is
revoked or its person loses their access. For that it keeps the device ID, the account ID, the
hash of the device secret, which KyIdentity sign-in it belonged to and when that was, and the
time it ended, nothing else. A phone gets a plain `401`, and keeps its data, when the server
has nothing on record for its secret:

- the device was never paired here, or the secret is wrong;
- the 100 days are over, or newer records took its place: the server keeps at most 100 for each
  person and 50,000 in all;
- the phone was paired again under the same device ID; its earlier secret was superseded, not
  removed;
- KyPost itself was restored from a backup that didn't have the pairing yet, or that a version
  without notes about phones made; or
- on a self-hosted server only: the password or second factor was changed there while the
  reason couldn't be stored. A phone without a KyIdentity sign-in then ends all the same.
  Everywhere else it stays paired until the reason is stored, and KyIdentity sends its message
  again.

A phone past its sign-in that gives up its place to a new one, on an account with the most
phones it can have, is remembered in the same way.

An app that doesn't know `org_not_active` must treat any other `403` as an error to show, never as a removal.

A phone that [a restore](RESTORE.md) removed gets `503` until the restored server is released, then
the answer for its person: `session_expired`, `org_not_active` or `device_revoked`.

When a person's data is erased, or their whole organisation's (hosted servers), a phone that
connects only afterwards still hears `device_revoked` for at least 100 days. For that the server keeps the
hash of the phone's random secret and the day, and nothing that names a phone, a person or an
organisation. Before the server says so, it looks through every account for a phone with that
secret, since a restored backup can bring one back; while an account can't be read it answers `503`.
The records of removed phones hold at most 50,000 rows; when that is reached, those
of erased accounts go last, and a log line says how many went early. A phone paired so long ago that
its secret is stored as an old scrypt hash is not covered; it is refused already and has to pair again.

## Push Relays (Cloudflare Workers)

Cloudflare Workers deliver native push. The project maintainer runs them.
- **Android/FCM**: [`worker/`](../worker) — Firebase Cloud Messaging relay
- **iOS/APNs**: [`worker-apns/`](../worker-apns) — Apple Push Notification service relay

Self-hosters set one variable and the server does the rest — it registers itself
with the relay on first start, over its public `/register` endpoint, and persists
the key it is issued under `SECRET_DIR`. No operator involvement, no ticket, no
waiting.

- Android: set `PUSH_RELAY_URL` (Firebase relay)
- iOS: set `APNS_RELAY_URL` (APNs relay)

The server looks for a key in three places, in order: the `PUSH_RELAY_KEY` /
`APNS_RELAY_KEY` environment variable, then the key file from a previous
registration, and only then does it register. So restarts reuse the key on disk
rather than minting a new one.

Two things are worth knowing before you rely on it:

- **The relay keeps one active key per public IP address.** Two self-hosted
  servers behind the same address will take the key from each other, newest
  registration wins, and the displaced server's push silently stops working. If
  that is your setup, ask the operator for keys and pin them with
  `PUSH_RELAY_KEY` / `APNS_RELAY_KEY` instead.
- **Registration can be closed.** The operator can turn `/register` off — for
  abuse, or cost. If it is closed, the server logs the refusal and native push
  stays off; `App Pull` delivery works regardless and needs no relay at all.

Self-hosters need no Firebase account and no Apple Developer account. You never recompile the app.

Relay operators deploy both Workers and can still mint keys by hand. See [`worker/README.md`](../worker/README.md) and [`worker-apns/README.md`](../worker-apns/README.md) for setup, secrets, and key management.

### The phone a push is for

An Android push through Firebase carries `deviceId` in its `data`: the opaque ID
the phone got when it was paired. Firebase can deliver a push after the phone was
paired with another account, where it has another ID, and the app drops one that
doesn't name its own. A push without the field is shown, so older servers keep
working.

Firebase takes at most 4096 bytes of `data`. When the ID and a long preview exceed
that, the server shortens the preview (sender, subject, keywords, browser name),
and sends the push without one if it still doesn't fit. App Pull has the whole
preview. App Pull, UnifiedPush and Apple pushes don't carry the ID.

## Direct FCM (hosted)

The hosted install sends Android pushes to Firebase itself, so push never goes
through Cloudflare. A self-hosted server can do the same, but needs a service
account in the Firebase project the app is built against.

- Set `KYPOST_FCM_SERVICE_ACCOUNT_FILE` to a Firebase service-account key file
  (JSON). Give the account the Firebase Cloud Messaging role only. The file must
  be a regular file, at most 16 KiB, readable only by its owner or group and
  writable only by its owner (a Kubernetes Secret mounted 0400 or 0440 works).
  The key must be RSA of at least 2048 bits.
- `PUSH_RELAY_URL` must then be empty: the server refuses to start with both.
  iPhone and Mac pushes still go through `APNS_RELAY_URL` when it is set.
- The server sends what the relay sends: a data-only, high-priority FCM v1
  message with the same `data`, the phone's `deviceId` included. Each replica signs an RS256 token request with
  the messaging scope only and caches the access token until five minutes before
  it expires. A `404 UNREGISTERED` from FCM removes the device, as the relay's
  `410` does.
- Direct sends are limited, as the relay limits them: **300 per org per hour**
  and **20,000 per install per day**, counted in the shared state database
  across every replica. A push over a limit is skipped and logged without its
  token; the mail still syncs and App Pull still works.
- Errors and logs carry an HTTP status and Google's error code, never a token,
  the key or a response body.

**The hosted build** (`-tags kyhosted`) refuses to start with `PUSH_RELAY_URL` or
`APNS_RELAY_URL` set. Hosted push is direct FCM, or nothing.

### Browser push on several replicas

Browser (Web Push) notifications are signed with one VAPID key for the whole
install, `notifications-vapid-private.pem` in `SECRET_DIR`. A multi-tenant or
table-mode install never creates it: startup refuses until the file is
provisioned, and every replica must mount the same file (from a Kubernetes
Secret, for example). Each replica derives the public key from it, so a browser
that subscribed through one replica is reached from any other. A single-tenant
install creates the key on first start, as before.
