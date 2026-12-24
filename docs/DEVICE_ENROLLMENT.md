# Device enrollment: giving a paired device its own sealing of the PGP key

**Status:** server and browser implement HPKE v4/v5 and post-quantum v6. Native
clients roll out v6 separately; v4/v5 stay accepted until every native client ships v6.
Envelope versions describe device transport, independently of OpenPGP key versions.

## What this is for

A client-protected private key is sealed under the account password. A phone pairs by
QR and never learns that password, so it cannot open the envelope. This
motivated the device-envelope design. Server custody has since been retired: its old keys remain only for migration. Native support depends on each
client’s implementation; an unenrolled or unsupported client uses webmail.

Device enrollment gives each paired device its own sealing of the same key, opened using the device’s locally protected key rather than the account password. The
device never learns that password. Removing a delivery stops future pickup; it cannot
erase a private key already imported by a device (see revocation below).

## Scope

The server owns authenticated key publication, version admission, opaque delivery storage,
pickup and acknowledgement. The browser verifies SAS and seals the complete current
material. Native clients own platform key protection, envelope opening and durable import.
This server/browser change adds v6; native v6 ports ship separately and existing P-256
v4/v5 clients keep working. Platform protection follows Spec A Q8 below.

## The ceremony

**Primary entry point: a prompt at pairing.** Once pairing succeeds, the device offers
"Enroll this device for encrypted mail?". This is the right moment and not merely a
convenient one: the pairing QR came from the browser, so both screens are already in
front of the same person, and — see "Why the code can be short" — the attacker's
grinding window is measured in seconds rather than months.

**Secondary entry point: the device list** on the Security page, for a device that
declined, a device paired before this shipped, or a re-enrollment after the identity
changed.

The steps:

1. A v6 device generates an X-Wing keypair (ML-KEM-768 + X25519). Android keeps its
   private seed encrypted under its StrongBox/TEE AES-256-GCM key with per-use user
   authentication. Apple uses Secure Enclave ML-KEM-768 where available, otherwise
   CryptoKit X-Wing in Keychain with `ThisDeviceOnly` and user presence; the Secure
   Enclave cannot wrap arbitrary keys. Linux uses its existing secret store (Spec A Q8).
   Legacy v4/v5 devices retain their hardware-backed P-256 keys.
2. The device publishes the **public** half under its existing pairing credential.
3. The user starts enrollment. The device displays a code derived from its own public
   key and the current time bucket, valid for two minutes.
4. The user types that code into the browser.
5. The browser fetches the device public key from the server, derives the same code
   from **what it was handed**, and compares against what the user typed. **On mismatch
   it refuses to seal.**
6. On match, the browser seals with X-Wing HPKE v6 (or P-256 HPKE v4/v5 for a legacy
   device) and `PUT`s it to `device:<deviceId>`. A converted account seals its complete
   ring; a legacy account seals its one armored private key.
7. The device fetches its own envelope, opens it using the server-recorded version and
   its own device ID and checked fingerprint, then protects the imported material in
   its platform’s local store. It confirms that exact version, fingerprint and material
   generation to the enrollment-state endpoint.

## The verification, and why it points this way

The threat is precise: the server is the party that stores and serves the device public
key, so the server is the party that can substitute its own — and then open everything
the browser seals. The code is the only thing that catches that. Everything below
follows from getting its direction right.

**The device displays; the browser verifies.** The device derives the code from the key
in its own keystore, which is ground truth the server cannot influence. The browser
derives it from the key the server handed it. If those differ, the server substituted.

**The check must gate the browser, because that is where the secret moves.** Verifying
on the device instead would be too late: by the time the device notices it cannot open
the envelope, the browser has already sealed the private key to the attacker's public
key and uploaded it. Step 5 above is the gate for that reason and no other.

**Do not copy the MFA number match wholesale.** `backend/internal/mfa/number_match.go`
solves a similar-looking problem — is the human in front of the right screen — and
`push_mfa_handlers.go:460` states its rule plainly: "The number match is verified HERE,
not on the device… only the server knows which one was right, so a client-side
comparison would be decoration." That is correct there and **exactly inverted here**.
In enrollment the server is the adversary, so server-side verification would be the
decoration. Reuse the interaction pattern's lesson — make the human do something a
reflex cannot fake — not its verification location.

**Typed, not chosen from a list.** The MFA control offers 2 digits plus 2 decoys with a
single attempt: a one-in-three blind rate, acceptable there because failure is terminal
and the prize is one sign-in. Here the prize is every message the account will ever
receive, and an attacker can induce re-enrollment by telling the user to re-pair their
phone. One-in-three with retries is not a control. Typing cannot be satisfied by a
reflex.

## The code

**Fourteen characters, Crockford base32, grouped `XXXX-XXX-XXXX-XXX`**, derived as
`truncate(SHA-256(devicePublicKey ‖ deviceId ‖ timeBucket), 70 bits)`. Crockford
because it excludes the character pairs people transcribe wrongly.

**Valid for two minutes**, matching `GET /api/pgp/qr/token`'s existing TTL. Reuse that
number rather than inventing a second one; if it moves, both should move together.

### NORMATIVE: SAS v2 (X-Wing)

`publicKey` is standard padded canonical base64 of the **1216-byte X-Wing public key**:
ML-KEM-768 encapsulation key (1184 bytes), then X25519 public key (32 bytes). Publication
advertising v6 and every v6 delivery validate it with `xwing.ParsePublicKey`; a valid
length alone is insufficient. Do not publish a P-256 key with a v6 capability claim.

```
bucket   = floor(unixSeconds / 120)
preimage = UTF8("kypost-device-sas/v2")
        || uint16BE(1216) || rawXWingPublicKey
        || uint16BE(byteLength(deviceIdUtf8)) || deviceIdUtf8
        || uint64BE(bucket)
H        = SHA-256(preimage)
```

There is **no NUL or separator after the domain**. Take the first 70 bits, most-significant
first, using the same Crockford alphabet, grouping and normalization below. Current and
previous bucket only. Hash all 1216 bytes, including both KEM components; never hash only
the X25519 suffix or the base64 text. SAS is a byte hash, so key parsing is a separate
publication/sealing boundary. P-256 devices retain SAS v1 unchanged; the two key lengths
unambiguously select the SAS version. Neither SAS version proves safety against a server
actively replacing the browser JavaScript.

The shared public fixture [`device-envelope-xwing.json`](../testdata/device-envelope-xwing.json)
pins a seed, key, bucket, SAS and Go-sealed v6 payload. Go and browser tests each flip every
key byte and require a changed SAS. A browser-sealed peer fixture is opened by Go. These
are public test secrets, never production keys.

### NORMATIVE: legacy SAS v1 (P-256)

Added 2026-08-05. The paragraph above reads like a specification and is not one — `‖` has
no byte meaning, `timeBucket` has no encoding, and "70 bits" does not say which. Three
independent implementations (browser, Android, Qt) have to agree bit-for-bit, and a
disagreement does not fail loudly: it fails as "the codes do not match" on every honest
enrollment, which is indistinguishable to the user from a hostile server. Everything below
is normative. Change it only by changing the version tag with it.

**Public key encoding.** The `publicKey` field carried by
`POST /api/pgp/device/enrollment-key` is **base64 (standard alphabet, padded) of the
uncompressed SEC1 point**: `0x04 || X || Y`, with X and Y each left-padded to exactly 32
bytes. 65 bytes raw, 88 characters encoded.

Chosen because it is what both platforms' primitives natively produce and consume —
WebCrypto's `exportKey("raw", …)` returns exactly these bytes for P-256, and Android's
`ECPublicKey.getW()` yields the X and Y integers to pad. DER `SubjectPublicKeyInfo` was
rejected: more bytes, a parser on both ends, and no benefit when the curve is fixed.

**The hash input is the raw 65 bytes, never the base64 text.** Hashing the transport
encoding would make base64 padding or alphabet drift a silent mismatch.

```
bucket   = floor(unixSeconds / 120)          // integer division, UTC, no leap smear
preimage = rawKey(65 bytes)
        || uint16BE(byteLength(deviceIdUtf8))
        || deviceIdUtf8
        || uint64BE(bucket)
H        = SHA-256(preimage)                 // 32 bytes
```

`deviceId` is length-prefixed because it is the only variable-width field; without the
prefix a device id ending in digits could collide with a different id and bucket.

**deviceId charset — NORMATIVE, added 2026-08-05.** A device id is **1–128 characters from
`A-Z a-z 0-9 . _ : -`** and nothing else. `POST /api/notifications/native/register` refuses
any other id for a NEW device (`validDeviceID`); ids registered before this bound keep
working, since re-registration proves possession of the existing secret.

This is not tidiness. The paragraph above says UTF-8 and gives a length prefix, but said
nothing about normalisation — and `deviceId` is **client-chosen**. If any of the three
implementations normalises differently (NFC versus NFD), or a JSON round-trip alters the
string, the preimages differ, the codes never match, and the browser reports that as *"the
key this server gave the browser is not the key on that device"*. An encoding bug would
present to the user as an active attack, which is the one failure this feature must never
manufacture. Every character in the permitted set is byte-identical under UTF-8, NFC and
NFD, and none needs escaping in the `device:<id>` slot name.

Implementations MUST NOT normalise `deviceId` before hashing. With the charset above there
is nothing to normalise, which is the point.

**Code extraction.** Take the **first 70 bits of `H`, most-significant bit first**, and
emit fourteen Crockford base32 characters, character *i* encoding bits `[5i, 5i+5)`. Seventy
bits is exactly fourteen characters with no padding. Alphabet:
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Display as `XXXX-XXX-XXXX-XXX`
(`formatEnrollmentCode`, `frontend/src/lib/deviceEnrollment.ts`). It was ten characters
(50 bits) until 2026-08-05; the old code is a prefix of the new one, so a client left at ten
fails as "the codes do not match", not loudly.

**Input normalisation before comparison.** Uppercase; strip hyphens, spaces and tabs; map
`I` and `L` to `1` and `O` to `0`, per Crockford's decode rules. Compare the normalised
fourteen characters, never the display form.

**Bucket acceptance.** The browser accepts the **current bucket and the immediately
preceding one**, and never a future one. The preceding bucket is needed because the phone
may have rendered its code just before a boundary that the browser has already crossed.
A future bucket is refused because accepting one lets an attacker precompute against a
window that has not started.

Effective validity is therefore between two and four minutes depending on phase — state
that in the UI rather than promising two. A phone whose clock is more than about two
minutes **ahead** of the browser will fail every time; that is a device-clock problem and
the error copy should say so, because the alternative reading a user reaches is "my server
is compromised."

### RETIRED: the v2/v3 envelope

**Retired for new deliveries (2026-10-27).** This composition (ephemeral-static ECDH,
HKDF with the device key as salt, AES-GCM with a random IV) uses published primitives but is
not RFC 9180 and has no expert-reviewed construction mapped to it, so it fails the OpenSSF
`crypto_published` default. The browser never seals it, the server refuses v2/v3 uploads
(400, "retired"), and current Linux/Mac clients neither advertise nor open it. Slots
stored before the retirement are served unchanged until their 7-day TTL; nothing is
rewritten. It stays documented so those slots and the shared v3 vectors remain
interpretable, and because the HPKE `info` reuses its AAD layout.

```json
{
  "v": 1,
  "alg": "ECDH-P256+HKDF-SHA256+A256GCM",
  "epk": "<base64 raw ephemeral public key, 65 bytes, same encoding as above>",
  "iv":  "<base64, 12 bytes>",
  "ct":  "<base64, AES-256-GCM ciphertext with the 16-byte tag appended>"
}
```

- **Shared secret:** ECDH(ephemeral private, device public) → 32 bytes.
- **Key derivation:** HKDF-SHA256, `ikm` = shared secret, `salt` = the device's raw 65-byte
  public key, `info` = UTF-8 `"kypost-device-envelope/v2"`, length 32.
- **AAD** = `info || uint16BE(len(deviceId)) || deviceId || uint16BE(len(fp)) || fp`, all
  UTF-8, `info` = `"kypost-device-envelope/v2"`. **Length-prefixed, not pipe-delimited**
  (see the v2 note below). Fingerprint
  uppercase hex with no spaces.
- **Plaintext** = the armored PGP private key, UTF-8.

### NORMATIVE: the HPKE envelope (v4/v5)

v4 carries one armored private key, v5 the complete `kypost-pgp-keyring-v1` or `-v2` ring, sealed with
RFC 9180 HPKE. They remain accepted for devices with P-256 keys: v5 for a converted account, v4
for a legacy one, with no v2/v3 fallback. X-Wing devices use v6 below. A device that does not advertise the version its
account needs, including one with no claim (no longer read as `[2]`), is refused before any
code or password is asked for, with "Update KyPost on that device".

**Legacy client baseline:** all three advertised `[4,5]` at the inventory snapshot: KyPost-for-Android `OPENABLE_ENVELOPE_VERSIONS`
(`pgp/DeviceEnvelope.kt`), KyPost-for-Mac `supportedEnvelopeVersions`
(`Domain/Security/DeviceEnvelope.swift`) and KyPost-for-Linux
`core/net/PgpDeviceEnrollmentClient.cpp` (read on each `origin/main`, 2026-11-25).

```json
{"v": 4, "alg": "HPKE-Base-P256-SHA256-A256GCM", "enc": "<base64>", "ct": "<base64>"}
```

- Exactly these four keys; `v` is a JSON integer, 4 or 5. Standard padded canonical base64.
- **Suite:** mode_base, KEM 0x0010 DHKEM(P-256, HKDF-SHA256), KDF 0x0001 HKDF-SHA256,
  AEAD 0x0002 AES-256-GCM. `enc` is the 65-byte uncompressed encapsulated key; `ct` is the
  ciphertext with its 16-byte tag.
- **`info`** = the AAD layout above with domain `"kypost-device-envelope/v4"` or `"/v5"`:
  `UTF8(domain) || uint16BE(len id) || id || uint16BE(len fp) || fp`. HPKE `aad` is empty.
  The opener builds `info` from its **own** device ID and the fingerprint it checked, and
  the version from the server-recorded delivery, never from the envelope; it refuses an
  envelope whose `v` differs.
- v5 keeps v3's 512 KiB serialized-envelope cap and 40- or 64-hex fingerprint.

Vectors, all public test data:

- [`testdata/hpke-cfrg-p256-aes256.json`](../testdata/hpke-cfrg-p256-aes256.json): the CFRG
  entry for this suite, unmodified, with upstream commit and file SHA-256. Every port opens
  `encryptions[0]` before anything KyPost-specific (RFC 9180 A.3 is AES-128, the wrong suite).
- [`testdata/device-envelope-hpke.json`](../testdata/device-envelope-hpke.json): one v4 and
  one v5 sealed by Go `crypto/hpke` to the v3 fixture's device key and plaintexts, plus
  negatives each tagged `rejectedBy` `framing` or `open`: wrong device ID, wrong fingerprint,
  v4 relabelled v5, wrong `alg`, `enc` not on the curve.
- [`testdata/device-envelope-hpke-browser.json`](../testdata/device-envelope-hpke-browser.json):
  the browser's sealing of the same two under a fixed ephemeral key; Go opens it.

Checked by `backend/internal/cryptutil/device_envelope_hpke_test.go` and
`frontend/src/lib/deviceEnvelopeHpke.test.ts`. Clients copying a vector record its source
commit and SHA-256.

**The AAD binding is a shipping condition, not an optimisation.** It is what the Android
side required before withdrawing its rejection of this design. Binding the device id stops
an envelope minted for one device being replayed at another; binding the fingerprint stops
an envelope surviving an identity rotation and decrypting into a key the account no longer
advertises. Without both, a substituted or replayed envelope decrypts successfully into
the wrong key instead of failing authentication.

### NORMATIVE: the X-Wing HPKE envelope (v6)

```json
{"v":6,"alg":"HPKE-Base-XWing-SHA256-A256GCM","enc":"<base64>","ct":"<base64>"}
```

- Exactly those four keys, once each and case-sensitive; integer `v:6`; standard padded
  canonical base64. `enc` is **exactly 1120 bytes**, `ct` at least the 16-byte tag.
- HPKE mode_base, KEM **0x647A X-Wing**, KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM.
  Use `github.com/Busnes-app/ky-primitives/xwing` v0.11.0 or later; do not implement the KEM.
- `info` has the v4/v5 length-prefixed layout with domain `kypost-device-envelope/v6`.
  HPKE `aad` is empty. Device ID and normalized fingerprint come from the verified delivery
  context, never from untrusted envelope fields. The opener refuses a version mismatch.
- `xwing.Seal` returns `0x01 || enc || ct`; the JSON carries only `enc` and `ct`. Reconstruct
  that library framing for `xwing.Open`. The `0x01` is not part of the 1120-byte `enc`.
- Plaintext is the complete `kypost-pgp-keyring-v1` or `-v2` ring for a converted account (recorded
  material generation > 0), or one armored private key for a legacy account (generation 0).
  The 512 KiB serialized-envelope cap, current revision, fingerprint, generation, TTL,
  delivery acknowledgement and device-credential ownership rules remain unchanged.
- A v6 client publishes `envelopeVersions:[4,5,6]` if it can still open those legacy
  formats, or `[6]` otherwise. This list is a codec claim, not proof of durable import.
  The browser prefers v6 when advertised and refuses a key/suite mismatch. One publication
  has one key; a P-256 envelope cannot be delivered to an X-Wing key. Republish and repeat
  SAS when changing keys. The server retains v4/v5 acceptance for P-256 devices during rollout.
- The browser calls the existing lazily loaded `backend/cmd/pgpwasm` bridge for X-Wing key
  generation, sealing and opening. The bridge uses the shared library and stores no key.
  Private seeds returned for an ephemeral browser recipient remain caller-owned memory;
  Go clears byte-buffer copies on return (Go runtime key objects cannot be reliably erased).
  `openDeviceEnvelope` retains v4/v5 opening via `@hpke/core`. No `.wasm` binary is committed;
  build it with `npm run build:pgp-wasm`. Only the app-shell CSP permits `'wasm-unsafe-eval'`.

### NORMATIVE: test vectors

Every implementation must reproduce these before it is considered conformant. Generated
from the definitions above.

```
deviceId  = "test-device"
bucket    = 14000000            (unixSeconds 1680000000)
rawKey    = 0x04 followed by X = 0x01 repeated 32 times,
                                Y = 0x02 repeated 32 times

expected code = 5R9K6FWA18A8YP  displayed as 5R9K-6FW-A18A-8YP
```

Note this key is a valid *encoding* but not a point on P-256, which is deliberate: the
derivation hashes bytes and must not require a curve operation, so the vector stays
reproducible in an implementation that has not wired up ECDH yet. Curve membership is
checked separately, at import time, and has its own test.

`frontend/src/lib/deviceEnrollment.test.ts` holds this as an inline snapshot and is
**authoritative if the two ever disagree** — it is executed on every frontend run, and this
document is not. Android and Qt must assert the same string.

A change to that snapshot is a wire-format break, not a test update. It must move the
`v2` version tag in the envelope and the `kypost-device-envelope/v2` HKDF `info` and AAD
prefix with it, and it strands every already-enrolled device until it re-enrolls.

### Why the time bucket is the load-bearing part

The device publishes its public key at pairing, so the server learns it immediately,
while enrollment might not happen for months. Without a time component that is unbounded
offline grinding: the attacker generates keypairs until one produces a matching code.
The time bucket forces the collision to be found *inside the window*.

### Why the code can be short

Fourteen characters is seventy bits. The first version used ten (fifty bits) on an online
bound: ~2^47 attempts in 120 seconds at ~10¹² hashes/sec. That bound is wrong, because the
comparison has no commitment step: every preimage input is fixed, public or
attacker-chosen, so an adversary who can write the device table grinds a key or device id
that collides at a chosen *future* bucket offline and waits for it. At fifty bits that is
roughly 14 GPU-hours per window; at seventy it is about a million GPU-years. Refusing
future buckets does not stop precomputing into one. The principled fix is a commitment to
the device key (Matrix's SAS is shorter and sound for that reason), which needs a
browser-to-device channel this protocol does not have.

Note the honest asymmetry in this bound: the attacker must generate *real keypairs*,
because they need the private half to open what the browser seals. That is far more
expensive than a bare hash, so the figure above is conservative.

### Two things deliberately not used

**Proof-of-work.** The construction works — require the device to find a nonce where
`H(K ‖ T ‖ nonce)` has *k* leading zeros and derive the code from that hash, and the
attacker pays 2^(N+k) while the honest device pays 2^k once. But a phone can afford
about k=20 before the wait is felt, which buys two characters. Two characters do not
justify a proof-of-work that must agree bit-for-bit across three independent client
implementations, plus a new failure mode when a slow device times out mid-ceremony.

**Commitment-based SAS (ZRTP-style).** This is the technique that makes grinding
impossible rather than merely expensive, and it is how ZRTP gets away with a
four-digit string. It is the documented upgrade path if a six-character code ever
matters. It is not taken now for two reasons. ZRTP is a media-path protocol whose SAS
is coupled to a Diffie-Hellman exchange inside the RTP stream; its implementations are
VoIP stacks with no browser equivalent, since WebRTC chose DTLS-SRTP instead. Adopting
it would mean reimplementing the commitment core in TypeScript and Kotlin — a bespoke
protocol with a citation, not a vetted library. And a commitment protocol's ordering
requirements are the kind that, when wrong, produce something that passes every test
and is silently grindable. Across three client implementations that risk exceeds the
four characters it saves. If it is ever wanted, SPAKE2 as Magic Wormhole uses it is
the better-libraried starting point, and it deserves its own spec.

## Wire format (2a)

**Storage.** `NativeDevice` (`backend/internal/state/store.go`) carries an enrollment
public key and the time it was published. That record already carries the device
identity and is per-user isolated, and `MFAApprover` on the same struct is the
precedent for adding a field that older rows decode as absent.

**Publishing** is authenticated by the pairing credential — a device may publish its
own public key. This is safe because a public key is not a capability: it lets the
browser seal *to* the device, and confers nothing by itself.

**Sealing uses the existing endpoints.** `PUT /api/pgp/identity/envelope/device:<id>`
already exists from Change 1, is `withAuth` (session only, never `withMailAuth`), and
requires a step-up credential. That asymmetry is exactly right and worth naming: **a
device may publish a public key, but only a session may mint a sealing.** It is also
what makes the planned passphrase-only tier enforceable — the server refuses to store a
device envelope for such an account, and no device credential can route around it.

**Revocation is weaker than "delete the slot", and this corrects a claim the parent
spec makes.** Deleting `device:<id>` removes the server's copy. It does not reach the
copy the device re-sealed under its own Keystore key, because the server has no reach
into that. So:

- **Before the device re-seals** — deleting the slot revokes it. That window is seconds
  at pairing, and at most the seven-day TTL for a deferred enrollment.
- **After the device re-seals** — the server cannot revoke it. Un-enrolling a lost phone
  means **rotating the identity key**, which invalidates every sealing and forces
  re-enrollment on every device.

This is inherent to any design where a device holds a durable local sealing, not a flaw
in the TTL — Signal has the same property, where unlinking a device stops future
delivery but does not reach what it already holds. It is a real cost of device
enrollment and the UI must not imply otherwise: "remove device" should say that it stops
future sealings and does not erase what that device already has.

The TTL helps here rather than hurting: it bounds how long the easy revocation window
stays open, and makes the hard case explicit instead of letting "revocation is
per-device" read as stronger than it is.

### The device-scoped envelope read

`PUT` and `DELETE /api/pgp/identity/envelope/{slot}` stay session-only: a paired device
cannot mint or destroy a sealing. `GET /api/pgp/device/envelope` instead resolves the
calling device through its verified credential and serves only `device:<callerDeviceId>`.
It accepts no slot parameter. The general envelope-slot GET stays session-only, so a
device cannot name another device’s slot through this route.

The transport copy is sealed to the device’s locally protected key: obtaining the
copy alone does not grant decryption. P-256 hardware agreement and X-Wing platform
protection differ; follow the approved Q8 requirements in the ceremony above. The distinction to hold onto is the one Change 1
established and this narrows rather than reverses — **a device may publish a public key
and read what was sealed for it; only a session may mint or destroy a sealing.**

### The transport copy expires; the enrollment record does not

After step 7 the device holds a locally re-sealed copy and the server still holds the
HPKE-sealed one. The server's copy **expires seven days after it is written**, reusing
the pickup-link retention window rather than inventing a third number.

A TTL rather than a delete, because expiry needs no caller. The ceremony's last step
happens on the device, which has no session — and inventing a device-authenticated
delete to tidy up would hand a device the power to destroy a sealing, exactly the
capability the `withAuth` rule exists to withhold, spent on housekeeping. Nobody gains
anything; the server simply stops serving it.

Expiry is lazy: `WrappedEnvelopes()` already synthesises its result, so it filters
expired transport copies there, and the slot-count cap excludes them. Seven days is
generous — at-pairing enrollment completes in seconds, and the window only matters when
the phone is offline during a deferred enrollment. A device that misses it re-runs
enrollment; nothing is lost but the ceremony.

**This is why the enrollment record cannot live in the slot.** If `device:<id>` were
both the transport payload and the record of enrollment, expiry would make an enrolled
device read as un-enrolled. So `NativeDevice` carries the durable marker — enrolled, and
when — while the slot carries only the payload in flight. One is state, the other is
cargo.

### Keeping the marker honest

The server's marker records that the browser sealed for this device. The device's own
ability to decrypt is a different fact, and the two can diverge: reinstalling the app
destroys the Keystore key, as does a biometric-enrollment change on some
configurations. A marker that drifts optimistic is worse than none — it tells the user
a device is protected when it cannot read anything.

The device therefore reports its own enrollment state, based on whether it can still
open its local envelope, so the marker becomes self-healing rather than write-once.

**Superseded 2026-08-05: this now has its own route.** The original design carried the
boolean on the native registration call the device already makes — "one boolean on an
existing call, no new endpoint". That was wrong for two reasons, both found while
building the Android client:

- **Registration cannot run without a push token.** The client returns early on a blank
  one, so a **pull-mode device with FCM disabled has no way to invoke it at all**, and
  its marker freezes at whatever it was when the device last had a token.
- **On UnifiedPush the call is driven by a third-party distributor's registration
  cycle.** A distributor must not decide when a security-relevant marker is refreshed,
  and the WebPush `p256dh`/`auth` material rides the same request.

The requirement is architectural — *this marker must not depend on any push transport* —
so it is stated that way rather than patched per transport.

### NORMATIVE: device OpenPGP capabilities (Spec A P3)

Both `POST /api/pgp/device/enrollment-key` and `POST /api/pgp/device/enrollment-state`
accept optional `openpgp: ["v4", "v6", "rfc9980"]`. Publish on **both** endpoints:
already-enrolled clients report their upgraded reader without repeating enrollment.
This is independent of the HPKE `envelopeVersions` report. Omitted/null means legacy
`["v4"]`, including on downgrade; an explicit empty list or unknown token is 400.
Reports are bounded to 16 tokens, trimmed, ASCII case-normalized, deduplicated and
returned in `v4`, `v6`, `rfc9980` order. The claim describes codecs, never key custody.

The device credential identifies the only row updated. A validated report is stored
atomically with an accepted enrollment-key/state write. Failed validation or a failed
acknowledgement does not replace the report. SQLite and PostgreSQL upgrades initialize
old rows to `["v4"]`. Push registration and identity/enrollment resets preserve codec
reports. `GET /api/notifications/native/devices` exposes `openpgp` on each device.
No P3 report enables a v6 account switch; P4/P5 must check all enrolled devices.

### NORMATIVE: `POST /api/pgp/device/enrollment-state`

- **Auth:** device credential headers only, `X-Kypost-Device-Id` / `X-Kypost-Device-Secret`.
  Not a session.
- **Body:** `{"encryptionEnrolled": true|false, "openpgp": ["v4","v6","rfc9980"]}` (optional `openpgp`). **Required.** Unlike the tri-state
  pointer on registration — where absent means "no opinion", so an older client is never
  silently marked un-enrolled — stating an opinion is this route's entire purpose. An
  absent field is `400`, because accepting it as `false` would let a truncated body mark
  a working device unreadable.
- **Success:** `200` → `{"ok":true}`.
- **Failure:** `401` on bad credentials; `429` with `Retry-After` when the device-auth
  lockout trips. Both via the shared `writeDeviceAuthFailure`, so the lockout counts these
  attempts. Refused while the account owes a password change, like every device-authed
  route. `500` if the device row was removed while the credential still exists.
- **The device id comes from the verified credential**, never from the body. A device that
  could name another's id could mark a healthy device unreadable, or — worse — mark a
  device readable that can read nothing.
- **Phones that signed in natively:** an iPhone can confirm the ring it opened at sign-in
  without a delivery, with a `proof` signed by the v6 key; see [the rules](E2E_PGP.md#phones-that-signed-in-natively).
- **Metered** by `meterDeviceWrite`: it mutates on a device credential, which no shared
  middleware meters.

The `encryptionEnrolled` field on `POST /api/notifications/native/register` is unchanged
and still honoured, so other platforms and older clients keep working.

### Where the marker is shown

- **The browser's device list** (Security page): each paired device shows whether it is
  enrolled for encrypted mail, so a user can see at a glance which devices can read
  their mail and which cannot.
- **The device's own pairing screen**: an "encryption enrolled" indicator, so the state
  is visible where the user pairs and manages the device rather than only in webmail.
  The device renders this from its **local** ground truth — whether it can actually open
  its envelope — not from the server's marker, because the local answer is the true one
  and the whole point of the reporting above is to make the server agree with it.

## Failure and abandonment

- **Declined at pairing.** Nothing happens. Push and mail work exactly as today; the
  device list offers enrollment later. Declining must not be a dead end.
- **Code expires.** The device mints a fresh one. The browser reports expiry distinctly
  from mismatch — they mean different things and only one of them is alarming.
- **Mismatch.** The browser refuses to seal and says why in terms of the actual risk,
  not "try again". Up to three entries are allowed within the one two-minute window,
  because typing fourteen characters invites a genuine typo while blind guessing is
  hopeless — this is the opposite of the MFA case, where a single attempt is right
  precisely because guessing is cheap. After three, the ceremony aborts and must be
  restarted from the device.
- **Abandoned after publishing.** Harmless. A published public key with no envelope
  seals nothing and grants nothing.
- **Identity replaced after enrollment.** Change 1's invariant clears every non-password
  slot, so the device stops being able to decrypt and must re-enrol. That is correct and
  must be surfaced as such, not as an error.
- **Ordering.** Creating an identity clears every non-password slot, so enrollment must
  follow identity creation. Reversed, the device envelope is silently discarded. The
  server cannot detect this — both calls are individually valid and it cannot read
  either envelope — so it is a client obligation, and 2b and 2c must both test it.

## What this costs, honestly

- **It concedes attacks by someone holding an unlocked device.** That is the trade the
  parent spec already made and describes; enrollment is where it becomes real.
- **A live hostile server defeats the code.** The server ships the browser JavaScript
  and can serve a bundle that skips the comparison. `frontend/src/lib/keyVault.ts`
  already documents this boundary for the whole product. This control defends against a
  server that retains too much, a stolen backup, or a compromised database — not against
  one actively serving malicious code. Say so in the UI copy's vicinity rather than
  letting "we verify the fingerprint" be read as stronger than it is.
- **Fourteen characters is real friction at a moment the user wants to be finished.** It is
  once per device, which is the right place to spend it, but the copy has to earn it by
  saying what the check is for.
- **The Qt keystore story is still unproven** and this spec does not resolve it.

## Non-goals

- **Changing what the server can see.** It holds opaque envelopes and public keys before
  and after.
- **Decrypting or sending mail on the device.** Those are separate changes; enrollment
  only gives the device a key it can open.
- **Enrolling a device that is not already paired.** Enrollment builds on pairing and
  does not replace it.
- **Recovery codes.** Change 1's other half, independent of this.
