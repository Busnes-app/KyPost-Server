# Key strength and the Go TLS profile

[Security policy](../SECURITY.md) · [TLS](TLS.md) · [PGP keys](PGP-KEYS.md) · [Assurance case](ASSURANCE-CASE.md)

This guide covers the keys KyPost's own code generates, accepts and verifies,
and the optional process setting that restricts its outbound TLS to strong
certificate keys. It is not a FIPS certification and does not certify a
deployment. Stock upstream components shipped beside KyPost keep their own
policies; see [Out of scope](#out-of-scope).

## Preserve existing data and authority

Keep the config, state and private volumes (`/kypost/private` holds the master
keys and pairing, PoW and VAPID keys), `.env`, the KyRecovery pin and every
Compose overlay you already use. A refused key is a reason to replace that one
key or certificate, never to regenerate master keys, delete accounts or touch
stored mail. KyPost refuses an undersized key with an error naming it; it never
rewrites, rotates or deletes a stored key, except that direct-delivery DKIM keys
rotate as [documented](DIRECT_DELIVERY.md#dkim-key-rotation), always on an
administrator's request.

## Key rules in every mode

| Boundary | Default | Smaller keys |
| --- | --- | --- |
| Master keys (`imap-config.key`, `totp-secret.key`, `pgp-private-key.key`, `pickup-store.key`, scheduled-send, domain-relay and bulk-backup keys) | 32 random bytes, generated in `SECRET_DIR` | A file that does not decode to exactly 32 bytes is refused, never overwritten (`backend/internal/cryptutil`). AES-256-GCM; HKDF-SHA256 subkeys. |
| `PAIRING_SECRET` (HMAC-SHA256 for pickup links, device pairing, QR key exchange, native-restore evidence; HKDF-SHA256 to the AES-256-GCM key sealing native Android sign-in states) | 32 random bytes in `pairing.key` | An operator value under 32 bytes is refused and the features stay off. |
| `POW_SECRET` (proof-of-work CAPTCHA HMAC-SHA256) | 32 random bytes in `pow.key` | Under 16 bytes is refused; login CAPTCHA then fails closed. |
| Relay identity (native TLS pin rollover signatures) | Ed25519 from a 32-byte random seed in `relay-identity.key` | No other algorithm or size is accepted; devices verify Ed25519 only. |
| KyCalendar shared secret (`KYPOST_KYCALENDAR_SECRET_FILE`) | Operator-supplied | Under 32 bytes is refused at startup. |
| OIDC ID tokens (browser sign-in, step-up, native sign-on) | Verified by `coreos/go-oidc`; RS/PS 256–512 and ES256–512 only, never HMAC | Every RSA key in the provider's JWKS must have at least 2048 modulus bits, or the whole set is refused and sign-in fails (`backend/internal/sso/jwks_strength.go`). |
| Native sign-on proof of possession | ECDSA P-256 / SHA-256, ephemeral app key named by the token's `cnf.spki#S256` | Any other curve or key type is refused; thumb compared in constant time (`backend/internal/api/native_signon.go`). |
| OIDC back-channel logout tokens | `ky-primitives/oidcverify`, RS256 | RSA keys under 2048 bits are refused by `oidcverify`. |
| OpenPGP public keys the server accepts (identity upload and ring update, contact JSON and mobile sync, vCard, WKD, keyserver, Autocrypt harvest) | Public v4 Ed25519 + Curve25519; additive internal v6 30/35 certificate | An allowlist on every key packet, read from the raw packets so a subkey go-crypto would skip is still seen: v4 primary EdDSA Ed25519 (22) or RSA-2048+; v4 subkeys those plus ECDH Curve25519 (18) and ML-KEM-768+X25519 (35); v6 primary Ed25519 (27) or ML-DSA-65+Ed25519 (30), v6 subkeys those plus X25519 (25) and 35. Everything else is refused with an error naming the version and algorithm, including other curves, v5 keys, a subkey of another version than its primary, pre-RFC 9980 code points 105/107 and level-5 31/36 (category 3 only, spec Q7) (`backend/internal/pgpmail/keypolicy.go`). A key stored before the allowlist keeps working. |
| Server OpenPGP (legacy server-held keys, incoming encryption) | Existing user and contact keys | New encryption and signatures refuse an RSA primary or selected subkey under 2048 bits (go-crypto's own floor is 2047), naming the key fingerprint (`backend/internal/pgpmail/keyfloor.go`). A stored key below the floor stays readable and old mail stays readable; the allowlist above refuses new ones. |
| Autocrypt | Off; the account's v4 key | Outbound carries only the primary key, the From User ID and the current encryption subkey with their signatures, and no header over 10 KiB (counted without folding whitespace) is sent or parsed (`backend/internal/pgpmail/autocrypt.go`, `backend/internal/pgpautocrypt`). |
| Browser OpenPGP | gopenpgp WASM generates v4 Ed25519/Curve25519; P4 adds v6 ML-DSA-65+Ed25519 / ML-KEM-768+X25519 without a key passphrase | Separate version/PQ delivery groups, matching signing certificate, v6 SEIPDv2 AES-256 OCB; self-encryption waits for current device readiness (`pgpClient.ts`, `pgp_keyring.go`, `state/pgp_v6.go`). RSA under 2048 bits refused for encryption, signing and signature trust ([PGP keys](PGP-KEYS.md)). |
| Native device key delivery | HPKE X-Wing (KEM 0x647A), HKDF-SHA256, AES-256-GCM (v6); P-256 HPKE retained for v4/v5 | Browser prefers v6 for advertised X-Wing keys; SAS v2 binds the full 1216-byte key. Server validates the key and 1120-byte encapsulation (`backend/internal/users/pgp_device_delivery.go`); browser uses ky-primitives through `backend/cmd/pgpwasm`. [Wire contract](DEVICE_ENROLLMENT.md#normative-the-x-wing-hpke-envelope-v6). |
| Sealed backup capsules | HPKE X-Wing (ML-KEM-768 + X25519), AES-256-GCM, to the pinned KyRecovery key | Fixed suite and key size. |
| Inbound HTTPS (`TLS_CERT_FILE`) | Off; operator certificate | An RSA certificate key under 2048 bits is refused at startup, and a renewal to one keeps the current certificate. TLS 1.2 minimum; `CurvePreferences` is left unset so Go negotiates `X25519MLKEM768` by default with modern peers while keeping classical fallback (`backend/internal/api/tls.go`). |
| Receiving certificate (`receiving config`) | Operator certificate | RSA under 2048 bits is refused before Maddy is configured. |
| Inbound SMTP STARTTLS (pinned Maddy) | `X25519MLKEM768` for senders that offer it, classical groups otherwise | The pinned binary is built with `tlsmlkem=0`, so `start-receiving.sh` appends `tlsmlkem=1` to `GODEBUG`, keeping `fips140=on` from the strong-key overlay; `TestNativeReceivingMaddyRuntime` checks the hybrid and a P-256-only sender against the real binary. |
| Hosted cell complaints | Dedicated provisioned key pair, hybrid-only mutual TLS and live SHA-256 SPKI pins. Independent 256-bit epoch keys protect queued inputs. | `backend/internal/app/cell_complaints.go` uses `pinVerifiedClientTLS` from `receiving_tls.go` with a live destination pin and certificate validity check on every connection. Tickets and connection reuse are disabled. `backend/internal/state/complaints.go` authenticates the purpose, epoch, cell, intent, actor and nonce with each capsule. |
| Hosted receiving transport (`receiving serve --tls`, multi-tenant only) | ML-DSA-65 keys generated by `receiving gateway keygen` and in `SECRET_DIR/receiving-tls.key` (existing Ed25519 keys still load); TLS 1.3 only with `X25519MLKEM768` hybrid post-quantum key exchange only, mutual, each side pinned by SPKI SHA-256 | Only ML-DSA-65 and Ed25519 key files are read; both sides wrap their `tls.Config` in `ky-primitives/pqtls.HybridOnly` (TLS 1.3 + `tls.X25519MLKEM768` only) so classical-only peers fail the handshake; there is no CA, name or date check to weaken, and an unpinned key fails the handshake (`backend/internal/app/receiving_tls.go`). |
| Browser push (VAPID, RFC 8291) | P-256 key generated in `CONFIG_DIR`; aes128gcm | Subscriptions must carry a valid P-256 key. |
| Push relays | FCM RS256 service-account key; APNs ES256 `.p8` | FCM refuses RSA under 2048 bits (`worker/src/fcm.ts`); APNs imports only P-256. |
| Receiving receipt signature | Ed25519 from a 32-byte random seed. Seed files have mode `0600`, and hosted seeds stay with receiving processes. | `backend/internal/receipt` signs the canonical payload with domain separation. Hosted verification reads current public key state under a transaction advisory lock. Single-container verification derives the public key from the existing local seed. |
| Cloudflare continuous receiving | Ed25519 routing-table signatures, 32-byte pickup tokens | Fixed sizes. Classical: the Worker runtime has no ML-DSA ([per-cell receiving design](superpowers/specs/2026-11-28-receiving-worker-cells-design.md)); hosted installs never use it. |
| Direct-delivery DKIM | One signing RSA-2048 key per sending domain, generated with `crypto/rand`, signing `rsa-sha256`; sealed in `native-relay.json` with the domain-relay key. Rotation is recommended at 180 days and done by an administrator; the old key is destroyed 7 days after the switch (at once after an emergency rotation) | Only server-generated; there is no import path or size choice (`backend/internal/mailmsg/dkim.go`, `dkim_rotation.go`). |
| Hosted feedback DKIM | Opt-in operator-provisioned RSA-2048 PKCS #8 PEM, signing `rsa-sha256` under the cell's feedback subdomain | The startup loader requires exactly RSA-2048 and an owner-only regular file, refuses symlinks, and caps reads at 4 KiB (`backend/internal/mailmsg/direct_feedback.go`). |
| TOTP | 20 random bytes (HMAC-SHA1, RFC 6238) | Only server-generated and sealed; there is no import path. HMAC-SHA1 is a keyed PRF here; no collision resistance is relied on. |
| Direct delivery attribution | 192-bit truncated HMAC-SHA256 under the retained native-relay key, with a fixed purpose prefix and immutable mailbox source/job/recipient sequence | Correlation only, not a feedback credential. Outer report DKIM and enrolled reporter authorization are independently required (`backend/internal/mailmsg/direct_feedback.go`, `sso/direct_feedback.go`). |
| Generated tokens | Session and CSRF tokens 192 random bits; relay API keys 256, stored as SHA-256 | Not operator-supplied. |

Passwords are not keys: the browser derives an auth secret with PBKDF2-SHA256
(600,000 iterations) and HKDF, and the server stores it as Argon2id. Recovery
codes (60 bits) and six-digit TOTP codes are rate-limited authenticators, not
keys. SHA-1 appears only where a protocol fixes it (the WKD local-part hash).

## Enable the Go TLS profile

Set `GODEBUG=fips140=on` for the container. Use `on`; KyPost is not tested under
the diagnostic `only` mode. Go's TLS clients then accept only certificate chains
whose every certificate, including a root you trust explicitly, uses RSA-2048+,
ECDSA P-256/P-384/P-521 or Ed25519 keys, with FIPS-approved versions and cipher
suites. That covers each TLS client in KyPost's code: IMAP, SMTP submission and
the domain relay and explicit direct MX/STARTTLS transport, OIDC discovery/token/JWKS, WKD lookups, web and
native push, KyCalendar, KyRecovery, release checks and the pairing pin probe.
Certificate and hostname verification stay on. A private CA does not waive the
floor: replace a weak chain, never disable verification.

Append `docker-compose.strong-crypto.yml` last to the chain you already use
(keep the receiving, Rspamd and LAN-DNS overlays):

```sh
docker compose -f docker-compose.yml [your overlays] -f docker-compose.strong-crypto.yml up -d
```

or add it to `COMPOSE_FILE` in `.env`. The overlay sets only `GODEBUG` on the
`kypost-server` service. `docker compose exec kypost-server kypost-server ...`
subcommands inherit it. For a process started another way, add
`GODEBUG=fips140=on` to its environment and restart it.

`python3 scripts/check-strong-crypto-compose.py` renders five chains (base,
LAN DNS, Rspamd, receiving, receiving with Rspamd and LAN DNS) with synthetic
inputs, starts nothing, and fails if the overlay changes anything but that one
variable.

Cleartext opt-ins have no keys to check, so the profile does not make them
safe: leave `ALLOW_INSECURE_SMTP`, `allowInsecureIssuer` and
`ALLOW_INSECURE_HTTP` off.

## Configure the independent HTTPS edge

Unless `TLS_CERT_FILE` is set, KyPost serves plain HTTP for its proxy (see
[TLS](TLS.md)). Use TLS 1.2/1.3 and a verified RSA-2048+ or P-256+ certificate
chain at the proxy. For Nginx/OpenSSL:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'DEFAULT@SECLEVEL=2';
```

`GODEBUG` does not configure the proxy, browsers or mail clients. Check the
edge before rollout.

## Out of scope

These ship beside KyPost or are reached by it, but are stock upstream software
with their own key and TLS policy. This guide makes no claim about them:

- **Maddy** (receiving overlay): it terminates inbound SMTP TLS. KyPost only
  checks the certificate it hands over.
- **Rspamd** (`docker-compose.rspamd.yml`) and its DNS lookups.
- **Ollama** and its model downloads, and **restic** for bulk backups. Both run
  in the KyPost container and inherit `GODEBUG`, but their behaviour under it
  is theirs.
- **Remote IMAP/SMTP servers, relay providers, WKD and push services**
  (Google FCM, Apple APNs, browser push services) and Cloudflare's hosted
  Workers, R2 and Email Routing TLS.
- **Identity providers** (KyIdentity, Authentik, Keycloak and others): KyPost
  checks the keys they publish, not how they protect them.
- **Reverse proxies, cloudflared, browsers and mail or calendar clients.**
- **KyIdentity, KyRecovery, KyCalendar** and other suite services: each has its
  own guide.

## Verification

CI runs every backend package under the race detector twice, plainly and with
`GODEBUG=fips140=on`, then the Compose check. The regressions:

- `backend/internal/sso/jwks_strength_test.go`: real RS256 tokens from
  1024/2047-bit keys refused on browser exchange, native sign-on and
  back-channel logout; 2048 accepted; JWKS casing, mixed sets and malformed input.
- `backend/internal/pgpmail/keyfloor_test.go`: RSA-1024/2047 and 2047-bit
  subkeys refused for encryption, incoming encryption and signing, even beside a
  strong recipient; RSA-2048 accepted; weak keys still import.
- `backend/internal/api/strong_crypto_test.go`: 1024/2047-bit inbound
  certificates refused at startup and on reload; a P-256 leaf under a
  1024/2047-bit trusted root refused in the profile and accepted otherwise, a
  2048-bit root accepted in both; default inbound (`newTLSConfig`) and outbound
  (`probeSPKIPin`) TLS negotiate `X25519MLKEM768` (`pqtls.RequireHybrid`) in
  both plain and `GODEBUG=fips140=on` modes while keeping classical `P-256`
  fallback.
- `backend/internal/app/receiving_tls_test.go`: hosted receiving transport
  negotiates `X25519MLKEM768` (`pqtls.RequireHybrid`) and rejects classical-only
  clients and servers.
- `backend/internal/mailmsg/direct_mx_test.go`: direct MX STARTTLS negotiates
  `X25519MLKEM768` (`pqtls.RequireHybrid`).
- `backend/internal/app/receiving_config_test.go`: a 2047-bit receiving
  certificate refused.
- `scripts/check-pqc-tls.sh`: CI fails if non-test Go code overrides
  `CurvePreferences` (outside `pqtls.HybridOnly` or an explicit `// pqc-tls:allow`)
  or if any non-doc file sets `tlsmlkem` (e.g. `GODEBUG=tlsmlkem=0`). The one exception is
  `tlsmlkem=1`, marked `pqc-tls:allow`, which turns the hybrid on for the pinned Maddy.

Local tests use generated keys and local servers; they do not prove a live
provider, relay or proxy, and the container has not been qualified under the
profile with Maddy, Ollama or restic. After rollout check sign-in, sending,
IMAP sync, push and a backup.

References: [Go FIPS 140-3 mode](https://go.dev/doc/security/fips140),
[RFC 4226 key requirements](https://www.rfc-editor.org/rfc/rfc4226#section-4),
[NIST SP 800-131A Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf).
