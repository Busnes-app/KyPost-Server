# Configuration

Environment variables the server reads. `docker-compose.yml` passes the ones `.env.example` offers; the rest are image defaults, overlay inputs or advanced overrides.

**A bad value stops startup; it is never replaced by the default.** Unset or empty means the default. A value that is set but malformed makes the api and daemon both exit with an error naming the variable or `config.yaml` key, logged on every attempt to `api.err.log` / `daemon.err.log`. Supervisor retries, then stops the container.

- Numbers must be whole numbers in range: `WEB_PORT` and `SMTP_PORT` 1–65535; `POW_MAX_NUMBER`, `UNHEALTHY_RESTART_SECONDS` and `CLASSIFY_CONCURRENCY` (up to 1024) at least 1; `CLASSIFY_PACE_MS` 0–3600000.
- On/off switches (`ALLOW_INSECURE_SMTP`, `MFA_CLEAR_ALL`, `KYPOST_NATIVE_*`, `KYPOST_RECEIVING_RSPAMD`) take exactly `true` or `false`.
- `config.yaml` refuses unknown keys. A misspelled `redacton:` stops startup rather than leaving the redaction defaults in force. Keys older versions wrote (`llama`, `classifier`, and `mode`, `keywords` or `folder` under `notifications`) are still accepted and are dropped the next time the file is saved. Per-user `users/<id>/config.yaml` files are written by the server itself and stay lenient. So does the backup step that reads `config.yaml` from a sealed capsule.

- `KY_LOG_LEVEL`: `info` by default (`debug`, `warn`, `error` supported).
- `KYPOST_BACKUP_DEPOSIT_INTERVAL`: `24h`; `0` disables, otherwise 15 minutes–366 days.
- `KYPOST_BACKUP_DIR`: empty disables local copies; `/kypost/state/backups` or outside the data roots.
- `KYPOST_BACKUP_KEEP`: `7` local copies.
- `KYPOST_BACKUP_ALLOW_PRIVATE_RECOVERY`: `false`; explicit private-network opt-in.
- `KYPOST_BULK_BACKUP_REPOSITORY`: empty keeps mail databases in the capsule; `rest:https://…` (an append-only rest-server, recommended) or an absolute path outside the data roots and backup directory sends them to a restic repository. A local repository is writable by KyPost, so a compromised container could delete its snapshots.
- `KYPOST_RESTIC_BINARY`: `restic`; the restic executable (0.16.0 or newer).
- `KYPOST_BACKUP_SCRATCH_DIR`: empty uses `STATE_DIR/backup-scratch`; an absolute path outside the data roots for backup scratch when STATE_DIR lacks space for a copy of the mail plus a 10%/5 GiB reserve.

Common variables:

- Native outbound safety: `KYPOST_OUTBOUND_SCAN` is off by default in public builds and required in hosted builds. `KYPOST_OUTBOUND_RSPAMD_URL` (`http://<private-service>:11333/checkv2`) enables it. `KYPOST_OUTBOUND_REJECT_SCORE` defaults to 15 (above 0, at most 1000), `KYPOST_OUTBOUND_SPAM_STRIKES` to 3 (1–1000 within 30 days), and `KYPOST_OUTBOUND_SCAN_TIMEOUT_SECONDS` to 10 (1–30). With scanning on, outside recipients get no files and their end-to-end mail is capped at 1 MB. See [outbound scanning](OUTBOUND_SCANNING.md).

- The host-side setup wizard accepts `ENV_FILE` (default repository `.env`) for an owned regular mode-`0600` file. It saves public setup inputs only; provider/account credentials stay in the protected admin UI. This is a wizard input, not a backend setting.

- `KYPOST_NATIVE_MAIL` (default `false`): opt-in KyIdentity native provisioning and local mailbox API/polling. Requires domain proof; preserves existing IMAP accounts. Direct receiving qualification additionally requires `KYPOST_NATIVE_RECEIVING=true`; compose/client-PGP sending from the primary or an administrator-assigned alias requires the configured operator relay; pickup/system sending remains pending. See [native runtime setup and rollback](NATIVE_PROVISIONING.md#opt-in-native-runtime).
- `KYPOST_MAILBOX_QUOTA_BYTES` (default 5 GiB, `5368709120`): every native mailbox's storage quota in bytes, 256 MiB to 1 TiB; other values refuse startup when `KYPOST_NATIVE_MAIL=true` (IMAP-only deployments ignore it). Applied to existing mailboxes by `migrate-native` at the next start; lowering it below a mailbox's usage refuses only that mailbox's new mail. Pair a real quota with `KYPOST_BULK_BACKUP_REPOSITORY`. See [mailbox quotas](NATIVE_PROVISIONING.md#mailbox-quotas).
- `KYPOST_NATIVE_RECEIVING` (default `false`): controlled receiving commands and daemon import; requires native mail, domain proof, prepared users and explicit spool initialization. `receiving config` generates a bounded TLS-only receiver profile; STARTTLS-only reception refuses plaintext senders. `receiving cloudflare route|pickup` supports the separate [one-message hosted pilot](CLOUDFLARE_RECEIVING.md). `receiving quarantine list|release|release-to-current-owner|discard` lists quarantined deliveries (envelope only) and releases one to its frozen mailbox (or, if unresolved, to its address's current owner) or discards it, with the delivery ID repeated after `--confirm`; run it as the state owner (`docker compose exec --user kypost kypost-server kypost-server receiving quarantine list`). Mail waiting for a disabled mailbox or an offboarded or promoted owner is quarantined rather than retried forever ([quarantine release](NATIVE_PROVISIONING.md#quarantine-release)). `receiving blocks list|add|remove` manages manual sender blocks (address or exact domain, optional `--until`, the value repeated after `--confirm`), enforced by both receiving profiles before storage ([sender blocks](NATIVE_PROVISIONING.md#sender-blocks)). No bundled receiver starts. Read [controlled setup and gates](RECEIVING_SETUP.md).
- Bundled SMTP receiver limits: `KYPOST_RECEIVING_CONCURRENCY` (default 4) and
  `KYPOST_RECEIVING_IP_CONCURRENCY` (default 2) take integers 1–64;
  `KYPOST_RECEIVING_RATE_PER_MINUTE` (default 30) and
  `KYPOST_RECEIVING_IP_RATE_PER_MINUTE` (default 10) take integers 1–60,000.
  A hosted MX host (`KYPOST_RECEIVING_REMOTE` set) defaults instead to 64 sessions, 8 per
  IP, 6,000 messages a minute and 600 per IP, since it answers for every org in its cells;
  a value set in the environment still wins. Memory at those defaults is not measured yet:
  size the MX host for them.
  Zero never disables a limit; malformed or out-of-range settings refuse startup
  and profile generation. Limits apply to the whole server and each connecting
  IP, including providers delivering for many people. Recreate the receiving
  container after changes; see [receiver sizing](RECEIVING_SETUP.md#receiver-sizing).
- `KYPOST_RECEIVING_RSPAMD` (default `false`): strict opt-in local spam scanning before new native SMTP acceptance; scanner failure returns a temporary refusal. The Rspamd overlay enables it and Cloudflare pickup requires it; the hosted path uses content/DKIM checks without unavailable peer authentication and retains provider copies on refusal. Existing accepted obligations remain recoverable without rescanning.
- `KYPOST_CLOUDFLARE_RECEIVING_ORIGIN` (default empty, off): the continuous Cloudflare profile's Worker origin, `https://<worker>.<account>.workers.dev`. Requires `KYPOST_NATIVE_RECEIVING=true` and `KYPOST_RECEIVING_RSPAMD=true`, and refuses startup beside the bundled receiver (`KYPOST_NATIVE_RECEIVER=true`). `receiving cloudflare init` creates the credentials and prints the two Worker secrets; `receiving cloudflare rotate`, `takeover --confirm move-receiving-here` and `status` manage them. See [continuous Cloudflare profile](RECEIVING_SETUP.md#continuous-cloudflare-profile).
- `KYPOST_SEND_MESSAGES_PER_HOUR` and `KYPOST_SEND_RECIPIENTS_PER_DAY` (default empty): the install-wide sending quota per account, 1–1,000,000 messages an hour and 1–10,000,000 recipients (To, Cc and Bcc) in any rolling 24 hours. Each one set replaces that half of `config.yaml`'s `sendQuota` (built-in 60 and 1,000). The settings page still shows and saves the `config.yaml` value, which has no effect while the variable is set; an account's own override from an admin still wins. Zero or malformed refuses startup. The hosted install sets 20 and 100. In multi-tenant mode 20 and 100 are built in as both the default and the ceiling: these variables and an account override can only lower them, `config.yaml`'s `sendQuota` is ignored, and every org has a ceiling over its members' total (its `quotas_json` caps, else 200 messages an hour and 1,000 recipients a day).
- `SECRET_DIR/forwarding.json` (absent by default): operator-provisioned, mode-0600 relay profile for dedicated local SMTP forwarding only. Requires a public HTTPS `SERVER_BASE_URL`, strict Rspamd, independent keys and qualified feedback. See [Automatic forwarding](FORWARDING.md).
- Outbound feedback policy is always enabled with the shared state ledger. Suppression, account/org/cell pause enforcement, management APIs and retention run without a transport enable bit; unavailable storage refuses sending. Account and org breakers remain above 2% hard bounces or 0.1% complaints from at least two distinct recipients, over at least 50 recipients in 30 days; the cell breaker remains above 4% or 0.3% over at least 1,000 recipients. Only staff lift pauses or remove complaint suppressions.
- `KYPOST_DIRECT_REPORTERS` (default empty): a JSON array of up to 32 `{signer,from,recipientDomain,kind}` rules, with exact lowercase DNS domains, a bare lowercase provider-controlled reporting mailbox and `kind` `hard` or `complaint`. Enables `POST /api/feedback/direct` for enrolled, cryptographically verified DSN/ARF reports; malformed enrollment refuses startup. Every replica compares the setting when set. An empty value disables direct intake only, retaining policy/history. See [authenticated delivery reports](DIRECT_DELIVERY.md#authenticated-delivery-reports), including the required Microsoft/Yahoo enrollment evidence, unsigned-report refusal and Gmail aggregate-only monitoring. Direct egress identity is configured separately through the protected mail-relay API's `host`, `sourceIP` and `feedbackDomain` fields.
- `KYPOST_SES_SNS_TOPIC_ARN` and `KYPOST_SES_CONFIGURATION_SET` (default empty): optional SES/SNS intake for self-hosters using SES. Set both or neither. The first is this cell's own SNS topic ARN; the second is its SES configuration set (1–64 letters, digits, `-` or `_`). Invalid pairs refuse startup, as does a multi-tenant deployment whose `KY_CELLS` names more than one cell. Subscribe `https://<server>/api/ses/sns` with SNS `SignatureVersion=2`. The relay stamps `X-SES-CONFIGURATION-SET`, removes sender-supplied `X-SES-*` headers and records accepted SES IDs. Unset, only SNS intake is 404; no suppression, pause or retention record is removed or ignored. Keep SES email feedback forwarding on when using that adapter. Historical policy design: `docs/superpowers/specs/2026-11-28-ses-feedback-design.md`.
- `KYPOST_NATIVE_RESTORE_RELEASE` (default `false`): enables `POST /api/admin/native-recovery/release`, which releases a qualified, repaired native restore hold; other values refuse startup. Off, the route answers 404. Enable it only for a deliberate release until the pending qualifications are done ([releasing the hold](RESTORE.md#releasing-the-hold)).
- `KYPOST_TENANCY` (default `single`, the self-hosted install): `single` or `multi`; other values refuse startup. `multi`, the hosted multi-tenant mode, is not available yet and refuses startup (and `--mode bootstrap-admin`). An install that recorded `multi` refuses to start as `single`. `KYPOST_STAFF_ORG_ID` is the staff org's KyIdentity `org_id`, a lowercase UUID; `multi` requires it and `single` refuses it. `KY_CELLS` is the KyIdentity home regions (cells) this deployment serves: 1 to 32 slugs such as `us-east-1`, comma-separated; `multi` requires it and `single` refuses it, and a multi install serves only orgs whose home region is one of them. Each cell needs a masked relay region code in the release's table, or a multi start refuses ([CELL-RECOVERY.md](CELL-RECOVERY.md)). `multi` also requires S3-compatible object storage for message bodies of 128 KiB or more, sealed under each org's key: `KYPOST_S3_ENDPOINT` (`https://`, path-style, certificate verified), `KYPOST_S3_BUCKET`, `KYPOST_S3_REGION` (default `us-east-1`), `KYPOST_S3_ACCESS_KEY` and `KYPOST_S3_SECRET_KEY` or `KYPOST_S3_SECRET_KEY_FILE` (a private file; two that differ refuse), and `KYPOST_S3_PREFIX` (default `kypost`), the first segment of every object key, so the suite's apps can share one bucket: one segment of lowercase letters, digits, `.`, `_` or `-`, no slash and no `..`; set but invalid or empty refuses startup. The bucket must be versioned (ky-kubernetes `docs/HOSTED-BACKUPS.md`); KyPost needs no conditional writes. A multi start writes and reads back a probe object in each cell, requires a plain delete to hide it under a marker, and refuses on wrong credentials or an unversioned bucket. Configure the [35-day noncurrent-version lifecycle and app-key permissions](STORAGE-AND-RECOVERY.md#hosted-object-retention) separately. `single` refuses every `KYPOST_S3_*` variable: a self-hosted install keeps every body in its database. None of these is in `.env.example` or the default Compose file; the hosted profile requires them. Design: `docs/superpowers/specs/2026-11-20-tenancy-design.md`.
- `KYPOST_RECEIVING_REMOTE` (default empty, off; hosted multi-tenant MX hosts only): the absolute path of an owner-only (`0600`) JSON file, `{"key": "/abs/gateway.key", "servers": ["10.0.0.2:4650"], "server_pins": ["<64 hex>"]}`. It names the MX host's own key (from `receiving gateway keygen`), 1–16 replica addresses (literal private-network or loopback IP and port) and 1–4 replica key pins (from `receiving gateway server-pin`). When set, `receiving bind|accept` are sent only to those replicas over pinned TLS, never run locally, and `receiving config` builds the hosted profile from the replicas' domains. An MX host that forwards relay-domain mail to other cells also sets `"relay_domain"` (the hosted relay domain) and `"cells"`, one `{"servers": [...], "server_pins": [...]}` per other cell slug, at most 31: a relay address goes to the cell its region code names, anything else to the replicas above. Set outside `KYPOST_TENANCY=multi`, or invalid, every command exits 1 (`451` at SMTP). Per host, not in `.env.example` or the Compose file. See [hosted receiving tier](RECEIVING_SETUP.md#hosted-receiving-tier-multi-tenant-only).
- `KYPOST_NATIVE_RECEIVER` (image default `false`): optional Supervisor receiver startup; requires both native flags above, prepared storage, current proof and operator-owned engine/TLS files. The receiving overlay enables it explicitly.
- Receiver launcher inputs: `KYPOST_RECEIVER_BINARY` (default `/opt/kypost/receiving/maddy`), `KYPOST_RECEIVING_LISTEN` (`0.0.0.0:2525`), required `KYPOST_RECEIVING_HOSTNAME`, `KYPOST_RECEIVING_CERT` (`/opt/kypost/receiving/tls/fullchain.pem`) and `KYPOST_RECEIVING_KEY` (`/opt/kypost/receiving/tls/privkey.pem`). Compose overlay inputs `KYPOST_MADDY_BINARY`, `KYPOST_RECEIVING_TLS_DIR`, `KYPOST_SMTP_BIND` and `KYPOST_SMTP_PORT` are required with no defaults. Follow [setup order and rollback](RECEIVING_SETUP.md#optional-supervised-container-profile).
- `TRUSTED_PROXY_CIDRS` (default empty, trusts nothing): comma-separated CIDRs or IPs of the reverse proxy whose forwarded headers are believed. List proxies only, never a client range: KyPost walks `X-Forwarded-For` past every trusted address, so a client inside a trusted range can name its own address. A malformed entry refuses startup. See [Reverse proxy networking](Reverse_Proxy_Networking.md#trusting-the-proxy).
- `TRUSTED_PROXY_HEADER` (default `x-forwarded-for`): the one header a trusted proxy names the client in, `x-forwarded-for` (nginx, Caddy; the right-most element that is not a trusted proxy) or `cf-connecting-ip` (cloudflared). The other is never read. Any other value refuses startup.
- `RATE_LIMIT_EXEMPT_CIDRS` (default empty, exempts nothing): comma-separated office networks (CIDRs or addresses) whose requests skip the per-address sign-in limits, combined with the list an administrator saves under Server → Office networks. Broader than /16 (IPv4) or /48 (IPv6), loopback or a malformed entry refuses startup. See [office networks](../SECURITY.md#office-networks-rate-limit-allowlist).
- `WEB_PORT` (default `5866`)
- `TZ` (default `America/New_York`)
- `GODEBUG` (unset by default): `fips140=on`, set by `docker-compose.strong-crypto.yml`, restricts KyPost's TLS clients to RSA-2048+, P-256+ and Ed25519 certificate keys. See [key strength](STRONG-CRYPTO.md).
- `SECRET_DIR` (default `/kypost/private`. Every `*_KEY_FILE` / `*_SECRET_FILE` default below is derived from this, so moving it moves all of them together.)
- Domain relay configuration uses `$CONFIG_DIR/native-relay.json` and `$SECRET_DIR/native-relay.key`, with no individual path overrides or environment credentials. Its retained key also derives owner/job-bound outbox encryption keys. Configure through the protected admin API; primary native compose/client-PGP sending uses fresh authority and the durable outbox.
- `KYPOST_DISABLE_AI_SORTING` (default `false`): `true` turns off automatic labels for every account, overriding each user's auto-apply setting. Filter rules still run; everything else gets the fallback label (Primary), unless it already carries one of the account's labels. Neither the embedding sorter nor Ollama runs, the bundled Ollama and its model pull are not started, and the Ollama version check and update email stop. Other values refuse startup.
- `KYPOST_KYCALENDAR_URL` and `KYPOST_KYCALENDAR_SECRET_FILE` (both unset by default: KyPost pairs with KyCalendar through KyIdentity when SSO is set up, else off; set, they win entirely). The URL is KyCalendar's `https://host` with no path; the file holds the shared secret, at least 32 bytes after trimming whitespace. Setting one without the other, a non-https or loopback URL, or a missing or short secret refuses startup. `KYPOST_KYCALENDAR_ALLOW_PRIVATE` (default `false`): `true` lets KyPost reach KyCalendar at a private LAN address, whether the environment or KyIdentity named it; loopback, link-local and multicast stay refused. See [KYCALENDAR.md](KYCALENDAR.md).
- `KYPOST_KYDRIVE_URL`, `KYPOST_KYDRIVE_SECRET_FILE` and `KYPOST_KYDRIVE_ALLOW_PRIVATE`: the same rules for KyDrive (both unset by default: paired through KyIdentity when SSO is set up, else off). See [KYDRIVE.md](KYDRIVE.md).
- `KYPOST_KYMESSAGE_URL`, `KYPOST_KYMESSAGE_SECRET_FILE` and `KYPOST_KYMESSAGE_ALLOW_PRIVATE`: the same rules for the KyMessages console (both unset by default: paired through KyIdentity when SSO is set up, else off). See [KYMESSAGES.md](KYMESSAGES.md).
- `INSTALL_OLLAMA` (Docker build arg, default `true`): `false` builds the image without Ollama, about 2.2 GB smaller; the published `-slim` tags are built this way. Such an image never starts Ollama and sets `KYPOST_BUNDLED_OLLAMA=false` (not an operator setting): unless `OLLAMA_BASE_URL` names an external Ollama, AI sorting is off as with `KYPOST_DISABLE_AI_SORTING=true`.
- `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`)
- `OLLAMA_MODEL` (default `nemotron-3-nano:4b`; see [Choosing a classifier model](AI-SORTING.md#choosing-a-classifier-model))
- `CLASSIFIER_ENGINE` (default `hybrid`: the embedding sorter answers when sure, the LLM otherwise; `llm` sends everything to the LLM. Any other value refuses to start.)
- `EMBED_MIN_CONFIDENCE` (default `0.6`; how sure the embedding sorter must be, 0–1, to label without the LLM)
- `EMBED_MODEL_DIR` (default `/opt/kypost/models/potion-base-8M`, installed by the Dockerfile. A missing or unreadable model is logged as an error and the daemon runs LLM-only.)
- `TUNING_FILE` (default `/kypost/config/TUNING.md`)
- `OLLAMA_MODELS_HOST_DIR` (default `./share/ollama/models`)
- `KYPOST_MEM_LIMIT` (default `8g`) and `KYPOST_CPUS` (default `4.0`): the container's `mem_limit` and `cpus` in `docker-compose.yml`, not read by the server. The bundled Ollama and its model count against this limit.
- `IMAP_CONFIG_FILE` (default `$SECRET_DIR/imap-config.json`)
- `IMAP_CONFIG_KEY_FILE` (default `$SECRET_DIR/imap-config.key`)
- `TOTP_SECRET_KEY_FILE` (default `$SECRET_DIR/totp-secret.key`)
- `SERVER_BASE_URL` (**required for mobile pairing, desktop pairing and Single Sign-On**; recommended always. KyPost embeds this public URL as `srv` in the QR code and uses it to build `reg`, and it is the OIDC `redirect_uri`. Every one of those URLs is where a credential gets sent, so it is never derived from the request's `Host` header — leave it unset and those three features refuse with an error naming it. Pickup links and PGP QR key-exchange URLs fall back to `http://localhost:5866`, which works only on the server itself.)
- `KYPOST_ORG_BLOCKS_PORTAL_URL` (default empty, hosted only): fixed HTTPS approval page for [organization sender blocks](NATIVE_PROVISIONING.md#hosted-organization-sender-blocks), without query or fragment. Requires native mail and an HTTPS `SERVER_BASE_URL`. Shared across replicas; leave empty until the portal callback is qualified.
- `KYPOST_TLS_CERT_FILE` (optional, default empty. Absolute path to the PEM certificate a reverse proxy in front of KyPost serves for `SERVER_BASE_URL`, leaf first. Its public key is pinned in pairing QRs and signed for TLS pin rollover. Re-read on each use, so renewals need no restart; a leaf that does not name the host or is outside its validity gives no pin. A relative path refuses startup. Not needed when KyPost terminates TLS itself with a certificate naming the host. See [certificate pinning](CLIENTS-AND-PUSH.md#certificate-pinning-in-the-pairing-qr).)
- `KYPOST_TLS_PIN_PROBE` (optional, default `false`. `true` pins whatever certificate a verified outbound TLS connection to `SERVER_BASE_URL` is shown, for fronts with no certificate to mount such as Cloudflare Tunnel. It trusts this host's outbound path and its whole CA store, and startup logs a warning. Ignored when `KYPOST_TLS_CERT_FILE` is set. Anything but `true`/`false` refuses startup.)
- `PAIRING_SECRET` (optional. HMAC secret for pickup links, PGP QR key exchange and mobile pairing tokens. Generated automatically on first start and persisted at `PAIRING_SECRET_FILE` — set it only if several replicas must share one secret, and use `openssl rand -base64 32` if you do. A value shorter than 32 bytes is refused and those three features stay disabled, with the reason logged. Bytes, not characters, because the value is used as the HMAC key verbatim; for the ASCII `openssl rand -base64 32` produces they are the same number.)
- `PAIRING_SECRET_FILE` (default `$SECRET_DIR/pairing.key`)
- `RELAY_IDENTITY_KEY_FILE` (default `$SECRET_DIR/relay-identity.key`). Ed25519 seed that lets paired phones accept a renewed TLS certificate without re-pairing. Generated on first start; never rotate or delete it, and share it across replicas
- `REVIEW_PAIRING_USERNAME` (optional, default empty. Enables fast pairing for a disposable Google Play review account at `POST /api/notifications/review-pairing`, which takes the username and derived `authSecret` with the same CAPTCHA/PoW, lockouts and KDF budget as login. Matched exactly (case-insensitive); there is no wildcard. Leave unset on normal servers; MFA and forced-password-change accounts are refused.)
- `PUSH_RELAY_URL` (optional. Base URL of the central push relay Worker that delivers Android native push to FCM. Must be `https://` — the relay key travels on every request — except for loopback.)
- `PUSH_RELAY_KEY` (optional override. Setting `PUSH_RELAY_URL` alone is enough: the server self-registers with the relay on first start and persists the key it is issued at `$SECRET_DIR/push_relay_key`. Set this only to pin a key the operator issued you, or when several servers share one public IP — the relay keeps one active key per address, so the newest registration displaces the previous one.)
- `APNS_RELAY_URL` (optional. Base URL of the central APNs relay Worker that delivers iOS native push. Must be `https://` — the relay key travels on every request — except for loopback.)
- `APNS_RELAY_KEY` (optional override, exactly as `PUSH_RELAY_KEY` above, persisted at `$SECRET_DIR/apns_relay_key`.)
- `SANDBOX_PRIVATE_HOSTS` (optional, default empty. Comma-separated hostnames allowed to resolve to private, loopback, link-local, CGNAT/Tailscale or reserved addresses. Every user-supplied destination is refused there otherwise: CardDAV and WKD URLs, and the IMAP/SMTP servers of external mail accounts, checked at connect time against the address actually dialled. List a mail server on your LAN or tailnet here; an account configured with a bare IP address needs a hostname first, because IP literals are ignored. Exact match only, no wildcards. The admin-configured domain relay and the OIDC issuer are not subject to this guard.)
- `ALLOW_INSECURE_SMTP` (optional, default off. KyPost **requires** STARTTLS on SMTP submission and refuses to send if the server does not offer it. Opportunistic STARTTLS is not enough: the capability is advertised by the server, so an on-path attacker strips it from the EHLO response and the session continues in cleartext with the full message and the password. Set this to `true` only for a genuinely plaintext relay on a trusted LAN. There is deliberately no per-request or per-account way to set it — a downgrade has to be a deployment decision, not something a caller or a remote server can trigger.)
- `CAPTCHA_PROVIDER` (optional. Set `pow`, `turnstile`, or `friendly` to require a CAPTCHA solution on login. It works together with the built-in lockout of 3 strikes and 15 minutes.)
  - `pow` is self-hosted proof-of-work: the only provider that makes no third-party network call and adds no third-party origin to the CSP. It requires no account with anyone and no keys to obtain — the signing key is generated on first use at `POW_SECRET_FILE`. **It requires HTTPS**: the browser half uses `crypto.subtle`, which browsers expose only in a secure context, so on a plain-`http://` deployment (anything but `localhost`) the check cannot run and nobody can sign in — put TLS in front of the server, as the note in [Quick Start](RUNNING.md#quick-start) says to anyway, or pick another provider. Its difficulty adapts per client IP: an honest first login solves the cheap base challenge in a blink, and each recent failed login from the same address multiplies the next challenge's difficulty, up to a ceiling, decaying after 15 minutes or on a successful login. Each challenge is bound to the address that requested it — the address is signed into the challenge and re-checked when the solution arrives — so the escalation cannot be sidestepped by fetching cheap challenges from a clean address and spending them from an escalated one. (If your own address changes mid-check, say a phone moving from wifi to cellular, the sign-in page tells you to try again and costs you no lockout strike.) Escalation is still counted per address, so an attacker spraying from many addresses gets the base difficulty at each: it prices repetition, not a distributed attacker. An attacker running native code is also one to two orders of magnitude faster than a browser, so this deters casual scripted spraying, not a determined campaign. It does **not** replace the three-strikes lockout, which remains the real brute-force defence. Multi-replica deployments must set `POW_SECRET` so every replica agrees on one signing key — generate it with `openssl rand -base64 32`; anything shorter than 16 characters is refused and the login CAPTCHA then rejects every attempt.
  - `turnstile` and `friendly` verify a token against a third-party siteverify endpoint and need a site key + secret key.
- `CAPTCHA_SITE_KEY` and `CAPTCHA_SECRET_KEY` (required together with `CAPTCHA_PROVIDER=turnstile` or `friendly`; not used by `pow`. The site key is public. The server verifies solutions with the secret key.)
- `POW_MAX_NUMBER`, `POW_SECRET_FILE`, `POW_SECRET` (optional, `CAPTCHA_PROVIDER=pow` only — see `.env.example` for tuning notes)

Less common variables:

- `SMTP_HOST`, `SMTP_PORT` (instance-wide fallbacks used only when an account's
  own IMAP config names no SMTP host or port. Resolution order is: the account's
  saved SMTP settings, then these, then the IMAP host with a leading `imap.` (or
  an embedded `.imap.`) rewritten to `smtp.` — and the IMAP host unchanged if it
  matches neither. The port falls back to `587`.)
- `CLASSIFIER_BASE_URL`, `OLLAMA_API_KEY`, `OLLAMA_GENERATE_PATH` (point the
  classifier at something other than the bundled Ollama — a shared instance, or
  any endpoint that speaks the same generate API. `OLLAMA_BASE_URL` wins if both
  it and `CLASSIFIER_BASE_URL` are set; `OLLAMA_GENERATE_PATH` defaults to
  `/api/generate`; `OLLAMA_API_KEY` is sent as a bearer token when set.
  **A remote classifier receives your mail.** Every message body goes to it after
  redaction, so a non-loopback plaintext endpoint puts that mail — and the API
  key — on the wire in the clear. The server logs an error once per boot when the
  endpoint fails that transport policy, but classification continues, because
  refusing to start a mail server over a variable the operator set deliberately
  is the worse outcome. Use `https://` for anything off-host.)
- `UNHEALTHY_RESTART_SECONDS` (default `300`. How long health may stay red before
  the daemon shuts down gracefully, as on SIGTERM, and exits non-zero so
  supervisord restarts it.)
- `PGP_PRIVATE_KEY_FILE` (default `$SECRET_DIR/pgp-private-key.key`) and
  `PICKUP_STORE_KEY_FILE` (default `$SECRET_DIR/pickup-store.key`) — the two
  remaining `SECRET_DIR`-derived secret paths.
- `FRONTEND_DIR` (default `/opt/kypost/frontend`. Where the API server reads the
  built SPA from; there is no reason to change it inside the shipped image.)
- `MFA_CLEAR_ALL` (recovery only. Clears two-factor enrollment for **every**
  account on the next boot, then writes a marker so it never runs twice — see
  `.env.example` before using it.)

Notes:

- Out-of-office replies to senders outside the organisation are off until an admin ticks "Allow out-of-office replies to outside senders" under Admin → Application (`outOfOfficeRemote` in `config.yaml`, default `false`). Replies to people in the organisation need no switch. See [OUT_OF_OFFICE.md](OUT_OF_OFFICE.md).
- The sending quota is not an environment variable. Admins set it under Admin → Application (`sendQuota` in `config.yaml`, 60 messages an hour and 1000 recipients a day by default; both must be at least 1) and per account under Admin → Users. A zero in a hand-edited `config.yaml` falls back to the default, never to no limit.

- The classifier model defaults to `nemotron-3-nano:4b` everywhere — `Dockerfile`,
  `docker-compose.yml`, `.env.example`, and the backend's own fallback.
- The image sets `OLLAMA_MODELS=/kypost/ollama-models`.

## Database

- `KYPOST_DATABASE_URL`: empty keeps every database in its SQLite file. A `postgres://` URL keeps them in that one Postgres database (16 or newer, UTF8, C locale), one schema per file. The URL holds the password, so prefer the file below; use `sslmode=verify-full` off the host. In multi-tenant mode the server adds `statement_timeout=60s` to it unless the URL sets its own (`statement_timeout=0` turns it off); a request whose database work cannot get a connection or its org's share of the pool within 10 s is answered 503 with `Retry-After`.
- `KYPOST_DATABASE_URL_FILE`: the path of a file holding that URL, such as a mounted Secret. Setting both refuses startup, as does an unreadable or empty file, a URL that does not parse, an older server or another locale; there is no fallback to SQLite. Setup, moving an install (`migrate-to-postgres`) and restoring are in [RUNNING.md](RUNNING.md#postgres).
- `KYPOST_DATABASE_POOL_SIZE`: the server connections one process holds on Postgres, opened at start, kept open and shared by every account, org and store (default 16, from 4 to 1000; anything else refuses startup). Sizing is in [RUNNING.md](RUNNING.md#drain-and-readiness) under "Connection budget".

## Replicas

Only with `docker-compose.replicas.yml` ([RUNNING.md](RUNNING.md#replicas-on-one-host)):

- `KYPOST_REPLICAS`: how many KyPost containers (default 2). Change it here, never with `--scale`: HAProxy has one slot per replica.
- `KYPOST_POSTGRES_PASSWORD`: the bundled PostgreSQL's password. Required; there is no default.
- `KYPOST_POSTGRES_MAX_CONNECTIONS`: default 400; must exceed the connection budget in RUNNING.md.
- `KYPOST_REPLICA_SUBNET` and `KYPOST_PROXY_IP`: a private subnet for the replicas and HAProxy's address in it. Both required. The replicas trust `X-Forwarded-For` only from that address.
- `KYPOST_EDGE_TRUSTED_PROXY`: your TLS proxy's own fixed address on `kypost-net`, when it forwards client addresses. HAProxy keeps `X-Forwarded-For`, `CF-Connecting-IP` and `X-Forwarded-Proto` only from it (from anyone else it drops them, and sets `CF-Connecting-IP` to the caller's own address), and the replicas walk the forwarded chain past it and HAProxy to the client. Never the network gateway: anything arriving as a trusted address can forge `X-Forwarded-For`, and a proxy on the host arrives from the gateway, so it cannot be the edge.

Every replica must have the same **shared** settings; KyPost refuses a replica whose values differ, naming the settings, never the values (`kypost-server accept-replica-config` records a deliberate change, with every replica stopped). Shared: `SERVER_BASE_URL`, `PAIRING_SECRET`/`_FILE`, `POW_SECRET`/`_FILE`, `POW_MAX_NUMBER`, `CAPTCHA_*`, `TRUSTED_PROXY_*`, `RATE_LIMIT_EXEMPT_CIDRS` (compared as parsed, masked networks), `SANDBOX_PRIVATE_HOSTS`, `ALLOW_INSECURE_SMTP`, `ALLOW_INSECURE_HTTP`, `KYPOST_NATIVE_MAIL`, `KYPOST_NATIVE_RECEIVING`, `KYPOST_MAILBOX_QUOTA_BYTES`, `KYPOST_RECEIVING_RSPAMD`, `KYPOST_CLOUDFLARE_RECEIVING_ORIGIN`, `KYPOST_NATIVE_RESTORE_RELEASE`, the `KYPOST_KYCALENDAR_*`, `KYPOST_KYDRIVE_*` and `KYPOST_KYMESSAGE_*` settings, `PUSH_RELAY_*`, `APNS_RELAY_*`, `KYPOST_TLS_CERT_FILE`, `KYPOST_TLS_PIN_PROBE`, `TLS_CERT_FILE`, `TLS_KEY_FILE`, `KYPOST_DISABLE_AI_SORTING`, `CLASSIFIER_ENGINE`, `OLLAMA_MODEL`, `TUNING_FILE`, the `KYPOST_BACKUP_*` settings except the scratch directory, `KYPOST_BULK_BACKUP_REPOSITORY`, `REVIEW_PAIRING_USERNAME`, every secret-file path and `CONFIG_DIR`/`SECRET_DIR`/`STATE_DIR`. Everything else (port, log level, memory and CPU, Ollama's address, receiving concurrency, scratch, restic binary, the database URL) may differ per host. `KY_CELLS` and the `KYPOST_S3_*` settings are shared too (`KY_CELLS` compared as a sorted list), each only when set, so a single-tenant record never changes. `KYPOST_TENANCY` and `KYPOST_STAFF_ORG_ID` are outside the fingerprint: a multi-tenant install's own record in `meta` refuses a replica started with another mode or staff org. `backend/internal/replica/config.go` is the list; a test fails on a variable that is in neither.

## Redaction patterns

`redaction.patterns` in `config.yaml` (or admin-only `PUT /api/config`) is
applied in order to each message's sender, subject and body before the
on-device sorter or the classifier sees them. The defaults
(`config.Default()` in `backend/internal/config/config.go`) replace:

- email addresses, including Unicode and IDN (`jürgen@münchen.de`, `xn--` domains);
- IBANs, unbroken or spaced in fours, any case;
- phone numbers: `+` or `00` followed by 7–15 digits; US `555-123-4567` /
  `(555) 123-4567`, also with a bare country code (`15551234567`,
  `1-800-555-0199`, `442079460958`), as in 0.4; and national numbers with a
  leading `0` and at least 9 digits (`030 12345678`, `020 7946 0958`);
- card numbers (13–19 digits);
- SSNs: `123-45-6789`, `123 45 6789`, and nine bare digits only after "SSN" or
  "Social Security", because a bare nine-digit number is usually an order number.

Dates, times, prices, IP addresses, version strings and short order numbers stay
intact. Any run of 10–13 digits (including a UUID's last group), and any number
of 9 or more digits starting with `0`, is read as a phone number: everything the
0.4 defaults removed is still removed. Not caught: national numbers written with dots
(`030.12345678`, which looks like a `dd.mm.yyyy` date) or split across lines, and
a number joined to an email address by a bare hyphen (`555-123-4567-jo@x.de`),
where the address takes the number's last digits and leaves the rest.

The list is saved to `config.yaml` on first start and a saved list replaces the
defaults whole. A list still exactly equal to an earlier default list (0.3–0.4, or the
pre-2026-07-17 list whose doubled backslashes matched nothing) is replaced
with the current defaults at startup and saved back; any edited list, even one
changed character, is left alone. To adopt the current defaults over an edited
list, delete the `redaction:` block from `config.yaml` and restart. Patterns are Go RE2 regular expressions; a `$` in a replacement
must be written `$$`.
