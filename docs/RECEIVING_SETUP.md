# Controlled direct receiver setup

This is an opt-in Linux x86_64 qualification profile for a dedicated test
domain. It receives SMTP directly into KyPost's durable holding store, then
the daemon imports into native mailboxes without IMAP. Public production MX,
automatic receiver packaging and complete turnkey installation remain gated
by [receiver qualification](RECEIVING_GATEWAY_ASSESSMENT.md).

## Guided operator setup

On the actual Linux x86_64 Docker host, run this checkout's repeatable wizard
as the unprivileged Docker operator with Bash, Python 3 and Docker Compose:

```sh
bash scripts/setup-mail.sh https://your-kypost-origin.example
```

For a local test, a loopback HTTP origin is also accepted. Arrange the existing
TLS/proxy configuration first; the wizard asks for the HTTP publish address (literal IPv4 or bracketed IPv6 without a scope ID)
explicitly and retains all other `.env` settings. `ENV_FILE` optionally selects
an owned regular mode-`0600` dotenv file (default repository `.env`); missing files
are copied from the example after confirmation. Paths used by this wizard must
contain only letters, digits, slash, dot, underscore or hyphen. Use the manual
profile below for other protected paths.

The eight stages guide base deployment, KyIdentity/domain proof and a new test
user, operator relay, receiver/TLS inputs, backups/rollback, one-time spool
initialization, launch/admission and bidirectional tests. With explicit operator
confirmation it rebuilds the base service from this checkout in native mode,
pauses an existing receiver, saves public settings, optionally initializes a
**new** spool as `kypost`, and starts the receiving overlay. It never deletes
storage or repairs missing accepted mail. Reruns retain saved inputs and existing
state; skip initialization for an existing spool.

Persisted keys are `KYPOST_BIND`, `SERVER_BASE_URL`, both native flags and the five
receiver inputs listed below. Account/provider credentials are entered only in
the existing protected UI. The wizard downloads no engine, requests no provider
credentials, edits no DNS and applies no proxy/firewall rules. Keep operator
engine/TLS paths protected; the receiver has instance mail-storage authority.

Receiver status and fresh configuration admission are checked after launch.
The final stage gives external TLS/port/DNS, ordinary/PGP/Bcc, outbox/Sent/provider
receipt and repeat-backup checks; it does not claim those observations were made.
TLS/AUTH and process startup do not prove delivery. Native restore release remains gated and off by default; full public deployment gates still apply. The final `setup-status` report lists local configuration prerequisites; see [repeatable installer setup](INSTALLER_SETUP.md). Stop at any
stage with Ctrl-C: validated settings and completed actions remain, so use the
rollback procedure below instead of deleting data.

## Prepare the existing stack

1. Use a new native deployment with `KYPOST_NATIVE_MAIL=true` before assigning
   people through KyIdentity. Pair KyIdentity, configure Server → Mail domain,
   publish the exact `_kypost-mail` TXT challenge and verify it. Keep that TXT
   record in place. Assign test users with explicit primary addresses in this
   domain; verify their native mailboxes were prepared. Existing IMAP accounts
   are never adopted automatically.
2. Provide the operator-owned outgoing relay through Server → Mail domain.
   The saved-relay check tests TLS/AUTH only. Use the
   [AWS/Cloudflare test matrix](TURNKEY_MAIL_STACK_PLAN.md#operator-owned-relay-test-matrix)
   to qualify delivery separately. No provider credentials belong in receiver
   configuration.
3. Run all commands below as the same unprivileged OS user and in the same
   filesystem/environment as KyPost, with absolute `CONFIG_DIR` and `STATE_DIR`.
   Both roots must already exist with owner-only permissions. The container image
   and entrypoint enforce `0700` on config/private/state roots, including mounted
   volumes; a host installation must arrange the same permissions itself. Initially leave
   the daemon receiving flag false. Run
   `KYPOST_NATIVE_RECEIVING=true kypost-server receiving init` explicitly once
   after domain setup, then configure `KYPOST_NATIVE_RECEIVING=true` for the
   daemon and receiver command environment and restart the daemon. Initialization refuses an existing spool;
   never repeat it to repair missing accepted mail. A restore hold refuses use
   until it is released; see
   [releasing the hold](RESTORE.md#releasing-the-hold).
4. Supply the separately installed, pinned Maddy executable from
   [the assessment](RECEIVING_GATEWAY_ASSESSMENT.md#pinned-executable-and-runnable-check).
   KyPost does not download or distribute it. Keep executable and parent paths
   trusted and read-only to mail-processing processes. The measured hash pins
   content; it does not independently verify upstream provenance or satisfy
   distribution licensing obligations.
5. Supply readable regular PEM certificate/full-chain and private-key files.
   The key must have owner-only permissions. Paths must be absolute, without
   symlinks, controls, quotes, backslashes, braces or dollar signs. Copy renewed
   files into protected regular-file paths atomically. The explicit lowercase
   hostname must match a currently valid server certificate. Generation checks
   the pair, name, dates and server purpose; it does not establish public CA
   trust, complete-chain validity or successful renewal. Qualify these with a
   real client. A private test CA requires that client to trust it explicitly.

## Generate and run

Set `RECEIVING_LISTEN` to an explicit literal `IP:port`, `RECEIVING_HOSTNAME`
to the public/test hostname, `RECEIVING_CERT` and `RECEIVING_KEY` to the protected
TLS files, and `MADDY_BINARY` to the qualified binary path. These shell variables
are command inputs, not new KyPost environment settings. For an initial local
test use a loopback high port; no privileged user is needed.

```sh
set -eu
umask 077
printf '%s  %s\n' \
  c4f9fe43caac9f193679f97f8763337ea17cb02748dba0ef22d955ebb9c3a242 \
  "$MADDY_BINARY" | sha256sum -c -
```
(Self-hosted installs also still accept the transitional Maddy 0.9.5 binary
`6ea4b951f15b91fd81d98957e4d4bad7a0cec6d6e1d66b011c765cc9a14e05db` with a startup
reminder to switch to 0.9.8.)

```sh
receiver_config_tmp=$(mktemp "$CONFIG_DIR/receiving-config.XXXXXX")
if kypost-server receiving config "$RECEIVING_LISTEN" "$RECEIVING_HOSTNAME" \
    "$RECEIVING_CERT" "$RECEIVING_KEY" > "$receiver_config_tmp"; then
  mv "$receiver_config_tmp" "$CONFIG_DIR/receiving.conf"
else
  rm -f "$receiver_config_tmp"
  exit 1
fi
( ulimit -n 256; exec "$MADDY_BINARY" --config "$CONFIG_DIR/receiving.conf" run )
```

Generation performs existing-only storage admission, fresh TXT verification of
every configured domain, and a final domain-set/issuer/restore check before
emitting complete configuration. Every configured, non-retired domain is listed
as a Maddy `destination`; at least one must currently prove. A domain whose
proof has lapsed stays listed and its RCPT binds answer 451 until it proves
again, so one lapsed domain never blocks the others. The configuration is not
live: after adding or retiring a domain, regenerate it with the commands above
and restart the receiver (or the supervised container). No hot reload exists.
Validation failure emits no configuration; the temporary-file pattern preserves an older
configuration after failure. Successful generation is historical evidence,
not continuing authority or permission to change MX. RCPT and DATA continue
to verify current owners and fresh domain proof. Changing the challenge can
pause reception until the matching DNS value propagates.

The foreground process inherits the native file-descriptor ceiling, bounding
idle socket descriptors as well as active transactions. For container supervision,
use the optional profile below. A host foreground installation needs its own
service manager and protected log rotation before any remote test. Route a dedicated test
domain to it only after checking TLS, backups, firewall and SMTP port 25
reachability. HTTP reverse proxies do not carry SMTP. Preserve prior DNS and
keep the existing provider route available for rollback.

## Optional supervised container profile

The image leaves `KYPOST_NATIVE_RECEIVER=false`; base Compose publishes no
SMTP port. After steps 1–5 above, use `docker-compose.receiving.yml` to enable
all three native flags, mount the operator's engine/TLS directory read-only and
publish an explicitly chosen SMTP address and port. This profile is for the
controlled test domain; it does not download Maddy, initialize storage or
change DNS.

Prepare the base deployment first with `KYPOST_NATIVE_MAIL=true`. After domain
verification and account preparation, initialize its spool once as `kypost`.
Docker exec otherwise defaults to the image’s root user; root-owned spool files
would prevent the unprivileged receiver and importer from opening them:

```sh
docker compose exec --user kypost -e KYPOST_NATIVE_RECEIVING=true kypost-server \
  kypost-server receiving init
```

Set these Compose inputs in the operator's `.env`:

```dotenv
KYPOST_MADDY_BINARY=/absolute/protected/path/to/maddy
KYPOST_RECEIVING_TLS_DIR=/absolute/protected/path/to/tls
KYPOST_RECEIVING_HOSTNAME=mail.your-test-domain.example
KYPOST_SMTP_BIND=127.0.0.1
KYPOST_SMTP_PORT=2525
```

The TLS directory must contain regular `fullchain.pem` and `privkey.pem` files.
Keep the directory traversable and files readable by the container's `kypost`
user (UID 1000 in this image); the key must be owned by that UID with mode `0600`.
The engine must be executable and its host file and parent directories protected
against untrusted writes. Mount sources must already exist; Compose refuses to
create missing paths. Loopback port 2525 supports an initial local test only.
External SMTP requires an explicit reachable host address and port 25, firewall
qualification and the DNS precautions above.

```sh
docker compose -f docker-compose.yml -f docker-compose.receiving.yml config -q
docker compose -f docker-compose.yml -f docker-compose.receiving.yml up -d
docker compose exec kypost-server supervisorctl -c /etc/supervisord.conf status receiver receiving-server
```

`receiving-server` (`kypost-server receiving serve`) starts with the receiver
and answers its per-recipient and per-message checks from one warm process
over the owner-only socket `STATE_DIR/receiving/receiver.sock`. If it is not
running, each check runs in its own process with the same result, more slowly.
If its bounded startup retries are exhausted, Supervisor leaves only this
accelerator FATAL and logs the fallback; the container and receiver stay up.
After fixing the cause, restart it with
`docker compose exec kypost-server supervisorctl -c /etc/supervisord.conf restart receiving-server`.

Before every start, the unprivileged launcher checks the exact qualified engine
hash and regenerates configuration through the production storage, TLS and
current-domain checks. It hashes and executes the same open file; trusted host
writes to that inode remain operator authority. Failed preflight preserves the
previous complete configuration and exits. Supervisor bounds startup retries,
restarts a failed receiver, rotates separate receiver logs and stops reception
before API/daemon drains. A persistent startup failure eventually exits the
container through the existing FATAL listener; it does not silently disable
receiving. Health alone does not prove delivery; inspect receiver status/logs.

After atomically replacing TLS files in the mounted directory, restart the
receiver explicitly to reload them and repeat a client TLS check:

```sh
docker compose exec kypost-server supervisorctl -c /etc/supervisord.conf restart receiver
```

The launcher also supports trusted host inputs `KYPOST_RECEIVER_BINARY`,
`KYPOST_RECEIVING_LISTEN`, `KYPOST_RECEIVING_CERT` and `KYPOST_RECEIVING_KEY`;
the container profile uses the fixed mount paths and internal `0.0.0.0:2525`.
Removing the overlay and recreating the base service disables the receiver and
SMTP publish while retaining native state. Drain or reconcile accepted mail;
never delete storage as rollback.

## Optional Rspamd sidecar

After preparing the Maddy receiving profile, use a KyPost image containing this
integration. The command below rebuilds this checkout before enabling the
overlay; an older image can ignore the new scanner setting. Rebuilding pauses
reception, so retain the existing spool and qualify the resulting receiver:

```sh
docker compose -f docker-compose.yml -f docker-compose.receiving.yml \
  -f docker-compose.rspamd.yml config -q
docker compose -f docker-compose.yml -f docker-compose.receiving.yml \
  -f docker-compose.rspamd.yml up -d --build
```

**Opting in can reject legitimate mail:** the fixed initial policy rejects score15
and above before SMTP acceptance. Lesser scores are delivered unchanged; there is
no automatic Junk move, header/subject rewrite or deletion. Scanner outages,
invalid/skipped acceptance verdicts, greylisting and temporary rejection return451
for the sender to retry. Existing committed/imported obligations are not rescanned.
The ordinary IMAP path and client API are unchanged.

The overlay enables strict `KYPOST_RECEIVING_RSPAMD=true` and pins official Rspamd
4.3.0 by digest. The nonroot scanner shares KyPost's network namespace, listens
only on loopback11333, publishes no ports and has no KyPost data/key mounts.
Controller/proxy are absent. It can nevertheless reach other KyPost loopback
services and sees raw mail, envelope and receiver-supplied connection metadata.
Memory/CPU/PIDs and ephemeral state are bounded; learning/Redis, remote
payload services, remote map updates and correspondence logging are disabled.
Local MIME/header checks and SPF/DKIM/DMARC DNS checks are enabled. DNS uses the
host resolver; encrypted PGP bodies cannot be scanned for their plaintext content.
No antivirus or sender-reputation blocklist service is configured.

The existing single DATA helper scans before durable commit, outside authority
locks, then rechecks current ownership/revision/restore fences. Peer IP is the
actual Maddy connection; HELO is only a sender assertion. The HTTP request has an
8-second deadline, no environment proxy/redirects and a256KiB reply cap. Provider
replies never become logs or SMTP error text. A rejected/deferred message can leave
its existing staged RCPT reservation; safe reservation reclamation remains gated.
Maddy still records envelope/IP metadata in its separately protected logs.

The sidecar also drives [automatic sender blocks](NATIVE_PROVISIONING.md#automatic-sender-blocks).
They need its SPF and DKIM modules (in the fixed policy) and the real client
IP: put no TCP proxy in front of Maddy's port 25, or SPF evaluates the proxy's
address and fails, so nothing is counted and nothing is blocked automatically
(the safe direction). Only `R_SPF_ALLOW` and `R_DKIM_ALLOW`'s `d=` are trusted;
`Authentication-Results` in the message never are. Without the sidecar there
are no automatic blocks and nothing is recorded, only manual blocks.

Keep all three Compose files when updating the service so the shared network
namespace is recreated consistently. To roll back, stop reception, remove the
Rspamd overlay, set `KYPOST_RECEIVING_RSPAMD=false` in the operator dotenv if it
was set manually, then recreate the receiving stack. This explicitly disables
filtering; retain every data volume and accepted obligation. Scanner health/ping
proves process reachability only, not spam effectiveness or delivery.

Run `python3 scripts/check-rspamd.py` for the actual pinned image's effective
module/socket/config, privacy and clean/GTUBE checks on disposable network-disabled
state. From `backend/`, run the actual receiving proof:

```sh
RSPAMD_PROOF=true MADDY_PROOF_BINARY=/absolute/path/to/pinned/maddy \
  GOTOOLCHAIN=go1.26.9 go test -race ./internal/app \
  -run '^TestNativeReceivingMaddyRuntime/rspamd$|^TestReceivingRspamdProtocol$|^TestNativeReceivingRspamdRetentionAndAuthority$|^TestReceivingRspamdAuthenticationProof$' \
  -count=1 -timeout=3m
```

It uses a disposable loopback11333 scanner (refuses an occupied port), synthetic
mail and test DNS. It checks real SMTP clean/GTUBE/outage responses, preserved
MIME/body/attachment delivery and accepted replay during outage. The
authentication proof signs mail with a test DKIM key, serves its key and an SPF
record from test DNS (the scanner's only resolver; a blackhole `resolv.conf`
backs it up), forces every verdict to reject, and checks the pinned scanner's
`R_SPF_ALLOW`/`R_DKIM_ALLOW` through KyPost's own parser, then that five
spoofed shared-domain identities block nobody at RCPT while five rejects from
one authenticated identity block it. Unit integration
also checks revocation during scanning and conflicting replay. This is not live
production tuning or physical-client qualification. The scanner helper can be
reused by the separate [one-message Cloudflare pilot](CLOUDFLARE_RECEIVING.md).
Its manual pickup uses content/DKIM scanning without original peer metadata;
provider bytes remain retained after refusal or import. Continuous hosted
reception and provider cleanup are not implemented.

For an operator-qualified relay on a dedicated install, see [Automatic forwarding](FORWARDING.md). Enabling Rspamd alone does not enable forwarding.

## Receiver sizing

The bundled receiver retains its conservative defaults (4 active transactions overall,
2 per IP, 30/minute overall and 10/minute per IP). These are deployment settings,
not a capacity claim. A provider can deliver mail for many users from one IP.
Set both rate limits for the expected sustained traffic and burst volume; raising
only the global limit can leave a large provider throttled. For example, a deployment
expecting 100 messages/minute can start qualification with:

```dotenv
KYPOST_RECEIVING_RATE_PER_MINUTE=600
KYPOST_RECEIVING_IP_RATE_PER_MINUTE=300
```

The example is an input to measurement, not a measured capacity result. Rates accept
1–60,000, and `KYPOST_RECEIVING_CONCURRENCY` / `KYPOST_RECEIVING_IP_CONCURRENCY`
accept 1–64. Zero, negative, malformed or excessive values refuse startup and emit
no partial profile. Leave concurrency at its defaults until resources are sized:
25 MiB RAM buffering plus a helper reading the same message can use roughly
50 MiB per active transaction, before parsing and process overhead. Existing
mailbox quotas, disk reserve, TLS, sender blocks and the 256-descriptor ceiling
remain in force. Cloudflare pickup does not use these Maddy settings.

Set the variables in `.env` (or your Compose override) and recreate the receiving
container with the same receiving/Rspamd overlays you already use. The launcher
regenerates the profile on startup and preserves the prior complete file if
validation fails. For a standalone receiver, regenerate its config and restart
Maddy after setting the variables. Measure accepted mail, temporary refusals and
queue drain at the selected values before claiming a supported staff count.

## Fixed qualification policy and limits

- STARTTLS is mandatory before MAIL/RCPT; TLS versions 1.2 and 1.3 only. Senders
  unable to use TLS are refused. This is stricter than ordinary opportunistic
  SMTP and deliberately limits compatibility; there is no plaintext switch.
- Maximum message 25 MiB (including receiver-added headers), headers 128 KiB,
  recipients 100. RAM buffering avoids temporary payload spool files; up to
  four active messages can consume roughly 100 MiB in the receiver, and as
  much again in `receiving-server` (or the helpers) reading them.
- `receiving-server` takes memory for a message over 1 MiB before it reads it, and
  sets Go's memory limit to three quarters of its container's. Without memory
  within 5 seconds, or with eight such messages at work, the answer is a temporary
  refusal (exit 1), so senders retry; smaller mail goes on. On a multi-tenant server
  the sealed copies of one delivery above 4 MiB together wait in a file without a
  name in `TMPDIR` until they are stored: ciphertext only, up to the buffer's
  payload limit. Give that directory disk space, not a small `tmpfs`: copies it has
  no room for stay in memory, 64 MiB for the whole process, and a delivery that
  needs more gets the same temporary refusal.
- A recipient mailbox without room for one more 25 MiB message under its
  [quota](NATIVE_PROVISIONING.md#mailbox-quotas) (mail waiting in the buffer
  counted) answers `452 4.2.2 Mailbox full` (helper exit 9) at RCPT, for that
  recipient alone, because Maddy passes the helper no message size. DATA
  rechecks the real size and, if deliveries took the room since RCPT, refuses
  the whole transaction temporarily; the sender's retry then refuses only that
  recipient at RCPT. Growth
  that would cut into the drive reserve (10% of the state filesystem or 5 GiB,
  whichever is larger) answers `452 4.3.1 Insufficient system storage`
  (exit 10). Both are temporary, so senders retry; size the volume for
  `KYPOST_MAILBOX_QUOTA_BYTES` × mailboxes plus that reserve (Server → Mail
  addresses warns above 80%).
- A message mailbox storage cannot index (a From, To, Cc, Bcc, Subject or
  Date header over 64 KiB) answers `554 5.6.0 Message headers cannot be
  stored` (exit 11) at DATA. One accepted before this check is quarantined on
  import, where Server → Quarantine can discard it; Cloudflare pickup
  quarantines such mail too.
- [Configurable transaction and rate limits](#receiver-sizing), defaulting to four
  active transactions overall, two per IP, and bursts of 30/minute overall and
  10/minute per IP. Limit waits are bounded by the engine's five-second
  acquisition timeout. Read/write/shutdown timeouts are 30 seconds. Active
  transaction limits do not bound idle sockets without the OS descriptor cap.
- Only the verified mail domain is routed, with no SMTP AUTH, outbound queue
  or external relay target. The last RCPT check freezes ownership; the BODY
  check commits MIME before success. The dummy target runs only after that
  durable check. Removing/reordering these checks can discard accepted mail.
- Debug/wire logging stays disabled. Maddy logs envelope/IP/transaction and
  command metadata to stderr; protect and rotate those logs. Its command module
  discards helper stderr, so individual helper JSON diagnostics are unavailable
  through this bridge. Daemon import errors remain in KyPost's normal logs.
- Manually blocked senders are refused at RCPT with `550 5.7.1 Sender blocked`
  (helper exit 6) before anything is stored; the Cloudflare profile enforces the
  same list in the Worker. Sender shapes the Worker refuses (quoted local
  parts, domain literals, internationalized sender domains) are refused here
  too with `550 5.1.7` (exit 7), so every accepted sender can be blocked; an
  unreadable block list answers `451 4.3.0 Sender blocks unreadable` (exit 8)
  until repaired. An address block matches that address, a domain
  block exactly that domain (not subdomains); the null sender is never blocked
  and your own mail domains cannot be. Manage blocks with
  `receiving blocks list|add|remove` or the admin API; see
  [sender blocks](NATIVE_PROVISIONING.md#sender-blocks). Configurations
  generated before this release lack the exit 6-10 mappings; `start-receiving.sh`
  regenerates it at every start, a hand-generated one must be regenerated.
- Without the optional Rspamd profile, rate/size limits are not spam authentication or filtering. Sender-written
  authentication headers are untrusted. Hard volume quotas, safe reservation
  cleanup, provenance/licensing and intended-volume power-loss/restore checks
  remain public release gates. Never erase receipts or accepted mail to free space.

## Continuous Cloudflare profile

The hosted alternative to the receiver above: Cloudflare Email Routing accepts
mail into the operator's Worker and private R2 bucket, and the daemon picks it
up over outbound HTTPS. No inbound port is opened. Cloudflare and its account
administrators can read mail in transit and in R2, and the published table
shows them every routed address. Design, wire contract and remaining live
qualification: [continuous receiving](CLOUDFLARE_CONTINUOUS_RECEIVING.md).
Enable one profile only: KyPost refuses to start with both this origin and
`KYPOST_NATIVE_RECEIVER=true`.

Prerequisites: native mail and receiving with an initialized spool, a proven
domain, the Rspamd overlay (`KYPOST_RECEIVING_RSPAMD=true`), Workers Paid, and
a Worker deployed with `receiving-worker/continuous.mjs` as its `main`, an R2
bucket bound as `MAIL` and Email Routing's catch-all pointing at it.

1. Create this instance's credentials, as the state owner:

   ```sh
   docker compose exec --user kypost kypost-server kypost-server receiving cloudflare init
   ```

   It prints `PICKUP_TOKEN_SHA256` and `ROUTING_PUBLIC_KEY`. Neither is secret
   and neither can read mail; the bearer and signing key never leave
   `SECRET_DIR`. Deploy both with `wrangler secret put <NAME>`. Use a fresh pair
   for every Worker. `init` refuses when credentials already exist.
2. Set `KYPOST_NATIVE_MAIL=true`, `KYPOST_NATIVE_RECEIVING=true` and
   `KYPOST_CLOUDFLARE_RECEIVING_ORIGIN=https://<worker>.<account>.workers.dev`
   in `.env` and recreate the container with the Rspamd overlay but **without**
   `docker-compose.receiving.yml`, which starts the Maddy receiver:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.rspamd.yml up -d
   ```

   Within 30 seconds the daemon publishes
   the routing table; mail to an unrouted address is refused by Cloudflare.
3. Watch `kypost-server receiving cloudflare status` (or
   `GET /api/admin/receiving/cloudflare`): `running`, the last revision and
   pickup time, waiting and ledger counts. `oldestUnpickedWarning` turns true
   when mail has waited in R2 over an hour; check the scanner, domain proof,
   receiving capacity and fencing. `refused` ledger entries are provider objects
   KyPost cannot hold (a malformed envelope, an unparseable sender or bytes that
   differ from a committed delivery with the same key); they stay in R2 for
   inspection and leave the ledger once removed there.

Quarantined Cloudflare deliveries appear with gateway `cloudflare-continuous`
in `receiving quarantine list` and Server → Quarantine. Mail frozen against a
table revision this instance never published, typically mail that waited at
Cloudflare through a restore and takeover, is *unresolved*: its original owner
cannot be proven. Server → Quarantine marks it "original owner unknown" and
shows the recipient address's owner today; **Release to current owner…** (or
`receiving quarantine release-to-current-owner <gateway> <id> <currentMailbox> --confirm <id>`,
naming the `currentMailbox` the list showed) delivers it there after
confirmation, only while the address is active and still owned by that mailbox;
if it moved since you looked, the release is refused and you review it again.
Otherwise discard it. See
[quarantine release](NATIVE_PROVISIONING.md#quarantine-release).

**Rotate** the bearer and signing key at any time: `kypost-server receiving
cloudflare rotate`. A crash or lost answer is safe to retry with the same
command; it resends the same new material and confirms it with the new bearer.

**Restore and takeover.** A restored instance starts fenced: its daemon makes no
request to the Worker, and the original keeps receiving. Testing or inspecting a
restore therefore changes nothing. An offline restore is also held, and the
daemon refuses to start with receiving enabled while it is: start it with
`KYPOST_NATIVE_RECEIVING=false` and the origin unset until
[the hold is released](RESTORE.md#releasing-the-hold). To move receiving to the
restored host:

```sh
docker compose exec --user kypost kypost-server kypost-server receiving cloudflare takeover --confirm move-receiving-here
```

Take over promptly after a restore: tables are re-signed hourly, so mail
captured after the backup's last table is unresolved on this host and needs an
administrator's release to the current owner (above).

Receiving moves to this host and the current host stops receiving: the Worker
refuses the previous credentials on every route, and that host stops and reports
`fenced`. If another instance rotated first, the command says so and this host
stays fenced. This host picks up everything still in R2, including mail the
original committed but had not yet deleted, and deletes nothing from R2 until it
has committed it itself. Mail the original picked up and deleted after the
backup was taken exists only on the original host; export it from there before
retiring that host.

**Takeover needs the Worker's current key.** A backup older than the last
rotation (scheduled, on demand, or another takeover) cannot take over: the
Worker refuses its bearer. If the original host is gone, re-bootstrap as below;
mail already waiting in R2 then arrives unresolved and follows the release path
above.

**Never clone** a receiving instance's volumes (as opposed to restoring a
backup): a clone copies the host marker and both copies consume the queue.

If the original host is dead, or an attacker may hold a backup and its seal,
recover through the Cloudflare account in this order: on the host that should receive, move the credential
files aside (`SECRET_DIR/cloudflare-receiving.json` and
`cloudflare-receiving.host.json`), run `init`, deploy the two new values as the
Worker secrets, and only then delete `credentials.json` from the R2 bucket.
Deleting it first, or redeploying old secrets, hands receiving back to the old
key.

**Roll back** by unsetting `KYPOST_CLOUDFLARE_RECEIVING_ORIGIN` and recreating
the container. Mail already in R2 waits there (the Worker keeps accepting
against its last table for up to 14 days); set the origin again to drain it.
Disabling Email Routing deletes Cloudflare's locked SPF record; restore your own.

## Hosted receiving tier (multi-tenant only)

Not available yet: it needs `KYPOST_TENANCY=multi`, which startup still refuses. Every command
below refuses on a self-hosted install, and the self-hosted profiles above do not change. Design:
`docs/superpowers/specs/2026-11-21-hosted-receiving-tier-design.md`.

Stateless MX hosts run Maddy and the `kypost-server` helper. The helper sends each `bind` and
`accept` to `receiving serve --tls` on the replicas over TLS 1.3, and both sides check the other's
key against a pin (SHA-256 of its SubjectPublicKeyInfo). There is no CA and no hostname check.

1. On a replica: `kypost-server receiving gateway server-pin` prints the replicas' shared key pin.
   The first run creates `SECRET_DIR/receiving-tls.key`.
2. On each MX host: `kypost-server receiving gateway keygen /abs/path/gateway.key` writes an
   owner-only Ed25519 key and prints its pin. The key never leaves the host.
3. On a replica: `kypost-server receiving gateway add <id> <pin>` enrols it for 90 days. The ID is
   1–63 lowercase letters, digits and hyphens. It becomes the gateway every delivery from that host
   is stored under. `maddy-local`, `cloudflare-worker` and `cloudflare-continuous` are reserved.
   Each change writes an audit log line.
4. On the MX host, set `KYPOST_RECEIVING_REMOTE` to its remote file
   ([configuration](CONFIGURATION.md)). Then run `kypost-server receiving config <IP:port>
   <hostname> <cert> <key>` to build its Maddy profile from the replicas' domains.
5. Once a native domain is proven, on one replica: `kypost-server receiving init`. It creates
   the cell's buffer in PostgreSQL and is safe to run again. Until it has run, `receiving serve`
   and replicas with `KYPOST_NATIVE_RECEIVING=true` refuse to start and say so. Each replica
   then recreates its own owner-only `STATE_DIR/receiving` directory, which holds no mail.
6. On each replica: `kypost-server receiving serve --tls <private-IP:port>`.

**Other cells (MH10).** An MX host also serves the hosted relay domain for every cell. To
forward to other cells, enrol its key in each of them (step 3 on one of that cell's replicas,
under the same ID), and add `relay_domain` and a `cells` entry per other cell, with that cell's
replica addresses and `server-pin`, to the remote file ([configuration](CONFIGURATION.md)).
Then:
- `bind` for a relay address goes to the cell whose prefix-free region code sits right after
  `adjective.animal.` ([CELL-RECOVERY.md](CELL-RECOVERY.md#region-codes)). Primary-domain
  addresses, and a code that names no cell in the file, go to the host's own cell, which
  refuses an unknown one and counts it against the source's budget.
- An unreachable or unenrolled cell gets a temporary `451` at `RCPT TO`. Senders can still
  deliver to accepted recipients and retry just the deferred addresses.
- Before sending DATA to the replicas, the MX checks only the cells of accepted recipients,
  in parallel, without sending or reading message content. `250` still requires every
  accepted cell to commit. If an accepted cell fails after RCPT, DATA can still get a
  transaction-wide `451`. An identical internal replay is idempotent; a fresh SMTP attempt
  after a lost `250` or partial mixed-cell commit can duplicate accepted mail.
- Upgrade the receiving replicas before a routed MX, then regenerate the Maddy profile from
  the updated helper. A helper and generated profile that disagree about cell routing defer
  DATA rather than guessing recipients. Single-cell MX and self-hosted profiles are unchanged.

Launch uses one cell. Before adding a second production cell, qualify a durable edge-sealed
intake queue so that a cell lost after RCPT cannot strand a mixed-cell transaction.

Rotation: generate a new key on the host and `add` it under the same ID (at most two live pins
per ID). Switch the host's remote file to it, then `receiving gateway revoke <id> <old-pin>`.
`receiving gateway list <id>` is read-only: it prints one line per live pin of that ID,
`<pin> <expiry date>`, and nothing for an unknown, retired or fully revoked ID. A rotation
across several cells resumes from it: a cell that already lists the new pin is done.
Pins also expire after 90 days; a replica logs a warning on each connection from a pin with
fewer than 14 days left. `receiving gateway retire <id>` revokes every pin of a decommissioned
or compromised host and never takes that ID again. A key that was ever enrolled is never
enrolled again. A revocation applies to the next connection.

DNS blocklists (hosted MX only, [shared MX design](superpowers/specs/2026-12-16-shared-mx-design.md#dns-blocklists-owner-decision-8-free-lists-at-launch)):
the MX helper, not Maddy, checks whether an IPv4 peer is on Barracuda BRBL
(`b.barracudacentral.org`) or SpamCop SCBL (`bl.spamcop.net`).
- **Resolver.** It asks only `KYPOST_DNSBL_RESOLVER`: a literal loopback IP and port of the
  host's own Unbound, whose public address is registered with Barracuda. It asks only for A
  records, and only a `127.0.0.2` answer counts. `docker-compose.mx-host.yml` sets
  `127.0.0.1:53`, which host networking reaches. `off` (the default, and the bridge-network
  `docker-compose.mx.yml` value) checks nothing. At start, `start-receiving.sh` runs
  `receiving dnsbl-check`:
  - a malformed or non-loopback setting refuses the start;
  - an off resolver, a list that does not list its RFC 5782 test entry through it, or an
    unwritable event log only warns, because the lists must never stop mail.
- **Once per transaction at RCPT, fresh at accept.** The first `bind` looks up both lists in
  parallel, 2 seconds each, and the transaction's other RCPTs reuse that verdict. `accept`
  always looks up again, so a listing that appears after RCPT still counts. It falls back to
  the stored verdict only if every lookup slot is busy.
- **Bounded store.** Verdicts live in `STATE_DIR/dnsbl`: a fixed 1,024 bucket files keyed by a
  hash of transaction and peer, holding only list names. Each entry expires after 5 minutes,
  and the launcher's `receiving dnsbl-sweep` deletes expired buckets every 5 minutes.
  Transaction churn cannot grow the store past about 100 KiB.
- **Concurrency.** At most 16 lookups run on the host at once. With every slot busy, a
  transaction with no stored verdict counts as not listed.
- **Both lists.** Exit 16, which the hosted profile maps to
  `554 5.7.0 Listed by Barracuda BRBL; Listed by SpamCop SCBL`. This happens at RCPT, before
  DATA, or at `accept` (after DATA) if the lists changed in between. No replica is asked. The
  feedback listener's `bind` is checked too, so a reporter on both lists is refused.
- **One list.** The mail is accepted, and `accept` carries the hit in the protocol-3 request's
  `rbl` field (`["brbl"]` or `["spamcop"]`). Replicas refuse any other value, including both
  lists. The cell's Rspamd adds `KRT_RBL_BRBL` (3.0) or `KRT_RBL_SPAMCOP` (2.0) through the
  Settings header, and the cell never queries the lists. The cell trusts the MX's verdict: a
  compromised MX can invent or omit a single hit.
- **Failure.** A lookup error, a timeout, an off or misconfigured resolver, busy slots, or any
  other answer counts as not listed, and never defers or refuses mail. The helper logs it
  (`mx dnsbl lookup`, results `error`, `off`, `misconfigured`, `busy`; a listing logs
  `listed`), naming the list, never the peer. Maddy discards helper stderr, so
  `start-receiving.sh` points `KYPOST_RECEIVING_EVENT_LOG` at its own stderr.
- **Other.** IPv6 peers are not checked: an IPv6 peer is asked only of lists marked `ipv6`
  (RFC 5782 nibble names; `receiving dnsbl-check` then also asks its `::ffff:7f00:2` test
  entry), and neither list is. Adding one needs an approved commercial feed (Owner decision 8).
  Self-hosted profiles have no blocklists. Upgrade the
  cells' replicas before the MX: an older replica refuses the `rbl` field.

The live proof is `DNSBL_PROOF=true KYPOST_DNSBL_RESOLVER=127.0.0.53:53 go test ./internal/app -run
'^TestReceivingDNSBLLive$'`, which needs a loopback resolver with public DNS.

Org storage quotas: an org's `mailboxBytes` (per mailbox) and `storageBytes` (all of the org's
mailboxes) from KyIdentity's entitlements are checked with the mailbox's own quota, mail waiting
in the buffer counted. Past either, the recipient gets the same `452 4.2.2 Mailbox full` (exit 9).

Org storage pool (KyIdentity's one pool per org across every app): mail within KyPost's grant
is accepted. Once the org is past its pool, mail is still accepted for 7 days, or until the org
is 10 % of its pool over (at least 2 GB), whichever comes first. Then the recipient gets
`452 4.2.2 Mailbox full` (exit 9) for 3 days, and after that `552 5.2.2 Mailbox full` (exit
14), so the sender's server bounces it. Freeing space in any app ends this at the next usage
report, within about a minute. An org KyIdentity has reported no pool for gets exit 9 at once.
The staff org is exempt, and the org status answers below come first.

Org status at `RCPT`, from the replicas' org cache whatever its age: a suspended or disabled org,
or one not in the cache, gets `451 4.2.1` (exit 12), so senders retry. So does an active address
whose owner has the app [turned off in KyIdentity](ACCOUNTS.md#when-the-app-is-turned-off-in-kyidentity). `deletion_scheduled` and
`deleted` get the unknown-address `550 5.1.1` (exit 3), and that mail is lost. The staff org
always receives.

Probe budget on the relay domain (the install's masked-address domains, which hosted mode keeps
apart from the primary domains). The hosted profile passes each `RCPT`'s peer IP to `bind`.
After 50 unknown-address refusals on the relay domain from one IPv4 address or IPv6 /64 within
10 minutes, every relay-domain `RCPT` from it gets `450 4.7.1` (exit 13) for 10 minutes, live
addresses included. Primary domains are never budgeted. A large provider's shared IP can trip the
budget, which delays its relay-domain mail for everyone behind it until the block ends; senders
retry, so nothing is lost.

The budget's two windows (`receiving-probe:` and `receiving-probe-block:` in `security_windows`)
store the sending server's /32 or /64 as it is. That is mail-transit data, which the hosted
privacy rule allows only for a rolling 30 days. A window never slides, `probeTTL` caps every
window below 30 days, and the elected sweeper deletes expired rows every 10 minutes on PostgreSQL
and SQLite alike, so no stored source lasts 30 days (`TestHostedBindProbeRowsExpireWithin30Days`).

### Customers' own domains

Off unless the replicas set `KYPOST_CUSTOMER_DOMAINS=true` ([configuration](CONFIGURATION.md)). The
replicas then answer for every domain that is not the platform's, from their copy of KyIdentity's
list:

| The domain | Answer at `RCPT TO` | Exit |
|---|---|---|
| Proven, or its proof is gone for at most 7 days | The usual address checks, `550 5.1.1` for an address nobody has | 0 or 3 |
| Added, not proven yet | `451 4.7.0` | 19 |
| Removed, being released, its proof gone for more than 7 days, or unknown | `550 5.7.1` | 18 |
| Any customer domain while the copy is over 10 minutes old, or stamped more than 5 seconds in the future | `451 4.4.0` | 17 |

An address takes mail exactly as it is, else without its `+tag`. There is no catch-all. Mail for
`postmaster@` and `abuse@` of a customer's domain goes to the organization's account holder until
one of its mailboxes has that address, as long as KyIdentity names a holder. Mail never crosses to
another organization: the mailbox's owner must belong to the one that holds the domain now. Who
gives out the addresses, and what happens to them when a domain goes:
[addresses on customers' own domains](NATIVE_PROVISIONING.md#addresses-on-customers-own-domains).

`550 5.7.1` needs a list from the last 5 seconds, because the domain may have been added or proven
since. With an older one the replica reads the list again, at most once in 10 seconds however many
domains are asked for. In between, or if that fails, it answers `451 4.4.0`. Keep the replicas'
clocks within 5 seconds of each other.

Turn it on in this order:
1. Update every MX host. An older helper refuses the replicas' new `config` answer, and cannot
   build a profile.
2. Set the variable on every replica of the cell and restart them.
3. Run `receiving config` again on each MX host and restart Maddy. The profile then hands unknown
   domains to the cell instead of refusing them, and still refuses the feedback domain on the
   mailbox listener.

To turn it off, unset the variable, restart the replicas and generate the profiles again. The host's
own cell answers for all customer domains, so with several cells its list covers only its own
organizations. Launch uses one cell.

### The sending gateway's list

An outbound mail gateway that passes on mail from known domains only can read the customers'
domains from the replicas instead of keeping them by hand. It uses the same port and transport as
an MX host, with a key that can do nothing else:

1. On the gateway: `KYPOST_TENANCY=multi kypost-server receiving gateway keygen /abs/path/gateway.key`
   writes an owner-only key and prints its pin.
2. Set `KYPOST_SENDING_GATEWAY_PINS` to that pin on every replica, those with `receiving serve
   --tls` included, and restart them. Do not enrol the key with `receiving gateway add`.
3. On the gateway, write a remote file as for an MX host ([configuration](CONFIGURATION.md)) and run:

   ```sh
   KYPOST_TENANCY=multi KYPOST_RECEIVING_REMOTE=/abs/path/remote.json kypost-server receiving sending-domains
   ```

It prints one line, for example `{"generation":1798434406,"domains":["acme.example"]}`: the domains
whose ownership is proven now, in lowercase ASCII (`xn--` for others), sorted, and the time in Unix
seconds of the replicas' copy of KyIdentity's list. A domain on the list may still not be allowed to
send; KyPost decides that for every message. On any error it prints nothing on standard output and
exits with an error. That is the case when customers' domains are off, the copy was never read or
carries a time more than 5 seconds ahead, or the list is over 1 MiB.

What the gateway must do with it:
- **An error changes nothing.** Keep the last good list.
- **Refuse an older generation.** The same generation can come with other domains, for example after
  an organization was deleted. Take an empty list only with a higher generation than the last.
- **Keep the platform's own domains apart.** The list must neither add nor remove them or their
  subdomains. Check each new domain's DKIM records in public DNS yourself, so that a broken-into
  replica cannot open the gateway for any domain it likes.
- **Answer `450 4.7.1` with the word `KY-DOMAIN-NOT-LISTED`** at `MAIL FROM`, only for a
  sender's domain it does not hold. KyPost then keeps the message queued, tries again after 30
  seconds, later up to every 8 minutes, without using up an attempt, and returns it to its sender
  after 5 days. Before every try it asks again whether the domain is still the organization's and may
  send; mail from a removed domain goes back at the next try. KyPost looks for this answer only at
  `MAIL FROM`, only from its relay over the verified TLS connection, and only for mail from a
  customer's domain. Any other `4xx` is an ordinary failed attempt, any `5xx` ends the delivery.
  Postfix answers at `RCPT TO` unless `smtpd_delay_reject = no`.

A key does not expire. To replace one, add the new pin, restart the replicas, switch the gateway's
remote file, then take the old pin out and restart them again.

### Compose profile

Two files, both checked by `scripts/check-replicas-compose.py`. Use a qualified
hosted build on the replicas; public release images refuse multi mode:

- **Replica host:** add `docker-compose.hosted.yml` after `docker-compose.yml` and
  `docker-compose.replicas.yml`. It runs two receiving servers (`receiving-a`, `receiving-b`),
  each `receiving serve --tls` on the shared volumes and database, with its own Rspamd in its
  network namespace. Set `KYPOST_STAFF_ORG_ID`, `KYPOST_RECEIVING_SUBNET`,
  `KYPOST_RECEIVING_A_IP` and `KYPOST_RECEIVING_B_IP` (inside that subnet), and
  `KYPOST_RECEIVING_PUBLISH_IP`, this host's private-network address. The servers are published
  there on ports 2601 and 2602, so the MX hosts' remote files list `<publish-IP>:2601` and
  `<publish-IP>:2602`. Never publish them on a public address. To add a server, copy a
  `receiving`/`rspamd` pair with the next address and port.
- **MX host:** `docker-compose.mx.yml`, alone, on each MX host. Set `KYPOST_STAFF_ORG_ID`,
  `KYPOST_RECEIVING_HOSTNAME`, `KYPOST_SMTP_BIND` (and `KYPOST_SMTP_PORT`, default 25),
  `KYPOST_MADDY_BINARY`, `KYPOST_MADDY_SHA256`, `KYPOST_RECEIVING_TLS_DIR` and `KYPOST_MX_DIR`.
  `KYPOST_MADDY_SHA256` is the engine's pinned hash; on a hosted MX the launcher checks the
  mounted binary against it, not against the built-in 0.9.8 (or transitional 0.9.5) hash.
  **Rollout order:** deploy the updated KyPost image before or together with Maddy 0.9.8, one
  MX host at a time, because older KyPost images emit bare `proxy_protocol`, which Maddy 0.9.8
  refuses at start. Roll back in reverse (Maddy 0.9.5 before or together with the older KyPost
  image), one MX host at a time. `KYPOST_MX_DIR` holds
  `mx.key` (step 2) and `remote.json` naming `/kypost/mx/mx.key`, both `0600` and owned by uid
  1000. The host keeps Maddy's state and its profile in memory only. `start-receiving.sh`
  fetches the profile from a replica at start and every 5 minutes, and restarts Maddy only when
  it changed. A failed fetch keeps the running profile. Either child exiting restarts the
  container. Only the TCP proxy publishes a port; Maddy accepts PROXY headers on an
  owner-only Unix socket. STARTTLS is between the SMTP client and the same pinned Maddy
  binary, and the proxy supplies the socket peer address. Keep the state directory private.
  Run two MX hosts per cell, at equal MX preference
  ([per-cell design](superpowers/specs/2026-11-28-receiving-worker-cells-design.md)).
- **Shared MX host** (outside every cell,
  [shared MX design](superpowers/specs/2026-12-16-shared-mx-design.md)):
  `docker-compose.mx-host.yml`, alone, plus `docker-compose.mx-8gib.yml` on an 8 GiB host. It is
  a standalone file, not an overlay, with host networking and no published ports: the proxy
  listens dual-stack on `[::]:2525`, sees each sender's real address, and the host's nftables
  alone decide whether port 25 reaches it. IPv4 senders arrive as IPv4-mapped addresses and reach
  Maddy as `PROXY TCP4` with plain IPv4 (`TestMXProxyDualStack`). Publish an MX name's AAAA only
  after its PTR ([IPv6 records](superpowers/specs/2026-12-16-shared-mx-design.md#ipv6-records-owner-checklist)). Set the same variables as `docker-compose.mx.yml`
  except `KYPOST_SMTP_BIND`/`KYPOST_SMTP_PORT`, plus `KYPOST_IMAGE_DIGEST`, the admitted
  `ghcr.io/busnes-app/hosted/kypost` digest (64 hex digits); the release pins supply it and
  `KYPOST_MADDY_SHA256`. The host that serves a feedback domain adds
  `docker-compose.mx-host-feedback.yml` (`[::]:2526`). A host without it renders no feedback
  listener and keeps its whole session budget for mailbox mail, even when the cell returns a
  feedback domain. Container logs go to journald.
- **MX proxy budget:** the proxy counts TCP sessions from accept, before any SMTP command.
  With the feedback listener, it splits the profile's session limit the way the generated
  Maddy profile does (a quarter for feedback, the rest for mailbox mail). Idle feedback
  connections therefore never take a mailbox slot. The per-peer cap spans both listeners.
- **MX metrics:** the proxy logs `mx proxy session` on every admit, refusal (`reason`
  `listener`, `peer` or `global`) and release, with the listener (`mailbox` or `feedback`) and
  the sessions in use, never an address. The host timer passes one window of the MX
  container's own journal (`journalctl CONTAINER_NAME=... -o cat`) to
  `scripts/mx-proxy-metrics.py --ceiling <profile sessions>`. It prints window totals as
  node_exporter textfile gauges: `kypost_mx_proxy_sessions`, `kypost_mx_proxy_refusals`,
  `kypost_mx_dnsbl_lookups` (the helper's blocklist listings, failed lookups, off or
  misconfigured resolver and busy slots),
  `kypost_mx_proxy_sessions_in_use` (at the window's last line), and `kypost_mx_proxy_bad_lines`
  (proxy-shaped lines that were malformed and skipped). The counts are best-effort: any
  process in the container could write a line of the same shape.

### Health

`receiving serve --tls` answers two questions over plain HTTP on `127.0.0.1:2601`, inside its own
container or pod only, with one word and no detail:

- **`/livez`** is 200 while the process works, also while it waits for a restore. It never asks the
  database or Rspamd. It is 503 only when every worker has been busy for 2 minutes and none has
  finished (a command ends after 30 seconds at most). The log then says so once.
- **`/readyz`** is 200 while the server takes connections, the database has answered within the last
  minute and, with `KYPOST_RECEIVING_RSPAMD=true`, its own Rspamd within the last 6 seconds. The
  minute is twice the 30 seconds that Patroni lets a dead leader's lease run by default, so a
  failover does not take every server out at once: mail in that time gets a temporary refusal and
  the sender tries again. With a longer lease, probes tolerate less than one failover.

An orchestrator's HTTP probe goes to the pod's address and can't reach this, so run `curl`, which is
part of both published images for this (`scripts/check-release-image.sh`), in the container:

```yaml
startupProbe:   { exec: { command: [curl, -fsS, -m, "2", -o, /dev/null, "http://127.0.0.1:2601/livez"] },  periodSeconds: 2,  failureThreshold: 90, timeoutSeconds: 3 }
livenessProbe:  { exec: { command: [curl, -fsS, -m, "2", -o, /dev/null, "http://127.0.0.1:2601/livez"] },  periodSeconds: 10, failureThreshold: 6,  timeoutSeconds: 3 }
readinessProbe: { exec: { command: [curl, -fsS, -m, "2", -o, /dev/null, "http://127.0.0.1:2601/readyz"] }, periodSeconds: 5,  failureThreshold: 2,  timeoutSeconds: 3 }
```

Start with `/livez`: a server that waits for a restore is alive but not ready. Update the image
before you add the probes, and take the probes out before you go back to an older image.

### Receiving receipts

Native receiving removes inbound `X-KyPost-Receipt` headers and their folded lines, then prepares one signed receipt for each bound mailbox. A receipt records the frozen recipient and address generation, authenticated sender and available DKIM/SPF evidence, the pre-stamp MIME digest and length, and a fresh nonce. Multiple aliases delivered to one mailbox share the copy and use the first frozen address in stored order. For SMTP, the IP comes from local Maddy or the enrolled MX gateway. Cloudflare pickup supplies no SMTP IP. A source cell and delivery ID require a valid DKIM signature covering the unique delivery-ID header from a configured cell's feedback domain.

Single-container receiving keeps its seed in `STATE_DIR/receiving/receipt-signer/local.key` (directory mode `0700`, file mode `0600`). Local verification uses the public key derived from the current seed, with a window of 30 days past to 5 minutes future. Keep the seed to maintain verification across restarts. To invalidate that key, stop the processes that sign or verify receipts, remove `local.key`, then restart. The next stamp creates a new seed, and old receipts cease to verify.

Hosted receiving servers each make their own signing key when they start. The private half stays in the memory of that process: it's on no disk, in no backup and not in the database, which holds the public halves. Only the receiving containers have the signer credential; the API, scanners and MX hosts don't.

For the hosted Compose profile, configure `KY_CELLS` with the receiving cell's region. Set `KYPOST_DATABASE_URL` to the ordinary application role and `KYPOST_RECEIPT_SIGNER_DATABASE_URL` to the signer role in the protected Compose environment. Start the database with `docker compose up -d --wait postgres` using the hosted Compose file chain. The following SQL assumes the Compose database name `kypost`. Run it as the PostgreSQL administrator and set both passwords with `psql`'s `\password` command.

```sql
CREATE ROLE kypost_app LOGIN NOSUPERUSER NOCREATEROLE;
CREATE ROLE kypost_receipt_signer LOGIN NOSUPERUSER NOCREATEROLE;
GRANT CONNECT, CREATE ON DATABASE kypost TO kypost_app;
GRANT CONNECT ON DATABASE kypost TO kypost_receipt_signer;
```

On an existing cell, transfer ownership of the application catalog and stores to the ordinary role before changing its credentials. Leave the database administrator and the receipt schema with their separate roles.

Then create the receipt schema. `receipt-keys setup` only prints SQL and opens no database. The PostgreSQL administrator runs it, here the Compose user `kypost`:

```sh
docker compose run --rm --no-deps -T --entrypoint /usr/local/bin/kypost-server receiving-a \
  receiving receipt-keys setup kypost_app kypost_receipt_signer > receipt-setup.sql
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U kypost -d kypost < receipt-setup.sql
```

The schema belongs to a role without a login, `kypost_receipt_owner`. The signer role can't read or change any table. It may only call three functions: register a new key, renew and use its own key, and clean up. The API may only read the public keys. Both check their rights at start and refuse any more. Connect directly as `kypost_app` and `kypost_receipt_signer`. A receiving server uses at most 2 connections of the signer role. It refuses a signer URL with `default_query_exec_mode=simple_protocol`.

On the [shared-table layout](OPERATIONS.md#shared-table-postgresql-foundation-pre-release) the stores sign in as `kypost_system`, so name that role instead of `kypost_app`: `receipt-keys setup kypost_system kypost_receipt_signer`. Provision the database first. The signer is a login role of its own, none of KyPost's six, and has no right on the database besides `CONNECT`. A server refuses to start on that layout while any role has a further right on the database, one of KyPost's roles may do more there than read the public keys, `receipt_verify_keys` has row security, or `kypost_receipt_owner` can sign in, is signed in or has members. It also refuses while anybody but a superuser and KyPost's own roles owns something other than schemas and tables in the database. Only the functions of this set-up are allowed.

You can repeat the set-up at any time; keys and leases stay. A preview installation that still shares one key between its receiving servers, or whose signer role owns the receipt schema, changes over like this: stop both receiving servers, repeat the set-up with the new image, take the old right away with `REVOKE CREATE ON DATABASE kypost FROM kypost_receipt_signer`, start the servers, and remove the volume `kypost_receipt_signer` if there is one. Older receipts still verify. The set-up takes only the public keys from tables that another role owns, into new tables, and removes the old ones. If it finds anything else in that schema, it stops and changes nothing: check who put it there before you repeat it.

A receiving server renews its key's lease every 10 seconds and with every delivery. Only the server that made a key can renew it: that takes a secret from its memory, also when all servers use the same login. A lease ends after 10 minutes without that, for example after the server was stopped or lost its database. Another receiving server then ends the key (up to 10 minutes later while a report's receipt is being checked with it): receipts up to its last signature still verify for 30 days, and the public key is deleted 5 minutes after that. A key that never signed is deleted at once. A server that comes back later makes a new key and carries on. To change a server's key, restart it.

After a database restore, a server whose key is missing from the restored copy registers a new one with its next delivery or renewal. Receipts signed with a missing key no longer verify. All others do.

**Revoke a key.** Run this as the PostgreSQL administrator. A server logs the ID of its key as `receipt signing key activated`.

```sql
SET lock_timeout = '10s';
SELECT kypost_receipt.revoke_key('<kid>');
```

It waits for verifications that are under way and takes effect at commit; no receipt of that key verifies afterwards. The server itself makes a new key at once, so this doesn't stop it.

**Stop a receiving server that was taken over.** The other one keeps receiving:

1. Find the ID of the trusted server's current key in its log. Don't restart that server until step 4: it couldn't register a new key.
2. Block registering and revoke the other server's keys, also those that signed since the given time. Choose a time before the attack. This also revokes the trusted server's older keys from that time.

   ```sql
   SET lock_timeout = '10s';
   SELECT kypost_receipt.contain_signers('<trusted kid>', '2026-01-31 08:00+00');
   ```

   It returns the number of keys it revoked, at most 1,000. **Repeat it until it returns 0.** The first call already ends the other server's signing.
   If it runs into the time limit, the other server may be holding a lock. End its sessions and try again; `client_addr` in `pg_stat_activity` tells the two servers apart.

   Behind a connection pooler such as PgBouncer every session has the pooler's address, so you can't tell them apart there. Shut the other server down now. Then end the signer role's client connections at every pooler ([below](#end-client-connections-at-a-pooler)), end its database sessions, and try again. The trusted server connects again by itself and keeps its key:

   ```sql
   SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'kypost_receipt_signer';
   ```

   Once it returned 0, nothing the other server signs verifies.
3. Shut the other server down.
4. It knew the passwords of the signer role and of the application role. Change them, also where a pooler keeps a copy, and any other database password it had. Then end the open connections of these roles: behind a pooler first at every pooler ([below](#end-client-connections-at-a-pooler)), then their database sessions as in step 2. Only when no connection from before the change is left, repeat the set-up, which allows registering again, and restart the remaining servers with the new passwords. Replace its other credentials too, such as its enrolled keys.

<a id="end-client-connections-at-a-pooler"></a>
**End client connections at a pooler.** A pooler checks a password only when a client connects. A client that is already connected stays signed in when its database session is ended and when the password changes, so both are not enough. With PgBouncer 1.24 or later, on the admin console of every PgBouncer:

```sql
SHOW CLIENTS;       -- user, connect_time and id of each client
KILL_CLIENT <id>;   -- for each client of these roles
SHOW CLIENTS;       -- none of these roles may be left with a connect_time from before
```

If PgBouncer reads passwords from its `auth_file`, change them there and run `RELOAD` first. Without `KILL_CLIENT`, or if PgBouncer runs as several processes, restart all of them after the password change. That interrupts every application that uses them.

### Hosted per-cell feedback

Follow [hosted per-cell enrollment](DIRECT_DELIVERY.md#hosted-per-cell-enrollment)
to set the sending key and selector. Configure the same selector and exact
`KYPOST_DIRECT_REPORTERS` rules on each receiving replica. The MX host fetches
only its own feedback domain over the existing pinned TLS connection when
generating the Maddy profile. Upgrade the replica and the MX helper, then refresh
the profile before publishing that domain's MX records.

Feedback intake runs on a **dedicated Maddy SMTP listener** (`mx-feedback-smtp.sock`)
separate from the 25 MiB mailbox listener (`mx-smtp.sock`), with `max_message_size 320K`,
`max_header_size 32K` and `buffer ram`. Publish it on its own bind address using
`docker compose -f docker-compose.mx.yml -f docker-compose.mx-feedback.yml up -d` with
`KYPOST_FEEDBACK_SMTP_BIND` (and optional `KYPOST_FEEDBACK_SMTP_PORT`, default `25`), which
sets `KYPOST_RECEIVING_FEEDBACK_LISTEN=0.0.0.0:2526` and runs `receiving mx-proxy --feedback`.
Point `<code>.fb.krotrimail.com` MX records only at that cell's feedback listener address.
The mailbox listener routes only customer/relay domains and refuses feedback domains at `RCPT`;
the feedback listener routes only the cell's feedback domain and refuses mailbox domains at
`RCPT`. Helper and replica checks also refuse any mixed mailbox and feedback recipient list
before reading message bytes.

SMTP accepts `fbl@<code>.fb.krotrimail.com` for ARF and
`b+<48-lowercase-hex>@<code>.fb.krotrimail.com` for DSN. The signed report
determines its kind, and every accepted bounce address must match its returned
delivery ID. A report addressed to both routes is processed once. The feedback namespace is reserved.
Foreign feedback domains and unknown local parts get a permanent RCPT refusal
without mailbox lookup or a request to another cell. Reports go directly to the
feedback ledger and never enter the mailbox spool or scanner.

Reports are capped at 256 KiB (`directfeedback.MaxReport`), and the dedicated
feedback listener stops Maddy RAM buffering at 320 KiB (instead of 25 MiB).
Declared `MAIL FROM ... SIZE` or `BDAT` transfers above 320 KiB get an immediate
`552 5.3.4 Max message size exceeded` without buffering; headers above 32 KiB get
`552 5.3.4 Maximum header size exceeded`; reports between 256 KiB + 1 byte and
320 KiB (including omitted or understated `SIZE`) get `552 5.3.4 "Feedback report
exceeds 256 KiB"` from `receiving feedback`; omitted or understated `SIZE` `DATA`
floods above 320 KiB stop buffering at 320 KiB and are permanently rejected (pinned
Maddy 0.9.8 rejects with `552 5.3.4 Maximum message size exceeded` on the wire
while logging `SMTP error 552: Maximum message size exceeded`). Alert on Maddy
`DATA error` entries carrying either `exit_code=15` with
`smtp_msg="Feedback report exceeds 256 KiB"` or
`SMTP error 552: Maximum message size exceeded`, and on replica/MX warnings with
`task_id=direct-feedback` and `result=report_too_large`.
Measure actual reports before revisiting the limit. Collectors can continue using
the HTTPS endpoint with the same report authentication and size bounds.

### Cell complaints

Configure this private transport before exchanging mail with another hosted cell. Single-container installations use the local receipt key and need no peer configuration. A cell with no peers can leave the listener disabled.

1. On each hosted API host, mount the same protected `kypost_complaints` volume read-only at `SECRET_DIR/complaints` (default `/kypost/private/complaints`). Supply a dedicated, currently valid PEM certificate `complaint.pem` and private key `complaint.key` for mutual TLS. Use a separate identity per cell. Keep these files off MX and receiving hosts and out of database backups.
2. Provision `intent_input.key` in that directory as a JSON object keyed by the decimal integer `floor(UTC Unix seconds / 2592000)`. Each value is a new independent 32-byte random key in standard padded base64. Stage the next epoch before the boundary on every replica. Retain the prior key through its last pending complaint, at most 29 days after the epoch ends. Remove obsolete keys from all copies. Protect the files with owner-only permissions. Table mode requires matching provisioned files at startup. Coordinate key and certificate changes across replicas.
3. In the root state schema on each side, register the other cell in `peer_complaint_pins(cell,endpoint,spki)`. Use its allocated feedback cell code, a private numeric IP and port, and the lowercase hex SHA-256 digest of the peer certificate’s DER SubjectPublicKeyInfo. Compare pins out of band. Replace that row on rotation and delete it to revoke access. Each new connection checks the current pin. Keep receiving gateway identities separate.
4. Set `KYPOST_COMPLAINT_LISTEN` to a private address and port reachable only by peer API hosts. Restrict network access accordingly. Start the hosted API replicas. Confirm that a controlled local fixture produces one `krotri:<delivery ID>` event for repeated delivery and that removing a pin stops the next connection.

The elected API sweeper dispatches encrypted inputs even after Not Spam. It permits four requests per destination and eight per cell, each with a 40-second deadline inside a 60-second lease. Five consecutive transient failures open a five-minute circuit, followed by one probe. Network errors, timeouts, 429 and 5xx responses retry with jitter from one minute up to one hour. Monitor `expired_undelivered` and the error log. A permanent rejection or corrupt capsule immediately clears the encrypted input and raises `cell complaint permanently undeliverable` without counting against the peer. Check peer configuration and epoch key consistency. A missing keyring or epoch key defers delivery without affecting the peer circuit. Restore the correct key before the cutoff. The worker also clears undelivered inputs at 29 days. To pause exchanges disable the listener on all API replicas. Preserve the keyring and pending rows for recovery. Rolling back the binary leaves the additive tables intact and stops reconciliation. A rollback cannot retract complaints already delivered.

### Hosted MX sizing

Two profiles are defined, chosen by `KYPOST_RECEIVING_PROFILE`. A hosted MX host
(`KYPOST_RECEIVING_REMOTE` set) **requires it**: unset, empty or any value other than
`16gib` or `8gib` refuses startup and profile generation, so a manifest that omits it can
never run 64 sessions in an 8 GiB host's container. `docker-compose.mx.yml` sets `16gib`;
the 8 GiB overlay replaces it. A self-hosted single-tenant install (no
`KYPOST_RECEIVING_REMOTE`) ignores the variable and keeps its own limits, set or unset. `16gib` is qualified by the 2 December runs below; `8gib` is **not yet
qualified**: its sessions are extrapolated from them (see "`8gib` derivation").

Before starting an MX, run `kypost-server receiving config --check-profile` in the same
image with `KYPOST_TENANCY=multi`, a nonempty `KYPOST_RECEIVING_REMOTE` and the selected
profile and limit settings. Exit 0 means the image accepts the profile and all four
limits. Older images reject the flag. This check leaves the database, remote file,
keys and network untouched. The launcher still checks TLS and fetches live domains.

| Profile | Host | Container limit, no swap | Sessions (global / per peer) | Transactions per minute (global / per peer) |
|---|---|---|---|---|
| `16gib` (default) | dedicated 16 GiB host per MX | 14 GiB | 64 / 8 | 6,000 / 600 |
| `8gib` | 8 GiB host (Hetzner CX33; k3s and the OS take about 1 GiB) | 6 GiB | 24 / 4 | 2,250 / 225 |

With Compose, add `-f docker-compose.mx-8gib.yml` after `docker-compose.mx.yml` (and the feedback overlay): it sets the profile and the 6 GiB no-swap limit together, and neither is a separate setting. Other orchestrators must set both.

The profile allows its global number of simultaneous TCP sessions, including before
`MAIL`, and its per-peer number per IPv4 address or IPv6 /64 by default (shared across both
the primary mailbox listener and the optional `--feedback` listener in one proxy
admission gate — 8 per peer on `16gib`, 4 per peer on `8gib` across both listeners — with
Maddy's global concurrency and rate limits partitioned across the two listeners so their sum
stays within the single qualified host budget: feedback gets a quarter of the global sessions
and a tenth of the transactions, mailbox the rest — 48 mailbox / 16 feedback sessions and
5,400/540 against 600/60 tx/min on `16gib`, and 18 mailbox / 6 feedback sessions and
2,025/203 against 225/22 tx/min on `8gib`). The
profile's limits are exact: an explicit global or per-peer sessions or transactions per
minute **below or above** the profile's is refused at startup and profile generation,
because the container limit holds only that many sessions. A
peer can never be configured for more than half the TCP sessions. Excess TCP
connections close without an SMTP acceptance; senders retry. The TCP cap is not
tenant-aware before `RCPT`. The receiving buffer caps each org's staged records
at bind, and PostgreSQL charges bind and mailbox import work to the resolved org.

#### `8gib` derivation

The 2026-12-02 runs below give about **186 MiB per near-limit session** (2,981 MiB at
16 × 24 MiB, shared base included; the 2 MiB run is 77 MiB per session). The `16gib`
profile is 64 × 186 MiB = 11.6 GiB in a 14 GiB limit, about 20% headroom. A 6 GiB limit
divided by 1.2 and by 186 MiB is 27.5; the `8gib` profile takes **24**, not 27 or 28, so the
extrapolation is not rounded up and the margin is larger than `16gib`'s: 24 × 186 MiB =
4.4 GiB, about 27% headroom. Four per peer takes six peers to fill the 24 sessions
(`16gib` takes eight). Transactions per minute scale with the sessions (6,000 × 24 / 64 =
2,250; per peer one tenth). Only the mailbox listener buffers 25 MiB; with a feedback
listener it holds 18 of the 24 sessions and feedback sessions stop at 320 KiB, so the worst
case there is 18 × 186 MiB = 3.3 GiB.

**Measured on 2026-12-12** (throwaway test, not committed): the pinned Maddy 0.9.5 at 28
sessions (an earlier draft of this profile), 28 concurrent 24 MiB messages through the
production proxy and generated configuration, with `dd` standing in for the accept helper. Peak
Maddy RSS was **1,630 to 1,638 MiB** in three runs (28/28 accepted), against 963 MiB at 16 ×
24 MiB: about 60 MiB per session, linear. The stand-in holds no replica connection and no
buffer, so the helper's share is **not** measured, and 24 sessions were not run.

**Unproven on `8gib`: the whole profile.** No run has put the real helper and the replica's
hybrid TLS transport under a 6 GiB cgroup, so there is no `memory.peak`, OOM-kill counter or
SMTP deferral count for it. The 24 sessions are a conservative projection from the `16gib`
runs, not a qualification. Before an `8gib` host takes production mail, run the real path
(pinned Maddy, `kypost-server` helper, a replica or its TLS stub) at 24 × 24 MiB
messages in a 6 GiB no-swap cgroup, record `memory.peak` and `memory.events` (`oom`,
`oom_kill`) and the deferral count, and keep the host's k3s system pods running. The staging
load test on the CX33 is that proof. Lower the cap if the container is near its limit.

A connection lasts at most **120 seconds** from TCP accept, including STARTTLS,
all transactions, and BDAT chunks. The pinned receiver also has an absolute
**30-second read budget from the `DATA` command** for the body; receiving more
bytes does not reset it. An incomplete body does not get `250`. If the final
reply is lost after a replica committed, existing SMTP retry semantics apply.

Local sizing on 2026-12-02 used Maddy 0.9.5, the Go 1.27.4 release-style
proxy and helpers, and a disposable loopback hybrid-TLS replica stub that
acknowledged complete messages after a 200 ms delay. Peak aggregate process RSS
was **4,916 MiB** over 55 seconds at 64 × 2 MiB (5,760/5,760 accepted) and
**2,981 MiB** over 39 seconds at 16 × 24 MiB (720/720 accepted). The proxy peaked
at **33 MiB** (rounded up). RSS sums include shared pages and exclude kernel
socket memory. The near-limit run scales to about 11.6 GiB at 64 if RSS grows
linearly; 14 GiB allows about 20% headroom, but all 64 sending near-limit
messages together and real cross-cell latency are **unproven**. Qualify peak
cgroup memory and SMTP deferrals
with representative traffic before raising admission limits. No live cell was used.

## Verify and roll back

Use the actual pinned-Maddy test from the assessment. It consumes generated
production configuration and proves STARTTLS, plaintext refusal without
bindings, external-recipient refusal, per-IP concurrent and burst refusal, durable
two-owner delivery and import after receiver SIGKILL/restart under closed storage admission. This is not a storage-process restart or power-loss proof. The launcher variant also proves failed preflight preserves old configuration.
With `RECEIVING_PROOF_IMAGE=<locally-built-image>` alongside `MADDY_PROOF_BINARY`,
the optional supervised variant uses the actual image Supervisor to restart a
killed receiver before import and verifies idle container shutdown. Its
`supervised_partial` case stops the container during a flushed, incomplete DATA
transfer: the receiver exits cleanly within its stop budget, no SMTP success or
partial payload is published, and the retained RCPT reservation remains staged.
Previously accepted mail survives another receiver start and imports normally.
This does not cover a stalled storage/helper process or every final-ack race. This fixture
uses host networking only for its loopback test DNS/SMTP and mounts only synthetic
state; it does not start the other image services. It uses test-only
loopback DNS and a private CA; it is not live-provider evidence.

The actual-Maddy fixture additionally starts the production HTTPS API against
the same synthetic native state after daemon import. Both envelope owners fetch
the received message and exact binary attachment, and cross-owner native message
references are refused. This uses pre-registered synthetic device credentials;
it does not test registration or a client UI. The HTTP client trusts only the
fixture certificate and keeps hostname verification. The API uses its production
TLS listener on an ephemeral port; run this optional proof on a dedicated test
host. The supervised modes still start only the receiver inside the image; the
API and importer run in the host test process, so this does not qualify a complete
container deployment. No operator domain, relay or credentials are used.

Local qualification (2026-10-05 UTC): direct/launcher race modes passed
28.478s; supervised/restart and incomplete-DATA shutdown modes passed 70.496s
with the provenance-verified main `2327a91` image
`ghcr.io/busnes-app/kypost-server@sha256:88a4dcc0a56a707690b3f004e283b2d2df9f217a2a13357753d8e8bec1516d9c`.
Independent direct/launcher review rerun passed 28.203s. These are synthetic
local results, not dedicated-domain delivery observations.

For the dedicated domain, send ordinary and PGP mail from a controlled external
account, inspect both KyPost mailboxes and raw attachments, and reply through
the configured operator relay. Check actual recipient receipt independently of
relay acceptance. Stop/restart receiving and importing without deleting storage;
accepted mail must survive. Confirm disabled recipients and DNS/storage failure
refuse new reception. Record the domain, relay, recipient and observed results
without credentials.

Before the live test, run this from `backend/`:

```sh
GOTOOLCHAIN=go1.26.9 go test -race ./internal/api \
  -run '^TestNativeOutboundAPIActualTLSAndPGP$' -count=1 -timeout=2m
```

It also checks one allocated native owner's real pairing/register, private durable
holding import, device body/attachment/keyword reads and ordinary/client-PGP
sends over an actual loopback TLS relay without IMAP. This joined core/API proof
uses test DNS and simulated device HTTP, with app/Maddy admission qualified
separately. It does not replace the external observations above.

Rollback: stop new reception first, restore prior test-domain DNS, retain a
compatible KyPost binary and all native state, and drain or reconcile pending
and quarantined deliveries (`docker compose exec --user kypost kypost-server kypost-server receiving quarantine list`, then
release or discard each; see
[quarantine release](NATIVE_PROVISIONING.md#quarantine-release)). DNS rollback changes future routing only. Disabling
the receiver or native flags does not migrate native mail to an IMAP service.
