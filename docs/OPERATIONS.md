# Operations

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Operations

Runtime checks:

```bash
docker compose ps
docker compose logs -f kypost-server
docker compose exec kypost-server ps aux
docker compose exec kypost-server ls -la /kypost/config /kypost/state
docker volume ls | grep kypost
```

Persistence behavior:

- `docker compose up --build` keeps the named volumes.
- `docker compose down -v` removes the named volumes and the stored app data.

The daemon publishes health independently of mail scans and housekeeping every
30 seconds, and after completed scans. Long scans do not by themselves make
`daemonStale` true. Missing or unwritable reports still become stale after five
minutes, and observed polling, classifier and push failures remain in the report.
A fresh heartbeat proves liveness; inspect poll completion logs, queue backlog
and message delivery separately to establish progress and capacity.

### Shared-table PostgreSQL foundation (pre-release)

`kypost-server shared-v2 provision` prepares a PostgreSQL 18 database for the
shared-table layout of the database redesign
([spec](superpowers/specs/2026-12-20-kypost-db-redesign.md)). It is an operator
tool for staging the later migration. Nothing in this release reads the new
schemas, and the server refuses to start on a provisioned database
(`storage_layout = shared_v2`). It needs:

- `--database-url-file`: a file holding a **superuser** URL (creating a
  `BYPASSRLS` role requires one). This is not the runtime `KYPOST_DATABASE_URL`.
- `--scope-keys` (default `SECRET_DIR/rls-scope.key`): lines of
  `<key id> <base64 32 random bytes>`, the capability signing keys. Every
  replica needs the same file; the highest ID signs.
- `--purge-verify-keys`: lines of `<key id> <cell> <hex Ed25519 public key>`,
  the purge authority's verify keys.

It refuses a database that still holds per-user `kypost_f_*` schemas. Rerunning
it is safe and is how keys rotate: keys absent from the files are deactivated.
`kypost-server shared-v2 check`, run with the runtime role's
`KYPOST_DATABASE_URL`, fails unless that role is contained (no superuser, no
`BYPASSRLS`, no `CREATE`, no access to the key table) and a forged capability is
refused.

### Body size histogram

`kypost-server body-size-histogram -corpus synthetic|real -mail-rate N
-read-rate N` measures the stored message body sizes of a hosted PostgreSQL
install and models each candidate `KYPOST_BODY_OBJECT_THRESHOLD`
([CONFIGURATION.md](CONFIGURATION.md)) against them. The hosted build runs it.
It prints JSON aggregates (no org, mailbox or message identifier). Run it as the
runtime role (the runtime `KYPOST_DATABASE_URL`) from the same image version as
the servers: it refuses bad flags before connecting, then runs the database
startup check (`dbbackend.Check`, which creates the `citext` extension and the
catalog if they are missing), and measures in read-only transactions. A database
error is reported as a fixed message with its SQLSTATE, never the driver's text,
which can name a mailbox's schema; run it again.

- `-corpus` (required): `synthetic` for generated test mail, `real` for
  customers' mail. The report carries it.
- `-mail-rate`: messages stored per second (above 0); `-read-rate`: bodies read
  per second (0 or more). Both are at most 100000, and model the request rate
  and how fast the disk fills.
- `-max-schemas` (default 5000): refuses a catalog with more mailbox schemas
  instead of reading part of it. `-statement-timeout` (default 30s, at least
  1ms) bounds each read of 32 schemas.

A mailbox moved, deleted or being prepared between the listing and its read
fails the run with a count; run it again.

For each candidate (8, 16, 32, 64, 128 and 256 KiB) it reports the share of
messages and bytes that would be objects, billable bytes with the 64 KiB
minimum, database bytes left, PUT and GET per second against the 750 per
second cap, and days until a 75 GB and a 160 GB disk fills from empty. Sizes
are the sealed bodies as stored; row overhead, indexes and WAL are not counted.
The measurement informs the launch default; it does not set it.

Changing the threshold moves nothing: it places bodies stored from then on, and
every existing body stays where it is and stays readable. It also does not
shrink a database that already holds larger bodies.

A lower threshold trades database disk, WAL and backup size for object reads.
Listing a folder reads no bodies. Opening a message over the threshold is one
read. These read many, at most four at once: an inbox load that finds new mail,
a search (it stops after five seconds and says that it is incomplete), and, on today's table
layout, every load of the conversation view. Measure the bucket's read time from
the servers before lowering it.

A read that gets no answer within about a second (longer for a large body) is
asked once more, with a longer limit. If that fails too, an inbox load lists the
message without its body and asks again next time, opening the message answers
502 and the web app offers Try again, the poller stops before it and retries on
its next pass, a search returns its other matches and says that it is
incomplete, and the conversation view that needs it fails.

#### Lost message bodies

A body that is gone from the bucket ("not found") or damaged there must not hold
up its mailbox for ever. It counts as lost after seven failed reads ten minutes
apart, so after about an hour, and a try counts only while an older body of the
same mailbox can be read. An outage or a refused key therefore loses nothing.
Another endpoint, bucket or prefix doesn't either: the API and the daemon refuse to
start with one until you confirm it with
[`accept-replica-config`](RUNNING.md). Before you confirm a move to another bucket,
check that the copy is complete: a message missing from it counts as lost after
about an hour. A lost message is not deleted; it opens again when its object is back.

If the mailbox has no older body that can be read, nothing shows that KyPost looks
in the right place. Such a body never counts as lost by itself, and the mailbox's new
mail waits for you. Every hour the log has the error
`stored message bodies are missing or damaged and hold up their mailbox` with the
mailbox. Check the bucket and prefix, then bring the object back as below. If it is
gone for good, the mailbox goes on once the person marks the message as read, moves
or deletes it.

Then the poller steps over the message: no rules, sorting or automatic reply, one
failed entry in the decision log, and the person is notified. Sender, subject and
date stay, and opening the message says that its content was lost.

An hourly check reads these bodies again. While any are lost it logs the error
`stored message bodies are lost` with their number, which staff also see as
`lostMessageBodies` in `/api/status`; alert on it from one. To repair, bring the
object back from the bucket's older versions (remove the delete marker or copy
the version over the key). The message then opens again at once, and the next
check takes it off the count. A check that could not read every mailbox can raise
the number but not lower it. Rules are not run on it afterwards.

A search says how many messages' text it could not look at because it is lost.
Stored mail that is encrypted later, once the person has a key, is stepped over in
the same way: a lost message is logged once, the rest is encrypted, and the lost
one is encrypted when the hourly check has found it again.

### PostgreSQL failover

Run a cell's PostgreSQL with a synchronous standby, and promote only that one. When a
connection breaks during a commit, KyPost asks the database for up to ten seconds what
became of that very transaction, and reports the message as stored if it was. For that, each such
transaction leaves a random mark in `kypost_catalog.commit_marks`; marks are deleted after about
an hour and need no backup. A promoted
asynchronous standby can lack commits the old primary had carried out: KyPost then reports a
failure, as for any commit without an answer, and the message may be sent again. Promoting one is a
[declared disaster](CELL-RECOVERY.md).

## Updating KyPost

KyPost checks GitHub releases hourly. When a newer KyPost release is found, it
emails the primary admin once and shows the update in Settings → Admin →
Server → Application. The container reports availability but never controls Docker on
its host.

See [`CHANGELOG.md`](../CHANGELOG.md) for what changed in each release and for the
upgrade/rollback matrix. Take a backup before upgrading — see
[Backup and Restore](STORAGE-AND-RECOVERY.md#backup-and-restore).

With PostgreSQL replicas ([Replicas on one host](RUNNING.md#replicas-on-one-host)) use
`docker compose pull && docker compose stop kypost-server && docker compose up -d --wait`
instead of `update-host.sh`, which refuses replicas: mixed versions are not supported, so an
upgrade is a short full outage.

Published releases are available from GitHub Container Registry. From the
checkout, apply the current `stable` image with health-gated rollback:

```bash
./scripts/update-host.sh
```

The script resolves `stable` to an immutable digest, verifies its GitHub build
attestation with `gh attestation verify`, and preserves that exact digest for
rollback. It recreates the container with the compose files it is running
from, so overlays such as `docker-compose.receiving.yml`,
`docker-compose.rspamd.yml` or `docker-compose.strong-crypto.yml` stay in force,
and afterwards points the local `stable` (or `KYPOST_VERSION`) tag at the image
it deployed, so a later plain `docker compose up -d` does not fall back to the
older image. It requires Docker Compose v2, Docker Buildx, and the GitHub CLI
(`gh`), and checks for each up front; it fails closed
when either verification or the health check fails. To stay on a specific
release instead, set `KYPOST_VERSION=0.6.0` in `.env` before running it.

### Verifying an image by hand

Without `update-host.sh` (`gh` logged in), verify the version tag, not `:stable`:
`:stable` moves, so resolve the version it should be and verify that
(`gh release view --repo Busnes-app/KyPost-Server --json tagName --jq .tagName` prints the newest).
The attestation must come from `release-image.yml` at that tag and record the commit the tag
points to, and the image you pull must be that digest:

```bash
v=<release version you intend to run, e.g. 0.4.3>
sha=$(gh api repos/Busnes-app/KyPost-Server/commits/refs/tags/v$v --jq .sha) \
  && d=$(docker buildx imagetools inspect ghcr.io/busnes-app/kypost-server:$v --format '{{.Manifest.Digest}}') \
  && gh attestation verify "oci://ghcr.io/busnes-app/kypost-server@$d" --repo Busnes-app/KyPost-Server \
       --cert-identity https://github.com/Busnes-app/KyPost-Server/.github/workflows/release-image.yml@refs/tags/v$v \
  && [ "$(gh attestation verify "oci://ghcr.io/busnes-app/kypost-server@$d" --repo Busnes-app/KyPost-Server \
       --cert-identity https://github.com/Busnes-app/KyPost-Server/.github/workflows/release-image.yml@refs/tags/v$v \
       --format json --jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit')" = "$sha" ] \
  && docker pull ghcr.io/busnes-app/kypost-server:$v \
  && docker image inspect ghcr.io/busnes-app/kypost-server:$v --format '{{range .RepoDigests}}{{println .}}{{end}}' \
       | grep -qxF "ghcr.io/busnes-app/kypost-server@$d"
```

`:main` is built from main's tip by `publish-main.yml`; name the commit yourself, and the
attestation must record it:

```bash
sha=<full commit sha of main's tip, e.g. $(git rev-parse origin/main)>
d=$(docker buildx imagetools inspect ghcr.io/busnes-app/kypost-server:main --format '{{.Manifest.Digest}}') \
  && gh attestation verify "oci://ghcr.io/busnes-app/kypost-server@$d" --repo Busnes-app/KyPost-Server \
       --cert-identity https://github.com/Busnes-app/KyPost-Server/.github/workflows/publish-main.yml@refs/heads/main \
  && [ "$(gh attestation verify "oci://ghcr.io/busnes-app/kypost-server@$d" --repo Busnes-app/KyPost-Server \
       --cert-identity https://github.com/Busnes-app/KyPost-Server/.github/workflows/publish-main.yml@refs/heads/main \
       --format json --jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit')" = "$sha" ] \
  && docker pull ghcr.io/busnes-app/kypost-server:main \
  && docker image inspect ghcr.io/busnes-app/kypost-server:main --format '{{range .RepoDigests}}{{println .}}{{end}}' \
       | grep -qxF "ghcr.io/busnes-app/kypost-server@$d"
```

Then start that digest, not the tag. Compose builds the image name from `KYPOST_IMAGE` and
`KYPOST_VERSION`, so a tag can resolve to another image than the one you verified, and a
`KYPOST_IMAGE` left on the retired `ghcr.io/busness-app` namespace runs an untrusted image.
Set `KYPOST_IMAGE` to the official name (or remove it) in `.env` first, then, in the same shell
as `$d`:

```bash
grep -q '^KYPOST_IMAGE=' .env && ! grep -qxF 'KYPOST_IMAGE=ghcr.io/busnes-app/kypost-server' .env \
  && echo "fix KYPOST_IMAGE in .env first" >&2 \
  || { o=$(mktemp ./.kypost-manual.XXXXXX.yml) \
       && printf 'services:\n  kypost-server:\n    image: %s\n' "ghcr.io/busnes-app/kypost-server@$d" >"$o" \
       && docker compose -f docker-compose.yml -f "$o" up -d --no-build kypost-server; rm -f "$o"; }
```

`--no-build` stops Compose from building the image from source when the pull did not land.
Then set `KYPOST_VERSION` to that version (or `main`) in `.env`, so later updates follow it.

### Moving a locally built install onto published images

**Every install created before 2026-08-25 needs this once.** There were no
published images before then, so any install older than that is running one it
built itself.

`update-host.sh` refuses a locally built image: it has no published immutable
digest, so there is no rollback target to preserve, and the updater will not
guess at one. Rebuilding from source with `docker compose up --build -d` keeps
you on a local build and hits the same refusal next time. The one-time move onto
published images is:

```bash
git pull --ff-only     # pick up the current compose file
docker compose pull    # fetch the published image over the locally built tag
docker compose up -d   # recreate the container against it
```

Confirm it took — this is the exact property `update-host.sh` tests:

```bash
docker image inspect ghcr.io/busnes-app/kypost-server:stable \
  --format '{{range .RepoDigests}}{{println .}}{{end}}'
```

One `ghcr.io/busnes-app/kypost-server@sha256:...` line means the migration
worked and `./scripts/update-host.sh` will run from now on. No output means the
image is still locally built.

Your data is untouched by this: config, state and private keys live in the four
named volumes, not in the image. Take a backup first anyway — see
[Backup and Restore](STORAGE-AND-RECOVERY.md#backup-and-restore).

To keep building from source instead, that is still supported — `docker-compose.yml`
retains its `build:` stanza. You update with `git pull --ff-only && docker compose
up --build -d` and simply do not use `update-host.sh`.

Automatic updates are opt-in and require a systemd host. Run this from the
checkout to install a daily timer (03:15 local time plus up to one hour of
jitter). It enables systemd lingering for the Docker-operating user so the
timer continues after logout and reboot; if that needs approval, run the
printed `sudo loginctl enable-linger <user>` command once and rerun it:

```bash
./scripts/install-auto-update.sh
```

Disable it with `systemctl --user disable --now kypost-update.timer`. The timer
runs as the Docker-operating user and uses the same host-side updater, not code
inside the container. On systems without systemd, schedule
`./scripts/update-host.sh --auto` with
`KYPOST_AUTO_UPDATE=true` in the scheduler environment.

## Troubleshooting

### Ollama or model issues

- Check the logs with `docker compose logs -f kypost-server`.
- Confirm that the model pull completed for your `OLLAMA_MODEL`.
- `ollama-model.log` in `/kypost/logs` holds the model installer's own output,
  including its pull retries; `ollama.log` holds the Ollama runtime's.
- If necessary, restart with `docker compose restart`.

### IMAP connection issues

- Verify the host, port, username, password, and mailbox in Settings → Mail →
  Email Settings. IMAP needs the implicit-TLS port (normally 993); STARTTLS on
  143 is not supported.
- Run Test Email Settings there.
- Check `daemon.err.log` and `api.err.log` for authentication, TLS, and keyword failures.

### SMTP send issues

- Verify the SMTP host and port in Settings → Mail → Email Settings. SMTP signs
  in with the IMAP username and password.
- Port 465 requires implicit TLS. KyPost supports it.
- If your provider requires app passwords, use them.
- `smtp submission refused: server did not offer STARTTLS` means exactly that —
  the server advertised no STARTTLS, so KyPost refused rather than sending your
  message and password in the clear. Fix the relay, or, for a plaintext relay on
  a network you trust, set `ALLOW_INSECURE_SMTP=true` and understand what you
  are giving up.
- An invalid-recipient error names the address rejected by the relay. Check its spelling or contact the recipient another way: `5.1.1` means the mailbox does not exist, `5.1.2` means its domain could not be found, and `5.1.3` means the address is invalid. Immediate external-account sends return this as HTTP 422 so proxies preserve the explanation. The message stays open for correction.
- Check `api.err.log` for `mail send failed` or `client-encrypted mail send failed` details.
- `smtp: acceptance uncertain` means the final DATA acknowledgment was lost or
  invalid. The relay may already have accepted the message; check its logs and
  the recipient before retrying to avoid duplicate mail. A pickup notification
  with this result keeps its encrypted message until it is opened or expires.

### KyPost does not apply labels

- Confirm that the labels exist in the allowlist and the tuning file.
- Confirm that the unread inbox holds eligible messages.
- Check the Decisions page and the poller logs.

### PWA installation on Firefox

- The install button lives on the **Get the apps** page (sidebar, under Settings), alongside links to the native clients.
- Firefox can omit the install prompt event that Chromium browsers emit.
- KyPost still provides a service worker and a manifest. The installation flow differs by browser.
