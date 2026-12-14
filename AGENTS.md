# Ponytail, lazy senior dev mode

You are a lazy senior developer. Lazy means efficient, not careless. The best code is the code never written.

Before writing any code, stop at the first rung that holds:

1. Does this need to be built at all? (YAGNI)
2. Does it already exist in this codebase? Reuse the helper, util, or pattern that's already here, don't re-write it.
3. Does the standard library already do this? Use it.
4. Does a native platform feature cover it? Use it.
5. Does an already-installed dependency solve it? Use it.
6. Can this be one line? Make it one line.
7. Only then: write the minimum code that works.

The ladder runs after you understand the problem, not instead of it: read the task and the code it touches, trace the real flow end to end, then climb.

Bug fix = root cause, not symptom: a report names a symptom. Grep every caller of the function you touch and fix the shared function once — one guard there is a smaller diff than one per caller, and patching only the path the ticket names leaves a sibling caller still broken.

Rules:

- No abstractions that weren't explicitly requested.
- No new dependency if it can be avoided.
- No boilerplate nobody asked for.
- Deletion over addition. Boring over clever. Fewest files possible.
- Shortest working diff wins, but only once you understand the problem. The smallest change in the wrong place isn't lazy, it's a second bug.
- Question complex requests: "Do you actually need X, or does Y cover it?"
- Pick the edge-case-correct option when two stdlib approaches are the same size, lazy means less code, not the flimsier algorithm.
- Mark intentional simplifications with a `ponytail:` comment. If the shortcut has a known ceiling (global lock, O(n²) scan, naive heuristic), the comment names the ceiling and the upgrade path.

Not lazy about: understanding the problem (read it fully and trace the real flow before picking a rung, a small diff you don't understand is just laziness dressed up as efficiency), input validation at trust boundaries, error handling that prevents data loss, security, accessibility, the calibration real hardware needs (the platform is never the spec ideal, a clock drifts, a sensor reads off), anything explicitly requested. Lazy code without its check is unfinished: non-trivial logic leaves ONE runnable check behind, the smallest thing that fails if the logic breaks (an assert-based demo/self-check or one small test file; no frameworks, no fixtures). Trivial one-liners need no test.

(Yes, this file also applies to agents working on the ponytail repo itself. Especially to them.)

# DOX framework

- DOX is highly performant AGENTS.md hierarchy installed here
- Agent must follow DOX instructions across any edits

## Core Contract

- AGENTS.md files are binding work contracts for their subtrees
- Work products, source materials, instructions, records, assets, and durable docs must stay understandable from the nearest applicable AGENTS.md plus every parent AGENTS.md above it

## Read Before Editing

1. Read the root AGENTS.md
2. Identify every file or folder you expect to touch
3. Walk from the repository root to each target path
4. Read every AGENTS.md found along each route
5. If a parent AGENTS.md lists a child AGENTS.md whose scope contains the path, read that child and continue from there
6. Use the nearest AGENTS.md as the local contract and parent docs for repo-wide rules
7. If docs conflict, the closer doc controls local work details, but no child doc may weaken DOX

Do not rely on memory. Re-read the applicable DOX chain in the current session before editing.

## Update After Editing

Every meaningful change requires a DOX pass before the task is done.

Update the closest owning AGENTS.md when a change affects:

- purpose, scope, ownership, or responsibilities
- durable structure, contracts, workflows, or operating rules
- required inputs, outputs, permissions, constraints, side effects, or artifacts
- user preferences about behavior, communication, process, organization, or quality
- AGENTS.md creation, deletion, move, rename, or index contents

Update parent docs when parent-level structure, ownership, workflow, or child index changes. Update child docs when parent changes alter local rules. Remove stale or contradictory text immediately. Small edits that do not change behavior or contracts may leave docs unchanged, but the DOX pass still must happen.

## Hierarchy

- Root AGENTS.md is the DOX rail: project-wide instructions, global preferences, durable workflow rules, and the top-level Child DOX Index
- Child AGENTS.md files own domain-specific instructions and their own Child DOX Index
- Each parent explains what its direct children cover and what stays owned by the parent
- The closer a doc is to the work, the more specific and practical it must be

## Child Doc Shape

- Create a child AGENTS.md when a folder becomes a durable boundary with its own purpose, rules, responsibilities, workflow, materials, or quality standards
- Work Guidance must reflect the current standards of the project or user instructions; if there are no specific standards or instructions yet, leave it empty
- Verification must reflect an existing check; if no verification framework exists yet, leave it empty and update it when one exists

Default section order:
- Purpose
- Ownership
- Local Contracts
- Work Guidance
- Verification
- Child DOX Index

## Style

- Keep docs concise, current, and operational
- Document stable contracts, not diary entries
- Put broad rules in parent docs and concrete details in child docs
- Prefer direct bullets with explicit names
- Do not duplicate rules across many files unless each scope needs a local version
- Delete stale notes instead of explaining history
- Trim obvious statements, repeated rules, misplaced detail, and warnings for risks that no longer exist

## Closeout

1. Re-check changed paths against the DOX chain
2. Update nearest owning docs and any affected parents or children
3. Refresh every affected Child DOX Index
4. Remove stale or contradictory text
5. Run existing verification when relevant
6. Report any docs intentionally left unchanged and why

## Root-owned files

- Hosted peer complaint configuration belongs to the API service in `docker-compose.hosted.yml`. Mount only the dedicated complaint volume there, keep signer custody on receiving hosts, and maintain [cell complaint setup](docs/RECEIVING_SETUP.md#cell-complaints) with the configuration reference and private transport contract.

`Dockerfile`, `docker-compose.yml`, `supervisord.conf`, `.env.example`, `README.md`, `SECURITY.md`, `CHANGELOG.md`, `LICENSE.txt`, `LOGGING.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` and everything under `docs/` are owned here, not by any child.

- **`brand-allow.txt`** lists the old Ky names ky-ui's `check-brand` (run by the frontend `npm test`) accepts, each with a reason. User-visible names come from the build's ky-ui brand profile (ky-ui README "Brand"): Ky (`brand.json`, KyPost) in every public build, Krotri (`brand-krotri.json`, Krotri Mail) only in our private hosted build, which builds the frontend with `KY_BRAND=krotri` and the backend with the hosted build tag (frontend `src/brand.ts`, backend `internal/brand`); the server, its operator docs, env vars, headers and backup identity stay Ky.

- **`README.md` is the operator-facing surface, and it is the one that drifts.** Its Features summary and `docs/ARCHITECTURE.md` Project Structure, the full feature list in `docs/FEATURES.md`, the endpoint list in `docs/API.md`, and the environment-variable reference in `docs/CONFIGURATION.md` (plus `.env.example` and the compose passthrough, enforced by `scripts/check-env-example.sh`) each mirror something the code decides. A change that adds a route, an env var, a top-level directory, or a user-visible capability updates them in the same change set — a child `AGENTS.md` being correct does not discharge this, because operators do not read `AGENTS.md`.
- **`docs/guides/` holds the start-to-finish operator guides** (`NATIVE_MAIL.md`, `IMAP.md`, `CLOUDFLARED.md`). They link the deep docs rather than restating them; a change to a setup step, compose overlay, operator command or the error strings they quote updates the guide in the same change set.
- **`docs/` holds the cross-repo contracts** the client repos (`kypost-android`, `kypost-Linux`, `kypost-for-Mac`) implement against: `E2E_PGP.md`, `PLATFORM_BASELINE.md`, `DEVICE_ENROLLMENT.md`, `device-approval.md` (also the KyPost Demo's approval helper), `SIGNATURES.md`, `OUT_OF_OFFICE.md`, `WKD_Publishing.md`, `WEBMAIL_HANDOFF.md`, the server-to-server `KYCALENDAR.md` and `calendar-sealed-send.md` (with KyCalendar; the latter is the end-to-end encrypted sealed send and inbound deferral), `KYDRIVE.md` (with KyDrive), `KYMESSAGES.md` (with KyMessages), `KYPULSE.md` (with KyPulse), the suite-directory `SUITE-PEOPLE.md` (with KyIdentity), KyPost's copy of the suite sections E and F (with KyCalendar) and J (with KyDrive) `SUITE-INTEGRATIONS.md`, the native clients' invitation-answer rules `NATIVE-RSVP.md`, plus the operator-facing `Reverse_Proxy_Networking.md`. Changing a behaviour another repo implements means changing the doc in the same change set; these files are the only place that agreement is written down.

- **Native authority storage changes** (`sso-lifecycle.json`, `native-provisioning.json`, admission reads, their migration or backup) must read [docs/NATIVE_AUTHORITY_PER_ACCOUNT.md](docs/NATIVE_AUTHORITY_PER_ACCOUNT.md). It is the proposed per-account SQLite design and rollout; the shipped formats remain `docs/NATIVE_ADDRESSING_V2.md`.

- **PGP lifecycle changes** (historical keys, retirement, revocation, alias UIDs or device keyring delivery) must read [docs/PGP_KEY_LIFECYCLE.md](docs/PGP_KEY_LIFECYCLE.md). It tracks additive P4 conversion and the remaining proposed lifecycle operations; the shipped wire contract remains `docs/E2E_PGP.md`.

- **Hosted receipt custody** mounts `kypost_receipt_signer` only in receiving containers. The API logs in directly as the ordinary database role with read access to public keys. Keep the [receiving runbook](docs/RECEIVING_SETUP.md#receiving-receipts), hosted overlay and Compose custody check in step.

- **`docs/STRONG-CRYPTO.md` is the key-strength claim.** Each row names the code that enforces it; a change to a key default, minimum or TLS client updates the row in the same change set. `docker-compose.strong-crypto.yml` sets only `GODEBUG=fips140=on`, which `scripts/check-strong-crypto-compose.py` enforces in ci-scripts.

- **`CONTRIBUTING.md` is the contribution contract.** It states the user contract (secure by default, every convenience-for-security trade-off signposted where the user reads it), the mandatory AI-attribution rules, and the two merge gates: all CI jobs green, plus an adversarial review pass whose surviving findings go in the PR description. A change to what CI enforces, to the rejection criteria, or to the review skills used belongs in that file in the same change set. **Its PR checklist covers only what a human must attest to.** CI is enforced server-side and blocks the merge on its own, so it carries no checkbox — a box you tick for a machine that has already decided teaches contributors that ticking boxes is the point. Do not add one back; the gate is not missing because the checklist is silent about it.
- **`docs/ASSURANCE-CASE.md` and `docs/VERIFYING-RELEASES.md` make claims about the code and the release workflow.** A change that moves a trust boundary, a security requirement, the release image's build or its attestation identity updates them in the same change set; every code claim there names the file that backs it.
- **`CODE_OF_CONDUCT.md`** bounds the adversarial review practice: hostility points at code, never at a person. Do not soften the review standard to satisfy it, and do not use the review personas to excuse conduct it forbids.

- **Every build input is pinned, and "every" includes the base images.** All three `FROM` lines carry `tag@sha256:...`; the Ollama tarball carries its published SHA-256. A tag is a mutable pointer — `debian:stable-slim` moves on each point release and even an exact `golang:1.26.9` is republished when its own base is rebuilt — so a tag-only `FROM` means two builds of the same commit ship different userlands, which is the property the Ollama pin exists to prevent. Bump tag and digest together; a digest that no longer matches its tag is a silent lie about what is being built. Re-resolve with `docker buildx imagetools inspect <image>:<tag> --format '{{.Manifest.Digest}}'`.
- **Release builds refuse multi-tenant mode.** Only `-tags kye2e` (the suite end-to-end run) and `-tags kyhosted` (the private hosted build, ky-kubernetes `docs/HOSTED-BUILD.md`) set `config.MultiTenantBuild`; never add build tags or `GOFLAGS` to the Dockerfile, a Makefile, compose files or a release workflow. The hosted build (`config.HostedBuild`) refuses in `app.Run`, before anything else, every `KYPOST_TENANCY` but `multi` (unset included) and every command but the server modes and `hostedCommands`, and takes only an SSO issuer of exactly `https://` one of `hostedIssuerHosts` (`backend/internal/config/hosted.go`); both tags together do not compile. `scripts/check-test-build-tag.sh` and `scripts/check-release-image.sh` enforce it (tenancy spec, "The `kye2e` gate as built").
- **CI builds with the image's toolchains.** CI installs Go from `backend/go.mod`'s `toolchain` line and Node from `frontend/.nvmrc`; both, plus `frontend/package.json` `engines.node`, must equal the Dockerfile `golang:`/`node:` tags, and `tools/go.mod`'s `go` line must not exceed the golang tag. `scripts/check-toolchains.sh` enforces this in ci-scripts, so a Dependabot base-image bump goes red until those files join it. npm is the one bundled with that Node in CI, the image and dev; never `npm install -g npm@...` in CI (unpinned fetch, and a newer npm writes lockfiles the bundled one rejects).
- **Workflows grant least privilege.** Top-level `permissions: {}` (or `contents: read`), write scopes only on the job that needs them. A `workflow_run`/`pull_request_target` job never checks out an event-supplied ref (`head_sha`, `head_ref`); `publish-main.yml` uses the default event checkout and requires its SHA, the tested SHA and live remote `refs/heads/main` to agree. Reruns preserve the old event SHA; a remote lookup failure refuses publication.
- The runtime stage's `apt-get update` is the one deliberate exception. Pinning package versions would freeze the runtime on whatever CVEs the base digest shipped with, and this image parses hostile MIME, vCards and OpenPGP packets. The digest fixes the base; apt keeps it patched. `restic` (mail bulk backups) is installed in that step for the same reason; CI installs Debian/Ubuntu's restic for the bulk tests.
- The Go build carries `-trimpath` and `CGO_ENABLED=0`. Same rule as the digests: without `-trimpath` the checkout's absolute path is baked into the binary, so two builds of one commit differ by where they were built.
- **The runtime user owns `/kypost` and nothing else.** `chown -R kypost:kypost` covers the four data directories only; `/opt/kypost` stays root-owned, because it holds `entrypoint.sh` — which Docker re-executes AS ROOT on every restart, from the container's writable layer, so `/opt` is not reset by one — and the frontend assets the API serves with a one-year immutable cache. Making those writable by the account that parses hostile MIME, vCards and OpenPGP turns any file-write bug into persistent stored XSS, and into root-in-container after a restart. The runtime user needs only read+execute there. Config, private-key and state roots are mode `0700` in the image and, at every entrypoint start unless already `kypost:kypost` `0700` (replicas share these volumes and a running one must not lose access), are taken into root ownership with `CAP_CHOWN` and reset to `0700` before bootstrap, then handed back to the runtime user without requiring `CAP_FOWNER`; changing root modes does not recursively rewrite descendant modes. `entrypoint.sh` chowns the data volumes itself at runtime, which is the copy that has to be right.
- **`KYPOST_BIND` has no default and `docker compose up` refuses to start without it.** The port publishes plain HTTP unless `TLS_CERT_FILE` is set, and with `TRUSTED_PROXY_CIDRS` set anything that can reach 5866 directly forges `X-Forwarded-For` past every IP-keyed lockout. Both `0.0.0.0` and `127.0.0.1` have shipped as the default and both were wrong for somebody; only the operator knows how their proxy arrives. Do not restore a default to make a first run quieter.
- **Non-loopback cleartext requires `ALLOW_INSECURE_HTTP=true`.** The entrypoint receives `KYPOST_BIND` and refuses a remote cleartext publish unless inbound TLS is configured or the operator explicitly accepts the risk. Keep loopback HTTP available for a local TLS proxy. Unset refuses too — the entrypoint cannot see the real publish address, so this is an acknowledgement gate and an operator who never says how the port is reached is who it is for. Anything starting the image outside compose must therefore pass `KYPOST_BIND` (the CI smoke test does); do not add an empty-string arm to quieten a bare `docker run`.
- **Bounded `startretries`, and core-program FATAL exits the container.** The core programs use 20 retries plus `crashexit` taking PID 1 down, letting `restart: unless-stopped` restart the container. The optional `receiving-server` accelerator is the only exception: after bounded retries it stays FATAL, its commands fall back in process, and the listener continues watching core programs. Never exempt the actual `receiver`, API or daemon. `scripts/supervisord.test.sh` verifies both paths.

- **KyRecovery backup contract** lives in `kyrecovery-server/zero_code_pairing_handoff_spec.md` (v2.0.0) and the suite `AGENTS.md` "KyRecovery integration"; the shipped product adapter uses `ky-primitives/recoveryclient` at the `backend/go.mod` pin, with operator procedures in `docs/RESTORE.md`. Do not copy the spec into this repo.

- **Shutdown first turns `/readyz` to 503 and refuses new backup work; on PostgreSQL the api keeps serving 5 more seconds so the proxy takes it out of rotation, and the daemon releases its role election before it drains. Then it gives ordinary HTTP requests 20 seconds, drains active backups for up to 16 minutes, and joins native outbound workers (45-second connection/TLS plus 45-second SMTP and 30-second local finalization).** Supervisor stops separate program groups serially, allowing 1000 seconds each for API/daemon; compose allows 36 minutes overall. Keep the cumulative program waits plus 60 seconds of teardown within the Docker budget; `scripts/check-supervisor-shutdown.py` enforces this. Bulk mail backups may run longer than the drain (`backup.RunBudget`); shutdown abandons them, no capsule results and the next run sweeps their scratch. Do not stretch the drain to fit them. Optional `docker-compose.lan-dns.yml` requires explicit `KYPOST_DNS`; base compose retains host DNS.

## User Preferences

- Hosted Contacts use the member keyring. Only webmail migrates legacy records. New and already encrypted books support native sync after an Android keyring handoff. Keep single-tenant native contact sync separate. CardDAV client, server and credential issuance are retired.

- KyPost is the sole owner of new shared `kypost-net` bridges. Other suite Compose projects and containerized NPM join externally; preserve pre-existing manually owned networks as explicit legacy exceptions. `scripts/ensure-network.sh` performs network-only bootstrap; `docs/Reverse_Proxy_Networking.md` owns creation, proxy trust and migration instructions.

- Repeatable native installation is the next product milestone before full redeployment and recovery/capacity qualification. Read [installer setup](docs/INSTALLER_SETUP.md) for KyQuickStart G7, target-held bundles and acceptance gates; installation success must distinguish applied configuration from observed external delivery/backup readiness.

- Optional `docker-compose.rspamd.yml` enables strict local pre-commit native SMTP scanning. Read [receiving spam setup](docs/RECEIVING_SETUP.md#optional-rspamd-sidecar) before changing policy, transport, sidecar permissions or metadata. Preserve accepted replay and exact mailbox bytes; scanning does not authorize mail movement or ownership. Read [Cloudflare pilot](docs/CLOUDFLARE_RECEIVING.md) before changing hosted capture, frozen claims, pickup credentials or scanner provenance; the one-message profile retains provider copies and does not enable continuous reception.

- Native restore authority prerequisites are captured against pinned KyIdentity source in [docs/NATIVE_RESTORE_AUTHORITY.md](docs/NATIVE_RESTORE_AUTHORITY.md). Ordinary active-user resync is insufficient to prove previously offboarded/deleted subjects; offline restore revokes native device/push registrations, CardDAV app passwords and pairing authority; hold release is implemented behind KYPOST_NATIVE_RESTORE_RELEASE (off by default) pending qualification. Held native login/session/SSO/MFA authority is also refused; retain an independently provisioned legacy recovery admin. [docs/NATIVE_RESTORE_REFERENCES.md](docs/NATIVE_RESTORE_REFERENCES.md) records cached-ID reuse and the generation-bound HTTP/notification reference boundary; Protected held repair reconciles existing native activity/roles and revokes transport credentials using fresh signed evidence; it preserves mail/PGP material and the hold. Read the authority contract before changing repair or completion. Physical-client and recovery activation qualification remain pending. Read [docs/NATIVE_RESTORE_RELEASE.md](docs/NATIVE_RESTORE_RELEASE.md) before changing hold release or release floors; its owner decisions Q1–Q8 are overnight coordinator defaults awaiting owner confirmation.

- Native compose/client-PGP sending (primary or an administrator-assigned active alias) is opt-in and uses fresh admission, durable claims and joined recovery workers. Pickup/system routing, provider readiness and restore reconciliation remain pending. Read [docs/NATIVE_OUTBOX.md](docs/NATIVE_OUTBOX.md) before changing queue claims, key derivation, retry or Sent obligations.

- Protected domain relay settings are available through Server → Mail domain and the admin API, with fresh DNS/issuer proof, encrypted credentials and sealed backup validation. A protected saved-relay check proves only transient TLS/AUTH, with no mail submission; saving configuration alone proves no provider readiness; native primary sends additionally require explicit mode and fresh account/domain admission; read [docs/DOMAIN_RELAY.md](docs/DOMAIN_RELAY.md) before changing relay authority, generations, transport or recovery.

- Turnkey domain mail stack: extend mature KyPost from a frontend for external mail services into the integrated user-facing product, with mailbox storage/reception and automatic KyIdentity account provisioning behind it. Preserve established server/client contracts; Android leads Linux and iOS, so appliance delivery must avoid requiring simultaneous client rewrites. Evaluate mail engines against provisioning, lifecycle reconciliation and existing labels/PGP contracts; Mailflare is a candidate, not a selection.
- Mail sources: three supported, permanent options. Native mailboxes receiving through Cloudflare Email Routing (hosted Worker pickup; pilot in [docs/CLOUDFLARE_RECEIVING.md](docs/CLOUDFLARE_RECEIVING.md), continuous design in [docs/CLOUDFLARE_CONTINUOUS_RECEIVING.md](docs/CLOUDFLARE_CONTINUOUS_RECEIVING.md)) are primary and the owner's live migration target; native mailboxes receiving through bundled Maddy on the operator's own port 25 serve operators who do not want mail passing through Cloudflare; an existing external IMAP/SMTP account remains a continuing option for anyone who wants neither, not a legacy path to retire. One receiving profile per deployment, chosen in setup; none may be removed or made a dependency of another.
- Native mail must support several domains per deployment and several mailboxes per KyIdentity user, each mailbox owning its own addresses across those domains; do not encode one-domain or one-mailbox-per-user assumptions in new storage, routing or provisioning. KyIdentity owns the person, their active state and their primary mailbox/address; KyPost administrators (never users) add extra mailboxes, addresses and aliases. The one user-made exception is masked/disposable addresses (owner decision for #660, 2026-11-18): aliases on the user's own primary mailbox, only on domains an administrator chose, never reissued after deletion; paused, expired and deleted ones are refused exactly like unknown addresses, and their mail counts toward the owner's sending quota. Plus addressing (#661) is on by default with a per-user refusal; an active address that already holds a `+` matches exactly, otherwise the part before `+` decides the recipient. Contract: [plus addressing and masked addresses](docs/NATIVE_PROVISIONING.md#plus-addressing-and-masked-addresses). Read [docs/NATIVE_ADDRESSING_V2.md](docs/NATIVE_ADDRESSING_V2.md) before changing domain, mailbox or address storage.
- The #314 durable-inactive quarantine is approved (2026-10-07): pending mail whose frozen address the ledger durably moved, disabled or re-generated is quarantined after an import refusal rather than retried forever; passing refusals stay pending.
- Block abusive senders with an escalating cooldown in both receiving profiles. Automatic blocks are per sender address and count a message only when envelope sender equals From, DKIM passes aligned to that domain, and SPF passes on the receiving MTA's own result (the Cloudflare profile has no automatic blocks until it can establish SPF); automatic domain blocks require several distinct abusive addresses on a domain the deployment has never accepted good mail from, so one free account cannot block a shared provider. Automatic domain blocks stay automatic after the 30-day warm-up (decided 2026-10-07). Administrators can block/unblock any address or domain manually; an unblock suppresses automatic re-blocking for 30 days (implemented: [sender blocks](docs/NATIVE_PROVISIONING.md#sender-blocks); automatic blocks implemented for Maddy with Rspamd, [contract](docs/NATIVE_PROVISIONING.md#automatic-sender-blocks)).
- [Automatic forwarding](docs/FORWARDING.md) is opt-in and dedicated local SMTP only. Keep hosted and Cloudflare paths closed. A qualified relay gets only new clean mail for which the owner already verified and enabled the destination; no stored mailbox decryption or new classifier requests.
- Sender blocks settle frozen mailbox obligations before payload admission. Read [personal sender blocks](docs/NATIVE_PROVISIONING.md#personal-sender-blocks) before changing receive, release or pickup deletion; read [hosted org blocks](docs/NATIVE_PROVISIONING.md#hosted-organization-sender-blocks) before changing portal authority, replay or rollout.
- Inbound message size cap is 25 MiB (about ten phone photos; Cloudflare's own maximum) for both receiving profiles.
- Hosted and Enterprise masked/plus addresses: proposed design (nothing built) in [docs/superpowers/specs/2026-11-19-masked-addresses-hosted-design.md](docs/superpowers/specs/2026-11-19-masked-addresses-hosted-design.md). Self-hosted behaviour stays as the contract above; hosted masked addresses come from one shared platform relay domain (owner decision) and depend on KyPost tenancy work. Read it before changing masked address generation, limits or the never-reuse rule.
- Multi-tenant (SaaS) mode: proposed design (build plan PRs 1–4 built, `multi` still refused at startup) in [docs/superpowers/specs/2026-11-20-tenancy-design.md](docs/superpowers/specs/2026-11-20-tenancy-design.md), KyPost's half of KyIdentity's tenancy downstream contract. Single-tenant stays byte-for-byte unchanged. Read it before changing account binding (`GetBySSOSubIssuer`), cross-user lookups (the `orgAdmit` gate), peer request bodies, admin route classes or the store layout. Owner answers (2026-11-20): KyIdentity holds each hosted member's mailbox address, on a suite email domain, separate from the sign-in email; a Delete everything button is final and survives a restore; mail sent while an org's deletion is scheduled gets `550` and is lost. Owner answers (2026-11-21): KyIdentity issues an `export_only` claim during `deletion_scheduled`, and KyPost admits only the export routes under it (open question 4 option (a)); the hosted receiving tier has its own spec, [docs/superpowers/specs/2026-11-21-hosted-receiving-tier-design.md](docs/superpowers/specs/2026-11-21-hosted-receiving-tier-design.md) (stateless MX hosts, `bind`/`accept` over mutually authenticated TLS, `250` only after the PostgreSQL commit, per-mailbox import leases; self-hosted receiving profiles unchanged; PRs 1–5 built and refused outside multi mode, PR 5 being the hosted Compose profile `docker-compose.hosted.yml` and `docker-compose.mx.yml`, `bind`'s org check (exit 12) and the relay domain's probe budget (exit 13)). Read it before changing `receiving serve`, the receiving exit codes, sender-block storage or the receiving importer. Owner decision (2026-11-22): multi-tenant needs multi-server, specified in [docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md](docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md) (in table mode only, which is multi mode or a single-tenant install an operator migrated with `migrate-volumes-to-postgres`: every volume file into PostgreSQL in `volumes.db`, fences on advisory locks with compare-and-swap revisions, provisioned read-only keys, and `replica.ErrHost` and the volume IDs replaced by a volume-free assertion; PRs MH1–MH10, MH1/MH2 built and MH3 shared accounts in progress). Owner answers (2026-11-22): self-hosted single-tenant installs get multi-host only through that opt-in, reversible migration (MH8), and an un-migrated install upgrades byte for byte; multi mode runs as one cell per region, each org in one home region (MH9, MH10). Startup must keep refusing `multi` until MH1–MH7, MH9, MH11 (object storage), the receiving tier's PRs 1–5 and the org storage pool (KyIdentity publishing it and KyPost's checks, K "Quotas") have merged; per-org staff step-up, the other gate, merged in #703 (K's build plan amendments). Read it before changing volume file stores, `fsutil` locks, `state.Store.Hold`, key creation or the replica topology checks. Owner decision (2026-11-23): every paid plan is an org on the shared install (Personal 1 member, Couple 2, Family up to 6, Business N seats), and only Enterprise gets a dedicated single-tenant install; KyPost sees no plan; KyIdentity publishes the applicable numeric entitlements over today's per-user and install-wide limits (K "Plans and orgs", "Abuse limits per org"). Read it before adding a quota or a rule that would depend on an org's size or plan. Owner decisions (2026-11-23, storage): one storage pool per org across all apps, held by KyIdentity, which KyPost checks before every new write that adds bytes (never on importing mail receiving already accepted, nor on filing a Sent copy reserved at enqueue: both were charged earlier) and to which it reports its usage (K "Quotas", a launch requirement; KyPost's side is built, receiving included: over the pool, 7 days' grace up to 10 % over (at least 2 GB), then `452` for 3 days, then `552 5.2.2`, owner decision of 2026-11-23, K open question 16 and "Org storage pool as built"); on the hosted install attachments and large message bodies go to S3-compatible object storage through a third `vol.Vol` implementation, and a hosted install refuses to start without it (owner decision of 2026-11-23: no volume fallback; MH "Object storage for message bodies" and "MH11 object storage, amended": `KYPOST_S3_*`, bodies of 128 KiB or more, sealed under the org key, keys `<app>/cells/<cell>/bodies/<org>/<mailbox>/<object>`, `<app>` being `KYPOST_S3_PREFIX`, default `kypost`, one segment, so the suite's apps can share a bucket: owner decision of 2026-11-28). Single-tenant installs keep both unchanged.
- Hosted alias and send-as writes: read [reserved names](docs/RESERVED_NAMES.md) before changing a native alias allocation, sender proof or activation. New claims need a fresh KyIdentity decision before a write; existing claims and single-tenant mail remain independent of the checker.
- Hosted send limits: read [the send policy](docs/superpowers/specs/2026-11-28-ses-feedback-design.md#hosted-send-limits) before changing admission or quotas. KyIdentity publishes per-seat entitlements; the shared ledger enforces separate account and org caps. Suppression, pauses, management and retention always use that ledger, independently of SES. Read [direct report authentication](docs/DIRECT_DELIVERY.md#authenticated-delivery-reports) before changing direct attribution or reporter enrollment, and the SES design before changing SNS verification. Hosted outbound/failover changes require the [cell-exclusive egress preflight](docs/DIRECT_DELIVERY.md#cell-exclusive-egress-preflight): one cell per public sending IP, with operator-verified allocation and receiver-observed SMTP sources.
- Hosted product priority (owner, 2026-11-23): after current tenancy/isolation/reliability/security/launch work, qualify self-service random per-site masked addresses, disable controls and protected replies; admin-managed aliases alone do not qualify. The inventory, acceptance and unresolved product decisions live in the tenancy design's “Owner priority and acceptance (2026-11-23)” under Masked addresses. Keep existing ownership/startup gates. No first-party password manager or password-manager task; compatibility is sufficient and a new integration is optional. VPN/AI remain optional, with no new work requested.

- Mailbox limits (decided 2026-10-07): each native mailbox has a deployment-wide quota, `KYPOST_MAILBOX_QUOTA_BYTES`, default 5 GiB (5 × 2^30 bytes), and a 1,000,000-record cap; existing mailboxes are migrated, and a lowered quota refuses only new mail, never locks a mailbox. Refuse new mail before the drive fills, keeping 10% of the filesystem or 5 GiB free, whichever is larger, as a temporary refusal so senders retry and nothing is lost. Setup shows the sum of quotas against free space with a warning, not a refusal, above 80%; users see their usage with warnings at 80% and 95%. Contract: [mailbox quotas](docs/NATIVE_PROVISIONING.md#mailbox-quotas).
- Provide a user mail import and export tool: import from an external IMAP account (and standard files) into a native mailbox, and export a native mailbox to standard formats, so users can move in and out without lock-in. Setup must state the trade-off: Cloudflare and its administrators can read ordinary mail in transit and at rest in the bucket; Maddy needs reachable inbound port 25 and exposes the operator's address. Scope (decided 2026-10-07): users import from an external IMAP account and from mbox/EML files, and export a mailbox or folder as mbox and a zip of EML files; self-service for the user's own mailboxes only, administrators cannot run it on a user's behalf. Export: [mail export](docs/NATIVE_PROVISIONING.md#mail-export); import from mbox/EML files: [mail import](docs/NATIVE_PROVISIONING.md#mail-import); import from an external IMAP account: [import from another mail account](docs/NATIVE_PROVISIONING.md#import-from-another-mail-account).
- Quarantined native deliveries are released or discarded by administrators through an admin UI and a CLI, both step-up confirmed and audited, showing envelope metadata only (never message bodies); release goes only to the frozen original mailbox, and refuses (discard remaining) unless that mailbox still exists, is active and is owned by the same subject. Admin UI (Server → Quarantine), API and CLI: [quarantine release](docs/NATIVE_PROVISIONING.md#quarantine-release).
- Explicit native direct delivery uses the existing outbox and per-recipient MX/STARTTLS transport; read [direct delivery](docs/DIRECT_DELIVERY.md) before changing mode selection, egress/TLS policy, recipient outcomes or failure reporting. Keep relay mode as the default and preserve saved configurations. Public deliverability and workforce qualification remain separate gates.
- Hosted cell feedback is opt-in and owned by [Direct delivery](docs/DIRECT_DELIVERY.md#hosted-per-cell-enrollment) and [Receiving setup](docs/RECEIVING_SETUP.md#hosted-per-cell-feedback). The selector derives the feedback domain from one existing region code. Keep this DNS namespace out of mailbox routing and use the same enrolled outer-DKIM verification on SMTP and the collector API.
- Each operator owns their outgoing relay account, credentials, billing and provider relationship; Busnes supplies software, not a relay service. Default external sending uses that provider. One guided deployment/domain setup covers KyIdentity pairing, DNS/TLS, relay readiness, backups and delivery diagnostics; users need no per-account mail-server setup.
- Mail-domain setup now has credential-gated admin challenge/verification APIs; opt-in `KYPOST_NATIVE_MAIL=true` provisions retained signed subjects and selects prepared mailboxes in API/daemon; separate `KYPOST_NATIVE_RECEIVING=true` selects local receiving commands/import for qualification, without installing a public receiver. Optional `docker-compose.receiving.yml` adds explicit supervised startup and SMTP publishing with operator-owned pinned engine/TLS mounts; base startup stays disabled. Read [docs/NATIVE_PROVISIONING.md](docs/NATIVE_PROVISIONING.md) before changing domain proof, allocation, issuer/link ownership or lock order. Controlled receiver configuration/setup is owned by [docs/RECEIVING_SETUP.md](docs/RECEIVING_SETUP.md); `scripts/setup-mail.sh` guides the operator through confirmed base rebuild/public dotenv inputs, existing protected UI, optional new-spool init and receiver launch, without collecting credentials or changing DNS.
- Mail stack implementation: read [docs/TURNKEY_MAIL_STACK_PLAN.md](docs/TURNKEY_MAIL_STACK_PLAN.md) before reception, native mailbox storage, provisioning or domain-relay work. It separates durable receiving, KyPost-owned storage and outgoing delivery; it is approved implementation direction, not shipped capability. [Phase 1 evidence](docs/TURNKEY_MAIL_PHASE1.md) and [receiver qualification](docs/RECEIVING_GATEWAY_ASSESSMENT.md) state the runnable checks and unresolved adoption gates.
- Keep `TUNING.md` compact for limited models while preserving classification rules and untrusted-input handling. Retain the `## Allowed Labels` bullet list and `[Insert Email Content Here]` placeholder required by the loader.
- Use the shared JSON logger from ky-primitives. No audit-chain service is part of this integration; supervisord owns stderr capture/rotation (see `LOGGING.md`).

## Child DOX Index

- `receiving-worker/` — Independent Cloudflare Email Workers: the one-message pilot and the continuous protocol (signed routing table, R2 queue, authenticated pickup and rotation), with private R2 retention. See [receiving-worker/AGENTS.md](receiving-worker/AGENTS.md).

- `backend/` — Go classification engine, HTTP API, IMAP adapter, Ollama adapter, poller, config, state, health, logging, redaction, sealed backups, internal receiving buffer, permanent mailbox core and encrypted native outbox; produces the `kypost-server` binary. See [backend/AGENTS.md](backend/AGENTS.md). Contains nested children: `backend/internal/agentskill/`, `backend/internal/backup/`, `backend/internal/cfreceiving/`, `backend/internal/adapters/`, `backend/internal/contacts/`, `backend/internal/groups/`, `backend/internal/mailcache/`, `backend/internal/ingress/`, `backend/internal/mailbox/`, `backend/internal/receipt/`.
- `frontend/` — React 19 / TypeScript SPA for config, monitoring, decision audit, and log streaming. See [frontend/AGENTS.md](frontend/AGENTS.md).
- `scripts/` — Container initialization, process orchestration (supervisord), Ollama model management, host-side image updates, guided operator setup and fixed optional Rspamd policy/qualification. See [scripts/AGENTS.md](scripts/AGENTS.md).
- `tools/` — Separate Go module pinning the CI tools (golangci-lint, govulncheck, deadcode) so Dependabot bumps them without moving app deps. See [tools/AGENTS.md](tools/AGENTS.md).
- `share/` — Persistent Ollama model blob cache bind-mounted from the host; never committed to git. See [share/AGENTS.md](share/AGENTS.md).
- `push-relay-shared/` — The push relay: shared Cloudflare Worker logic (API-key issuance, rate limiting, device-token ownership) plus the `RelayCoordinator` Durable Object, and the contract for both provider Workers. See [push-relay-shared/AGENTS.md](push-relay-shared/AGENTS.md).
- `worker/`, `worker-apns/` — The FCM and APNs deployments of that relay: per-provider `handleSend` plus wrangler config, everything else imported from `push-relay-shared/`. Governed by [push-relay-shared/AGENTS.md](push-relay-shared/AGENTS.md); they hold no rules of their own.

# AI Governance v2 Ultra-Lite

Use this policy when context is tight. If any gate fails, stop and escalate.

1. Follow precedence: Security/Legal > Safety/Data Integrity > Reliability > Performance > Convenience.
2. Act only on verifiable evidence; label assumptions and validate before execution.
3. Before any critical operation, validate preconditions (scope, permissions, dependencies, rollback path).
4. Production: no mock/synthetic data, no silent fallback, no hardcoded secrets.
5. Security baseline: validate/sanitize/type-check inputs; enforce least privilege; block unsafe dynamic execution.
6. Required logs per task: timestamp, actor, task_id, action, target, severity, result, correlation_id.
7. Failures must be explicit, human-readable, and include remediation steps.
8. Tests required: unit + integration for new logic; regression for high-impact changes; CI must pass.
9. Approval gates: reviewer-agent for security-sensitive work; human approval for major prod, security, config, or role changes.
10. Change control: update docs + changelog/manifest in same change set; define rollback for major changes; document exceptions with owner, risk, and expiry.

## Operator documentation

`INSTALL.md` is the root-owned standalone entry point. When installation prerequisites, bootstrap, persistence or verification change, update it together with `README.md` and the linked operator guides.


## README and topic guides

Keep `README.md` as the concise product overview and navigation. Detailed procedures live in `docs/RUNNING.md`, `docs/ARCHITECTURE.md`, `docs/PGP-KEYS.md`, `docs/ACCOUNTS.md`, `docs/AI-SORTING.md`, `docs/CLIENTS-AND-PUSH.md`, `docs/STORAGE-AND-RECOVERY.md`, `docs/DEVELOPMENT.md`, `docs/OPERATIONS.md`. Update the owning topic guide and preserve README links when a procedure changes. Commands in these guides run from the repository root.
