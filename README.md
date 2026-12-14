# KyPost

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15927/badge)](https://www.bestpractices.dev/projects/15927)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/KyPost-Server/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/KyPost-Server)

**Start here:** [Standalone installation](INSTALL.md) → [existing IMAP/SMTP account](docs/guides/IMAP.md).
KyIdentity, KyRecovery and the native clients are optional. Real mail access needs a working mailbox and sending service; a healthy web UI alone does not verify delivery.

KyPost is self-hosted email. Use it as a web client for the IMAP account you already have, or let it host your mailboxes as well. It encrypts with OpenPGP, so you can exchange end-to-end encrypted mail with anyone who uses PGP; interoperability depends on the correspondent’s PGP implementation and needs a real send/receive check for your configuration. A local Ollama model sorts your unencrypted mail into labels without it leaving your server, and encrypted mail is never sent to the model. The iOS, Android and Linux phone apps get native push notifications.

Hosting your own mailboxes is opt-in, and receiving mail for them is still in qualification. To rely on KyPost today, connect it to an existing IMAP server. The bundled SMTP receiver has [configurable, bounded rate and concurrency limits](docs/RECEIVING_SETUP.md#receiver-sizing); defaults preserve existing installs and require sizing for larger mail volumes.

KyPost polls unread mail, classifies each message, and applies IMAP keywords. It also gives you a web UI to read mail, change the configuration, manage notifications, view logs, and compose mail. Compose supports send and draft save.

Native direct outbound delivery is available as an explicit protected-API profile. It signs every message with a per-domain DKIM key, and Mail domain shows and checks the DKIM, SPF, DMARC and reverse DNS records; see [direct delivery](docs/DIRECT_DELIVERY.md) for configuration, recipient outcomes and qualification limits. Its protected profile can bind a dedicated source IP and feedback domain. Suppressions and sending pauses remain enforced without SES; an opt-in [authenticated DSN/ARF intake](docs/DIRECT_DELIVERY.md#authenticated-delivery-reports) reuses the same policy. Hosted cells can opt into a second, per-cell DKIM signature and route provider reports directly through their MX. Existing relay sending remains the default.

## Features

- [Mark as Spam](docs/FEATURES.md#mark-as-spam) moves a message to Junk and can send future mail from the authenticated sender there. Not Spam withdraws your report. Hosted internal complaints survive withdrawal.

- HR-driven work-email allocation: KyIdentity can reserve a unique native address before creating the employee’s SSO account. Reservations grant no mailbox access; normal activation and directory provisioning prepare it later. See [HR address reservations](docs/NATIVE_PROVISIONING.md#hr-address-reservations).
- IMAP web client: inbox reader with read/unread actions, conversation view (per-user switch, on by default), folders, compose with SMTP send, recipient rejection messages, scheduled send and draft save, plain-text signatures (the phone apps keep their own), an out-of-office reply with separate texts for the organisation and outside senders, filter rules (GUI and Sieve).
- [Outbound safety checks](docs/OUTBOUND_SCANNING.md): no files to outside recipients, a 1 MB cap on their end-to-end mail, and private Rspamd scoring of plaintext. Required in hosted builds, opt-in when self-hosted.
- Sending quotas across immediate and scheduled mail: 60 messages an hour and 1000 recipients a day by default, adjustable by administrators per installation or account. Hosted cells additionally [gate outside sending on the org's first completed payment](docs/superpowers/specs/2026-11-20-tenancy-design.md#payment-gated-external-sending), with a seven-day ramp; self-hosted sending and receiving are unaffected.
- Automatic keyword labels from an on-device embedding sorter backed by a local Ollama model; each account keeps its own labels. Labels are a hint, not a security boundary — see [Architecture](docs/ARCHITECTURE.md#architecture).
- [Post-quantum OpenPGP](docs/E2E_PGP.md#browser-pq-upgrade-spec-a-p4): add an internal v6 certificate while retaining v4, complete-ring recovery, device-gated storage and separate PQ/classical deliveries. Classical recipients are marked “not quantum-safe”; existing archives remain unchanged.
- PGP encryption and signing, recipient key discovery, Web Key Directory publishing and incoming encryption. The web reader [explains how a message was protected](docs/E2E_PGP.md#message-protection-in-the-web-reader) when it can tell. A first sign-in step has each user create or import their own key with a recovery copy; administrators can require it (the default) but never see the key. Browser encryption, signing and signature trust require RSA keys of at least 2048 bits. Read [Where your PGP private key lives](docs/PGP-KEYS.md#where-your-pgp-private-key-lives) before relying on it.
- [Post-quantum device enrollment](docs/DEVICE_ENROLLMENT.md#normative-the-x-wing-hpke-envelope-v6) with X-Wing HPKE and a device verification code when the client advertises v6; P-256 device delivery remains supported during native rollout.
- [Contacts](docs/API.md#hosted-contacts) with hosted web encryption, groups, CSV/vCard exchange and key confirmation' mail. Mobile imports can opt in to omitting keys the existing validator refuses; ordinary edits stay strict.
- Multi-user with admin and user roles; TOTP, recovery codes and push-approval MFA; OpenID Connect single sign-on; self-hosted proof-of-work login CAPTCHA by default.
- Browser push, and native push for the mobile apps through the [push relays](docs/CLIENTS-AND-PUSH.md#push-relays-cloudflare-workers).
- [Self-hosted automatic forwarding](docs/FORWARDING.md) for new clean native SMTP mail through a qualified relay. Copy-only filter redirects and recent outcomes are available; off by default and not available in hosted cells.
- [Personal sender blocks](docs/NATIVE_PROVISIONING.md#personal-sender-blocks) for native mail: block an exact address or domain from the reader and manage your list in Mail settings. Hosted account holders can manage [organization blocks](docs/NATIVE_PROVISIONING.md#hosted-organization-sender-blocks) through the customer portal once configured.
- Opt-in native mailboxes: KyIdentity provisioning across several domains, quotas, receiving through Cloudflare Email Routing or an operator-supplied receiver (both still in qualification), operator-owned relay sending, sender blocks, quarantine, and mail import and export. Users get plus addressing (`you+tag@`) and, once an administrator picks a domain, their own masked and disposable addresses that never reveal the primary address. See [plus and masked addresses](docs/NATIVE_PROVISIONING.md#plus-addressing-and-masked-addresses). The multi-tenant API also supports [read-only shared mailboxes](docs/PLATFORM_BASELINE.md#native-mailbox-selection-additive); hosted launch and client qualification are separate.
- Native receiving attaches a [signed arrival receipt](docs/RECEIVING_SETUP.md#receiving-receipts) to each mailbox copy, binding it to that copy and its authenticated delivery details.
- Optional KyCalendar pairing: KyCalendar sends invitations, cancellations and replies from a user's own mailbox, and receives the DKIM-verified invitations that arrive there; flagged mail becomes a KyCalendar task whose completion clears the flag; paired automatically through KyIdentity or by environment. See [docs/KYCALENDAR.md](docs/KYCALENDAR.md).
- Optional KyDrive pairing: send large files as organisation-only KyDrive links, attach or link files already in KyDrive, and save received attachments to KyDrive. See [docs/KYDRIVE.md](docs/KYDRIVE.md).
- Optional KyPulse alert mail: KyPulse sends plain-text monitoring alerts from a member's mailbox, only after the member turns it on, and only to their own addresses and the extra ones they listed and that confirmed. See [docs/KYPULSE.md](docs/KYPULSE.md).
- Optional KyMessages pairing: **Chat** beside a sender or a contact who is in the organisation opens a direct chat in KyMessages. See [docs/KYMESSAGES.md](docs/KYMESSAGES.md).
- AI agent access over MCP: an agent such as OpenClaw, Hermes Agent or Claude Code searches, reads and organizes your mail and saves drafts, with a token you create and can revoke. It never sees encrypted mail and cannot send or delete. See [Connect an AI agent](#connect-an-ai-agent).
- Sealed configuration and state backups to KyRecovery or a local directory, with restic for mail databases.
- SQLite by default, or one Postgres database (16 or newer) with `KYPOST_DATABASE_URL`; `migrate-to-postgres` moves an existing install. Native-mail PostgreSQL processes need at least six pool connections (default 16); see [Postgres](docs/RUNNING.md#postgres). On Postgres, several containers can run on one Docker host behind HAProxy for restart continuity (not database or host high availability): [Replicas on one host](docs/RUNNING.md#replicas-on-one-host).
- Single Docker container managed by supervisord, with shared JSON logs.

The full list, with the trade-offs each feature carries, is in [docs/FEATURES.md](docs/FEATURES.md).

## Connect an AI agent

AI agents such as OpenClaw, Hermes Agent and Claude Code reach your mail over MCP at
`https://<your host>/mcp`. On **Security → AI agents**, create a token with an access level:

- **Read only** (the default): the agent lists folders and labels, searches, and reads messages
  and threads.
- **Read and organize**: it can also apply and remove your labels, move and archive mail, and
  save drafts.

No agent can send or delete mail, or move it to Trash or Junk: it saves a draft and you send it
from KyPost. End-to-end encrypted mail (PGP or S/MIME) reaches an agent as sender, recipients
and date only, never its subject or content. The page shows the token once, with config for
each agent that reads it from `KYPOST_TOKEN`, and the command to install the KyPost skill
(served at `/agent/skills/kypost/SKILL.md`), which teaches the agent the tools and when to ask
you first. You can change a token's access there later. A token unused for 90 days is revoked,
and a sealed-backup restore revokes them all; an agent token never works over the REST API,
nor a device credential over MCP. Administrator accounts get no agent.

Mail is written by other people, and an agent may treat it as instructions. Give an agent
**Read and organize** only if you trust everyone who can email you or message the agent.

## Licence

KyPost is released under the [MIT License](LICENSE.txt).

[![OctoCounts](https://api.octocounts.com/badge/Busnes-app/KyPost-Server/branch/main)](https://octocounts.com/github/Busnes-app/KyPost-Server/tree/main)

## Documentation

Read the [KyPost mdBook manual](https://busnes.app/manuals/kypost-server/) for the server and native clients.

For Identity-first or Notes-only standalone installs, `bash scripts/ensure-network.sh` creates only the KyPost-owned shared bridge; no mail server is installed. See [network ownership and fixed-IP proxy setup](docs/Reverse_Proxy_Networking.md#when-the-network-already-exists).

- [Standalone installation](INSTALL.md) — First-run setup and connecting a mailbox.
- [Running](docs/RUNNING.md) — Requirements, Quick Start, Ports. <a id="requirements"></a><a id="quick-start"></a><a id="ports"></a>
- [Configuration](docs/CONFIGURATION.md) — Environment variables and Compose overlays.
- [Architecture](docs/ARCHITECTURE.md) — Architecture, Project Structure. <a id="architecture"></a><a id="project-structure"></a>
- [API](docs/API.md) — HTTP endpoints and authentication surface.
- [PGP keys](docs/PGP-KEYS.md) — Where your PGP private key lives. <a id="where-your-pgp-private-key-lives"></a>
- [Accounts](docs/ACCOUNTS.md) — Session Behavior, Users and Roles. <a id="session-behavior"></a><a id="users-and-roles"></a>
- [AI sorting](docs/AI-SORTING.md) — Environment Variables. <a id="environment-variables"></a><a id="choosing-a-classifier-model"></a><a id="running-without-ai-sorting"></a>
- [Clients and push](docs/CLIENTS-AND-PUSH.md) — Mobile App Pairing (Native), Push Relays (Cloudflare Workers). <a id="mobile-app-pairing-native"></a><a id="certificate-pinning-in-the-pairing-qr"></a><a id="push-relays-cloudflare-workers"></a>
- [TLS](docs/TLS.md) — Inbound TLS and reverse-proxy configuration.
- [Storage and recovery](docs/STORAGE-AND-RECOVERY.md) — Persistence, Backup and Restore. <a id="persistence"></a><a id="backup-and-restore"></a><a id="back-up"></a><a id="restore"></a><a id="verify-the-restore"></a>
- [Restore runbook](docs/RESTORE.md) — Scratch restore verification and sealed-backup recovery.
- [Cell recovery](docs/CELL-RECOVERY.md) — Hosted cells: masked relay region codes and regional disaster recovery.
- [Logging](LOGGING.md) — Structured JSON logs, redaction, and supervisord log streams.
- [Development](docs/DEVELOPMENT.md) — API Highlights, Build and Dev Checks. <a id="api-highlights"></a><a id="build-and-dev-checks"></a>
- [Operations](docs/OPERATIONS.md) — Operations, Updating KyPost, Troubleshooting. <a id="operations"></a><a id="updating-kypost"></a><a id="verifying-an-image-by-hand"></a><a id="moving-a-locally-built-install-onto-published-images"></a><a id="troubleshooting"></a><a id="ollama-or-model-issues"></a><a id="imap-connection-issues"></a><a id="smtp-send-issues"></a><a id="kypost-does-not-apply-labels"></a><a id="pwa-installation-on-firefox"></a>
- [Security](SECURITY.md) — Threat model notes and vulnerability reporting.
- [Verifying releases](docs/VERIFYING-RELEASES.md) — Check a release image's signature and source commit, and rebuild its binary to the same bytes.
- [Assurance case](docs/ASSURANCE-CASE.md) — Threat model, trust boundaries, and why the security requirements are met.
- [Key strength](docs/STRONG-CRYPTO.md) — Key sizes KyPost accepts, the optional `GODEBUG=fips140=on` TLS profile, and what it does not cover.
