# Shared MX outside the cells, design

Date: 2026-12-16. Status: proposed, for council and owner approval. Design only: nothing here is
built, applied or published, and port 25 stays closed until the owner says go.

Cited sources, by short name. Line numbers are at KyPost-Server `origin/main` `957ac22b`,
ky-kubernetes `origin/master` and ky-cells `origin/main` as of 16 Dec.

- **RS**: `docs/RECEIVING_SETUP.md`, "Hosted receiving tier (multi-tenant only)".
- **RX**: `docs/superpowers/specs/2026-11-21-hosted-receiving-tier-design.md`.
- **RW**: `docs/superpowers/specs/2026-11-28-receiving-worker-cells-design.md`.
- **MH**: `docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md` ("Mail per region",
  "MH9 cells as built", "MH10 cross-region relay routing as built").
- **BA**: `backend/AGENTS.md:132`, the Cells contract.
- **CN**: ky-kubernetes `docs/CELL-NETWORK.md`, "KyPost MX receive" (lines 136–250).
- **HB**: ky-kubernetes `docs/HEUC1-BOOTSTRAP.md` and PR #101 (`smtp_public`, on hold).
- **MESH**: ky-cells `docs/MESH.md`; `cells/heuc1.inv`; PR #32 (merged, `email` role).

## Summary

The owner decided on 16 Dec that hosted mail is received by **one shared MX host outside every
cell**: `heuc-email-hel1-1`, a Hetzner CX33 (4 vCPU, 8 GB) in hel1-dc2, in its own Hetzner
project, IPv4 5.222.125.141 and IPv6 2a01:4f9:c015:1a53::1. It is already hardened: key-only
SSH, and an nftables default-deny input policy that admits SSH from the owner's network only,
WireGuard UDP 51820 from the heuc1 work nodes only, and node_exporter 9100 from the fleet
monitor only.

This note's recommendations, in one paragraph each:

1. **Run the existing stateless MX, unchanged in shape.** The host runs KyPost's own MX
   profile: pinned Maddy plus the `kypost-server` helper and TCP proxy (RS:584-599,
   `docker-compose.mx.yml`). It holds no mail, no database and no receiving buffer. Each cell
   keeps its own receiving tier (`receiving serve --tls`), its own buffer and its own commit.
   Docker Compose with **host networking**, image and Maddy binary pinned by digest and hash.
2. **Reach each cell over a dedicated cross-cell WireGuard link plus the existing pinned hybrid
   mTLS.** The MX host is its own one-host mesh "cell" in ky-cells. Each cell exposes its
   receiving tier on two gateway nodes' `wg0` addresses, TCP 2600 only, and only to the MX's
   `wg0` address. The MX's gateway key is enrolled in each cell (RS:520-523).
3. **Route as MH10 already does, and keep the MX stateless when a cell is down.** A cell that
   cannot bind answers `451` at `RCPT TO`; the sender's MTA does the queueing. No spool on the
   MX. Launch has one production cell, so launch needs no routing code change.
4. **Data at rest is the TLS key, the gateway key, the WireGuard key and 30 days of transit
   logs.** Nothing else.
5. **Port 25 is governed by the host firewall and the Hetzner Cloud Firewall, both closed until
   go.** Host networking removes the Docker DNAT bypass that made the host firewall useless for
   port 25 in the in-cell plan (MESH:141-144, HB #101 "Why the render, not the firewall").
6. **Nothing to back up.** Rebuild from git plus fresh keys. Monitor it from the fleet monitor.
7. **A compromised shared MX reaches every cell's receiving endpoint.** That is the price of the
   design. It is bounded by the gateway protocol (only `bind`, `accept`, `held` and `config`),
   per-cell revocation, and network least privilege.
8. **Migration** is a numbered runbook ending at an owner "go" for port 25 and then DNS.

ky-cells #32's `email` k3s role and ky-kubernetes #101's in-cell MX plan become obsolete for this
host (see "What to keep, adapt or revert").

## What changes from the in-cell plan

The receiving design so far puts MX hosts **inside a cell**: two per cell, each a
`docker-compose.mx.yml` project naming that one cell in `KY_CELLS` (RW W5,
RW:89), or a tainted k3s node running the `kypost-mx-<id>` Deployment (CN:136-190). Cross-cell
relay forwarding (MH10) was a later add-on that "needs owner sign-off and a ky-cells cross-cell
link first" (CN:185-187), and CN:181-186 required each MX node's public IPv4 to belong to one
cell.

The owner's decision replaces that with one MX for every cell. What it changes:

| Topic | In-cell plan | Shared MX |
|---|---|---|
| Where Maddy runs | A k3s pod on a tainted cell node (CN), or a Compose project per cell (RW W5) | A Compose project on a host in no cell |
| Port 25 control | kube-proxy `externalIPs` Service; closed means "no Service" (#101) | Host nftables plus Hetzner Cloud Firewall |
| Reaching receiving | Pod network, NetworkPolicy `role=kypost-mx` (CN:175-179) | Cross-cell WireGuard link to two gateway nodes per cell |
| Cells per MX | One, plus MH10 for the relay domain | Every cell |
| MX address ownership | Cell-exclusive (CN:181-186) | Shared, receive-only. The cell-exclusive rule exists for **sending** IPs (ky-kubernetes `CELL-SIZING.md:285-293`); the MX never sends, so sharing it does not touch sender reputation |
| Blast radius of an MX compromise | One cell | Every cell's receiving endpoint (Threat model) |
| Failure domain | Per cell | One host for all mail until a second MX exists |

Unchanged: `250` only after the recipient's cell committed (RX "`250` after commit"); the
edge seal runs on the cell's receiving replica, not on the MX
(`2026-11-29-edge-seal-design.md`, "The edge, per cell"); the probe budget, org-status answers,
quotas and receipts all run in the cell (RS:556-573, RS:602-633).

## 1. Process layout on the host

### Options

| | What runs on the MX | For | Against |
|---|---|---|---|
| **A (recommended)** | Maddy + `kypost-server` helper and proxy only (the existing MX profile). Each cell keeps `receiving serve --tls` and its buffer. | Built, tested and documented (RS:584-599, MH10 tests `TestCrossCell*`). Holds no mail. A cell's commit, edge seal and Rspamd stay in that cell. | One extra private hop per message (MX → cell), already the design. |
| B | Maddy + a KyPost receiving tier on the MX itself | Fewer moving parts per message | The receiving tier needs its cell's PostgreSQL, object storage and signer key (RS:608-618). On a shared host that means every cell's database credentials and receipt signers in one place, and mail at rest outside the cells. Rejected. |
| C | Maddy only, Maddy's own SMTP/LMTP forwarding to each cell | No KyPost code on the MX | Loses `bind`-at-RCPT (address checks, probe budget, org status, quotas) and "`250` after commit". Maddy would queue, so mail rests on the MX. Rejected. |

### Runtime: Docker or systemd

| | For | Against |
|---|---|---|
| **Docker Compose, host networking (recommended)** | Reuses `docker-compose.mx.yml`'s hardening verbatim: read-only root, tmpfs state and profile, `cap_drop: [ALL]`, `no-new-privileges`, uid 1000, memory and PID limits (`docker-compose.mx.yml:15-71`). Same image digest the cells admit. | Needs one override file: `network_mode: host` instead of `ports:` (next paragraph). |
| Docker Compose, published port (today's file) | No override | Docker DNATs a published port in `prerouting`, bypassing the input chain (MESH:141-144), so the host firewall cannot close port 25. With Docker's IPv6 off, IPv6 senders arrive through `docker-proxy` with the proxy's address, which breaks per-peer limits, SPF and the probe budget. Rejected. |
| systemd units running the binaries directly | No container runtime | Re-implements the sandbox in unit files, and the binaries would be pulled outside the signed-image path. More to build and review for no gain. |
| Single-node k3s | Same manifests as cells | A control plane for one pod; the owner took this host out of k3s. Rejected. |

**Host networking details.** The override sets `network_mode: host` and
`KYPOST_RECEIVING_LISTEN=<public address>:2525` (honoured by `scripts/start-receiving.sh:34,77`)
on both public addresses, and drops `ports:`. nftables redirects TCP 25 to 2525 in `nat
prerouting`; the `filter input` chain then decides whether 2525 is admitted. **Closed** means no
accept rule for 2525, so the input policy drops it. The sender's real address reaches the proxy
unchanged on IPv4 and IPv6. The helper dials cells over `wg0` from the host's own stack. A
follow-up KyPost PR adds the override as `docker-compose.mx-host.yml` and extends
`scripts/check-replicas-compose.py` to check it (no `ports:`, host network, listen address set).

Profile: `8gib` (RS:705-750), with `docker-compose.mx-8gib.yml`. Without k3s the OS takes less
than the ~1 GiB the table assumes, but keep the 6 GiB no-swap limit and 24/4 sessions until the
profile is qualified (Sizing).

Feedback listener: at launch, run the `--feedback` overlay for the one production cell
(RS:635-660). Its listener fetches only its own cell's feedback domain (RS:637-642), so a second
cell's `<code>.fb.krotrimail.com` needs either a second feedback listener address per cell or a
code change (Owner question 5).

### Image pinning and admission without Kubernetes

- **Pins file in git.** A new ky-cells file `mx/heuc-email.pins` names the KyPost image by
  digest and the Maddy artifact by digest and SHA-256, like `cell/apps/cells/heuc1-kypost.pins`.
  The Maddy binary comes from the Busnes-app/maddy fork through the hosted pipeline (in progress
  elsewhere). The launcher already re-hashes the mounted binary (CN:170).
- **Admission on Usagi, before the host sees anything.** The deploy script runs the same
  signature and provenance check the cells use (ky-kubernetes `hosted/admit.py`), then pulls by
  digest only. The MX host has a GHCR read token for `pull` only; it never builds.
- **Profile check first.** `kypost-server receiving config --check-profile` in the pinned image
  before start (RS:699-704), exactly as CN's `check-mx-profile` init does.

### Updates and rollback

- **Update:** admit the new digest, `docker compose pull`, then `up -d`. The container stops
  with a 45 s grace (`docker-compose.mx.yml:71`); in-flight sessions finish or drop before
  `250`, and senders retry. With one MX this is a short gap in acceptance, not a loss.
- **Order** (RS:536-538): upgrade every cell's receiving replicas first, then the MX; the
  profile regenerates from the updated helper.
- **Rollback:** the previous digest stays in the pins file history. Re-pin and `up -d`. The MX
  holds nothing, so no data migration is involved.
- **Two MX hosts** (Owner question 1) turn an update into a rolling one with no gap.

## 2. Cell links

### Network: options

| | How | For | Against |
|---|---|---|---|
| **A (recommended)** | ky-cells cross-cell links (MESH:49-75). The MX host is a one-host inventory `cells/heuc-email.inv` with its own `/24` on `wg0`. Each cell links two gateway nodes to it. | Existing machinery: strict per-pair PSK, monthly rotation, handshake-age alerts, no `wg0` → `wg0` transit (MESH:108-118). | Needs two ky-cells changes (port-scoped links, a non-k3s host kind) and a gateway relay in each cell. |
| B | Receiving tier on a public address per cell, pinned mTLS only | No WireGuard | Exposes each cell's receiving port to the internet; the mesh rule "hybrid mTLS stays on every link, plus WireGuard" (MESH:3-8) would not hold. Rejected. |
| C | Make the MX a member of every cell's mesh | Simplest config | A same-cell peer reaches flannel, k3s and every internal port (MESH:88-92). It would bridge cells. Rejected. |

### Peer model

- **Inventory.** `cells/heuc-email.inv`: one host, its own `port`, `admin` (owner network),
  `monitor` (fleet monitor), and `links heuc-email-links.inv`. The links file pairs the MX with
  exactly two gateway nodes per cell, in different sites (heuc1: one fsn1 node and one nbg1 node).
- **Which side initiates.** Both ends know each other's static endpoint, so WireGuard can
  handshake either way, and `PersistentKeepalive` is unnecessary. **TCP is MX-initiated only.**
  On the MX, `wg0` input admits established/related only. On each gateway node, `wg0` input
  from the MX's `/32` admits **only new TCP to 2600**; everything else from that peer is
  dropped. Today cross-cell links fall through to the broad `iifname "wg0" accept` after the
  k3s-port drops (MESH:88-92), so this needs a ky-cells change: a **port-scoped link**
  (`link HOST_A HOST_B tcp/2600`) that renders a per-peer accept and a per-peer drop before the
  broad accept. Unscoped links keep today's behaviour.
- **Where the receiving tier listens.** The forward chain drops cross-cell `wg0` traffic into
  `cni0`/`flannel.1` (MESH:108-118), so the MX cannot reach a pod or ClusterIP directly. Each
  gateway node runs a small **host-network TCP relay** (a Deployment pinned to the two gateway
  nodes, one replica each) listening on the node's `wg0` IP, port 2600, and forwarding to the
  `kypost-receiving` ClusterIP (CN:172). The relay is a byte pipe: TLS is end to end between the
  helper and the replica, both pinned, so the relay sees only ciphertext. The sender's address
  travels inside `bind` (RS:569), so losing the TCP source at the relay costs nothing. The
  `kypost-receiving-ingress` policy (CN:175-179) gains the gateway nodes' addresses.
  - Rejected alternative: a NodePort or DNAT on the gateway node. It goes through the forward
    chain into `cni0`, which the mesh drops for cross-cell peers by design; opening that hole is
    a bigger change to a security boundary than a userspace relay.
- **Egress least privilege on the MX.** nftables `output` allows: `wg0` to the gateway nodes'
  `/32`s on TCP 2600; DNS to the configured resolvers; NTP; HTTPS to the package mirror and
  GHCR only during an update window (or always, if the owner prefers simplicity: Owner
  question 6). **No outbound TCP 25, 465 or 587**: the MX never sends mail, and Maddy's profile
  has no remote delivery target. That also makes backscatter impossible.

### Mutual authentication

Keep the existing pinned hybrid mTLS (RS:500-516; `backend/internal/app/receiving_tls.go:529`
`pinVerifiedClientTLS`, TLS 1.3 hybrid only). The MX checks each cell's `server_pins`; each cell
checks the MX's gateway pin before reading a frame (RX "Threat model", RX:559-560). Signed
requests would add a second key system with no new property. **Recommendation: no change.**

One gateway key for every cell is how MH10 is built (`receivingRemote` holds one `key`,
`receiving_tls.go:431-440`). Per-cell keys would not reduce what a host compromise yields (all
keys sit on one host), so they are not worth the code. Revocation is already per cell:
`receiving gateway revoke` / `retire` on that cell (RS:543-549).

### Adding a cell

1. The cell assigns its relay region code (append-only table, MH "MH9 region codes").
2. ky-cells: add two of its nodes as gateway nodes and a port-scoped link to the MX in
   `heuc-email-links.inv`; `mesh up` on the MX inventory and the cell (MESH:65-67 explains why
   one `up` keeps both sides).
3. The cell renders its receiving tier and gateway relay (ky-kubernetes; Cell links above).
4. On one of the cell's replicas: `receiving gateway add heuc-email-hel1-1 <mx pin>`.
5. On the MX: add the cell to `cells` in `remote.json` with its gateway addresses
   (`<wg_ip>:2600`, both nodes) and its `server-pin`; restart the MX (it re-reads the remote file
   at start).
6. Before the second **production** cell: the code changes in "Routing past one cell".

Removing a cell: retire the MX's ID in that cell, drop it from `remote.json`, remove the links.

## 3. Recipient routing

### At launch (one production cell)

`remote.json`'s own cell is the production cell, and `cells` is empty or lists only that cell's
relay route. `route()` (`receiving_tls.go:532-557`) sends every recipient to it. Primary domain
`krotrimail.com`, the relay domain and the feedback domain all live there. **No code change.**

The staging cell (heuc1, `uat-1`, relay code `7z`) is not production mail. Recommendation: keep
staging off the shared MX until the production cell exists, or add it as a second cell only for
a load test with its own test domains (Owner question 3).

### Region codes and the cross-cell probe

Unchanged from MH10 (MH "MH10", BA:132):

- A relay-domain address carries its cell's prefix-free code right after `adjective.animal.`;
  `relayCellFor` maps it to a cell; an unknown code goes to the own cell, which counts it against
  the source's probe budget (RS:524-528, RS:567-573).
- With `cells` set, Maddy's nested DATA pipeline hands the helper the accepted recipients; the
  helper probes only those cells' holders in parallel with `held`, reading no body, and defers
  DATA on any mismatch (RS:531-535).
- `250` means every accepted cell committed (RS:533-535).

### Routing past one cell

Three gaps appear only once two production cells share the MX. Each needs a KyPost PR before the
second production cell:

1. **Primary domains by cell.** `route()` sends every non-relay recipient to the own cell, and
   `receiving config` builds the Maddy profile from the own cell's destinations only. With
   customer domains homed in several cells (MH "Mail per region"), the MX must build its domain
   list from **every** cell's `config` answer and route a primary-domain recipient to the cell
   that listed its domain. A domain listed by two cells is a configuration error: refuse it at
   profile generation and keep the running profile (RS:593-596 already keeps the old profile on a
   failed fetch).
2. **Mixed-cell transactions.** RS:540-541 requires a durable edge-sealed intake before a second
   production cell. A durable intake would put mail at rest on the MX or need a new store.
   **Recommended instead: one cell per transaction.** After the first accepted recipient, a
   recipient in another cell gets `451 4.5.3` ("try again in a separate transaction") at
   `RCPT TO`. RFC 5321 senders retry deferred recipients in a new transaction, so mixed-cell
   commits never happen and the MX stays stateless. The cost is a delay for the second cell's
   recipients on mixed messages, which are rare (relay addresses of users in two regions on one
   message).
3. **Feedback per cell** (Owner question 5).

### When a cell is down

- **Recommended: temporary failure, no spool.** An unreachable or unenrolled cell gets `451` at
  `RCPT TO` (RS:529-531); a cell lost after RCPT gets `451` at DATA. Sending MTAs queue for days
  (typically 4–5). Mail at rest stays in the sender's queue, not ours.
- Rejected: an MX-side queue with bounded retention. It would store plaintext mail outside any
  cell, before the edge seal, on the one host that faces the internet. The edge-seal decision
  (plaintext never durable outside the replica's memory) rules it out.

### Backpressure

What exists: the profile's global and per-peer session and transaction caps (RS:706-728), the
120 s connection cap and 30 s DATA budget (RS:760-765), one-second connect timeouts per replica
(`receiving_tls.go:594-601`), and the cell's ingress limits answering `451` (RX "Failure modes").

What a shared MX adds: **one slow cell can hold every session** while its replicas time out,
starving healthy cells. Two small helper changes, both before the second production cell:

- a **per-cell in-flight cap** in the helper (recommended: half the profile's global sessions),
  past which that cell's recipients get `451` at once;
- a **per-cell circuit**: after 5 consecutive connect or handshake failures, answer that cell's
  recipients `451` without dialling for 30 s, then let one probe through. This mirrors the
  complaint sweeper's circuit (RS:690).

At launch, with one cell, neither is needed: a slow cell starves only itself.

## 4. Data at rest on the MX

| Item | Where | Retention | Notes |
|---|---|---|---|
| Maddy state, generated profile, `/tmp` | tmpfs (`docker-compose.mx.yml:55-58`) | Process lifetime | Already the design. No queue: `250` only after the cell commits. Queue encryption is therefore not applicable. |
| Mail in flight | Process memory | One transaction | Never written to disk. Swap is off for the container (`memswap_limit`); recommend no swap on the host either. |
| `mx.key` (gateway key), `remote.json` | `KYPOST_MX_DIR`, 0600, uid 1000 | Until rotation (90-day pins, RS:545-547) | Never backed up; a rebuild makes a new key (RS:549: an enrolled key is never re-enrolled). |
| SMTP TLS key and certificate | `KYPOST_RECEIVING_TLS_DIR`, 0600 | Until renewal | See DNS for issuance. |
| WireGuard private key, PSKs | `/etc/wireguard/wg0.conf`, 0600 | Monthly PSK rotation (MESH:3-8) | Key never leaves the host. |
| Transit logs (Maddy, helper) | journald | **30 days**, rolling | The owner's accepted exception for mail-transit logs (root `AGENTS.md`, "Hosted Krotri logging & IP privacy", exception 2). Raw peer IPs are allowed here only. |
| Pins file, inventories | Git | Permanent | No secrets. |

Log rules:

- journald `MaxRetentionSec=30day` and a size cap; Docker's `journald` log driver. No log
  shipping off the host; only metrics leave (Ops).
- Log lines carry envelope metadata already logged by the profile (peer, HELO, envelope
  addresses, status code). **No message bodies, subjects or headers.** No app-level PII outside
  that transit-log exception, and no persistent audit table on the MX.
- Recommendation: encrypt the disk only if the owner wants it (Owner question 7). The only
  sensitive at-rest data are the keys above and 30 days of transit metadata, and a cloud VM's
  disk key would have to sit on the same host.

## 5. Port 25 exposure

### Firewall model (two layers, both closed until go)

1. **Hetzner Cloud Firewall** on the MX's own project: inbound TCP 25 absent until go. This is
   the outer switch and is checked from outside.
2. **Host nftables**: the redirect 25 → 2525 is present, but the `input` accept for 2525 is
   added only at go. Everything else as today (SSH from the owner network, UDP 51820 from linked
   gateway nodes only, 9100 from the monitor).

The host firewall moves from the hand-written `/etc/nftables.conf` to ky-cells' generated
`table inet ky_mesh` when the MX joins the mesh tooling, with a new per-host `smtp` directive
(`smtp closed|open`) so opening and closing port 25 is a reviewed inventory change. Use the timed
trial (`mesh firewall INV NAME 600`, MESH:119-134) for the first load.

### DNS

All mail and app records stay DNS-only on Cloudflare. Names below are recommendations
(Owner question 4).

| Record | Value | When |
|---|---|---|
| `mx1.krotrimail.com` A / AAAA | 5.222.125.141 / 2a01:4f9:c015:1a53::1 | Before go (harmless without MX) |
| PTR for both addresses | `mx1.krotrimail.com` (Hetzner console) | Before go |
| `krotrimail.com` MX | `10 mx1.krotrimail.com` (and `10 mx2…` with a second host) | At go, after the live check |
| Relay domain (`kpamail.com`) MX | Same MX hosts | When masked addresses launch |
| `<code>.fb.krotrimail.com` MX | The feedback listener address | When that cell's feedback goes live |
| SPF, `krotrimail.com` | Unchanged: it describes **senders** (the outbound gateway). The MX never sends, so it is not in SPF. | — |
| SPF for `mx1.krotrimail.com` | `v=spf1 -all` (the host never sends; stops HELO-name abuse) | Before go |
| DMARC, `krotrimail.com` | Keep today's policy; move to `p=reject` once outbound DKIM alignment is proven (outbound plan, not this note). | — |
| MTA-STS | `_mta-sts.krotrimail.com` TXT `v=STSv1; id=<date>` and `https://mta-sts.krotrimail.com/.well-known/mta-sts.txt` with `mode: testing`, `mx: mx1.krotrimail.com`, `max_age: 86400`. After two weeks of clean TLS reports: `mode: enforce`, `max_age: 1209600`. | At go |
| TLS-RPT | `_smtp._tls.krotrimail.com` TXT `v=TLSRPTv1; rua=mailto:tls-reports@krotrimail.com` | At go |
| DANE | Not possible while the zone is on Cloudflare without DNSSEC; revisit if DNSSEC is enabled. | — |

The MTA-STS policy file is static. Serve it from the site's static hosting rather than from a
cell, so an outage of a cell does not break policy fetches for every cell. Its certificate must
cover `mta-sts.krotrimail.com`.

**SMTP certificate.** The MX has no port 80 or 443 open, so ACME uses DNS-01 against Cloudflare
with a token scoped to the `_acme-challenge` names of the MX hostnames only. Renew on Usagi
(which already holds DNS tooling) and push the certificate over SSH, or on the MX with a scoped
token (Owner question 4). A certificate under 14 days pages (Ops).

**Interim mail.** Today `krotrimail.com` MX points at the owner's existing provider for
postmaster@, abuse@ and similar role addresses. Moving the MX moves those addresses: they must
exist as Krotri mailboxes or aliases first (Migration step 10).

### Abuse controls

Present in the design, unchanged: no open relay (recipients only on hosted domains; others are
refused at `RCPT`), per-peer session and transaction caps, the relay-domain probe budget
(RS:567-573), identical refusals for unknown, paused and deleted addresses (RX:551-566), org
status answers (RS:562-566), per-mailbox and org quotas (RS:550-560), Rspamd in each cell, and
the 120 s connection cap.

New for a shared MX: the probe budget is per cell (MH "Mail per region"), so a prober spreading
guesses across R cells gets R budgets. With one or two cells that stays a residual risk, as MH
already accepts. DNS blocklists at connect time are not recommended at launch: Spamhaus
requires a paid feed for commercial use, and Rspamd already scores in the cell (Owner
question 8).

## 6. Ops

- **Scrape.** node_exporter on 9100 from the fleet monitor (already allowed). Maddy's metrics
  endpoint bound to `127.0.0.1` and exposed to the monitor through a textfile collector or a
  loopback-bound exporter, never on the public address. Counters wanted: sessions in use,
  `RCPT` and DATA replies by class (2xx/4xx/5xx), deferrals by cell, container restarts and
  `memory.events` `oom_kill`.
- **External probe.** Once open, the fleet monitor's blackbox prober checks
  `mx1.krotrimail.com:25` for the banner, STARTTLS and certificate days left. Before go it
  checks that 25 is **closed** (a regression alarm).
- **Alerts** (OPS-DIAG paging policy: page only on customer-facing breakage):

  | Signal | Route |
  |---|---|
  | MX SMTP probe failing (after go) | Page: no mail is being accepted |
  | Port 25 answering before go | Page |
  | MX host unreachable | Digest, plus the probe page above when open |
  | Deferral rate for one cell above 20% for 15 min | Page: that cell is not receiving |
  | WireGuard handshake to a gateway node older than 180 s | Digest (the cell's other gateway node carries the mail) |
  | Both gateway nodes of a cell stale | Page |
  | SMTP certificate under 7 days | Page; 7–14 days digest |
  | Gateway pin with under 14 days left (replica warning, RS:545-547) | Digest |
  | Container OOM kill or restart loop | Digest; page if it repeats within 15 min |
  | journald or disk above 85% | Page (existing `FleetDiskPressure`) |

- **Backups.** Nothing stateful. Rebuild runbook instead: new host from the pinned inventory, new
  gateway key enrolled in each cell (the old ID retired), new WireGuard key via `mesh add`,
  certificate re-issued. Target: under one hour, during which senders queue.
- **Patching.** `unattended-upgrades` for security updates; reboots in the weekly maintenance
  slot (Tuesday 21:00–22:00 ET), announced as a short receiving pause. With a second MX, one host
  at a time. Use `NEEDRESTART_MODE=l` as on other fleet hosts.
- **Diagnostics.** Add the MX to ky-cells' `fleet-diag` inventory as its own target, with the same
  forced-command collector and redaction (OPS-DIAG "Collect and deliver").

## 7. Failure, DoS and threat model

### Failure modes

| Failure | Sender sees | Mail |
|---|---|---|
| MX host down or rebooting | Connection refused or timeout; retry (or the other MX, once there is one) | Queued by senders; nothing lost |
| MX dies mid-transaction | Session drop, retry | A staged orphan in the cell, cleaned later (RX "Failure modes") |
| One gateway node of a cell down | Nothing: the helper dials the other (`receiving_tls.go:582`) | — |
| A cell unreachable (both gateways, or its replicas) | `451` at `RCPT` for that cell's recipients only | Queued by senders |
| Cell lost after `RCPT` | `451` at DATA | Possibly stored twice on retry, never lost (RS:533-535) |
| Pin expired or revoked by mistake | `451` for that cell | Queued by senders |
| WireGuard PSK mismatch after a half-finished `mesh up` | That link carries nothing; `451` for that cell | Re-run `mesh up` (MESH "Failure modes") |
| Profile fetch fails | Nothing: the running profile stays (RS:593-596) | — |
| MX OOM | Sessions drop, container restarts | Senders retry |

### DoS

- **Connection floods** hit the profile's global and per-peer caps; excess connections close
  without an SMTP greeting (RS:718-724). Hetzner's network-level DDoS filtering sits in front.
  The MX is one host: a sustained volumetric attack stops all inbound mail until it ends, and
  senders queue. A second MX in another site halves that exposure (Owner question 1).
- **Slowloris and large-message drip** are bounded by the 120 s connection cap and the 30 s
  DATA budget (RS:760-765).
- **Pushing load into the cells** is bounded by the transaction caps on the MX, the per-cell cap
  and circuit (Backpressure), and each cell's own ingress limits.
- **Address probing** is the probe budget (Abuse controls).
- **Gateway-link abuse** is limited to TCP 2600 per link, MX-initiated, by the port-scoped link.

### Threat model

| Attacker | Goal | Defence | Residual |
|---|---|---|---|
| Internet sender | Deliver to the wrong mailbox or org | Routing is decided in the cell by `bind`; the MX decides nothing but which cell (RX:555) | — |
| Internet sender | Use the MX as a relay | No remote delivery target, no outbound 25/465/587 | — |
| Internet sender | Exhaust one cell's capacity via another | Per-cell cap and circuit (second cell onward) | One cell at launch |
| Compromised MX | Read mail in transit | It terminates STARTTLS, so it sees what it receives. It holds no stored mail and has no route to mailboxes | **Now every cell's inbound mail**, not one cell's. Inherent in a shared MX |
| Compromised MX | Forge deliveries | Gateway protocol only (`bind`, `accept`, `held`, `config`); cannot acknowledge, release or import (RX:560). Revoke per cell with `receiving gateway retire` | It can inject mail into every cell as a sender could, and spoof the peer IP it reports to `bind`, which sidesteps the probe budget. Mitigation: a per-gateway `bind` rate in each cell, independent of the reported peer IP (follow-up) |
| Compromised MX | Pivot into a cell | Port-scoped link: TCP 2600 to two relay nodes only; the relay pipes to the receiving Service only; no `wg0` transit (MESH:108-118); no DB, object storage or HTTPS route | A bug in `receiving serve --tls` reachable after the pin check |
| Compromised gateway node in a cell | Reach the MX | MX `wg0` input admits established only | — |
| Stolen cell server key | Impersonate a cell to the MX | MX pins each cell's SPKI separately | — |
| Network observer | Read MX ↔ cell traffic | Hybrid TLS 1.3 inside WireGuard with a PSK (record-now-decrypt-later defence, MESH:10-24) | — |
| Operator | Read mail | Trusted, as in RX | — |

### What to keep, adapt or revert

**ky-cells #32 (merged)**

| Piece | Verdict | Why |
|---|---|---|
| `bootstrap.sh k3s` `email` role: the `<cell>-email-<loc>-<n>` name pattern, agent-only, the `30-ky-mx.yaml` taint and zone label | **Revert** | The shared MX never joins k3s, and `heuc-email-hel1-1` doesn't match the pattern anyway. Remove the role, `tests/email-bootstrap.sh`, its 6 bootstrap mutations, and the role's text in `MESH.md`, `README` and `AGENTS.md` in one PR. |
| The MX join steps in #32's body (`mesh add cells/heuc1.inv heuc1-email-hel1-1 …`, `bootstrap.sh k3s … agent`) | **Never run** | They would make the MX a same-cell peer of heuc1 (rejected in "Cell links", option C). |
| `ssh NAME ADDR` pinned routes | **Keep** | `cells/heuc-email.inv` uses one for the MX's IPv6 SSH. |
| IPv6 `admin` and the heuc1 `admin` /64 line | **Keep** | The MX inventory uses the same `admin` range. |
| `mesh firewall` / `mesh confirm` timed trials | **Keep** | Migration step 6 loads the MX's first `ky_mesh` ruleset with them. |
| heuc1 work-node routes | **Keep** | Unrelated to the MX. |
| Cross-cell `links` / `link` for the MX | **New (gap)** | #32 has nothing for it. Add the port-scoped link, a non-k3s `mx` host kind and `smtp closed|open` (Migration step 4). |

**ky-kubernetes #101 (held)**

| Piece | Verdict | Why |
|---|---|---|
| `kypost_mx.smtp_public`, `cell/apps/close-mx-smtp.sh`, the `check-cell-apps` port-25 guard, the k3s smtp test | **Close unmerged** | They guard an in-cell port-25 Service this design never renders. |
| HEUC1-BOOTSTRAP "MX node and receiving tier (planned, one window)" | **Void** | Replaced by this note's Migration. |
| PgBouncer `kypost` pool 52 → 60 (and `check-cell-db-sizing.py`) | **Adapt** | Still needed: the in-cell `kypost-receiving` tier stays. Carry it into the new render PR. |
| `--accept-job kypost` for the shared receiving flags (CN "Apply" step 5) | **Adapt** | Still needed to turn on `KYPOST_NATIVE_RECEIVING` / `KYPOST_RECEIVING_RSPAMD` with every replica stopped. |
| Receiving-tier render tied to `kypost_mx` | **Adapt** | New `kypost_receiving` block: receiving tier, gateway nodes, host-network relay, NetworkPolicy for the gateway nodes, independent of `kypost_mx`. Keep `kypost_mx` for self-run cells or remove it. |
| CN "Cell-exclusive addresses" (CN:181-186) | **Amend wording** | Still true for sending IPs, no longer for MX addresses. |

**Maddy image.** The fork worker builds `kypost-maddy` from the Busnes-app/maddy source (v0.9.8 base) through the hosted pipeline. Keep that work. Two follow-ups for this design:
- The MX pins its **digest and binary SHA-256** in `mx/heuc-email.pins`. The launcher's hard-coded hash of the 0.9.5 binary (CN:170) must change to the fork's.
- The sizing and wire behaviour in RS (705-776, and the `554` mapping at RS:637-660) were measured on Maddy **0.9.5**. Re-run the Migration step 8 qualification and the actual-Maddy proofs (RS "Verify and roll back") on the fork binary before go.

**KyPost design docs.** RW W5 (two MX hosts per cell, `KY_CELLS` = that cell) no longer applies to hosted cells. On the shared MX, `KY_CELLS` names the own (production) cell.

## 8. Migration

Today nothing receives hosted mail: heuc1 renders `kypost_mx: null` and no receiving tier, and
`krotrimail.com` MX points at the owner's interim provider. Port 25 stays closed through step 9.

| # | Step | Who | Check |
|---|---|---|---|
| 1 | Approve this note (council, then owner) | Owner | — |
| 2 | Maddy fork artifact built, signed and admitted through the hosted pipeline | Maddy worker | `admit.py` passes; SHA-256 recorded in the pins file |
| 3 | KyPost PR: `docker-compose.mx-host.yml` and its compose check | KyPost | `check-replicas-compose.py` |
| 4 | ky-cells PRs: port-scoped links, non-k3s `mx` host kind, `smtp closed|open`, `cells/heuc-email.inv`, revert of the `email` role | ky-cells | `tests/run.sh`, `tests/mutate.sh` with new mutations (unscoped MX link, 2600 from another peer, smtp open by default) |
| 5 | ky-kubernetes PR: receiving tier without in-cell MX, gateway relay, NetworkPolicy, PgBouncer 60; close #101 | ky-kubernetes | `test-check-cell-apps.sh`; k3s test that the relay reaches the receiving Service and nothing else |
| 6 | Live, mesh: replace the hand-made `/etc/nftables.conf` with `ky_mesh` using the timed trial; bring up the links to two heuc1 gateway nodes | Usagi | `mesh status` OK; MX reaches only `<gateway>:2600`; port 25 closed from outside |
| 7 | Live, cell: render the receiving tier and relay; `receiving init`; keys; enrol the MX gateway pin (CN:200-230, adapted) | Usagi | Receiving pods ready; MX logs show the profile fetched |
| 8 | Live, MX: deploy the pinned Compose project (closed); qualification load test at 24 × 24 MiB through the real path into the cell (Sizing) | Usagi | `memory.peak`, no `oom_kill`, deferral count recorded |
| 9 | Internal check while closed: from a host inside the owner's network, temporarily allowed by a timed trial, send to a staging test mailbox over STARTTLS | Usagi | Delivery arrives; Rspamd sees the real peer IP; trial rolls back |
| 10 | Role addresses: create postmaster@, abuse@ and the other role addresses the interim provider handles as Krotri mailboxes or aliases | Owner | Each exists in the production cell |
| 11 | **Owner go**: open Hetzner Cloud Firewall 25, then `smtp open` in the inventory | Owner, then Usagi | External STARTTLS check; banner; certificate chain |
| 12 | DNS: A/AAAA/PTR (done earlier), MTA-STS `testing`, TLS-RPT, then the MX record with a low TTL (300) | Owner | Real external messages arrive; TLS-RPT clean |
| 13 | After two weeks: MTA-STS `enforce`, raise MX TTL | Owner | — |

**Rollback at any step after 11:** restore the previous MX record (senders follow the TTL), close
the Hetzner firewall, set `smtp closed`. Mail accepted before rollback is already committed in
the cell. Never delete the cell's receiving buffer.

**Production cell.** heuc1 runs UAT under `uat-1`; the owner plans to wipe it and name the live
cell `eu-central-1` (code `a`). Steps 6–9 can rehearse on heuc1 with staging domains; steps
10–13 run against the production cell only.

## Sizing

- **Profile:** `8gib`, 24 sessions / 4 per peer, 2,250 / 225 transactions a minute, 6 GiB no-swap
  limit (RS:711). It is **unqualified** (RS:751-758). Step 8 is that qualification, on this
  host, without k3s, through the real helper and a real cell over WireGuard.
- **Throughput:** 2,250 transactions a minute is far above launch traffic (hundreds of users per
  cell, ~300 per cell at measured sign-in capacity). The binding resource is concurrent large
  messages, which the session cap holds.
- **Network:** a CX33 has 20 TB of included traffic; 25 MiB × 2,250/min is a theoretical peak no
  launch scenario approaches.
- **CPU:** STARTTLS and hybrid TLS to the cell; 4 vCPU is ample for 24 sessions.
- **When to grow:** add a second MX before the second production cell or when sustained session
  use passes 50%, whichever is first.

## Test plan

| Test | Where | Proves |
|---|---|---|
| Compose host-network override check | KyPost CI (`check-replicas-compose.py`) | No `ports:`, host network, listen address set, limits match the profile |
| Port-scoped link mutations | ky-cells `tests/mutate.sh` | MX link admits only TCP 2600 to gateway nodes; unscoped MX link refused; `smtp open` never default |
| Relay reachability | ky-kubernetes k3s test | Relay reaches `kypost-receiving` only; MX-side traffic cannot reach pg-router, API or other pods |
| Existing routing tests | KyPost `TestCrossCell*`, `TestRelayCodeTable*` | Unchanged MH10 routing |
| New routing tests (second cell) | KyPost | Primary-domain routing by cell; duplicate domain refused; one-cell-per-transaction `451 4.5.3`; per-cell cap and circuit |
| Closed-port regression | Fleet monitor | 25 closed before go, from IPv4 and IPv6 |
| Qualification load | Step 8 | Memory and deferrals at the profile's limits |
| Cell outage drill | Step 9, staging | Stopping the cell's receiving tier gives `451` at `RCPT`; recovery delivers the retry |
| Gateway revocation drill | Staging | `receiving gateway revoke` cuts the MX off on the next connection (RS:549) |
| Peer IP preservation | Step 9 | Rspamd and the probe budget see the sender's address on IPv4 and IPv6 |
| External acceptance | Step 11–12 | STARTTLS, certificate, MTA-STS fetch, TLS-RPT |

## Owner questions, with recommendations

1. **A second MX host?** Recommended: yes, a CX33 in fsn1 (no CX33 in nbg1 at last check), at
   equal MX preference, before the second production cell. Launch on one is acceptable: senders
   queue through short outages.
2. **Does the staging cell share the production MX?** Recommended: no, except for a scheduled
   load test with test domains; staging mail and production mail stay on separate paths once
   production is live.
3. **Rehearse on heuc1 first?** Recommended: yes, steps 6–9 on heuc1 with
   `staging.krotrimail.com`, then rewire the link to the production cell after the wipe.
4. **MX hostname and certificate renewal.** Recommended: `mx1.krotrimail.com` (then `mx2`), DNS-01
   renewal run from Usagi with a Cloudflare token scoped to the challenge names, pushing the
   certificate over SSH, so the MX holds no DNS credential.
5. **Feedback reports for later cells.** Recommended: one feedback listener per cell on the
   shared MX is not possible with one public IPv4; route all `*.fb.krotrimail.com` to the shared
   listener and add a small code change that fetches every cell's feedback domain. Needed only
   for the second cell.
6. **Outbound HTTPS from the MX.** Recommended: allow only the package mirror and GHCR, always on
   (simpler than per-window), everything else dropped.
7. **Disk encryption on the MX.** Recommended: no. The disk holds keys and 30 days of transit
   metadata, and the unlock key would live on the same VM.
8. **DNS blocklists at connect.** Recommended: not at launch; revisit with a paid feed if Rspamd
   scores show a need.
9. **One cell per transaction instead of a durable edge intake** for mixed-cell mail.
   Recommended: yes, keeps the MX stateless.

## Residual risks

- One host receives all hosted mail until a second MX exists.
- A compromised MX sees every cell's inbound mail in transit and can inject into every cell.
- The probe budget multiplies with cells.
- The `8gib` profile is unqualified until step 8.
- `receiving serve --tls` is now reachable from outside its cell (through the pinned handshake);
  its pre-auth surface matters more than before.
