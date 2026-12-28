# Shared MX outside the cells, design

Date: 2026-12-16. Status: revised after council rounds 1–3. Owner decisions recorded 17 Dec ("Owner
decisions"). **Launch blocker:** on 17 Dec the owner decided that launch needs mail send and
receive, so this MX and the outbound gateway ("Sending at launch") are both on the launch path.
Design only: nothing here is built, applied or published, and port 25 stays closed until the
owner says go.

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

The owner decided on 16 Dec that hosted mail is received by **shared MX hosts outside every
cell**, and on 17 Dec that there are two of them, at equal MX preference:

| Host | Site | Addresses | Name |
|---|---|---|---|
| `heuc-email-hel1-1` (MX 1) | Hetzner CX33 (4 vCPU, 8 GB), hel1 | 5.222.125.141, 2a01:4f9:c015:1a53::1 | `mx1.eu.krotrimail.com` |
| `heuc-email-nbg1-1` (MX 2) | Hetzner CX33, nbg1 | 46.224.222.241, 2a01:4f8:1c16:4457::1 | `mx2.eu.krotrimail.com` |

`mx.eu.krotrimail.com` is a pooled name with both hosts' addresses, and `fb1.eu.krotrimail.com`
is the feedback listener on MX 1. Names are **region-scoped**: the MX hosts serve every cell in a
region, so the region, not the cell or site, is the residency boundary. A future region gets its
own `*.us.krotrimail.com` hosts and so on.

Both hosts are already hardened: key-only SSH from the owner's home /64 only, an nftables
default-drop input policy, port 25 closed, and the Hetzner Cloud Firewall `eu-cell-mail` in
front. Neither is in a cell. Where this note says "the MX", it means each MX host; the two run
the same release and differ only in name, keys and the feedback listener.

This note's recommendations, in one paragraph each:

1. **Run the existing stateless MX, unchanged in shape.** The host runs KyPost's own MX
   profile: pinned Maddy plus the `kypost-server` helper and TCP proxy (RS:584-599,
   `docker-compose.mx.yml`). It holds no mail, no database and no receiving buffer. Each cell
   keeps its own receiving tier (`receiving serve --tls`), its own buffer and its own commit.
   Docker Compose with **host networking**, image and Maddy binary pinned by digest and hash.
2. **Reach each cell over a dedicated cross-cell WireGuard link plus the existing pinned hybrid
   mTLS.** The MX host is its own one-host mesh "cell" in ky-cells. Each cell exposes its
   receiving tier on two gateway nodes' `wg0` addresses, TCP 2600 only, and only to the MX's
   `wg0` address, through a systemd relay whose outbound filter lets it reach only the ready receiving pods on
   that port (first proved on k3s in ky-kubernetes #121, built in ky-cells #97). The MX's gateway key
   is enrolled in each cell (RS:520-523).
3. **Route as MH10 already does, and keep the MX stateless when a cell is down.** A cell that
   cannot bind answers `451` at `RCPT TO`; the sender's MTA does the queueing. No spool on the
   MX. Launch has one production cell, so launch needs no routing code change.
4. **Data at rest is the TLS key, the gateway key, the WireGuard key, a read-only GHCR pull
   token and 30 days of transit logs.** Nothing else.
5. **Port 25 is governed by the host firewall and the Hetzner Cloud Firewall, both closed until
   go.** The SMTP feedback listener has its own public destination on MX 1 (owner-approved). Host networking removes the Docker DNAT bypass that made the host firewall useless for
   port 25 in the in-cell plan (MESH:141-144, HB #101 "Why the render, not the firewall").
6. **Nothing to back up.** Rebuild from git plus fresh keys. Monitor it from the fleet monitor.
   The SMTP certificate is renewed on a fleet server from each MX's own CSR, and each MX pulls
   and checks it ("SMTP certificate"); no host holds SSH into another.
7. **A compromised shared MX reaches every cell's receiving endpoint.** That is the price of the
   design. It is bounded by the gateway protocol (only `bind`, `accept`, `held`, `config` and
   `feedback`),
   per-cell revocation, and network least privilege.
8. **Migration** is a numbered runbook. It rehearses on heuc1, redoes the steps on the production
   cell, and ends at an owner "go" for port 25 and then DNS. DNS rollback to the interim provider
   is safe only until the first customer mailbox exists.

ky-cells #32's `email` k3s role and ky-kubernetes #101's in-cell MX plan become obsolete for this
host (see "What to keep, adapt or revert").

## What changes from the in-cell plan

The receiving design so far puts MX hosts **inside a cell**: two per cell, each a
`docker-compose.mx.yml` project naming that one cell in `KY_CELLS` (RW W5,
RW:89), or a tainted k3s node running the `kypost-mx-<id>` Deployment (CN:136-190). Cross-cell
relay forwarding (MH10) was a later add-on that "needs owner sign-off and a ky-cells cross-cell
link first" (CN:185-187), and CN:181-186 required each MX node's public IPv4 to belong to one
cell.

The owner's decision replaces that with one shared pair of MX hosts for every cell in a region. What it changes:

| Topic | In-cell plan | Shared MX |
|---|---|---|
| Where Maddy runs | A k3s pod on a tainted cell node (CN), or a Compose project per cell (RW W5) | A Compose project on a host in no cell |
| Port 25 control | kube-proxy `externalIPs` Service; closed means "no Service" (#101) | Host nftables plus Hetzner Cloud Firewall |
| Reaching receiving | Pod network, NetworkPolicy `role=kypost-mx` (CN:175-179) | Cross-cell WireGuard link to two gateway nodes per cell |
| Cells per MX | One, plus MH10 for the relay domain | Every cell |
| MX address ownership | Cell-exclusive (CN:181-186) | Shared, receive-only. The cell-exclusive rule exists for **sending** IPs (ky-kubernetes `CELL-SIZING.md:285-293`); the MX never sends, so sharing it does not touch sender reputation |
| Blast radius of an MX compromise | One cell | Every cell's receiving endpoint (Threat model) |
| Failure domain | Per cell | Two hosts (hel1, nbg1) for all of a region's mail |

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
| **Docker Compose, host networking (recommended)** | Reuses `docker-compose.mx.yml`'s hardening verbatim: read-only root, tmpfs state and profile, `cap_drop: [ALL]`, `no-new-privileges`, uid 1000, memory and PID limits (`docker-compose.mx.yml:15-71`). Same image digest the cells admit. | Needs a standalone Compose file, `docker-compose.mx-host.yml`, with `network_mode: host` and no `ports:` (next paragraph). |
| Docker Compose, published port (today's file) | No override | Docker DNATs a published port in `prerouting`, bypassing the input chain (MESH:141-144), so the host firewall cannot close port 25. With Docker's IPv6 off, IPv6 senders arrive through `docker-proxy` with the proxy's address, which breaks per-peer limits, SPF and the probe budget. Rejected. |
| systemd units running the binaries directly | No container runtime | Re-implements the sandbox in unit files, and the binaries would be pulled outside the signed-image path. More to build and review for no gain. |
| Single-node k3s | Same manifests as cells | A control plane for one pod; the owner took this host out of k3s. Rejected. |

**Host networking details.** `docker-compose.mx-host.yml` sets `network_mode: host`, drops `ports:`, and sets
`KYPOST_RECEIVING_LISTEN=[::]:2525` (honoured by `scripts/start-receiving.sh:34,77`). `mx-proxy`
takes exactly one literal mailbox address and one optional feedback address
(`receiving_mx_proxy.go:38-56`). The unspecified IPv6 address is a dual-stack socket on Linux,
and the proxy unmaps IPv4-mapped peers before per-peer admission and the PROXY header
(`receiving_mx_proxy.go:144,181-184`). One listener therefore serves both families with the real
peer address, and no code change is needed. nftables redirects TCP 25 to 2525 in
`nat prerouting`, keyed on the destination address. The `filter input` chain then admits 2525
only on the public interface and only when `ct original daddr` is a mailbox address. **Closed**
means no such accept rule, so the input policy drops the connection. The wildcard socket also
listens on `wg0` and loopback, and the input chain drops 2525 there. The helper dials cells over
`wg0` from the host's own stack.

A follow-up KyPost PR adds `docker-compose.mx-host.yml` as a **standalone** file, not an
overlay. Compose interpolates each file before merging, so an overlay would still demand
`docker-compose.mx.yml`'s port-publication variables. The new file:
- names the image as `image@digest`, not a tag;
- copies the hardening, sets host networking and the listen addresses, and has no `ports:`.
`scripts/check-replicas-compose.py` gains checks for these properties. It also checks that
`docker compose config` resolves with only the documented variables. The same PR makes the Maddy hash a pinned input instead of the
hard-coded 0.9.5 hash (see "Image pinning").

Profile: `8gib` (RS:705-750), with `docker-compose.mx-8gib.yml`. Without k3s the OS takes less
than the ~1 GiB the table assumes, but keep the 6 GiB no-swap limit and 24/4 sessions until the
profile is qualified (Sizing).

**Feedback listener.** The feedback profile needs its own public destination, separate from
the mailbox listener (RS:644-654, `docker-compose.mx-feedback.yml:6-11`), and the proxy refuses
a feedback address equal to the mailbox one (`receiving_mx_proxy.go:52-54`). The options:

| | How | For | Against |
|---|---|---|---|
| **A (decided)** | A second public destination per family on MX 1: a Hetzner Floating IPv4 assigned to MX 1, plus a second address from the server's own IPv6 /64. The proxy runs `--feedback [::]:2526`. nftables redirects 25 to 2526 when `ct original daddr` is a feedback address, and to 2525 otherwise. `fb` MX records name `fb1.eu.krotrimail.com`, which resolves to the feedback addresses only. | Keeps RS's bounded, separate intake (320 KiB, ¼ of sessions). Dual-stack. No code change. | A new paid cloud resource; approved by the owner on 17 Dec. |
| B (not chosen) | Defer SMTP feedback. Collectors use the HTTPS endpoint, with the same report authentication and size bounds (RS:678-679). DSNs for outbound mail wait. | Nothing new to buy | DSN bounces of outbound mail have nowhere to go, so outbound launch must wait for feedback. |

Turning on the proxy's `--feedback` flag only opens a TCP listener. Maddy's feedback socket and
its resource partition are generated only when the cell's replica returns a feedback domain
(`receiving_config.go:278-323`). That needs the cell's per-cell feedback enrolment
(`tenancy/feedback.go:34-51`, DIRECT_DELIVERY.md "Hosted per-cell enrollment" at
DIRECT_DELIVERY.md:254-270) and configured reporters (`receiving_feedback.go:63-71`). Under
option A, those are prerequisites in Migration step 7. Acceptance checks:
- the generated profile has both listeners;
- the SMTP certificate covers `mx1` and `fb1`;
- the certificate served on both destinations is that certificate.

The feedback listener runs on **MX 1 only**. The second IPv6 address comes from MX 1's own /64
and can't move to MX 2, so `fb1` has no second host at launch; feedback senders queue while MX 1
is down. MX 2 runs the mailbox listener alone and keeps the full `8gib` mailbox sessions. The
step 3 KyPost PR must show that a host started without `--feedback` renders no feedback
partition, even when the cell returns a feedback domain; if it can't, MX 2 is qualified with
the split profile instead.

Further constraints of option A:
- The listener fetches only its own cell's feedback domain (RS:637-642). Serving a second
  cell's `<code>.fb.krotrimail.com` needs a code change ("Routing past one cell").
- On MX 1 the `8gib` profile splits into 18/3 mailbox and 6/1 feedback sessions (RS:718-728).
  Qualification covers both splits (Sizing).

### Image pinning and admission without Kubernetes

- **Release manifest in git.** A new ky-cells file `mx/eu.pins` holds one release unit for both
  MX hosts of the region,
  in the fields `admit.py` already checks (ky-kubernetes `hosted/admit.py:58-72,117-139`):
  - for KyPost and for `kypost-maddy`: the image digest, the full source commit and the build
    purpose. The purpose is `admit.py`'s existing `qualification` or `production` (ky-kubernetes
    `hosted/admit.py:31`). It is not a new value: the deployment role `mx` is the file's name,
    not a provenance field;
  - the Maddy binary's SHA-256.
  The binary is built from the Busnes-app/maddy fork by the hosted pipeline (in progress
  elsewhere). That work adds `kypost-maddy` to `hosted/apps.json`. The values change together
  in one reviewed commit, and they roll back together.
- **The Maddy hash.** Today the launcher refuses any binary but Maddy 0.9.5
  (`scripts/start-receiving.sh:18-25`). The KyPost PR adds `KYPOST_MADDY_SHA256`, **required
  only on a hosted MX** (`KYPOST_RECEIVING_REMOTE` set). The launcher checks it against the open
  file. Single-install receiving keeps the built-in hash and is unchanged. The pins file
  supplies the value, so the image, binary and hash can't drift apart.
- **Admission on Usagi, before the host sees anything.** `hosted/admit.py` today emits
  Kubernetes admission policy from three-field pins (ky-kubernetes `hosted/admit.py:7-16`).
  Add a `--verify-only` mode that takes the same three fields per image (digest, source commit,
  purpose; `hosted/admit.py:129-134`). It runs the same signature and provenance checks and
  prints the verified digests, with no policy output.
  - `hosted/build.sh` emits only `qualification` provenance today (`hosted/build.sh:342`). So
    steps 6–10 (heuc1 rehearsal) run on qualification images.
  - **Production-eligible provenance for both images is a prerequisite of step 11.** That is
    pipeline work: the hosted pipeline's owner (the worker on the Maddy fork) adds it, with
    tests. `admit.py --verify-only` must refuse a `production` pin whose provenance says
    `qualification`, and accept a real production build. The deploy script
  writes those digests and the hash into the Compose `.env` on the MX over SSH. The host then
  pulls by digest only. The MX has a GHCR token with `read:packages` only, and it never builds.
- **Binary extraction.** The `kypost-maddy` image is pulled by digest, and the binary is copied
  read-only to `KYPOST_MADDY_BINARY`. The launcher re-hashes it on every start.
- **Profile check first.** `kypost-server receiving config --check-profile` in the pinned image
  before start (RS:699-704), exactly as CN's `check-mx-profile` init does.

### Host provisioning

Each host-level piece, the step that installs it, its check, and the ky-cells PR that builds
it. Step 6 installs and checks the base host; step 8 checks what depends on the deployed
project. A rebuild runs the same rows (Ops, "Backups").

| Piece | Built by | Installed in | Check |
|---|---|---|---|
| Loopback Unbound resolver; systemd-resolved forwarding only to it | ky-cells #34, `bootstrap.sh mx` | Step 6, before `mesh add` | Step 6: a name resolves through `127.0.0.1`, and DNS from any other user is dropped. Step 8: `kypost-server receiving dnsbl-check` passes, which needs real answers for the RFC 5782 test entries on both lists. A missing or broken resolver makes every lookup "not listed" without refusing mail, so the start check is the only proof it works |
| HTTPS egress through a local tinyproxy (loopback; exact `egress` hostnames from the inventory, anchored allowlist with default deny; CONNECT to 443 only; IP literals refused). apt and Docker use it. NTP only from chrony, only to the inventory's `ntp` addresses (Hetzner's three servers) | ky-cells #34, `bootstrap.sh mx` and the rendered `output` chain | Step 6, with `mesh add` | Step 6: `docker pull` of the pinned image by digest succeeds through the proxy; a CONNECT to any other hostname, to a port other than 443 or to an IP literal is refused; HTTP(S) from any user but tinyproxy is dropped; chrony is synchronised to a listed server |
| journald 30-day cap and size cap; `kernel.core_pattern=\|/bin/false`; `systemd-coredump` masked | ky-cells #34, `bootstrap.sh mx` | Step 6 | Step 6, after the reboot check: the settings are in force |
| No swap | ky-cells #40, `bootstrap.sh mx` (refuses a swap entry in `/etc/fstab`, turns swap off, masks `swap.target`) | Step 6 | Step 6, after the reboot check: `swapon --show` is empty |
| Floating IPv4 (`/32`) and the second IPv6 (`/64`) on MX 1's interface, for `fb1` (live and in a netplan drop-in, from the inventory's `feedback` line) | ky-cells #40, `ky-mesh-host mx-units` | Step 6 if the owner's resources (step 2a) exist, otherwise before step 8 | Step 8: both addresses on MX 1's interface after a reboot, in `fb4`/`fb6`, and STARTTLS on each serves the MX 1 certificate |
| Private-network addresses for the qualification window: the MX's Hetzner private IPv4 (`qmbx4`) on each MX, and on MX 1 the alias IP (`qfb4`, **required before go**, owner 18 Dec), listed in the inventory's `qmailbox` and `qfeedback` lines | The owner attaches both MX hosts to the private network and adds the `qfb4` alias IP in the Hetzner Console; the primary private IPv4 comes up by DHCP. ky-cells #34, `mesh`, renders the `qmailbox`/`qfeedback` lines into `qmbx4`/`qfb4`. A ky-cells follow-up (with #40's `ky-mesh-host mx-units`) puts the alias IP on MX 1's interface, live and in a netplan drop-in | Before steps 9–10 | Before the window opens: each MX's private IPv4 is on its interface and in `qmbx4`; on MX 1, the alias IP is on the interface after a reboot and in `qfb4`. Without it, steps 9–10 don't start. The step 9–10 pre-load connection check passes at each listed address |
| node_exporter | Existing fleet procedure (ky-cells `monitoring/README.md`) | Step 6 | Step 6: the fleet monitor scrapes 9100 |
| Textfile timer that runs `scripts/mx-proxy-metrics.py` (KyPost #917, vendored by hash) over the container's journal every minute, from a journald cursor, with no network and no capabilities | ky-cells #40, `mx/proxy-metrics/` | Step 8 (it needs the deployed project) | Step 8: `kypost_mx_proxy_*` series appear in the fleet monitor, and the file holds no address, domain or IP |

#34 is merged and #40 targets main. Every row has a builder except the `qfb4` alias IP on MX 1's interface, a ky-cells follow-up that must land before steps 9–10; no PR is applied to a host yet.

### Updates and rollback

- **Update:** admit the new digest, `docker compose pull`, then `up -d`. The container stops
  with a 45 s grace (`docker-compose.mx.yml:71`); in-flight sessions finish or drop before
  `250`, and senders retry. Update one MX at a time; the other keeps accepting.
- **Order** (RS:536-538): upgrade every cell's receiving replicas first, then the MX; the
  profile regenerates from the updated helper.
- **Rollback:** revert the pins commit. The previous release unit (both digests and the hash)
  is re-admitted and redeployed with `up -d`. The MX holds nothing, so no data migration is
  involved.
- **Two MX hosts** (Owner decision 1) turn an update into a rolling one with no gap: update MX 2,
  check it with the external probe, then MX 1.

## 2. Cell links

### Network: options

| | How | For | Against |
|---|---|---|---|
| **A (recommended)** | ky-cells cross-cell links (MESH:49-75). The MX host is a one-host inventory `cells/heuc-email-<site>.inv` with its own `/24` on `wg0`. Each cell links two gateway nodes to it. | Existing machinery: strict per-pair PSK, monthly rotation, handshake-age alerts, no `wg0` → `wg0` transit (MESH:108-118). | Needs two ky-cells changes (port-scoped links, a non-k3s host kind) and a gateway relay in each cell. |
| B | Receiving tier on a public address per cell, pinned mTLS only | No WireGuard | Exposes each cell's receiving port to the internet; the mesh rule "hybrid mTLS stays on every link, plus WireGuard" (MESH:3-8) would not hold. Rejected. |
| C | Make the MX a member of every cell's mesh | Simplest config | A same-cell peer reaches flannel, k3s and every internal port (MESH:88-92). It would bridge cells. Rejected. |

### Peer model

- **Inventory.** One one-host inventory per MX host, `cells/heuc-email-hel1.inv` and
  `cells/heuc-email-nbg1.inv` (written `cells/heuc-email-<site>.inv` below), each with its own
  `/24` on `wg0`, `port`, `admin` (owner network), `monitor` (fleet monitor), and
  `links heuc-email-<site>-links.inv`. Separate inventories keep the two MX hosts from becoming
  same-cell peers of each other: neither MX can reach the other over `wg0`. Each links file
  pairs its MX with exactly two gateway nodes per cell, in different sites (heuc1: one fsn1 node
  and one nbg1 node). A cell therefore has four port-scoped links, two per MX host.
- **Which side initiates.** Both ends know each other's static endpoint, so WireGuard can
  handshake either way. Keep the mesh's `PersistentKeepalive = 25` (ky-cells `mesh:193`). It
  keeps the handshake-age check meaningful when no mail flows. **TCP is MX-initiated only.**
  On the MX, `wg0` input admits established/related only. On each gateway node, `wg0` input
  from the MX's `/32` admits **only new TCP to 2600**; everything else from that peer is
  dropped. Today cross-cell links fall through to the broad `iifname "wg0" accept` after the
  k3s-port drops (MESH:88-92), so this needs a ky-cells change: a **port-scoped link**
  (`link HOST_A HOST_B tcp/2600`) that renders a per-peer accept and a per-peer drop before the
  broad accept. Unscoped links keep today's behaviour.
- **Where the receiving tier listens.** The forward chain drops cross-cell `wg0` traffic into
  `cni0`/`flannel.1` (MESH:108-118), so the MX cannot reach a pod or ClusterIP directly. Each of
  the two gateway nodes runs a **gateway relay**: a byte pipe from the node's `wg0` IP, port
  2600, to the `kypost-receiving` ClusterIP (CN:172). TLS runs end to end between the helper and
  the replica, both pinned, so the relay sees only ciphertext. The sender's address travels
  inside `bind` (RS:569), so losing the TCP source at the relay costs nothing.

  | Relay form | For | Against |
  |---|---|---|
  | **systemd service on the gateway node (recommended)** | `systemd-socket-proxyd` behind a `.socket` bound to the node's `wg0` IP:2600, with its own user `ky-relay` and no capabilities. A kernel filter for that user (below). ky-cells `relay/install.sh` installs it on each gateway node. | The egress limit doesn't depend on Kubernetes policy, which can't identify host-network processes (CN:1480-1488). No Pod Security exception is needed. | Host units outside the render, among them an endpoint refresher that keeps the filter in step with the receiving pods. |
  | Host-network Kubernetes workload | Everything in the render | NetworkPolicy can't restrict a host-network pod's egress or tell it apart from other host processes (CN:880-888, CN:1480-1488). The namespace's Pod Security level must admit `hostNetwork`, which widens what else could be admitted. |

  **What the step 4a run showed (ky-kubernetes #121).** The proxy dials the `kypost-receiving`
  ClusterIP and kube-proxy picks a pod. The filter sees the **pod** address on the way out, and
  conntrack undoes the DNAT before the reply reaches the socket, so for systemd's filter the reply
  arrives from the **ClusterIP**. A filter with the cell pod range alone carries no call. The pod
  range plus the ClusterIP works, but is too wide as the only filter: from the relay's cgroup it
  reached other app pods and pg-router on its own node (kube-router exempts the node from pod
  ingress policy) and pods on the other node that admit node addresses (KyIdentity).

  **The relay as built (ky-cells #97, `relay/README.md` there).** The first plan was to rewrite
  the unit's `IPAddressAllow` with `systemctl set-property`. It became an nftables table instead,
  because a list there can end by itself, name the port, and be replaced in one step.
  - **Units.** `ky-relay.socket` (listens on the node's `wg0` address, port 2600),
    `ky-relay.service` (the proxy, user `ky-relay`), and `ky-relay-sync.service` (the refresher).
    The relay stops with the refresher. The socket opens only after the mesh firewall and the
    relay's own filter are loaded, and past the mesh's guard.
  - **First filter:** the table `inet ky_relay`. Only the configured callers (the MX hosts, and
    out1 where it fetches the sending domains) reach the listener, and only over `wg0`. The user
    `ky-relay` may call the ready receiving pods on TCP 2600 and answer the callers. The kernel
    refuses it everything else, services of its own node included. The rule looks after
    kube-proxy has chosen the pod, so the ClusterIP leads only to a listed pod.
  - **Calls to a pod on another node** pass the filter again inside flannel's VXLAN and inside
    WireGuard, still with the relay's user on them. The first pass marks a call to a listed pod,
    and the VXLAN packet must carry that mark; the relay has no right to set one. The WireGuard
    packet must go from WireGuard's own port to a known endpoint of a mesh peer. That port is
    reserved in the kernel, and the relay may not bind any port itself, so it can't take the port
    while `wg0` is down.
  - **Second filter:** systemd's address filters, fixed at installation. `.socket`: the callers.
    `.service`: the ClusterIP and the cell's pod range. They need BPF; the first filter doesn't.
  - **A probe before each start** checks as the relay's user that the refusal is in force.
    Without it the relay doesn't start.

  **Endpoint refresher.** It has two parts. A process with the user `ky-relay-sync` holds the
  token and asks the node's own Kubernetes API address once a second for the list of
  `kypost-receiving` EndpointSlices. It asks again each time instead of keeping a watch, so there
  is no lost watch to notice. The other part runs as root with three capabilities, never talks to
  Kubernetes, checks each address again and loads the table. The relay never restarts for a change.
  - **Fail closed for new pods.** A new receiving pod is unreachable until the list names it.
  - **Fail closed without an answer.** Every pod address stays in the kernel for 60 seconds and is
    renewed every 15 while Kubernetes answers. A removed pod goes with the next answer. With no
    answer, a wrong one, or a refresher that is stuck or dead, the relay reaches nothing after a
    minute at most. The cell's other gateway carries the mail; with both stopped, the MX answers
    `451` and senders queue.
  - **What counts as a pod:** an address in the cell's pod range, from a slice owned by the
    Service, for a pod of the namespace, on port 2600, ready and not ending; at most 8. One slice
    that breaks a rule refuses the whole answer.
  - **Least privilege.** A dedicated ServiceAccount that may only `list` EndpointSlices in the
    KyPost namespace. Only the user `ky-relay-sync` can read its token on the node.
  - **Alerts.** One gateway's relay not working: digest. None of a cell's relays working: page.
    Both also fire when the numbers or the node are missing.

  Residual: whoever may write EndpointSlices in the namespace, or takes over `ky-relay-sync`,
  chooses which pod in the pod range gets the connection on port 2600. That pod still can't pass
  for a receiving server, because it lacks the pinned key.

  On the cell side, `kypost-receiving-ingress` (CN:175-179) must admit the gateway nodes'
  addresses as seen by the pod. The proof measured them: a receiving pod on **another** node
  sees the gateway as its flannel address, the `.0` of the gateway's pod range, so the step 5
  policy admits **each gateway node's flannel `.0/32` on TCP 2600**. A pod on the gateway node
  itself sees the `cni0` address (`.1`), which kube-router admits as the local node whatever the
  policy says. That admits **any** process on those two nodes, and the policy
  can't separate them (CN:1480-1488). Two controls cover that:
  - `receiving serve --tls` refuses any client whose key isn't an enrolled gateway pin, before
    reading a frame (`receiving_tls.go:365-402`);
  - only the two gateway nodes are widened, never every node.

  **Proof status.** The step 4a proof (ky-kubernetes #121, a CI job on a two-node k3s with the
  cell's flannel and kube-router, KyPost's real pinned transport and the rendered Services and
  NetworkPolicies) passed twice on Major. It ran the first form of the relay, whose filter was
  systemd's alone: the ClusterIP plus the ready endpoints. The relay as built has its own tests in
  ky-cells; neither was tried on a real gateway node yet. The step 4a proof covered:
  - MX 1 and MX 2 through both gateways, receiving pods on the gateway node and on the other node;
  - an endpoint replacement with the relay's main PID unchanged, and a stale list refusing the
    new pod until refreshed;
  - refusals: a non-MX `wg0` peer holding an enrolled key (`.socket` filter), an unenrolled key
    (the receiving tier, before any frame);
  - exclusions from the relay's cgroup: KyPost API, KyIdentity and pg-router pods on both nodes,
    the pg-router and Kubernetes API ClusterIPs, `:6443` and an internet stand-in;
  - mutations that each break a check: the pod-range filter, pod range plus ClusterIP, endpoints
    without the ClusterIP, a `.socket` without `IPAddressDeny`, and no gateway ingress policy.
  - Rejected: a NodePort or DNAT on the gateway node. It goes through the forward chain into
    `cni0`, which the mesh drops for cross-cell peers by design. Opening that would be a bigger
    change to a security boundary than a local relay.
  - Verification (after the receiving tier is up, Migration step 8):
    - from the MX, `<gateway wg_ip>:2600` completes a pinned handshake, and every other port on
      the gateway node is refused;
    - from the relay's unit, pg-router, the API pods, KyIdentity and the public internet are
      unreachable, and the live set `pods` of `inet ky_relay` equals the ready receiving
      endpoints;
    - after a receiving pod is replaced, the set follows with the refresher's next answer.

    ky-cells `relay/test.sh mutate` breaks each protection once and expects a failing check.
- **Egress least privilege on the MX** (Owner decision 6). nftables `output` allows:
  - `wg0` to the gateway nodes' `/32`s on TCP 2600;
  - **WireGuard itself:** UDP from the MX's own listen port (inventory `port`, default 51820) to
    each linked gateway node's public endpoint address and its `port`, on the public interface,
    IPv4 and IPv6 as the inventory lists them. Today's mesh render has only `input` and `forward`
    chains (its `output` policy is accept), so nothing allows this yet: the C1 change that adds the
    MX `output` chain must render this rule from the links file, with a mutation that drops it and
    fails the link test. Kernel WireGuard sockets have no owning user, so the rule matches
    addresses and ports, not `skuid`. Replies come back through the existing per-peer `input`
    accept;
  - DNS on UDP/TCP 53 to any address, **from the local resolver's user only** (`meta skuid`). Each
    MX runs its own recursive resolver (Unbound, from the package mirror) bound to loopback,
    because the blocklist below answers only registered resolver addresses ("DNS blocklists");
  - NTP only from chrony, only to the inventory's `ntp` addresses (Hetzner's three servers);
  - HTTP and HTTPS only from the `tinyproxy` user, **always on**. tinyproxy listens on loopback
    and connects only to the inventory's exact `egress` hostnames (the package mirror, `ghcr.io`
    and its blob host), only to port 443 for CONNECT, and refuses IP literals. apt and Docker use
    it. TLS runs end to end through the tunnel, so the client still checks the destination's
    certificate. The boundary is enforced by user and by name, not by DNS-derived address sets.
    Certificates also come through GHCR ("SMTP certificate"), so no other HTTPS destination is
    needed.

  **No outbound TCP 25, 465 or 587**: the MX never sends mail, and Maddy's profile has no remote
  delivery target. That also makes backscatter impossible.

### Mutual authentication

Keep the existing pinned hybrid mTLS: RS:500-516, plus the client side in
`backend/internal/app/receiving_tls.go:568` (`pinVerifiedClientTLS`, TLS 1.3 hybrid only) and
the server side in `receiving_tls.go:365-402`. The MX checks each cell's `server_pins`; each cell
checks the MX's gateway pin before reading a frame (RX "Threat model", RX:559-560). Signed
requests would add a second key system with no new property. **Recommendation: no change.**

One gateway key per MX host for every cell is how MH10 is built (`receivingRemote` holds one `key`,
`receiving_tls.go:431-440`). Per-cell keys would not reduce what a host compromise yields (all
keys sit on one host), so they are not worth the code. Revocation is already per cell:
`receiving gateway revoke` / `retire` on that cell (RS:543-549).

### Adding a cell

1. The cell assigns its relay region code (append-only table, MH "MH9 region codes").
2. ky-cells: add two of its nodes as gateway nodes and a port-scoped link to the MX in
   `heuc-email-<site>-links.inv`; `mesh up` on the MX inventory and the cell (MESH:65-67 explains why
   one `up` keeps both sides).
3. The cell renders its receiving tier and gateway relay (ky-kubernetes; Cell links above).
4. On one of the cell's replicas: `receiving gateway add heuc-email-hel1-1 <mx1 pin>` and
   `receiving gateway add heuc-email-nbg1-1 <mx2 pin>`.
5. In git: add the cell to `cells` in ky-cells `mx/eu.remote.json`, with its gateway
   addresses (`<wg_ip>:2600`, both nodes) and its `server-pin`. Deploy it and restart the MX,
   which re-reads the remote file at start.
6. Before the second **production** cell: the code changes in "Routing past one cell".

Removing a cell: retire the MX's ID in that cell, drop it from `remote.json`, remove the links.

### Key rotation, replacement and rebuild

Each MX host is its own gateway ID (`heuc-email-hel1-1`, `heuc-email-nbg1-1`), with its own key,
so one host can be rotated, revoked or rebuilt without touching the other. The steps below are
per host. Pins last 90 days, and each ID has at most two live pins (RS:543-548).

- **Routine rotation** (every 60 days, before the 14-day warning):
  1. Generate a new key on the MX.
  2. `gateway add` it under the same ID in **every** linked cell.
  3. Switch `remote.json` and restart the MX.
  4. `revoke` the old pin in every cell.

  Progress is recorded per cell in a git-tracked checklist (`mx/rotation.md`: new pin, then
  `added`, `switched` and `revoked` per cell). The checklist holds no secrets. A resumed run
  checks each cell's current pin list and skips cells already done. A repeated `gateway add` of
  the same key is refused (`tenancy/gateways.go:72-93`), so "already listed" counts as done.
  No command lists a cell's gateway pins today (`receiving_tls.go:230`). The KyPost PR in step 3
  adds a read-only `receiving gateway list <id>`, printing pins and expiry only. Resume uses it.
  If any cell is unreachable, stop after step 2. The old pin keeps working there, and the run
  resumes when the cell is back.
- **Rebuild without compromise:** the same as rotation, run on the new host. The ID stays.
- **Suspected compromise:** `gateway retire heuc-email-hel1-1` in every reachable cell. That ID
  can never be used again (RS:547-549). The rebuilt host enrols under a fresh ID
  (`heuc-email-hel1-2`). The new host has a new WireGuard key, which `mesh` refuses until the
  inventory is reconciled: `mesh remove` the old host, then `mesh add` the new one (MESH
  "Failure modes"). That also gives every link a fresh PSK.
- **A cell unreachable during a compromise.** An unreachable management endpoint doesn't prove
  the mail path is down. `mesh` converges only when every loaded host is reachable
  (ky-cells `mesh:292-305`), and `mesh remove` drops a host's link declarations
  (`mesh:365-373`). So:
  - Take that cell's `links` line out of the MX inventory. The MX side then converges without
    it, and the MX drops the peer.
  - The cell's own gateway nodes keep the stale peer entry until that cell's next `mesh up`.
    That entry is harmless: its peer key is the powered-off old host's.
  - When the cell is back, run its `mesh up`, retire the ID there, then restore the `links`
    line and the declarations for the new host. Retire the ID there as soon as the cell is reachable. Until then the
  old key can still complete a pinned handshake if the old host can reach the cell, so the
  old host must be powered off in the Hetzner console first.
- **Every revocation drill ends with a successful delivery through the replacement.**
- **Drill:** the one-hour rebuild target (Ops) is exercised once on staging before go.

## 3. Recipient routing

### At launch (one production cell)

`remote.json`'s own cell is the production cell, and `cells` is empty or lists only that cell's
relay route. `route()` (`receiving_tls.go:532-557`) sends every recipient to it. Primary domain
`krotrimail.com`, the relay domain and the feedback domain all live there. **No code change.**

The staging cell (heuc1, `uat-1`, relay code `7z`) is not production mail. Recommendation: keep
staging off the shared MX until the production cell exists, or add it as a second cell only for
a load test with its own test domains (Owner decision 3).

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

Four gaps appear only once two production cells share the MX. Each needs a KyPost PR before the
second production cell:

1. **Primary domains by cell.** `route()` sends every non-relay recipient to the own cell, and
   `receiving config` builds the Maddy profile from the own cell's destinations only. With
   customer domains homed in several cells (MH "Mail per region"), the MX must route a
   primary-domain recipient to the cell that owns its domain. The **only** routing authority is
   the reviewed domain table in item 4. Live `config` answers are reconciliation only.
2. **Mixed-cell transactions.** RS:540-541 requires a durable edge-sealed intake before a second
   production cell. A durable intake would put mail at rest on the MX or need a new store.
   **Recommended instead: one cell per transaction.** After the first accepted recipient, a
   recipient in another cell gets `451 4.5.3` ("try again in a separate transaction") at
   `RCPT TO`. RFC 5321 senders retry deferred recipients in a new transaction, so mixed-cell
   commits never happen and the MX stays stateless. The cost is a delay for the second cell's
   recipients on mixed messages, which are rare (relay addresses of users in two regions on one
   message).
3. **Feedback per cell.** The feedback listener fetches only its own cell's feedback domain
   (RS:637-642). It must fetch every cell's, and route a report by the cell code in its domain.
4. **Who owns the routing table.** `start-receiving.sh` needs a successful render at cold start
   and keeps the old profile only on a failed refresh (`scripts/start-receiving.sh:30-40,92-100`).
   If the profile came from fetching every cell, one unreachable cell would stop a cold-started
   MX for all cells. Recommended: the domain-to-cell table is **reviewed configuration**: a
   `domains` list per cell in `remote.json`, committed with the pins. The MX renders its profile
   from that file alone, at cold start and on refresh.
   - It fetches each cell's `config` only to compare. If a cell lists a domain the table lacks,
     mail to that domain is refused at `RCPT` until the table is updated. If the table lists a
     domain the cell no longer serves, that cell's `bind` answers it as unknown. Both raise a
     digest alert. An unreachable cell is alerted on and never blocks the render.
   - A domain listed under two cells is refused when the file is loaded, and the running
     profile is kept.
   - Test: cold start while one cell is down.

**The second production cell stays gated.** MH10 requires a durable edge-sealed intake before a
second production cell (MH:2046-2059, RS:540-541). The one-cell-per-transaction proposal above
replaces that requirement **only** if the owner approves it explicitly (Owner decision 9). It
also needs its own design first. Maddy runs `bind` once per recipient as a separate process
(`receiving_serve.go:28-32`), and the helper keeps no transaction state between them
(`receiving_config.go:255-284`). The DNSBL verdict cache is the one exception, and only as an
optimisation: a miss just repeats a lookup, so nothing correct depends on it ("DNS blocklists"). So "the first accepted recipient's cell", the per-cell
in-flight cap and the circuit all need a state owner that lives as long as the SMTP
transaction. The candidates:

- Maddy itself. The fork can carry a per-transaction check that sees the whole RCPT list.
- The `mx-proxy`, which lives as long as the session but sees only bytes.
- A small tmpfs state file per transaction ID, guarded by `flock`, which the helpers share.

Choosing one, with its reset-on-`RSET` and failure semantics, is a follow-up spec. None of it
is needed for launch.

### When a cell is down

- **Recommended: temporary failure, no spool.** An unreachable or unenrolled cell gets `451` at
  `RCPT TO` (RS:529-531). The helper fails over to the cell's other gateway only **before** it
  sends a request. Once the request is written, a lost answer is an error, not a retry
  (`receiving_tls.go:581-632`). A cell lost after RCPT therefore gets `451` at DATA. Sending MTAs queue for days
  (typically 4–5). Mail at rest stays in the sender's queue, not ours.
- Rejected: an MX-side queue with bounded retention. It would store plaintext mail outside any
  cell, before the edge seal, on the one host that faces the internet. The edge-seal decision
  (plaintext never durable outside the replica's memory) rules it out.

### Backpressure

What exists: the profile's global and per-peer session and transaction caps (RS:706-728), the
120 s connection cap and 30 s DATA budget (RS:760-765), one-second connect timeouts per replica
(`receiving_tls.go:594-601`), and the cell's ingress limits answering `451` (RX "Failure modes").

What a shared MX adds: **one slow cell can hold every session** while its replicas time out,
starving healthy cells. Two changes, both before the second production cell, both needing the
transaction state owner above:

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
| `mx.key` (gateway key) | `KYPOST_MX_DIR`, 0600, uid 1000 | Until rotation (90-day pins, RS:545-547) | Never backed up; a rebuild makes a new key (RS:549: an enrolled key is never re-enrolled). The only host-local secret in that directory. |
| `remote.json` | `KYPOST_MX_DIR`, 0600, uid 1000 | Replaced on every deploy | **Generated, not host state.** It holds no secret: the key's path, each cell's gateway addresses and server pins, the relay domain and the reviewed domain table. Its source is git: ky-cells `mx/eu.remote.json`, committed with the pins. The deploy script copies it in; a rebuild gets it the same way. |
| SMTP TLS key | `KYPOST_RECEIVING_TLS_DIR`, 0600 | Until the host is rebuilt | Generated on the MX; never leaves it. Only its CSR does ("SMTP certificate"). |
| SMTP certificate | `KYPOST_RECEIVING_TLS_DIR` | Until renewal | Public data, pulled from GHCR and checked on the MX. |
| WireGuard private key, PSKs | `/etc/wireguard/wg0.conf`, 0600 | Monthly PSK rotation (MESH:3-8) | Key never leaves the host. |
| Transit logs (Maddy, helper) | journald | **30 days**, rolling | The owner's accepted exception for mail-transit logs (root `AGENTS.md`, "Hosted Krotri logging & IP privacy", exception 2). Raw peer IPs are allowed here only. |
| GHCR pull token | Docker credential store, 0600, root | Until the owner rotates it | `read:packages` only. Used for updates and certificate pulls. |
| Resolver cache | Unbound, memory only | Minutes (TTLs) | Holds blocklist answers for sending IPs. Not written to disk. |
| Pins file, inventories | Git | Permanent | No secrets. |

Log rules:

- journald `MaxRetentionSec=30day` and a size cap; Docker's `journald` log driver. No log
  shipping off the host; only metrics leave (Ops).
- Log lines carry envelope metadata already logged by the profile (peer, HELO, envelope
  addresses, status code). **No message bodies, subjects or headers.** No app-level PII outside
  that transit-log exception, and no persistent audit table on the MX.
- **No other copies.** No swap on the host. Core dumps off: `kernel.core_pattern=|/bin/false`,
  `systemd-coredump` masked and `LimitCORE=0`. Docker's `json-file` logs are unused (journald
  driver), and journald isn't forwarded. The `fleet-diag` collector projects only fixed
  categories and counts from the MX. It never sends envelope addresses, peer IPs or journal
  text (OPS-DIAG "Collect and deliver"). Exported metrics are counters by reply class and cell
  only, with no address, domain or IP labels.
- **Verification (before go, then quarterly):** send synthetic messages carrying a random
  canary string in the body and subject. Then search the whole disk, the journal, `/var/lib/docker`
  and `/var/crash` for the canary. Repeat after a `SIGKILL` of Maddy mid-DATA and after an
  OOM kill. Expect zero hits. Also check that journal entries older than 30 days are gone.
- **Disk encryption: none** (Owner decision 7). The disk holds the keys above and 30 days of
  transit metadata. Encryption would protect against a lost or recycled provider disk only with a
  remote unlock at every boot, which delays recovery after any reboot. Revisit if the transit-log
  exception is ever widened.

## 5. Port 25 exposure

### Firewall model (two layers, both closed until go)

1. **Hetzner Cloud Firewall** on the MX's own project: inbound TCP 25 absent until go. This is
   the outer switch and is checked from outside.
2. **Host nftables.** Four named sets hold the public destinations: `mbx4`/`mbx6` (the mailbox
   addresses) and `fb4`/`fb6` (the feedback addresses, empty under feedback option B). The
   rules:
   - In `nat prerouting`:
     - `ip daddr @mbx4 tcp dport 25 redirect to :2525`
     - `ip6 daddr @mbx6 tcp dport 25 redirect to :2525`
     - the same for `@fb4`/`@fb6` to `:2526`.
     TCP 25 to any other destination isn't redirected and falls to the input policy (drop).
   - In `filter input`, each accept rule also matches the **original** destination port. After
     the redirect, the post-NAT `dport` is 2525 both for a redirected port-25 connection and
     for a direct one, so `dport` alone can't tell them apart:
     - `ct original ip daddr @mbx4 ct original proto-dst 25 tcp dport 2525 accept`
     - the matching `ip6` rule (`ct original ip6 daddr @mbx6`);
     - the same pair for the feedback sets and 2526.
     A direct connection to 2525 or 2526 has original port 2525 or 2526, so it matches no
     accept rule and falls to the input policy (drop) in every state, `open` included.
   - The `smtp` directive has three states. Each state applies to both listeners and both
     families:
     - `closed`: no accept rules.
     - `qualify <source set>`: accept rules limited to the named load sources, with an expiry.
       **Expiry returns to `closed`.** `qualify` is only ever entered from `closed` (from
       `open` it would refuse real senders, and `open` already admits any test source). The inventory file can't know a host's live state, so the
       **host** enforces this at apply time: `ky-mesh-host` refuses to load a `qualify` ruleset, plain
       or trial, while its live ruleset is `open` (ky-cells #34, docs/MESH.md). An inventory edit from
       `smtp open` to `smtp qualify` therefore fails on the host, and the `open` rules stay. The expiry
       can't close a host that has moved on either. Loading any ruleset without a `qualify` window
       (`closed` or `open`) disarms the expiry timer, and `smtp-expire` strips only rules tagged
       `smtp qualify`. The window's `meta time` rules match nothing once they expire, so an `open`
       host keeps accepting. ky-cells #34 tests that `open` leaves no expiry timer. If a later
       change ever allows `qualify` from `open`, its expiry must put the `open` rules back in the
       same atomic ruleset change that removes the window, with no moment where neither applies.
     - `open`: accept rules for any source.
   - **Private destinations, `qualify` only.** The private-network qualification (Migration
     steps 9–10) sends to the MX's Hetzner **private** address, which isn't in the public sets.
     Two more sets hold the private destinations: `qmbx4` (the MX's private IPv4) and `qfb4` (on
     MX 1, a second private IPv4, a Hetzner alias IP, for the feedback listener; required before
     go, owner 18 Dec).
     Hetzner private networks are IPv4 only. In the `qualify` state only, the render adds the
     same redirect and accept pair for them: `ip daddr @qmbx4 tcp dport 25 redirect to :2525`
     and `ct original ip daddr @qmbx4 ct original proto-dst 25 tcp dport 2525 accept`, and the
     same for `@qfb4` and 2526. These rules carry exactly the public rules' limits: the same
     source list (the six VMs' private addresses), the same `meta time` expiry and expiry timer,
     and the same session gate. In `closed` and `open` the render emits no rule for the private
     sets, so port 25 on a private address is dropped; `open` never admits the private path.
     **`qfb4` is a go prerequisite (owner, 18 Dec).** The `smtp` state is per host and covers both
     listeners, and `qualify` is refused on an `open` host, so the feedback listener can't be
     qualified after go. Both Sizing configurations therefore run on MX 1 in the steps 9–10
     window, before go. Without `qfb4`, steps 9–10 don't start. No load test ever runs against
     an `open` host carrying real mail.
   The rendered ruleset is validated by `nft -c` in ky-cells tests. Acceptance runs on both
   families, and in the `qualify` and `open` states it also checks that a **direct**
   connection to 2525 and to 2526 on each public address is dropped. It also checks the private
   destinations: in `qualify`, a listed source reaches port 25 at the private address and an
   unlisted private source is refused; in `closed` and `open`, port 25 at the private address is
   refused from every source. A ky-cells mutation that
   removes the `ct original proto-dst 25` match must fail that test. Everything else stays as today: SSH from the owner network, UDP 51820 from linked
   gateway nodes only, and 9100 from the monitor.

The host firewall moves from the hand-written `/etc/nftables.conf` to ky-cells' generated
`table inet ky_mesh`. A new per-host `smtp` directive (`closed`, `qualify` or `open`, defined above) makes opening and
closing port 25 a reviewed inventory change. The timed trial (`mesh firewall INV NAME 600`,
MESH:119-134) only works once a managed ruleset exists (ky-cells `host/ky-mesh-host:57-80`), so
the first load is different (Migration step 6). **Commissioning the MX is separate from linking
cells.** The first load uses `cells/heuc-email-<site>.inv` with no `links` line, so `mesh add`'s
converge touches only the MX. Links come later with their own timed trial.

1. Save the current state: `/etc/nftables.conf`, `nft list ruleset`, and the enablement of
   `nftables.service` and `ky-mesh-fw.service`.
2. Arm a manual rollback: a transient `systemd-run --on-active=600` unit, independent of the SSH
   session. Unless cancelled, it restores **running and boot** state:
   - `nft delete table inet ky_mesh`;
   - `nft -f` the saved `/etc/nftables.conf`;
   - `systemctl disable ky-mesh-fw.service`, `systemctl enable nftables.service`;
   - move `/etc/ky-mesh/nft.conf` aside.
3. Run `mesh add` for the unlinked MX inventory. It installs and enables `ky_mesh` with today's
   allowances.
4. Remove the old table with `nft delete table inet filter`, then `systemctl disable nftables`.
   Never use `systemctl stop nftables`: it flushes `ky_mesh` too (ky-cells #32).
5. Open a new SSH session and check the rules. Then cancel the rollback unit.
6. Reboot once, and check that SSH and the ruleset come back from boot configuration alone.

The procedure is rehearsed first on a throwaway VM: the trial must fail, then roll back, then
survive a reboot. Every later change uses the timed trial (`mesh firewall`). Step 11's
production re-run doesn't repeat this, because the MX is already commissioned. It repeats only
the link, enrolment and acceptance steps.

### DNS

All mail and app records stay DNS-only on Cloudflare. Names are the owner's (Owner decision 4,
17 Dec).

| Record | Value | When |
|---|---|---|
| `mx1.eu.krotrimail.com` A / AAAA | 5.222.125.141 / 2a01:4f9:c015:1a53::1 | Before go (harmless without MX) |
| `mx2.eu.krotrimail.com` A / AAAA | 46.224.222.241 / 2a01:4f8:1c16:4457::1 | Before go |
| `mx.eu.krotrimail.com` A / AAAA | Both hosts' addresses (pooled; never the feedback addresses) | Before go |
| PTR | MX 1's addresses → `mx1.eu.krotrimail.com`; MX 2's → `mx2.eu.krotrimail.com` (Hetzner console), IPv4 **and** IPv6 | Before go, and before any A/AAAA naming that address ("IPv6 records") |
| `fb1.eu.krotrimail.com` A / AAAA, PTR | The Floating IPv4 and the second IPv6 on MX 1 only, never a mailbox address | Before go |
| `krotrimail.com` MX | `10 mx1.eu.krotrimail.com` and `10 mx2.eu.krotrimail.com` (equal preference) | At go, after the live check |
| Custom-domain MX (customers) | `10 mx.eu.krotrimail.com` (the org's region) | When custom domains open ("Custom domains") |
| Relay domain (`kpamail.com`) MX | `10 mx1.eu…` and `10 mx2.eu…` | When masked addresses launch |
| `<code>.fb.krotrimail.com` MX | `10 fb1.eu.krotrimail.com` | When that cell's feedback goes live |
| SPF, `krotrimail.com` | Unchanged: it describes **senders** (out1). The MX never sends, so it is not in SPF. | — |
| SPF for `mx1.eu`, `mx2.eu`, `mx.eu`, `fb1.eu` | `v=spf1 -all` (these hosts never send; stops HELO-name abuse) | Before go |
| CAA, `eu.krotrimail.com` | `0 issue "letsencrypt.org; accounturi=<renewer's ACME account>; validationmethods=dns-01"` (RFC 8657), after checking for an existing CAA set higher up | Before the first issuance |
| `_acme-challenge.<name>` for each MX name | CNAME into the challenge-only zone ("SMTP certificate") | Before the first issuance |
| DMARC, `krotrimail.com` | Keep today's policy; move to `p=reject` once outbound DKIM alignment is proven ("Sending at launch"). | — |
| MTA-STS | `_mta-sts.krotrimail.com` TXT `v=STSv1; id=<date>` and `https://mta-sts.krotrimail.com/.well-known/mta-sts.txt` with `mode: testing`, `mx: mx1.eu.krotrimail.com`, `mx: mx2.eu.krotrimail.com`, `max_age: 86400`. After two weeks of clean TLS reports: `mode: enforce`, `max_age: 1209600`. | At go |
| TLS-RPT | `_smtp._tls.krotrimail.com` TXT `v=TLSRPTv1; rua=mailto:tls-reports@krotrimail.com` | At go |
| DANE | Not possible while the zone is on Cloudflare without DNSSEC; revisit if DNSSEC is enabled. | — |

#### IPv6 records (owner checklist)

The MX hosts take IPv6 already: the dual-stack `[::]:2525` socket (`docker-compose.mx-host.yml`,
proven by `TestMXProxyDualStack`), `mbx6`/`fb6` in the ky-cells ruleset, and the out1 probe's
`family: ipv6` targets. What remains is DNS, in this order, for **every** MX host. A host without
its own PTR on both families gets no A or AAAA record. A third MX (`heuc-email-fsn1-1`,
`mx3.eu.krotrimail.com`) joins this list only once its inventory exists with the owner's IPv6 and
pinned host key.

1. **PTR, Hetzner** (Cloud console: Server → Networking → Edit reverse DNS, for the IPv4 and for
   the exact IPv6 address, not the /64; or `hcloud server set-rdns <server> --ip <addr> --hostname
   <name>`):

   | Address | PTR |
   |---|---|
   | `5.222.125.141` | `mx1.eu.krotrimail.com` |
   | `2a01:4f9:c015:1a53::1` | `mx1.eu.krotrimail.com` |
   | `46.224.222.241` | `mx2.eu.krotrimail.com` |
   | `2a01:4f8:1c16:4457::1` | `mx2.eu.krotrimail.com` |
   | MX 1's Floating IPv4 and second IPv6 (when they exist) | `fb1.eu.krotrimail.com` |

2. **Check each PTR** from outside Hetzner before going on:
   `dig +short -x 2a01:4f9:c015:1a53::1` must print exactly `mx1.eu.krotrimail.com.`, and the
   same for each row above.
3. **AAAA, Cloudflare** (DNS-only, TTL 300; the A records beside them if not yet published):

   | Name | AAAA |
   |---|---|
   | `mx1.eu.krotrimail.com` | `2a01:4f9:c015:1a53::1` |
   | `mx2.eu.krotrimail.com` | `2a01:4f8:1c16:4457::1` |
   | `mx.eu.krotrimail.com` | `2a01:4f9:c015:1a53::1` and `2a01:4f8:1c16:4457::1` (never a feedback address) |
   | `fb1.eu.krotrimail.com` | MX 1's second IPv6 (when it exists) |

4. **Forward-confirmed check** (step 10a, and after any record change): for each name and family,
   every address `dig +short AAAA <name>` (and `A`) returns must have a PTR naming the host's own
   name (`mx1.eu`, `mx2.eu` or `fb1.eu`; the pooled `mx.eu` resolves to addresses whose PTR is
   `mx1.eu` or `mx2.eu`), and that name must resolve back to the address.

The MX hosts never send, so no receiving peer checks their PTR. Matching PTRs keep the published
names consistent for sender-side checks and for any future sending from these addresses.

The MTA-STS policy file is static. Serve it from the site's static hosting rather than from a
cell, so an outage of a cell does not break policy fetches for every cell. Its certificate must
cover `mta-sts.krotrimail.com`.

**Custom domains.** A customer's domain points at the pooled name of its org's region,
`MX 10 mx.eu.krotrimail.com`, so MX hosts can change without a customer DNS edit. This replaces
the per-cell target `mx.<cell>.krotrimail.com` in KyIdentity
`docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md` (sections "MX" and
"4. Receiving"), whose statement "the MX is already per cell" no longer holds; that spec needs
an amendment PR. With one production cell, the MX routes every custom domain to that cell, and
the cell's existing feed checks answer at `RCPT TO` (no MX change). Past one cell, custom
domains can't live in the git-reviewed routing table ("Routing past one cell" 4), because
customers add them. The follow-up spec must take custom-domain → cell from KyIdentity's binding
feed (domain → org, org → cell by `home_region`), with the feed's staleness rule (a copy older
than 10 minutes defers with `451`), and keep platform domains in the reviewed table.

### SMTP certificate

Owner decision 4: renewal runs on a fleet server, not on Usagi; the renewer holds no SSH into
an MX (fleet servers hold no keys into each other; only Usagi does); and the MX holds no DNS
credential.

**Design: the private key never leaves the MX; only public data moves.**

1. **Key and CSR on the MX.** At commissioning, each MX generates its TLS key (ECDSA P-256) in
   `KYPOST_RECEIVING_TLS_DIR` and a CSR with exactly its names:
   - MX 1: `mx1.eu.krotrimail.com`, `mx.eu.krotrimail.com`, `fb1.eu.krotrimail.com`;
   - MX 2: `mx2.eu.krotrimail.com`, `mx.eu.krotrimail.com`.

   The CSR is public. Usagi copies it into the renewer's config (deployed from Usagi to the
   renewer host, which Usagi may SSH into). A rebuilt or rekeyed MX ships a new CSR the same way.
2. **Renewer on docker.urlxl.us.** A container (lego, pinned by digest) runs on a daily timer
   and renews each CSR at one third of its lifetime left, by ACME DNS-01 with Let's Encrypt
   (`--csr`, so it never sees a key). It refuses a CSR whose names aren't on its allowlist for
   that host.
3. **DNS credential, scoped as tightly as Cloudflare allows.** Cloudflare API tokens scope to
   zones, not records, so a token on `krotrimail.com` could rewrite its MX records. Instead,
   each `_acme-challenge.<name>` is a CNAME into a **challenge-only zone** on Cloudflare
   (for example `_acme-challenge.mx1.eu.krotrimail.com CNAME mx1-eu.<challenge zone>`), and the
   token has `Zone:DNS:Edit` on that zone only. lego follows the CNAME. The challenge zone holds
   nothing else. It needs a separate registered domain (Cloudflare can't host a child zone of
   `krotrimail.com` on this plan): a small new paid resource, an owner step. The token lives on
   the renewer host only, 0600, in the renewer's own directory.
4. **Issuance pinned to the renewer.** The CAA record on `eu.krotrimail.com` names the renewer's
   ACME account (`accounturi`) and `dns-01` only, so no other account can obtain a certificate
   for these names even with DNS access.
5. **Delivery through GHCR.** The renewer pushes the chain as a tiny `FROM scratch` image,
   `ghcr.io/busnes-app/krotri-mx-cert:<host>`, with a push credential limited to that one
   package (an owner step: a machine identity whose only package role is write on
   `krotri-mx-cert`). GHCR is already in the MX's egress allowlist and the MX already has a
   `read:packages` token, so nothing new opens on the MX.
6. **The MX checks before it installs.** A timer every 6 hours (MX 2 offset by 3 hours) pulls the
   image, copies `fullchain.pem` out, and installs it only if **all** hold:
   - the certificate's public key equals the MX's own key;
   - its name set equals the host's expected names exactly;
   - the chain verifies against the system trust store to the Let's Encrypt roots;
   - it is currently valid and expires later than the installed one.

   Because of these checks, the channel needs no integrity of its own. A forged or stale artefact
   can only fail to install, which the expiry alert catches. The renewer never holds anything
   that would let it impersonate an MX, because it never has a key.
7. **Reload.** The certificate paths don't change on renewal (`receiving_config.go:341-347`), and
   the launcher restarts Maddy only when the generated profile changes
   (`scripts/start-receiving.sh:92-100`). So the install runs `docker compose restart` (a 45 s
   gap on that host while the other MX accepts). The 3-hour offset keeps the two hosts from
   restarting together. Then the external probe confirms that each host **serves** the new
   serial on every name it holds.
8. **Forced run.** The timers are for routine renewal only. A new or rekeyed host can't wait for
   them, so the renewer has a one-shot run for one host (`krotri-mx-renew --now <host>`, started
   from Usagi), and the MX's pull unit can be started once by hand. The rebuild runbook (Ops)
   uses both. Alert thresholds are in Ops (digest at 7–14 days, page under 7).

Rejected: a renewer that pushes over SSH (fleet servers hold no keys into each other); the MX
running ACME itself (it would hold a DNS credential); and an age-encrypted key from the renewer
(the renewer would generate, and so hold, every MX key).

Out1's certificate for `out1.krotrimail.com` (Postfix's 465 listener inside WireGuard) can use
the same CSR, renewer and pull pattern ("Sending at launch").

**Interim mail.** Today `krotrimail.com` MX points at the owner's existing provider, for
postmaster@, abuse@ and similar role addresses. Moving the MX moves those addresses, so they
must exist as Krotri mailboxes or aliases first (Migration step 12). That provider can't accept
customer addresses. Once the first customer mailbox exists, pointing MX back at it would bounce
customer mail permanently. See "DNS rollback" in Migration.

### Abuse controls

Present in the design, unchanged: no open relay (recipients only on hosted domains; others are
refused at `RCPT`), per-peer session and transaction caps, the relay-domain probe budget
(RS:567-573), identical refusals for unknown, paused and deleted addresses (RX:551-566), org
status answers (RS:562-566), per-mailbox and org quotas (RS:550-560), Rspamd in each cell, and
the 120 s connection cap.

New for a shared MX: the probe budget is per cell (MH "Mail per region"), so a prober spreading
guesses across R cells gets R budgets. With one or two cells that stays a residual risk, as MH
already accepts.

### DNS blocklists (Owner decision 8: free lists at launch)

Krotri is a paid commercial service, so a list is used only if its own terms allow that use
for free. Checked 17 Dec:

| List | Terms | Use |
|---|---|---|
| Barracuda BRBL, `b.barracudacentral.org` | Free to anyone who registers the querying DNS servers' addresses (up to 10); unregistered resolvers may be rate-limited or refused. Barracuda may refuse service to "spammers, competitors and other parties". | **Yes.** Registration (owner step) lists both MX hosts' resolver addresses. |
| SpamCop SCBL, `bl.spamcop.net` | Free, no registration, no published volume limit. SpamCop calls it aggressive and asks users to score and tag rather than block outright. | **Yes, score only.** |
| Spamhaus ZEN (public mirrors and free DQS) | Free only for non-commercial use by small and medium organisations; ISPs and commercial services need a paid Datafeed subscription. | **No.** Krotri doesn't qualify. Revisit as a paid feed. |
| Mailspike | A free community list with no published terms for commercial volume. | No, until its terms are confirmed in writing. |
| SORBS, UCEPROTECT levels 2–3 | SORBS is closed; UCEPROTECT 2–3 list whole networks. | No. |

Both chosen lists are IPv4 only, so IPv6 senders aren't checked. The helper can ask an IPv6
list (RFC 5782 section 2.4 nibble names, a list marked `ipv6`, its `::ffff:7f00:2` test entry
in `receiving dnsbl-check`), but none is enabled: an IPv6-capable feed (a paid Spamhaus DQS or
Abusix) needs its own terms check and owner approval under this decision, then a score-only
symbol; the two-list reject rule stays BRBL and SCBL. Blocklist lookups send the
connecting MTA's address (never a user's) to Barracuda and SpamCop through the MX's own resolver;
no lookup result is logged beyond the transit logs.

**Reject or score.** Rejecting at connect on one free list would refuse real mail: on 5 Dec a
SendGrid shared-pool address our system mail uses was on SpamCop. **Recommended: score, and
reject only when both lists agree.**
- **Where the lookups run (owner, 17 Dec): in the MX helper, not Maddy.** Maddy stays
  byte-for-byte upstream 0.9.5. Its `check.dnsbl` fails the whole session when either list's
  lookup errors, which would turn one list's outage into a deferral of all mail. The helper
  looks up the IPv4 peer at `bind` and at `accept`, with a short timeout per list.
- **A lookup error, a timeout or any answer other than `127.0.0.2` counts as "not listed"** for
  that list. It is logged and counted, and never defers or refuses mail.
- Both BRBL and SCBL list the peer: refuse in the SMTP session, before DATA, with a `5xx`
  naming the lists. The helper exits with a dedicated code, which the profile maps to
  `554 5.7.0 Listed by Barracuda BRBL; Listed by SpamCop SCBL`, and no cell is asked.
- One list: accept as normal and pass the hit to the cell's Rspamd as a fixed symbol per list
  (`KRT_RBL_BRBL`, `KRT_RBL_SPAMCOP`), weighted below the reject score. The hit travels in the
  gateway request that carries the message, never in a message header, and the cell never
  queries the lists itself (only the MX's registered resolver does). The cell's Rspamd module
  list (`scripts/rspamd/rspamd.conf`) stays without the `rbl` module.
- **Resolver.** The helper sends lookups only to `KYPOST_DNSBL_RESOLVER`, a literal loopback
  `IP:port` naming the host's Unbound (for example `127.0.0.1:53`; the MX uses host networking, so
  that is the host's loopback). It asks for A records only. Unset or `off` checks nothing (the
  single-install `docker-compose.mx.yml` sets `off`), and a malformed or non-loopback value stops
  the MX at start (`receiving dnsbl-check`).
- **Verdict cache (an optimisation only).** The helper keeps a host-local, bounded cache of
  verdicts: 1,024 fixed files under hashed keys (about 100 KiB in all), each expiring after
  5 minutes, with cleanup. Later `bind` calls of the same transaction reuse the first one's
  verdict, so many recipients don't multiply lookups. `accept` always does a fresh lookup. The
  cache is not the transaction-state owner that "Routing past one cell" needs; that stays a
  follow-up spec. Losing or clearing the cache only costs extra lookups.
- The step 3 KyPost work includes it (#919): a test that the generated profile has no
  `check.dnsbl` and maps the refusal, that the helper checks exactly these two zones, and helper
  tests for none, one, both, and a lookup error on each list and on both.

## 6. Ops

- **Scrape.** node_exporter on 9100 from the fleet monitor (already allowed). The generated
  Maddy profile configures no metrics endpoint today. Counters come from a node_exporter
  textfile collector that a small host timer writes. The timer parses the container's journald
  stream into counts only:
  - sessions in use and replies by class (2xx/4xx/5xx), from the proxy and helper log lines;
  - deferrals by cell;
  - container restarts and `memory.events` `oom_kill`.
  It writes no addresses, domains or IPs. The proxy keeps session counts but logs no admission
  or release events (`receiving_mx_proxy.go:137-162`). The step 3 KyPost PR adds one log line
  per admit, refuse and release, with counts only, plus a collector test that checks the
  counters against a scripted session run. Adding Maddy's own metrics endpoint later is a fork
  change, bound to loopback only.
- **External probe.** Once open, the fleet monitor's blackbox prober checks
  each MX host on port 25, by address and by each name it serves (`mx1.eu`, `mx2.eu`, `mx.eu`,
  `fb1.eu`), for the banner, STARTTLS, the served certificate's serial and days left. Before go it checks that 25 is **closed** (a regression alarm).
- **Delivery canary.** A banner proves the MX answers, not that mail arrives. Every 15 minutes,
  a canary sender on out1 (Owner decision 10) delivers one message to a canary mailbox in each
  active cell, alternating MX 1 and MX 2 by address. It speaks SMTP directly to the MX, not
  through out1's Postfix hold queue, so it needs out1's outbound 25 but not an open gateway. It
  holds no cell credential. The monitor checks through the cell's API that
  each message was imported within 10 minutes, and deletes it. Separate alerts cover the three
  failure points: SMTP connect (probe), cell admission (deferral rate by cell) and import
  (canary).
- **Alerts** (OPS-DIAG paging policy: page only on customer-facing breakage):

  | Signal | Route |
  |---|---|
  | Both MX hosts' SMTP probes failing (after go) | Page: no mail is being accepted |
  | One MX host's SMTP probe failing (after go) | Digest; page after 30 min (the region is down to one host) |
  | Port 25 answering before go | Page |
  | MX host unreachable | Digest, plus the probe page above when open |
  | Deferral rate for one cell above 20% for 15 min | Page: that cell is not receiving |
  | Canary not imported in a cell for 30 min | Page |
  | WireGuard handshake to a gateway node older than 180 s | Digest (the cell's other gateway node carries the mail) |
  | Both gateway nodes of a cell stale | Page |
  | SMTP certificate under 7 days | Page; 7–14 days digest |
  | Renewer run failed, or the MX refused a pulled certificate | Digest |
  | Gateway pin with under 14 days left (replica warning, RS:545-547) | Digest |
  | Container OOM kill or restart loop | Digest; page if it repeats within 15 min |
  | journald or disk above 85% | Page (existing `FleetDiskPressure`) |

- **Backups.** Nothing stateful. Rebuild runbook instead:
  - a new host from the pinned inventory, with every row of "Host provisioning" and its
    step 6 and step 8 checks;
  - `remote.json` and the Compose `.env` deployed from git (the release manifest and
    `mx/eu.remote.json`);
  - a new gateway key ("Key rotation, replacement and rebuild");
  - a new WireGuard key via `mesh add`;
  - the certificate re-issued at once, not on the timers: a new key and CSR on the new host;
    Usagi copies the CSR into the renewer's config and runs the renewer for that host now
    (`krotri-mx-renew --now <host>` over Usagi's SSH to the renewer host); then Usagi starts the
    MX's pull unit once (`systemctl start krotri-mx-cert-pull`) instead of waiting up to 6 hours;
  - the external probe confirms the new serial on every name.

  Target: under one hour from host creation to serving mail, including the forced renewal and
  pull. During it, the other MX accepts mail. The target is unproven until the staging drill.
- **Patching.** `unattended-upgrades` for security updates; reboots in the weekly maintenance
  slot (Tuesday 21:00–22:00 ET), one MX host at a time, so receiving doesn't pause. Use `NEEDRESTART_MODE=l` as on other fleet hosts.
- **Diagnostics.** Add the MX to ky-cells' `fleet-diag` inventory as its own target, with the same
  forced-command collector and redaction (OPS-DIAG "Collect and deliver").

## 7. Failure, DoS and threat model

### Failure modes

| Failure | Sender sees | Mail |
|---|---|---|
| One MX host down or rebooting | Connection refused or timeout; the sender tries the other MX | Nothing lost |
| Both MX hosts down | Connection refused or timeout; retry | Queued by senders; nothing lost |
| MX dies mid-transaction | Session drop, retry | A staged orphan in the cell, cleaned later (RX "Failure modes") |
| One gateway node of a cell down | Nothing if it was down before the request: the helper dials the other. Lost mid-request: `451` (`receiving_tls.go:581-632`) | Retried by the sender |
| A cell unreachable (both gateways, or its replicas) | `451` at `RCPT` for that cell's recipients only | Queued by senders |
| Cell lost after `RCPT` | `451` at DATA | Possibly stored twice on retry, never lost (RS:533-535) |
| Pin expired or revoked by mistake | `451` for that cell | Queued by senders |
| WireGuard PSK mismatch after a half-finished `mesh up` | That link carries nothing; `451` for that cell | Re-run `mesh up` (MESH "Failure modes") |
| Profile fetch fails | Nothing: the running profile stays (RS:593-596). At cold start, launch fails; past one cell, the routing table is local ("Routing past one cell" 4) | — |
| MX OOM | Sessions drop, container restarts | Senders retry |

### DoS

- **Connection floods** hit the profile's global and per-peer caps; excess connections close
  without an SMTP greeting (RS:718-724). Hetzner's network-level DDoS filtering sits in front.
  Two MX hosts in two sites remove the single point of failure for host faults. Whether they
  help against a volumetric attack is unmeasured: one that saturates both stops inbound mail
  until it ends, and senders queue.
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
| Compromised MX | Forge deliveries | Gateway protocol only (`bind`, `accept`, `held`, `config`, `feedback`; `receiving_serve.go:305`); cannot acknowledge, release or import (RX:560). Revoke per cell with `receiving gateway retire` | It can inject mail into every cell as a sender could, and spoof the peer IP it reports to `bind`, which sidesteps the probe budget. Mitigation: a per-gateway `bind` rate in each cell, independent of the reported peer IP (follow-up) |
| Compromised MX | Pivot into a cell | Port-scoped link: TCP 2600 to two relay nodes only; the relay's user can reach only the ready receiving pods on that port (nftables for the relay's user, kept current by the endpoint refresher; ky-cells #97); no `wg0` transit (MESH:108-118); no DB, object storage or HTTPS route | A bug in `receiving serve --tls` reachable after the pin check |
| Compromised gateway node in a cell | Reach the MX | MX `wg0` input admits established only | — |
| Stolen cell server key | Impersonate a cell to the MX | MX pins each cell's SPKI separately | — |
| Network observer | Read MX ↔ cell traffic | Hybrid TLS 1.3 inside WireGuard with a PSK (record-now-decrypt-later defence, MESH:10-24) | — |
| Operator | Read mail | Trusted, as in RX | — |

### What to keep, adapt or revert

**ky-cells #32 (merged)**

| Piece | Verdict | Why |
|---|---|---|
| `bootstrap.sh k3s` `email` role: the `<cell>-email-<loc>-<n>` name pattern, agent-only, the `30-ky-mx.yaml` taint and zone label | **Revert, after go** | The shared MX never joins k3s, and `heuc-email-hel1-1` doesn't match the pattern anyway. It's harmless while unused. Remove the role, `tests/email-bootstrap.sh`, its 6 bootstrap mutations and its text in `MESH.md`, `README` and `AGENTS.md` in one PR, once the shared MX is live. Until then it's a fallback for the in-cell plan. |
| The MX join steps in #32's body (`mesh add cells/heuc1.inv heuc1-email-hel1-1 …`, `bootstrap.sh k3s … agent`) | **Never run** | They would make the MX a same-cell peer of heuc1 (rejected in "Cell links", option C). |
| `ssh NAME ADDR` pinned routes | **Keep** | `cells/heuc-email-<site>.inv` uses one for the MX's IPv6 SSH. |
| IPv6 `admin` and the heuc1 `admin` /64 line | **Keep** | The MX inventory uses the same `admin` range. |
| `mesh firewall` / `mesh confirm` timed trials | **Keep** | Used for every MX firewall change after the first load. The first load uses the armed manual rollback ("Firewall model"). |
| heuc1 work-node routes | **Keep** | Unrelated to the MX. |
| Cross-cell `links` / `link` for the MX | **New (gap)** | #32 has nothing for it. Add the port-scoped link, a non-k3s `mx` host kind and the three-state `smtp` directive (Migration step 4). |

**ky-kubernetes #101 (held)**

| Piece | Verdict | Why |
|---|---|---|
| `kypost_mx.smtp_public`, `cell/apps/close-mx-smtp.sh`, the `check-cell-apps` port-25 guard, the k3s smtp test | **Close unmerged** | They guard an in-cell port-25 Service this design never renders. |
| HEUC1-BOOTSTRAP "MX node and receiving tier (planned, one window)" | **Void** | Replaced by this note's Migration. |
| PgBouncer `kypost` pool 52 → 60 (and `check-cell-db-sizing.py`) | **Adapt, with a new number** | The in-cell receiving tier stays, but 60 predates the signer. Two web pods with 8 + 8, the daemon with 17 and two receiving pods with 4 + 4 + 2 (the signer) make 69 at steady state on shared tables, and 60 with a schema per organization. The cap is 72, so an old receiving pod must be gone before its successor starts. |
| `--accept-job kypost` for the shared receiving flags (CN "Apply" step 5) | **Adapt** | Still needed to turn on `KYPOST_NATIVE_RECEIVING` / `KYPOST_RECEIVING_RSPAMD` with every replica stopped. |
| Receiving-tier render tied to `kypost_mx` | **Adapt** | New `kypost_receiving` block, independent of `kypost_mx`: the receiving tier, the signer, the gateway node list and ingress policy for the gateway nodes. The relay itself is a ky-cells host unit. Keep `kypost_mx` for self-run cells or remove it. |
| CN "Cell-exclusive addresses" (CN:181-186) | **Amend wording** | Still true for sending IPs, no longer for MX addresses. |

**Maddy image (status 17 Dec).**
- Busnes-app/maddy #1 (head `09a4c1db`), **open**: builds `kypost-maddy` from the fork's `krotri`
  branch, which is upstream **v0.9.5** unmodified (not 0.9.8, as an earlier draft of this note
  said). The binary is byte-identical to the 0.9.5 release the launcher already pins (sha256
  `6ea4b951…`). CI is green, Security cleared, Guide "No major issues detected". After merge it
  needs default branch `krotri` and a ruleset.
- ky-kubernetes #103 (head `ed3501ed`), **open**: the `engine` kind in `hosted/apps.json` and
  `hosted/build.sh`, so the hosted pipeline builds, proves and signs `kypost-maddy`. Security
  cleared, Guide no major issues, but it **conflicts with master** and has one failing check
  (`Postgres 17 refuses an 18 claim`, the KyMessages Postgres workflow). It needs a rebase after
  maddy #1 merges, then a `hosted-build.yml` qualification run.
- Still missing: **production-purpose provenance** in `hosted/build.sh` (prerequisite of step
  11), and the `admit.py --verify-only` mode.
- Consequence: because the bytes equal 0.9.5, the launcher's built-in hash already matches, and
  RS's actual-Maddy proofs and sizing measurements apply as they are. `KYPOST_MADDY_SHA256` is
  still added, so a future fork change needs no KyPost release. The `8gib` profile is still
  unqualified, so steps 9–10 still run.

**KyPost design docs.** RW W5 (two MX hosts per cell, `KY_CELLS` = that cell) no longer applies to hosted cells. On the shared MX, `KY_CELLS` names the own (production) cell.

## 8. Migration

Today nothing receives hosted mail: heuc1 renders `kypost_mx: null` and no receiving tier, and
`krotrimail.com` MX points at the owner's interim provider. Port 25 stays closed to the public until step 13. The only exception is the owner-approved, source-limited, timed qualification window in steps 9–10.

| # | Step | Who | Check |
|---|---|---|---|
| 1 | Approve this note (council, then owner) | Owner | — |
| 2 | Maddy fork artifact built, signed and admitted through the hosted pipeline (maddy #1, then ky-kubernetes #103) | Maddy worker | `admit.py --verify-only` passes; digest and SHA-256 in the pins file |
| 2a | Owner resources: the Floating IPv4 for MX 1 and its PTR; the challenge-only DNS zone and its scoped Cloudflare token (stored on the renewer host); the GHCR push identity for `krotri-mx-cert`; Barracuda BRBL registration of both MX hosts' addresses; the DNS records in "DNS" marked "before go" | Owner | Each exists; the token can edit only the challenge zone |
| 3 | KyPost PR: `docker-compose.mx-host.yml`, its compose check, `KYPOST_MADDY_SHA256` (hosted MX only) in place of the hard-coded hash; the read-only `receiving gateway list <id>` command (pins and expiry only) that resumable rotation needs; the proxy's admit, refuse and release log lines (counts only) and the collector test for the Ops counters; the DNS blocklist check and its scoring field ("DNS blocklists"); no feedback partition on a host without `--feedback`; a check that the fork binary's hash equals the 0.9.5 release (so RS's actual-Maddy proofs carry over; re-run them only if it differs) | KyPost | CI |
| 4 | ky-cells PRs: port-scoped links, a non-k3s `mx` host kind, the three-state `smtp` directive, `cells/heuc-email-<site>.inv`. The `gateway` host relay followed after step 4a (ky-cells #97) | ky-cells | `tests/run.sh`; `tests/mutate.sh` with new mutations: an unscoped MX link, 2600 from another peer, `smtp` open by default; `relay/test.sh mutate` for the relay |
| 4a | **Relay proof** on a disposable k3s with the cell's CNI and policies: the systemd relay against receiving pods on the gateway node and on another node, endpoint replacement, both gateways, and a real pinned `bind`/`accept` from a stand-in MX. It also shows which destinations are excluded (Cell links) | ky-kubernetes + ky-cells | Permitted and excluded destinations both shown. **Result (#121):** shown only with the ClusterIP + ready-endpoints filter and an endpoint refresher ("What the step 4a run showed"); the relay was then built to that ("The relay as built", ky-cells #97). Step 5 admits each gateway's flannel `.0/32` on 2600 |
| 4b | Renewer (ky-cells, C2) merged and deployed on docker.urlxl.us with its challenge-zone token and GHCR push identity. No MX is involved yet: the MX keys, CSRs and pull timer come in step 6 | ky-cells, then Usagi | The renewer's tests refuse a CSR outside its allowlist; the MX side refuses a certificate for another key, wrong names, a bad chain or an older expiry (test) |
| 5 | ky-kubernetes PR: the receiving tier without an in-cell MX, and ingress policy for the gateway nodes. The **receipt signer** goes from verification-only to signing (below). The DB budget is recomputed with the signer (69 of 72 on shared tables). Close #101 | ky-kubernetes | `test-check-cell-apps.sh`; `check-cell-db-sizing.py` counting the signer; the relay's k3s integration proof (Cell links) |
| 6 | Live, MX commissioning, on **each** MX host: `bootstrap.sh mx` and the other step 6 rows of "Host provisioning"; armed rollback, `mesh add` of the unlinked MX, drop `inet filter`, check, cancel, reboot check ("Firewall model"). Then **the gateway key**: pull the admitted KyPost image by digest and run `kypost-server receiving gateway keygen /kypost/mx/mx.key` in it with `KYPOST_MX_DIR` mounted (0600, uid 1000). It prints the key's pin; Usagi records the pin per host (pins are public; the key never leaves the host). Then **the SMTP certificate**: on each MX, generate the TLS key and CSR ("SMTP certificate" 1) and install the pull timer; Usagi copies both CSRs into the renewer's config, runs the renewer once for each host (`--now`), and starts each MX's pull unit once. Then, by timed trial, the links to two heuc1 gateway nodes per MX and their relay units | Usagi | `mesh status` OK; from the MX, every port on the gateway nodes but 2600 is refused; 25 closed from outside on IPv4 and IPv6; one recorded pin per MX host; each MX holds a valid certificate for exactly its names (needed by step 8); the step 6 checks in "Host provisioning" |
| 7 | Live, cell: render the receiving tier and signer; `receiving init`; keys; `--accept-job kypost` with every replica stopped (CN "Apply" step 5); then on one replica `receiving gateway server-pin` (creates the replicas' TLS key on first run) and `receiving gateway add heuc-email-hel1-1 <mx1 pin>` and `receiving gateway add heuc-email-nbg1-1 <mx2 pin>` with step 6's pins; `receiving gateway list <id>` shows each. Commit the server pin into `mx/eu.remote.json` (`server_pins`) before step 8. Feedback enrolment and reporters (option A) | Usagi | **Both** receiving replicas start (a hosted build refuses without the signer: `receiving_receipts.go:108-135`); a local fixture delivery has a receipt that verifies |
| 8 | Live, both MX hosts: deploy the pinned Compose project with port 25 closed (MX 1 with the feedback listener), `remote.json` generated from git with step 7's server pin, and `KYPOST_DNSBL_RESOLVER` set to the host Unbound's loopback address; the step 8 rows of "Host provisioning" | Usagi | MX logs show the profile fetched from the cell; generated profile matches the feedback option; relay positive checks (Cell links); the step 8 checks in "Host provisioning", including `receiving dnsbl-check` passing |
| 9–10 | **One timed qualification window**, owner-approved, **over Hetzner's private network** (owner, 17 Dec: Hetzner blocks outbound 25 from the load VMs until next month). The owner creates six short-lived cloud VMs in the MX hosts' own project, attached to a private network with the MX hosts, and deletes them after. The VMs send to the MX **private** addresses. Both MX hosts move to `qualify` with the VMs' private addresses as the only sources; the same `smtp_gate`, `meta time` expiry and expiry timer apply, and the window expires back to `closed`. The Hetzner Cloud Firewall's public port 25 stays closed throughout. MX 1 runs both Sizing configurations (its `qfb4` address is required before this window; owner, 18 Dec); MX 2 runs the mailbox one. Inside it: the qualification load (Sizing), then the functional checks (STARTTLS, delivery to a staging mailbox, cell outage drill, gateway revocation drill, canary search) | Owner approves; Usagi runs | Sizing pass criteria; each "before go" Test plan row; **before the load**, an allowed VM completes an SMTP greeting and STARTTLS on port 25 at each MX's private address, and a connection from an unlisted private address (the other MX host's private address, which is never a load source) is refused; a connection from the public side is refused during the window; after the window, port 25 at both the private and public addresses is closed |
| 10a | **Public-path re-check, next month** (once Hetzner allows outbound 25 from the load VMs): test traffic from public addresses to the public mailbox and feedback addresses, checking peer IP preservation on IPv4 and IPv6, per-peer limits (an IPv6 /64 counts as one peer; its /56 ceiling is under "Qualification") and the served certificates on every name, on both families. Before it, the forward-confirmed PTR check of "IPv6 records" passes for every MX name on IPv4 and IPv6. Receiving may open (step 13) on the private-network result before this runs. **If receiving is already open, both MX hosts stay in `open` and no state changes**: `open` already admits the test sources, and real senders keep flowing. **Only if 10a runs before step 13** does it use a timed `qualify` window, as in steps 9–10 | Owner approves; Usagi runs | Peer IP preservation and per-peer limit rows of the Test plan, on the public path; every MX address has a PTR to its own name that resolves back ("IPv6 records" 4); when run after go, the hosts' `smtp` state is `open` before, during and after, and the external probe never fails |
| 11 | Production cell: after the UAT wipe and rename to `eu-central-1`, redo the cell-side parts of steps 6–10 against it (links, steps 7–10). Results from heuc1 don't carry over | Usagi | Same checks |
| 12 | Role addresses: create postmaster@, abuse@ and the other role addresses the interim provider handles, as Krotri mailboxes or aliases. Lower the existing `krotrimail.com` MX TTL to 300. Wait at least twice the **old** TTL, and at least 48 h, before step 14 | Owner | Each exists; the old TTL read from public DNS before the change, and the new TTL visible |
| 13 | **Owner go**: open port 25 in `eu-cell-mail`, then `smtp open` on both hosts | Owner, then Usagi | External STARTTLS check on every name; served certificates; canary imports through each host. **If out1 can't send on 25 yet (O4)**, the canary is replaced by: the probe checks here, then at step 14 test messages the owner sends from mailboxes at three large providers to the canary mailbox, each seen imported and attributed to MX 1 or MX 2 in the transit logs. The canary alert stays muted until out1 runs it |
| 14 | DNS: MTA-STS `testing` and TLS-RPT, then the MX records for `mx1.eu` and `mx2.eu` (TTL 300) | Owner | Real external messages arrive through both hosts; TLS-RPT clean |
| 14a | **Customer activation gate.** No customer mailbox on `krotrimail.com` until (a) at least twice the new TTL has passed since step 14, and (b) external messages from at least three large providers have arrived through the new MX | Owner | Both conditions recorded |
| 15 | After two weeks with no rollback: MTA-STS `enforce`, raise the MX TTL | Owner | — |

**Sending (out1) in this sequence.** Receive and send are separate tracks that meet at the
cell. Send opens after receive (O6 after step 13), so replies, bounces and DMARC reports to
Krotri addresses have a working MX.

| # | Step | Who | When | Check |
|---|---|---|---|---|
| O1 | ky-cells: out1 SASL change (`gateway/render.py`, `gateway/test.sh`): Dovecot SASL with one hashed credential per linked cell (`kypost-<cell>`), relay and recipient restrictions `permit_sasl_authenticated, reject`, `smtpd_client_restrictions = permit_mynetworks, reject` kept; `local_header_rewrite_clients` empty and `disable_mime_output_conversion = yes` (#918's no-rewrite requirement). Listed in ky-kubernetes #120 | ky-cells PR (council) | Any time before O2 | `gateway/test.sh` end to end with KyPost's relay client: held while closed; no AUTH, a wrong password and an unlinked host refused; the listed mutations fail |
| O2 | Apply ky-cells #19's runbook to out1 with O1's render, **closed**, linked to heuc1 for a held rehearsal; the per-cell credential generated on Usagi, its hash sent to out1 over SSH stdin | Usagi | With steps 6–8 | GATEWAY.md apply checks; nothing answers on public 25/465 |
| O3 | heuc1: ky-kubernetes #120 rendered as `held-rehearsal` (dated, at most 14 days); a KyPost image with #918 (hosted relay signing), #834 and #835; the cell's outbound Rspamd (ky-kubernetes #41, `KYPOST_OUTBOUND_RSPAMD_URL`) and #835's settings; the relay profile saved through the admin API naming `out1.krotrimail.com:465` with the credential | Usagi | After step 7 | KyPost relays a message; out1 holds it; the held copy carries the cell's DKIM signature and is byte-unchanged by Postfix. Then delete held mail and `mesh remove` the heuc1 link |
| O4 | InterServer: outbound 25 unblocked and the mailing-only question answered (ticket AAP-932-96256) | Owner | Before O6; also gates the canary | Written answer recorded |
| O5 | Production cell: link out1 to it, render #120 `live`, save the relay profile with a new per-cell credential, and publish each sending domain's `kypost-*._domainkey` record from `GET /api/admin/mail-relay` | Usagi, owner for DNS | After step 11 | Records visible in public DNS |
| O6 | **Owner open** (GATEWAY.md step 9): purge held mail, `--open`, one send to a controlled outside receiver | Owner, then Usagi | After step 13 and O4–O5 | The receiver reports aligned `dkim=pass` and SPF pass, and sees 67.217.59.73 as the source; then the canary sender on out1 starts |

**DNS rollback, and when it stops being safe.** Before step 14a, rollback means restoring the
interim MX record. No customer mailbox exists yet, so nothing is lost. Senders follow the 300 s TTL,
and MTA-STS is still in `testing`, so cached policies don't block the old MX. **After the first
customer mailbox exists, never point MX back at the interim provider**, which would bounce that
customer's mail with a permanent error. Rollback is then: close the Hetzner firewall and set
`smtp closed`. Senders get no answer and queue for days while the problem is fixed. Mail already
answered `250` is committed in the cell and stays there. Never delete the cell's receiving
buffer. Once MTA-STS is in `enforce`, any MX change must first publish a policy that lists both
the old and new MX hosts, with a new `id`, and wait out the previous `max_age`.

**Receipt signer transition (step 5).** heuc1's bootstrap creates a verification-only receipt
schema, owned by a separate `NOLOGIN` role, and no signer (ky-kubernetes `docs/HEUC1-BOOTSTRAP.md`,
`cell/db-a/kypost-receipt-verify.sql`). Turning on signing is a separate operation. Settled on
28 Dec 2026:
- **Set-up.** The database administrator runs KyPost's `backend/internal/receipt/schema.sql`. The schema,
  its tables and functions belong to the `NOLOGIN` role `kypost_receipt_owner`. No KyPost process has the
  right to change them. It keeps existing verification keys.
- **Rights.** The signer role has no right on any table. It may execute three `SECURITY DEFINER` functions:
  `register_key`, `lease_key` and `maintain_keys`. The API keeps `SELECT` on `receipt_verify_keys` and
  nothing else.
- **One key per server.** Each receiving server makes its own key and keeps it in memory only
  (`docs/superpowers/specs/2026-12-10-spam-reporting-design.md`), so a cell needs no shared volume and
  the two pods may run on any two nodes. Several keys are active side by side; starting, ending or
  revoking one doesn't touch another.
- **End of a key.** Every signature records its time with the key in the same transaction. A key whose
  10-minute lease ran out is ended with exactly that time as its cutoff, so nothing depends on a goodbye.
  A key that a check is using ends up to 10 minutes later, but signs nothing in between.
  A slow server keeps its key while it renews. Renewing and signing need a secret that only the key's own
  process has: the key ID is a hash of it and the public key. So one server can't keep another's key alive,
  even with the same database login. A server whose key has ended can't sign with it, and
  answers `451` until it has registered a new one.
- **Revoking against a taken-over server.** Revoking alone stops nothing, because the server registers a new
  key. `contain_signers`, for the administrator only, blocks registering and revokes all keys but the
  trusted server's, which goes on signing. Changing the passwords and repeating the set-up follow later.
- **Limits.** At most 64 keys that never signed and 50,000 in all. Of the first the
  oldest go; of all, revoked keys and then those that signed for the shortest time. So neither a crash loop nor
  a taken-over server fills the table, keeps another server out or pushes out its long-used keys. A key in
  its first minutes can still go while the table is full; its server then registers again.
  Cleaning up and containing handle at most 1,000 keys a call, so a flood blocks neither.
- **Restore.** A server whose key is missing in the restored copy registers again by itself.

Acceptance covers first initialization, a restart with a new key, a receiving pod replaced on
another node, and a receipt from before the restart that still verifies. This transition is a
prerequisite for the receiving tier in any cell, shared MX or not.

**Production cell.** heuc1 runs UAT under `uat-1`. The owner plans to wipe it and name the live
cell `eu-central-1` (code `a`). Steps 6–10 rehearse on heuc1 with staging domains. Step 11 redoes
the cell-side steps (links, receiving tier and signer, enrolment, the qualification window) on
the production cell. The MX itself is already commissioned and is not commissioned again.
Steps 12–15 run on the production cell only.

## Sending at launch: the outbound gateway (out1)

Launch needs send as well as receive (owner, 17 Dec). Outbound user mail leaves through **out1**
(InterServer, 67.217.59.73, `out1.krotrimail.com`). Its plan, renderer, test and apply runbook
are ky-cells #19 (merged 5 Dec), `docs/GATEWAY.md`: a closed-by-default Postfix relay that
listens only on its `wg0` address (implicit TLS 465), relays only for one linked cell, and holds
every message until the owner opens it. **It has never been applied.**

What it needs to go live (GATEWAY.md "Before it can open", with status on 17 Dec):

1. **Outbound controls live in the cell:** the Rspamd scanner (ky-kubernetes #41) with
   `KYPOST_OUTBOUND_RSPAMD_URL`, #835's per-cell recipient ceiling and alerts, and a KyPost image
   with #834 and #835. Checked at apply time.
2. **DKIM: option (a), KyPost #918.** Hosted cells sign relay-profile mail with each sending
   domain's own key before the relay session opens, so keys stay in the cell; a missing key is a
   `451` before any dial. out1 must not rewrite headers or MIME (Migration O1).
3. **Cell wiring and SMTP AUTH (ky-kubernetes #120):** a KyPost-only NetworkPolicy to out1's
   pinned `wg0` `/32` on 465 and a `hostAliases` entry for `out1.krotrimail.com`, with
   `held-rehearsal` and `live` modes. KyPost's relay profile keeps its mandatory AUTH, so out1
   gains Dovecot SASL with one credential per linked cell (Migration O1).
4. **InterServer:** outbound 25 unblocked and the mailing-only question answered (ticket
   AAP-932-96256, filed 4 Dec; confirm the outcome with the owner). PTR is set.
5. **DNS:** `out1.krotrimail.com` A and `krotrimail.com` SPF `ip4:67.217.59.73` exist (4 Dec).
   DMARC stays as is until DKIM alignment is proven.
6. **Apply** (GATEWAY.md "Apply", from Usagi): Migration O1–O6. The renderer refuses a gateway
   linked to two cells, so the heuc1 rehearsal is unlinked before the production cell is linked.
7. **Certificate** for the 465 listener: the CSR/renewer/pull pattern above.

The canary sender (Owner decision 10) also runs on out1, outside Postfix (Ops).

**Monitoring out1.** The fleet monitor's SMTP probe agent runs on out1 and is scraped on out1's
IPv4, 67.217.59.73, port 9100, over the monitor's mutual TLS (ky-cells #36). out1's mesh
inventory therefore carries a `monitor` line naming the fleet monitor's address, so the rendered
firewall admits 9100 from that address only.

## Sizing

- **Profile:** `8gib`, 24 sessions / 4 per peer, 2,250 / 225 transactions a minute, 6 GiB no-swap
  limit (RS:711). With a feedback listener it splits into 18/3 mailbox and 6/1 feedback sessions
  (RS:718-728). It is **unqualified** (RS:751-758). The fork's binary is byte-identical to Maddy 0.9.5
  (maddy #1), so earlier 0.9.5 measurements apply, but the profile still needs qualifying.
- **Qualification (Migration steps 9–10)** runs on both MX hosts, without k3s, through the real
  helper and a real cell over WireGuard, on the fork binary. The load arrives over Hetzner's
  private network (owner, 17 Dec). That proves capacity and the gates; what the private path
  can't show (public peer addresses on both families, the public certificates) is re-checked on
  the public path next month (step 10a). The per-peer cap counts an IPv4
  address or an IPv6 /64 as one peer (`mxPeer` in `receiving_mx_proxy.go`), so the load comes from
  **six distinct effective peers**: six IPv4 addresses or six different /64s (Owner decision 5).
  **Known ceiling:** a sender holding a delegated /56 can open up to 256 /64 budgets (a /48,
  65,536), bounded only by the host's global session ceiling. The upgrade path is a second,
  aggregate cap per /56 or /48 beside the /64 one.
  Two configurations:
  1. mailbox only: 24 concurrent 24 MiB messages, 4 per peer;
  2. mailbox plus feedback (option A only):
     - 18 concurrent 24 MiB mailbox messages, 3 per peer;
     - 6 concurrent 256 KiB feedback reports, 1 per peer;
     - a mixed run at the partitioned rates, 203 mailbox and 22 feedback transactions a minute
       per peer (RS:718-728).
- **Pass criteria:**
  - container `memory.peak` at most 80% of 6 GiB;
  - `memory.events` `oom` and `oom_kill` at 0;
  - every message either `250` or a temporary failure, with no permanent failure for valid
    mail;
  - deferrals below 1% under the session cap;
  - p95 time from end of DATA to `250` under 5 s.
  If a criterion fails, don't raise the memory limit or edit the limits by hand. The profile's
  limits are exact and validated (`receiving_config.go:143-165`). Lowering them needs a reviewed
  KyPost change to the `8gib` profile, followed by a new qualification.
- **Throughput and CPU** are acceptance criteria above, not assumptions. Launch traffic is
  expected to be far below the transaction cap.
- **When to grow:** add a third MX in the region when sustained session use on either host
  passes 50%.

## Test plan

| Test | Where | When | Proves |
|---|---|---|---|
| Standalone host-network Compose check | KyPost CI | PR | No `ports:`, host network, listen addresses set, limits match the profile, Maddy hash required |
| Fork binary equals 0.9.5 | KyPost (step 3) | PR | The pinned hash equals the 0.9.5 release, so RS's actual-Maddy proofs carry over; a different hash requires re-running them |
| `receiving gateway list` | KyPost (step 3) | PR | Lists an ID's live pins and expiry, read-only; prints no keys; refuses on a non-hosted install |
| Proxy session events and collector | KyPost (step 3) | PR | A scripted run of admits, refusals and releases gives the expected counters; no address, domain or IP appears in the output |
| Direct-port drop | ky-cells (step 4) | PR | In `qualify` and `open`, direct connections to 2525/2526 are dropped on both families; a mutation without `ct original proto-dst 25` fails |
| Port-scoped link and relay mutations | ky-cells `tests/mutate.sh`, `relay/test.sh mutate` | PR | MX link admits only TCP 2600 to gateway nodes; unscoped MX link refused; `smtp` never open by default; a relay with one of its protections removed fails |
| Receiving tier with signer | ky-kubernetes render checks | PR | Signer role and pool rendered; DB sizing counts them |
| Existing routing tests | KyPost `TestCrossCell*`, `TestRelayCodeTable*` | PR | Unchanged MH10 routing |
| Relay proof | ky-kubernetes #121 (step 4a), CI | PR | Passed twice on Major on 17 Dec with the ClusterIP + ready endpoints filter (and in #121's CI job); the pod-range filter and pod range plus ClusterIP fail it |
| Endpoint refresher | ky-cells `relay/test.sh` in CI; `relay/test-k3s.sh` by hand | PR | The set follows EndpointSlice changes without a relay restart; a new pod is refused until listed; a removed endpoint goes with the next answer; without an answer the set is empty after 60 s |
| Relay isolation | Live, step 8 | Before go | From the MX only 2600 answers; from the relay unit, pg-router, API pods, KyIdentity and the internet are unreachable; the live set equals the ready endpoints; receiving pods on both nodes and after endpoint replacement are reachable |
| out1 held rehearsal and open | Migration O3, O6 | Before send opens | Held copy signed and unchanged; at open, aligned `dkim=pass` and the expected source IP at an outside receiver |
| Signer and receipts | Live, step 7 | Before go | Both replicas start; receipts verify |
| Open state survives a re-check | Staging (ky-cells tests and a staging MX) | Before go | Sequence `open` → 10a-style public re-check → any `qualify` expiry timer firing: an unrelated SMTP sender connects and gets a greeting the whole time; applying a `qualify` ruleset on a host whose live ruleset is `open` is refused by the host; a `qualify` window entered from `closed` expires back to `closed` |
| Closed-port regression | Fleet monitor | Always, until go | 25 closed on IPv4 and IPv6 |
| Qualification load, mailbox configuration | Step 9 | Before go | Sizing pass criteria |
| Qualification load, feedback configuration | Step 9 (MX 1, at `qfb4`) | Before go | Sizing pass criteria |
| Peer IP preservation, private path | Step 10 | Before go | Rspamd and the probe budget see the sender's private IPv4 address (Hetzner private networks are IPv4 only) |
| Peer IP preservation, public path | Step 10a | Before go if 10a runs before step 13; otherwise at 10a, under the owner's accepted residual risk (Owner decision 5) | Rspamd and the probe budget see the sender's public address on IPv4 and IPv6 |
| MX PTR, both families | Owner ("IPv6 records" 2), then step 10a | Before each AAAA (and A) is published, and at 10a | Every address of every MX name has a PTR naming that host's own name, which resolves back to it |
| Feedback listener, private path | Step 10 (option A, MX 1 at `qfb4`) | Before go | Feedback addresses reach only the feedback listener, and mailbox addresses only the mailbox one, at the private addresses; mixed recipient lists refused |
| Feedback listener, public path | Step 10a (if option A) | Before go if 10a runs before step 13; otherwise at 10a, under the owner's accepted residual risk (Owner decision 5) | The same separation on IPv4 and IPv6 at the public addresses |
| Cell outage drill | Step 10 | Before go | Stopping the cell's receiving tier gives `451` at `RCPT`; recovery delivers the retry |
| Gateway revocation drill | Step 10 | Before go | `receiving gateway revoke` cuts the MX off on the next connection (RS:549) |
| No mail at rest | Step 10, then quarterly | Before go | Canary search finds nothing after normal runs, `SIGKILL` and OOM |
| Rebuild drill | Staging | Before go | Rebuild under one hour with routine-rotation enrolment, including a new CSR, the forced renewer run and a manual pull; the probe sees the new serial within the hour |
| Certificate renewal | ky-cells (step 4b), then staging | PR, then before go | The MX refuses a certificate for another key, extra or missing names, a bad chain or an older expiry; after a real renewal each host serves the new serial |
| DNS blocklists | KyPost (step 3), then step 10 | PR, then before go | The helper checks exactly BRBL and SCBL and Maddy runs no `check.dnsbl`; a peer on both is refused before DATA; on one, the cell sees the symbol; on neither, or on a lookup error, nothing changes |
| Production re-run | Step 11 | Before go | Steps 6–10 pass on the production cell |
| External acceptance | Steps 13–14 | At go | STARTTLS, certificate, MTA-STS fetch, TLS-RPT, canary (or its step 13 stand-in) |
| Second-cell routing | KyPost, follow-up spec | Before a second production cell | Domain table from `remote.json`; cold start with one cell down; transaction state owner behaviour |

## Owner decisions (17 Dec)

1. **Second MX:** yes. `heuc-email-nbg1-1` (CX33, nbg1), at equal MX preference.
2. **Feedback listener:** option A approved, a Floating IPv4 plus a second IPv6 on MX 1 (a new
   paid resource).
3. **Rehearsal:** on heuc1 first, then redone on the production cell (steps 6–11).
4. **Names and renewal:** `mx1.eu.krotrimail.com` (MX 1), `mx2.eu.krotrimail.com` (MX 2), the
   pooled `mx.eu.krotrimail.com` (both hosts; what custom-domain customers use) and
   `fb1.eu.krotrimail.com` (the feedback listener). `krotrimail.com` MX names `mx1.eu` and
   `mx2.eu` at equal preference. Future regions get `*.us.krotrimail.com` and so on; the region
   is the residency boundary. Certificate renewal runs on a fleet server (docker.urlxl.us), not
   Usagi, with no SSH from the renewer into the MX and no DNS credential on the MX ("SMTP
   certificate").
5. **Qualification window:** approved (17 Dec: run over Hetzner's private network now, receiving
   may open on that result, and a public-path check repeats next month; step 10a). **Accepted
   residual risk:** if receiving opens before 10a, the IPv6 path (per-peer `/64` aggregation and
   IPv6 peer-IP preservation) and the public-path feedback separation are first exercised at 10a,
   after real mail flows. The owner accepted this on 17 Dec ("Internal test now, public later");
   10a's checks are then post-go checks, not gates for step 13. The window uses six
   short-lived cloud VMs as load sources, deleted
   after the window. Port 25 admits only them during the window.
6. **Outbound HTTPS from the MX:** the package mirror and GHCR only, always on.
7. **Disk encryption:** none.
8. **DNS blocklists:** free lists at launch: Barracuda BRBL and SpamCop, scored, with a reject
   only when both agree ("DNS blocklists").
9. **One cell per transaction:** the direction is approved; the build is a follow-up spec. The
   second production cell stays gated until that design is qualified.
10. **Canary sender:** runs on the outbound gateway, out1.
11. **The k3s `email` role in ky-cells:** kept until the shared MX is live, then reverted.

## Residual risks

- Two hosts receive all of a region's hosted mail; a volumetric attack on both stops inbound
  mail until it ends.
- The feedback listener (`fb1`) has one host.
- The renewer host can obtain certificates for the MX names (not keys); CAA limits issuance to its
  ACME account.
- A compromised MX sees every cell's inbound mail in transit and can inject into every cell.
- The probe budget multiplies with cells.
- The `8gib` profile is unqualified until step 9.
- `receiving serve --tls` is now reachable from outside its cell (through the pinned handshake);
  its pre-auth surface matters more than before.
