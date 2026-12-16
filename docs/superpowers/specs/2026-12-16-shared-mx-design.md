# Shared MX outside the cells, design

Date: 2026-12-16. Status: proposed, revised after council rounds 1–3, for council and owner approval. Design only: nothing here is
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
   `wg0` address, through a systemd relay limited to the cell's pod range. Narrowing that to the receiving pods is an open requirement, settled by a k3s proof before the relay is built. The MX's gateway key
   is enrolled in each cell (RS:520-523).
3. **Route as MH10 already does, and keep the MX stateless when a cell is down.** A cell that
   cannot bind answers `451` at `RCPT TO`; the sender's MTA does the queueing. No spool on the
   MX. Launch has one production cell, so launch needs no routing code change.
4. **Data at rest is the TLS key, the gateway key, the WireGuard key, a read-only GHCR pull
   token and 30 days of transit logs.** Nothing else.
5. **Port 25 is governed by the host firewall and the Hetzner Cloud Firewall, both closed until
   go.** The SMTP feedback listener needs a second public destination. Host networking removes the Docker DNAT bypass that made the host firewall useless for
   port 25 in the in-cell plan (MESH:141-144, HB #101 "Why the render, not the firewall").
6. **Nothing to back up.** Rebuild from git plus fresh keys. Monitor it from the fleet monitor.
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
| **A (recommended)** | A second public destination per family: a Hetzner Floating IPv4 assigned to the MX, plus a second address from the server's own IPv6 /64. The proxy runs `--feedback [::]:2526`. nftables redirects 25 to 2526 when `ct original daddr` is a feedback address, and to 2525 otherwise. `fb` MX records name `fb1.krotrimail.com`, which resolves to the feedback addresses only. | Keeps RS's bounded, separate intake (320 KiB, ¼ of sessions). Dual-stack. No code change. | A Floating IP is a new paid cloud resource and needs owner approval. |
| B | Defer SMTP feedback. Collectors use the HTTPS endpoint, with the same report authentication and size bounds (RS:678-679). DSNs for outbound mail wait. | Nothing new to buy | DSN bounces of outbound mail have nowhere to go, so outbound launch must wait for feedback. |

Turning on the proxy's `--feedback` flag only opens a TCP listener. Maddy's feedback socket and
its resource partition are generated only when the cell's replica returns a feedback domain
(`receiving_config.go:278-323`). That needs the cell's per-cell feedback enrolment
(`tenancy/feedback.go:34-51`, DIRECT_DELIVERY.md "Hosted per-cell enrollment" at
DIRECT_DELIVERY.md:254-270) and configured reporters (`receiving_feedback.go:63-71`). Under
option A, those are prerequisites in Migration step 7. Acceptance checks:
- the generated profile has both listeners;
- the SMTP certificate covers `mx1` and `fb1`;
- the certificate served on both destinations is that certificate.

Under option B, the profile has no feedback listener, and feedback qualification is skipped.
The listener fetches only its own cell's feedback domain (RS:637-642). Serving a second cell's
`<code>.fb.krotrimail.com` needs a code change ("Routing past one cell"). With a
feedback listener, the `8gib` profile splits into 18/3 mailbox and 6/1 feedback sessions
(RS:718-728). Qualification covers both splits (Sizing).

### Image pinning and admission without Kubernetes

- **Release manifest in git.** A new ky-cells file `mx/heuc-email.pins` holds one release unit,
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

### Updates and rollback

- **Update:** admit the new digest, `docker compose pull`, then `up -d`. The container stops
  with a 45 s grace (`docker-compose.mx.yml:71`); in-flight sessions finish or drop before
  `250`, and senders retry. With one MX this is a short gap in acceptance, not a loss.
- **Order** (RS:536-538): upgrade every cell's receiving replicas first, then the MX; the
  profile regenerates from the updated helper.
- **Rollback:** revert the pins commit. The previous release unit (both digests and the hash)
  is re-admitted and redeployed with `up -d`. The MX holds nothing, so no data migration is
  involved.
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
  | **systemd service on the gateway node (recommended)** | `systemd-socket-proxyd` behind a `.socket` bound to the node's `wg0` IP:2600, with `DynamicUser=` and no capabilities. Kernel-enforced address filters per unit (below). It's installed by ky-cells `bootstrap.sh` for hosts marked `gateway` in the inventory. | The egress limit doesn't depend on Kubernetes policy, which can't identify host-network processes (CN:1480-1488). No Pod Security exception is needed. | One more host unit outside the render. Its filters must follow the cell's pod range. |
  | Host-network Kubernetes workload | Everything in the render | NetworkPolicy can't restrict a host-network pod's egress or tell it apart from other host processes (CN:880-888, CN:1480-1488). The namespace's Pod Security level must admit `hostNetwork`, which widens what else could be admitted. |

  **Address filters, and where DNAT happens.** kube-proxy translates the Service ClusterIP to a
  pod address in `OUTPUT`/`POSTROUTING`. That's before systemd's cgroup egress filter runs, so
  the filter sees the **pod** address, not the ClusterIP. A filter that allows only the
  ClusterIP would block the relay's own traffic. The filters are therefore:
  - **`.socket` unit** (applies to the inherited listening socket and its accepted connections):
    `IPAddressDeny=any`, `IPAddressAllow=` the MX's `wg0` `/32`.
  - **`.service` unit** (applies to the sockets the proxy creates):
    `IPAddressDeny=any`, `IPAddressAllow=` the cell's pod CIDR.
    The proxy connects to the receiving ClusterIP, and kube-proxy picks a pod.

  This bounds the relay to "pods of this cell", not "the receiving pods". **Narrowing it to the
  receiving pods is an open architecture requirement, not something this note can claim.** The
  cell's own docs say NetworkPolicy can't reliably separate host-originated traffic
  (CN:1480-1488), so other pods' ingress policies can't be counted on to refuse the relay.
  Candidate ways to meet the requirement, to be settled by the proof below:
  - a per-unit nftables `output` rule on the gateway node, matched on the relay's cgroup
    (`socket cgroupv2`), that admits only the receiving pods' addresses. The address list comes
    from the receiving Endpoints and is refreshed when they change;
  - fixed pod addresses for the two receiving pods, if the cell's CNI supports it, so the
    `.service` filter can name them;
  - accepting pod-range scope, with the pin check as the only further control. Only the owner
    can accept that, after the proof.

  On the cell side, `kypost-receiving-ingress` (CN:175-179) must admit the gateway nodes'
  addresses as seen by the pod. That admits **any** process on those two nodes, and the policy
  can't separate them (CN:1480-1488). Two controls cover that:
  - `receiving serve --tls` refuses any client whose key isn't an enrolled gateway pin, before
    reading a frame (`receiving_tls.go:365-402`);
  - only the two gateway nodes are widened, never every node.

  **The relay's datapath and isolation are unproven.** Approving this note doesn't approve
  building the relay. A real k3s integration proof (Migration step 4a) must first show the
  **permitted** destinations (receiving pods) and the **excluded** ones: other app pods,
  pg-router and the API, on the same node and on other nodes. If it can't show both, the relay
  design is revised and re-reviewed before any implementation PR. The proof covers:
  - receiving pods both on the gateway node and on another node;
  - an endpoint replacement during a run;
  - both gateways;
  - a real pinned `bind` and `accept` from a stand-in MX.
  - Rejected: a NodePort or DNAT on the gateway node. It goes through the forward chain into
    `cni0`, which the mesh drops for cross-cell peers by design. Opening that would be a bigger
    change to a security boundary than a local relay.
  - Verification (after the receiving tier is up, Migration step 8):
    - from the MX, `<gateway wg_ip>:2600` completes a pinned handshake, and every other port on
      the gateway node is refused;
    - from the relay's unit, pg-router, the API pods and the public internet are unreachable;
    - a mutation that drops `IPAddressDeny` fails the test.
- **Egress least privilege on the MX.** nftables `output` allows: `wg0` to the gateway nodes'
  `/32`s on TCP 2600; DNS to the configured resolvers; NTP; HTTPS to the package mirror and
  GHCR only during an update window (or always, if the owner prefers simplicity: Owner
  question 6). **No outbound TCP 25, 465 or 587**: the MX never sends mail, and Maddy's profile
  has no remote delivery target. That also makes backscatter impossible.

### Mutual authentication

Keep the existing pinned hybrid mTLS: RS:500-516, plus the client side in
`backend/internal/app/receiving_tls.go:568` (`pinVerifiedClientTLS`, TLS 1.3 hybrid only) and
the server side in `receiving_tls.go:365-402`. The MX checks each cell's `server_pins`; each cell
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
5. In git: add the cell to `cells` in ky-cells `mx/heuc-email.remote.json`, with its gateway
   addresses (`<wg_ip>:2600`, both nodes) and its `server-pin`. Deploy it and restart the MX,
   which re-reads the remote file at start.
6. Before the second **production** cell: the code changes in "Routing past one cell".

Removing a cell: retire the MX's ID in that cell, drop it from `remote.json`, remove the links.

### Key rotation, replacement and rebuild

The gateway ID `heuc-email-hel1-1` is one physical MX. Pins last 90 days, and each ID has at
most two live pins (RS:543-548).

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
replaces that requirement **only** if the owner approves it explicitly (Owner question 9). It
also needs its own design first. Maddy runs `bind` once per recipient as a separate process
(`receiving_serve.go:28-32`), and the helper holds no state between them
(`receiving_config.go:255-284`). So "the first accepted recipient's cell", the per-cell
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
| `remote.json` | `KYPOST_MX_DIR`, 0600, uid 1000 | Replaced on every deploy | **Generated, not host state.** It holds no secret: the key's path, each cell's gateway addresses and server pins, the relay domain and the reviewed domain table. Its source is git: ky-cells `mx/heuc-email.remote.json`, committed with the pins. The deploy script copies it in; a rebuild gets it the same way. |
| SMTP TLS key and certificate | `KYPOST_RECEIVING_TLS_DIR`, 0600 | Until renewal | See DNS for issuance. |
| WireGuard private key, PSKs | `/etc/wireguard/wg0.conf`, 0600 | Monthly PSK rotation (MESH:3-8) | Key never leaves the host. |
| Transit logs (Maddy, helper) | journald | **30 days**, rolling | The owner's accepted exception for mail-transit logs (root `AGENTS.md`, "Hosted Krotri logging & IP privacy", exception 2). Raw peer IPs are allowed here only. |
| GHCR pull token | Docker credential store, 0600, root | Until the owner rotates it | `read:packages` only. Used only during updates. |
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
- **Disk encryption (Owner question 7).** The disk holds the keys above and 30 days of transit
  metadata. Full-disk encryption on a cloud VM protects against a lost or recycled provider disk,
  but only if the unlock key isn't stored on the same VM. That would need a remote unlock at
  every boot (for example Tang or SSH-in-initramfs from Usagi), which delays recovery after any
  reboot. Recommended: no full-disk encryption at launch. Revisit if the transit-log exception is
  ever widened.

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
     - `qualify <source set>`: accept rules limited to the named load sources, with an expiry
       timer that returns to `closed`.
     - `open`: accept rules for any source.
   The rendered ruleset is validated by `nft -c` in ky-cells tests. Acceptance runs on both
   families, and in the `qualify` and `open` states it also checks that a **direct**
   connection to 2525 and to 2526 on each public address is dropped. A ky-cells mutation that
   removes the `ct original proto-dst 25` match must fail that test. Everything else stays as today: SSH from the owner network, UDP 51820 from linked
   gateway nodes only, and 9100 from the monitor.

The host firewall moves from the hand-written `/etc/nftables.conf` to ky-cells' generated
`table inet ky_mesh`. A new per-host `smtp` directive (`closed`, `qualify` or `open`, defined above) makes opening and
closing port 25 a reviewed inventory change. The timed trial (`mesh firewall INV NAME 600`,
MESH:119-134) only works once a managed ruleset exists (ky-cells `host/ky-mesh-host:57-80`), so
the first load is different (Migration step 6). **Commissioning the MX is separate from linking
cells.** The first load uses `cells/heuc-email.inv` with no `links` line, so `mesh add`'s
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

All mail and app records stay DNS-only on Cloudflare. Names below are recommendations
(Owner question 4).

| Record | Value | When |
|---|---|---|
| `mx1.krotrimail.com` A / AAAA | 5.222.125.141 / 2a01:4f9:c015:1a53::1 | Before go (harmless without MX) |
| PTR for both addresses | `mx1.krotrimail.com` (Hetzner console) | Before go |
| `krotrimail.com` MX | `10 mx1.krotrimail.com` (and `10 mx2…` with a second host) | At go, after the live check |
| Relay domain (`kpamail.com`) MX | Same MX hosts | When masked addresses launch |
| `fb1.krotrimail.com` A / AAAA, PTR | The feedback addresses only (Floating IPv4, second IPv6), never the mailbox ones | Before go, if feedback option A |
| `<code>.fb.krotrimail.com` MX | `10 fb1.krotrimail.com` | When that cell's feedback goes live |
| SPF, `krotrimail.com` | Unchanged: it describes **senders** (the outbound gateway). The MX never sends, so it is not in SPF. | — |
| SPF for `mx1.krotrimail.com` | `v=spf1 -all` (the host never sends; stops HELO-name abuse) | Before go |
| DMARC, `krotrimail.com` | Keep today's policy; move to `p=reject` once outbound DKIM alignment is proven (outbound plan, not this note). | — |
| MTA-STS | `_mta-sts.krotrimail.com` TXT `v=STSv1; id=<date>` and `https://mta-sts.krotrimail.com/.well-known/mta-sts.txt` with `mode: testing`, `mx: mx1.krotrimail.com`, `max_age: 86400`. After two weeks of clean TLS reports: `mode: enforce`, `max_age: 1209600`. | At go |
| TLS-RPT | `_smtp._tls.krotrimail.com` TXT `v=TLSRPTv1; rua=mailto:tls-reports@krotrimail.com` | At go |
| DANE | Not possible while the zone is on Cloudflare without DNSSEC; revisit if DNSSEC is enabled. | — |

The MTA-STS policy file is static. Serve it from the site's static hosting rather than from a
cell, so an outage of a cell does not break policy fetches for every cell. Its certificate must
cover `mta-sts.krotrimail.com`.

**SMTP certificate.** The MX has no port 80 or 443 open, so ACME uses DNS-01 against
Cloudflare, with a token scoped to the `_acme-challenge` names of the MX hostnames only. Renew on
Usagi and push the certificate over SSH, so the MX holds no DNS credential (Owner question 4).
The launcher restarts Maddy only when the generated profile changes
(`scripts/start-receiving.sh:92-100`). The certificate paths don't change on renewal
(`receiving_config.go:341-347`), so renewal must restart the container (`docker compose
restart`, a 45 s acceptance gap). Then the external probe confirms that the **served**
certificate's serial matches the new one. Alert thresholds are in Ops (digest at 7–14 days,
page under 7).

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
already accepts. DNS blocklists at connect time are not recommended at launch: Spamhaus
requires a paid feed for commercial use, and Rspamd already scores in the cell (Owner
question 8).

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
  `mx1.krotrimail.com:25` for the banner, STARTTLS, the served certificate's serial and days
  left. Before go it checks that 25 is **closed** (a regression alarm).
- **Delivery canary.** A banner proves the MX answers, not that mail arrives. Every 15 minutes,
  a canary sender delivers one message to a canary mailbox in each active cell. The sender is
  any host with outbound 25 (Owner question 10). The monitor checks through the cell's API that
  each message was imported within 10 minutes, and deletes it. Separate alerts cover the three
  failure points: SMTP connect (probe), cell admission (deferral rate by cell) and import
  (canary).
- **Alerts** (OPS-DIAG paging policy: page only on customer-facing breakage):

  | Signal | Route |
  |---|---|
  | MX SMTP probe failing (after go) | Page: no mail is being accepted |
  | Port 25 answering before go | Page |
  | MX host unreachable | Digest, plus the probe page above when open |
  | Deferral rate for one cell above 20% for 15 min | Page: that cell is not receiving |
  | Canary not imported in a cell for 30 min | Page |
  | WireGuard handshake to a gateway node older than 180 s | Digest (the cell's other gateway node carries the mail) |
  | Both gateway nodes of a cell stale | Page |
  | SMTP certificate under 7 days | Page; 7–14 days digest |
  | Gateway pin with under 14 days left (replica warning, RS:545-547) | Digest |
  | Container OOM kill or restart loop | Digest; page if it repeats within 15 min |
  | journald or disk above 85% | Page (existing `FleetDiskPressure`) |

- **Backups.** Nothing stateful. Rebuild runbook instead:
  - a new host from the pinned inventory;
  - `remote.json` and the Compose `.env` deployed from git (the release manifest and
    `mx/heuc-email.remote.json`);
  - a new gateway key ("Key rotation, replacement and rebuild");
  - a new WireGuard key via `mesh add`;
  - the certificate re-issued. Target: under one hour, during which senders queue. The target is
  unproven until the staging drill.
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
  The MX is one host: a sustained volumetric attack stops all inbound mail until it ends, and
  senders queue. A second MX in another site removes the single point of failure for host
  faults. Whether it helps against a volumetric attack is unmeasured (Owner question 1).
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
| Compromised MX | Pivot into a cell | Port-scoped link: TCP 2600 to two relay nodes only; the relay unit can reach only the cell's pod range (systemd `IPAddressAllow`); narrowing to the receiving pods is open until the step 4a proof; no `wg0` transit (MESH:108-118); no DB, object storage or HTTPS route | A bug in `receiving serve --tls` reachable after the pin check |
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
| `ssh NAME ADDR` pinned routes | **Keep** | `cells/heuc-email.inv` uses one for the MX's IPv6 SSH. |
| IPv6 `admin` and the heuc1 `admin` /64 line | **Keep** | The MX inventory uses the same `admin` range. |
| `mesh firewall` / `mesh confirm` timed trials | **Keep** | Used for every MX firewall change after the first load. The first load uses the armed manual rollback ("Firewall model"). |
| heuc1 work-node routes | **Keep** | Unrelated to the MX. |
| Cross-cell `links` / `link` for the MX | **New (gap)** | #32 has nothing for it. Add the port-scoped link, a non-k3s `mx` host kind and the three-state `smtp` directive (Migration step 4). |

**ky-kubernetes #101 (held)**

| Piece | Verdict | Why |
|---|---|---|
| `kypost_mx.smtp_public`, `cell/apps/close-mx-smtp.sh`, the `check-cell-apps` port-25 guard, the k3s smtp test | **Close unmerged** | They guard an in-cell port-25 Service this design never renders. |
| HEUC1-BOOTSTRAP "MX node and receiving tier (planned, one window)" | **Void** | Replaced by this note's Migration. |
| PgBouncer `kypost` pool 52 → 60 (and `check-cell-db-sizing.py`) | **Adapt, with a new number** | The in-cell receiving tier stays, but 60 predates the signer. API and daemon 48, two receiving pools 8 and two signer pools 8 make 64 at steady state. Rotation jobs and headroom come on top. The new render PR recomputes the pool and PostgreSQL budget from the signer's actual route. |
| `--accept-job kypost` for the shared receiving flags (CN "Apply" step 5) | **Adapt** | Still needed to turn on `KYPOST_NATIVE_RECEIVING` / `KYPOST_RECEIVING_RSPAMD` with every replica stopped. |
| Receiving-tier render tied to `kypost_mx` | **Adapt** | New `kypost_receiving` block, independent of `kypost_mx`: the receiving tier, the signer, the gateway node list and ingress policy for the gateway nodes. The relay itself is a ky-cells host unit. Keep `kypost_mx` for self-run cells or remove it. |
| CN "Cell-exclusive addresses" (CN:181-186) | **Amend wording** | Still true for sending IPs, no longer for MX addresses. |

**Maddy image.** The fork worker builds `kypost-maddy` from the Busnes-app/maddy source (v0.9.8 base) through the hosted pipeline. Keep that work. Two follow-ups for this design:
- The MX pins its **digest and binary SHA-256** in `mx/heuc-email.pins`. The launcher's hard-coded hash of the 0.9.5 binary (CN:170) must change to the fork's.
- The sizing and wire behaviour in RS (705-776, and the `554` mapping at RS:637-660) were measured on Maddy **0.9.5**. Re-run the Migration step 9 qualification and the actual-Maddy proofs (RS "Verify and roll back") on the fork binary before go.

**KyPost design docs.** RW W5 (two MX hosts per cell, `KY_CELLS` = that cell) no longer applies to hosted cells. On the shared MX, `KY_CELLS` names the own (production) cell.

## 8. Migration

Today nothing receives hosted mail: heuc1 renders `kypost_mx: null` and no receiving tier, and
`krotrimail.com` MX points at the owner's interim provider. Port 25 stays closed to the public until step 13. The only exception is the owner-approved, source-limited, timed qualification window in steps 9–10.

| # | Step | Who | Check |
|---|---|---|---|
| 1 | Approve this note (council, then owner) | Owner | — |
| 2 | Maddy fork artifact built, signed and admitted through the hosted pipeline | Maddy worker | `admit.py --verify-only` passes; digest and SHA-256 in the pins file |
| 3 | KyPost PR: `docker-compose.mx-host.yml`, its compose check, `KYPOST_MADDY_SHA256` (hosted MX only) in place of the hard-coded hash; the read-only `receiving gateway list <id>` command (pins and expiry only) that resumable rotation needs; the proxy's admit, refuse and release log lines (counts only) and the collector test for the Ops counters; actual-Maddy proofs (RS "Verify and roll back") re-run on the fork binary | KyPost | CI; proof results recorded |
| 4 | ky-cells PRs: port-scoped links, a non-k3s `mx` host kind, the three-state `smtp` directive, `cells/heuc-email.inv`. The `gateway` host relay only after step 4a | ky-cells | `tests/run.sh`; `tests/mutate.sh` with new mutations: an unscoped MX link, 2600 from another peer, `smtp` open by default, a relay without `IPAddressDeny` |
| 4a | **Relay proof** on a disposable k3s with the cell's CNI and policies: the systemd relay against receiving pods on the gateway node and on another node, endpoint replacement, both gateways, and a real pinned `bind`/`accept` from a stand-in MX. It also shows which destinations are excluded (Cell links) | ky-kubernetes + ky-cells | Permitted and excluded destinations both shown. If not, the relay design is revised and re-reviewed before the step 4 relay or step 5 lands |
| 5 | ky-kubernetes PR: the receiving tier without an in-cell MX, and ingress policy for the gateway nodes. The **receipt signer** goes from verification-only to signing (below). The DB budget is recomputed with the signer (at least 64 plus headroom). Close #101 | ky-kubernetes | `test-check-cell-apps.sh`; `check-cell-db-sizing.py` counting the signer; the relay's k3s integration proof (Cell links) |
| 6 | Live, MX commissioning: armed rollback, `mesh add` of the unlinked MX, drop `inet filter`, check, cancel, reboot check ("Firewall model"). Then, by timed trial, the links to two heuc1 gateway nodes and their relay units | Usagi | `mesh status` OK; from the MX, every port on the gateway nodes but 2600 is refused; 25 closed from outside on IPv4 and IPv6 |
| 7 | Live, cell: render the receiving tier and signer; `receiving init`; keys; `--accept-job kypost` with every replica stopped (CN "Apply" step 5); enrol the MX gateway pin (CN:200-230, adapted); feedback enrolment and reporters if option A | Usagi | **Both** receiving replicas start (a hosted build refuses without the signer: `receiving_receipts.go:108-135`); a local fixture delivery has a receipt that verifies |
| 8 | Live, MX: deploy the pinned Compose project with port 25 closed | Usagi | MX logs show the profile fetched from the cell; generated profile matches the feedback option; relay positive checks (Cell links) |
| 9–10 | **One timed qualification window**, owner-approved. Both firewall layers move to `qualify` for the load sources only; the window expires back to `closed`. Inside it: the qualification load (Sizing), then the functional checks (STARTTLS, delivery to a staging mailbox, cell outage drill, gateway revocation drill, canary search) | Owner approves; Usagi runs | Sizing pass criteria; each "before go" Test plan row; 25 closed again after the window |
| 11 | Production cell: after the UAT wipe and rename to `eu-central-1`, redo the cell-side parts of steps 6–10 against it (links, steps 7–10). Results from heuc1 don't carry over | Usagi | Same checks |
| 12 | Role addresses: create postmaster@, abuse@ and the other role addresses the interim provider handles, as Krotri mailboxes or aliases. Lower the existing `krotrimail.com` MX TTL to 300. Wait at least twice the **old** TTL, and at least 48 h, before step 14 | Owner | Each exists; the old TTL read from public DNS before the change, and the new TTL visible |
| 13 | **Owner go**: open Hetzner Cloud Firewall 25, then `smtp open` | Owner, then Usagi | External STARTTLS check; served certificate; canary imports |
| 14 | DNS: MTA-STS `testing` and TLS-RPT, then the MX record (TTL 300) | Owner | Real external messages arrive; TLS-RPT clean |
| 14a | **Customer activation gate.** No customer mailbox on `krotrimail.com` until (a) at least twice the new TTL has passed since step 14, and (b) external messages from at least three large providers have arrived through the new MX | Owner | Both conditions recorded |
| 15 | After two weeks with no rollback: MTA-STS `enforce`, raise the MX TTL | Owner | — |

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
schema, owned by a separate `NOLOGIN` role. It provisions no signer and treats signing state as
a separate operation (ky-kubernetes `docs/HEUC1-BOOTSTRAP.md:89-139`,
`cell/db-a/kypost-receipt-verify.sql:102-127`). KyPost's signer installation runs schema
changes and grants under the signer credential (`backend/internal/receipt/keys.go:38-60,108-123`).
So the cell needs a reviewed transition, designed in the ky-kubernetes PR:
- who owns the receipt schema once signing starts, and how `receipt-keys init` gets the
  privileges it needs without widening the API's read-only grant;
- how existing verification keys are preserved;
- where the signer seed lives when the two receiving pods run on different nodes. The hosted
  Compose profile shares one host volume (RS:608). A cell needs either a shared volume, or both receiving pods on one node, or per-pod seeds.
  Per-pod seeds need more signer design, because the signer selects a single active signing
  target (`backend/internal/receipt/keys.go:293-301`). Per-pod seeds may only be chosen with
  that design and its own qualification. Each choice is
  checked against the rotation lease (RS:631).

Acceptance covers first initialization, a rotation, a receiving pod replaced on another node,
and a receipt from before the transition that still verifies. This transition is a prerequisite
for the receiving tier in any cell, shared MX or not.

**Production cell.** heuc1 runs UAT under `uat-1`. The owner plans to wipe it and name the live
cell `eu-central-1` (code `a`). Steps 6–10 rehearse on heuc1 with staging domains. Step 11 redoes
the cell-side steps (links, receiving tier and signer, enrolment, the qualification window) on
the production cell. The MX itself is already commissioned and is not commissioned again.
Steps 12–15 run on the production cell only.

## Sizing

- **Profile:** `8gib`, 24 sessions / 4 per peer, 2,250 / 225 transactions a minute, 6 GiB no-swap
  limit (RS:711). With a feedback listener it splits into 18/3 mailbox and 6/1 feedback sessions
  (RS:718-728). It is **unqualified** (RS:751-758), and the qualification so far used Maddy 0.9.5,
  not the fork.
- **Qualification (Migration steps 9–10)** runs on this host, without k3s, through the real
  helper and a real cell over WireGuard, on the fork binary. The per-peer cap counts an IPv4
  address or an IPv6 /64 as one peer (`receiving_mx_proxy.go:144-149`), so the load comes from
  **six distinct effective peers**: six IPv4 addresses or six different /64s (Owner question 5).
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
- **When to grow:** add a second MX before the second production cell, or when sustained
  session use passes 50%, whichever is first.

## Test plan

| Test | Where | When | Proves |
|---|---|---|---|
| Standalone host-network Compose check | KyPost CI | PR | No `ports:`, host network, listen addresses set, limits match the profile, Maddy hash required |
| Actual-Maddy proofs on the fork binary | KyPost (RS "Verify and roll back") | PR | Wire behaviour unchanged from 0.9.5 |
| `receiving gateway list` | KyPost (step 3) | PR | Lists an ID's live pins and expiry, read-only; prints no keys; refuses on a non-hosted install |
| Proxy session events and collector | KyPost (step 3) | PR | A scripted run of admits, refusals and releases gives the expected counters; no address, domain or IP appears in the output |
| Direct-port drop | ky-cells (step 4) | PR | In `qualify` and `open`, direct connections to 2525/2526 are dropped on both families; a mutation without `ct original proto-dst 25` fails |
| Port-scoped link and relay mutations | ky-cells `tests/mutate.sh` | PR | MX link admits only TCP 2600 to gateway nodes; unscoped MX link refused; `smtp` never open by default; relay without `IPAddressDeny` fails |
| Receiving tier with signer | ky-kubernetes render checks | PR | Signer role, volume and pool rendered; DB sizing counts them |
| Existing routing tests | KyPost `TestCrossCell*`, `TestRelayCodeTable*` | PR | Unchanged MH10 routing |
| Relay isolation | Live, step 8 | Before go | From the MX only 2600 answers; from the relay unit, pg-router, API pods and the internet are unreachable; receiving pods on both nodes and after endpoint replacement are reachable |
| Signer and receipts | Live, step 7 | Before go | Both replicas start; receipts verify |
| Closed-port regression | Fleet monitor | Always, until go | 25 closed on IPv4 and IPv6 |
| Qualification load (both configurations) | Step 9 | Before go | Sizing pass criteria |
| Peer IP preservation | Step 10 | Before go | Rspamd and the probe budget see the sender's address on IPv4 and IPv6 |
| Feedback listener | Step 10 (if option A) | Before go | Feedback addresses reach only the feedback listener, and mailbox addresses only the mailbox one, on both families; mixed recipient lists refused |
| Cell outage drill | Step 10 | Before go | Stopping the cell's receiving tier gives `451` at `RCPT`; recovery delivers the retry |
| Gateway revocation drill | Step 10 | Before go | `receiving gateway revoke` cuts the MX off on the next connection (RS:549) |
| No mail at rest | Step 10, then quarterly | Before go | Canary search finds nothing after normal runs, `SIGKILL` and OOM |
| Rebuild drill | Staging | Before go | Rebuild under one hour with routine-rotation enrolment |
| Certificate renewal | Staging | Before go | The served serial changes after renewal |
| Production re-run | Step 11 | Before go | Steps 6–10 pass on the production cell |
| External acceptance | Steps 13–14 | At go | STARTTLS, certificate, MTA-STS fetch, TLS-RPT, canary |
| Second-cell routing | KyPost, follow-up spec | Before a second production cell | Domain table from `remote.json`; cold start with one cell down; transaction state owner behaviour |

## Owner questions, with recommendations

1. **A second MX host?** Recommended: yes, before general availability if uninterrupted inbound
   mail is expected. Otherwise record that you accept the single-host outage risk at launch.
   A CX33 in fsn1 (no CX33 in nbg1 at last check), at equal MX preference.
2. **Feedback listener at launch.** Recommended: option A, a Floating IPv4 plus a second IPv6
   address on the MX for the feedback listener. That's a new paid cloud resource, so it needs
   your approval. Option B defers SMTP feedback, which delays outbound launch.
3. **Rehearse on heuc1 first, then redo on the production cell?** Recommended: yes (steps 6–11).
   Staging shares the MX only for the rehearsal and scheduled load tests.
4. **MX hostnames and certificate renewal.** Recommended: `mx1.krotrimail.com` (later `mx2`) and
   `fb1.krotrimail.com`. DNS-01 renewal runs from Usagi with a Cloudflare token scoped to the
   challenge names and pushes the certificate over SSH, so the MX holds no DNS credential.
5. **The qualification window (steps 9–10).** Recommended: one timed window in which both
   firewall layers admit 25 only from the load sources, then expire back to closed. The load
   needs six distinct effective peers (six IPv4 addresses or six /64s). Approve the load hosts,
   for example six short-lived cloud VMs, which are new cloud resources.
6. **Outbound HTTPS from the MX.** Recommended: allow only the package mirror and GHCR, always on
   (simpler than per-window). Everything else is dropped.
7. **Disk encryption on the MX.** Recommended: no full-disk encryption at launch, because the
   unlock key would need a remote unlock at every boot ("Data at rest"). Say if you want Tang or
   initramfs SSH unlock anyway.
8. **DNS blocklists at connect.** Recommended: not at launch. Revisit with a paid feed if Rspamd
   scores show a need.
9. **Replace MH10's durable intake with one cell per transaction?** Recommended: approve the
   direction, not the build. A follow-up spec picks the transaction state owner. The second
   production cell stays gated until that design is qualified.
10. **Canary sender.** It needs outbound port 25. Recommended: the outbound gateway host once it
    is live; until then, a scheduled job on eu-demo-1 if its provider allows outbound 25.
11. **The k3s `email` role in ky-cells.** Recommended: keep it, unused, until the shared MX is
    live, then revert it.

## Residual risks

- One host receives all hosted mail until a second MX exists.
- A compromised MX sees every cell's inbound mail in transit and can inject into every cell.
- The probe budget multiplies with cells.
- The `8gib` profile is unqualified until step 9.
- `receiving serve --tls` is now reachable from outside its cell (through the pinned handshake);
  its pre-auth surface matters more than before.
