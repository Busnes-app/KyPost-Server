# Cells: region codes and regional disaster recovery

Operator runbook for a hosted, multi-tenant KyPost deployment that serves one or more
KyIdentity cells (`KY_CELLS`). The design is `docs/superpowers/specs/2026-11-22-multi-host-replicas-design.md`
("Regions", "Failover and split brain between regions", "MH9 region codes and recovery as built").

**Status.** Multi-tenant startup is refused in every release build (tenancy design, "The
hosted launch gate"). The PostgreSQL steps below were rehearsed on disposable containers; the
steps that start KyPost in multi mode cannot run in a release build and are marked *unproven*. Self-hosted installs have
no cells and need nothing here: their recovery is [RESTORE.md](RESTORE.md).

## What a cell is

- A cell is one KyIdentity `home_region` slug, such as `us-east-2`. A deployment serves the cells
  in `KY_CELLS` and refuses every org of another cell
  ([CONFIGURATION.md](CONFIGURATION.md)).
- Each cell keeps its data in one PostgreSQL primary with its own replicas, receiving servers,
  keys and backups. An org never changes cell.
- The cell is logical. Moving it to another data centre keeps its slug, its region code, its
  keys and its pins.

## Region codes

A masked address on the hosted relay domain carries its cell: the prefix-free **region code**
sits right after `adjective.animal.` and before the 6 random lowercase RFC 4648 base32
characters (`a`–`z`, `2`–`7`). There is one relay domain for every cell. The MX helper parses
the code (`tenancy.ParseRelayCode`) to find the cell (MH10).

**Extension scheme (owner decision, 7 Dec 2026):** `7` is reserved as the extended-code marker,
so codes stay prefix-free and a parser always knows where the code ends:

- **1-character codes (31 cells):** any lowercase base32 character other than `7` (`a`–`z`, `2`–`6`).
- **2-character extended codes (31 more cells):** `7` followed by any lowercase base32 character
  other than `7` (`7a`–`7z`, `72`–`76`).
- **Planned third tier (not implemented):** `77` followed by two non-`7` lowercase base32
  characters (`77[a-z2-6]{2}`, 961 codes). Keep all `777`-prefixed codes reserved for a later
  tier. These fixed-width suffixes preserve prefix-freeness without changing issued addresses;
  opening this tier requires a future parser change.
- **Capacity before the next tier:** 31 + 31 + 961 cells (1,023 total).
- The 6 random characters after the code always stay (drawn from the full 32-character base32
  alphabet, `7` included), so the guessing space is unchanged for every code length.

The live table is `relayCodes` in `backend/internal/tenancy/relaycodes.go`.

| Rule | Why |
|---|---|
| One code per cell, one cell per code | Unambiguous routing and no cross-cell collisions |
| Prefix-free: `[a-z2-6]` or `7[a-z2-6]`; bare `7` and `77` refused | `7` is the extension marker; the planned `77[a-z2-6]{2}` tier stays closed and `777`-prefixed codes stay reserved for later |
| Append only: never change, remove or reuse an entry | Every address allocated under a code keeps it |
| A closed cell keeps its entry | Its addresses still exist, and a reused code would deliver them to another cell |
| A cell with no code cannot start | A multi start refuses: `KY_CELLS names a cell with no masked relay region code: <cell>` |

**Assigned live codes:**

| Code | Cell | Assigned |
|---|---|---|
| `a` | `eu-central-1` | 2026-12-07 (owner decision) |
| `7z` | `uat-1` | 2026-12-13 (owner decision; throwaway UAT cell) |

`uat-1` uses the extended tier to preserve unused one-character codes for real cells.
Retire the cell after UAT, but keep its allocation in `relayCodes` and the
`releasedRelayCodes` test mirror forever; never reassign `7z`.

Throwaway end-to-end test cells (`e2e-1` = `76`, `e2e-2` = `75`, at the end of the extended
range) live only in `backend/internal/tenancy/relaycodes_kye2e.go` (`-tags kye2e` builds) and
are never present in release or hosted builds.

To open a cell:

1. Choose the next unused code (`b`–`z`, `2`–`6`, then `7a`–`7z`, `72`–`76`). Never assign bare
   `7` or `77`, and never reuse a code, even a closed cell's.
2. Add `{code, cell}` to `relayCodes` and the same entry to `releasedRelayCodes` in
   `relaycodes_test.go`, in one reviewed PR. `TestRelayCodeTableIsStableAndUnique` fails if an
   earlier entry changed. `TestRelayCodeTableRefuses` covers the rules.
3. Release, then start the cell with `KY_CELLS` naming it.

## Regional disaster recovery

This covers losing the region a cell runs in. Inside one region, the database service's
synchronous standby in another zone covers a lost host or zone, and nothing here is needed.

Two ways back:

- **Capsule restore** (the floor). Restore the cell's latest capsule into a new primary in another
  region of the same residency zone ([RESTORE.md](RESTORE.md)). You lose everything since that
  capsule.
- **Promote an asynchronous standby** in another region of the same residency zone. You lose the
  replication lag, so mail that was answered `250` inside that window can be lost. That makes
  this a **declared disaster with a stated loss**, never a routine switch.

Advisory locks are not replicated, so nothing in KyPost can detect two primaries. **Fence first.**
Do the steps in order.

### 1. Declare, and record the loss window

On the standby (rehearsed):

```sh
psql "$STANDBY_URL" -Atc "SELECT pg_is_in_recovery(), now() - pg_last_xact_replay_timestamp()"
```

`t` and an interval: the standby is still a standby, and the interval is roughly how much
committed work it lacks. Write it in the incident record before you promote.

### 2. Fence the old cell

Stop everything that could still write to the old primary or answer for the cell:

```sh
# On each old replica host, if reachable (rehearsed):
docker compose stop kypost-server receiving-a receiving-b
```

Then stop the old primary, or cut its network at the provider if the host is unreachable. The
old MX records must not reach the old receiving servers.

Do not continue until the old primary can take no connection. A replica or receiving server
left running against it after the promotion is split brain: two primaries accepting mail for
the same orgs.

### 3. Promote the standby

```sh
psql "$STANDBY_URL" -Atc "SELECT pg_promote(wait => true)"   # t
psql "$STANDBY_URL" -Atc "SELECT pg_is_in_recovery()"        # f
```

Both rehearsed. A managed database service has its own promote action; use it, then check
`pg_is_in_recovery()` the same way.

### 4. Check that the promoted database is the cell's

```sh
psql "$NEW_URL" -Atc "SELECT key FROM kypost_state.meta WHERE key IN ('tenancy_mode', 'staff_org_id', 'replica_config_fingerprint') ORDER BY key"
```

All three keys must be present (rehearsed with a single-tenant fixture, which has only
`replica_config_fingerprint`). The fingerprint holds HMACs, never values. Do not copy values out.

### 5. Move the hostname and the MX records

- Point the cell's public hostname (each cell has its own) at the new region's proxy.
- Point the MX records of the cell's primary domains at the new region's MX hosts.
- On the relay domain, the MX hosts of every region forward by region code (MH10). Update each
  MX host's `KYPOST_RECEIVING_REMOTE` file with the new receiving servers' private addresses.

Check from outside:

```sh
dig +short MX example-cell-domain.test
dig +short mail.us-east-2.example.test
```

### 6. Start the cell in the new region (*unproven: release builds refuse multi*)

Start the replicas and receiving servers with:

- **The same settings**: `KYPOST_TENANCY=multi`, the same `KYPOST_STAFF_ORG_ID` and `KY_CELLS`,
  and every other shared setting.
- **The same keys**: the same `SECRET_DIR` keys (MH5's provisioned keys and
  `receiving-tls.key`, so the MX hosts' pins of the receiving servers stay valid).
- **The new primary**: `KYPOST_DATABASE_URL` points at it with `sslmode=verify-full`.

The gateway pins live in `kypost_tenancy`, so the MX hosts stay enrolled. Restart every API replica against the promoted database before admitting customers: the org sender-block grant cutoff uses process startup to refuse approvals whose spends might have been lost on the standby. Customers must restart pending approvals.

A replica started with other shared settings, another key or another cell list refuses to start
and names the setting (rehearsed in single mode: another `totp-secret.key` is refused against the
promoted database). Fix the replica, not the record. Run `accept-replica-config` only for a
change you meant to make.

### 7. After

- Keep the old primary fenced. Never fail back by starting it: rebuild it as a new standby of the
  new primary with `pg_basebackup` (rehearsed), then remove the fence.
- Rebuild an asynchronous standby in another region, and take a capsule.
- Mail senders retry during the outage, so most inbound mail arrives late rather than lost.

## Rehearsal

`scripts/rehearse-cell-promotion.sh` runs steps 1–4 on disposable containers and checks the
step 6 refusal in single mode:

1. A PostgreSQL 18 primary and a streaming standby, made with `pg_basebackup -R`.
2. A KyPost server writes its record and is stopped.
3. The primary is fenced, the standby promoted, and its records checked.
4. KyPost starts against the promoted database with the same keys, and is refused with another
   key.
5. The old primary is rebuilt as a standby of the new one.

It needs Docker and a KyPost image, touches nothing else, and removes everything it made on exit.
