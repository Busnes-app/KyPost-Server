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
([spec](superpowers/specs/2026-12-20-kypost-db-redesign.md)). A
multi-tenant server serves the layout its database records
(`storage_layout = shared_v2`); a single-tenant one refuses such a database. An
existing database is never converted. Provisioning needs:

- `--database-url-file`: a file holding a **superuser** URL (creating a
  `BYPASSRLS` role requires one). This is not the runtime `KYPOST_DATABASE_URL`.
- `--scope-keys` (default `SECRET_DIR/rls-scope.key`): lines of
  `<key id> <base64 32 random bytes>`, the capability signing keys. Every
  replica needs the same file; the highest ID signs.
- `--purge-verify-keys`: lines of
  `<key id> <cell> <hex Ed25519 public key> <hex SLH-DSA-SHA2-192s public key>`:
  the two halves with which KyIdentity signs erasures for this cell (see
  "Erasing mail" below). Every line names the same cell. The database keeps the
  one it was first given, and provisioning refuses another.

Start with a new, empty database (encoding `UTF8`, locale `C`): provisioning
creates every table, in one transaction. A database a server of today's layout
has used is refused, not converted. The database must belong to a superuser or
to `kypost_owner`. Give it object storage of its own (a bucket or prefix no other
database used): a server takes a new database beside another one's restore marks
for a restored one and refuses to start.

KyPost's six roles belong to the whole PostgreSQL cluster, not to one database.
So also for a new, empty database, provisioning refuses when one of them is a
member of another role, or when anybody but a superuser is a member of one,
directly or through other roles. It names both roles: `REVOKE` the membership
and run it again.

Run it again to rotate keys (keys absent from the files are deactivated) and for
a release that changes tables, because the runtime role cannot create or change
them. Use that release's image, before its servers start. A rerun locks tables
until it is done, so do it in a maintenance window. If a table is in use, or
another database of the cluster is being provisioned and keeps one of KyPost's
roles, it waits about three seconds for it, then gives up, changes nothing and
says so. A second run in the same database waits until the first one is done.

The database keeps a list of the releases it was provisioned for
(`kypost_catalog.releases`), so servers of the release before still start during a
rollout.

Provisioning creates two login roles for the servers. `kypost` reads and writes
only what a signed capability allows, one tenant at a time. `kypost_system` sees
every tenant's rows, but only in the tables that
[system_areas.txt](../backend/internal/dbbackend/sharedv2/system_areas.txt)
lists; mail, mailbox state and the capability keys are not among them. The list
gets shorter with each release, and the role goes when it is empty. Give each
role its own password; provisioning sets them only for a [first set-up](#the-first-set-up-of-a-cell).
PostgreSQL does not write the
parameters of their statements to its log, also when it logs slow ones.
Don't widen these roles: a server refuses to start, and names the role, when one is a
superuser, bypasses row security or is a member of another role.
Provisioning also records who owns and may use what in KyPost's schemas, with their row
security, and who owns the database and may create something in it (not who may connect).
A server refuses to start, and names up to five differences, when that is no longer so: a
grant more or less, also to a role of your own, another owner, or a changed or switched-off
policy. Outside KyPost's schemas, give its roles nothing, and PUBLIC nothing that PostgreSQL
doesn't give it itself: server and provisioning refuse that. Take the change back, or run the provisioning again, with the image of
the newest release that provisioned this database. Do the latter also if a new major version
of PostgreSQL words the policies differently.

A rerun also refuses, and names what it found, when:

- something in KyPost's schemas belongs to another role, or is granted to
  `PUBLIC` or to a role KyPost does not have. Provisioning works there as a
  superuser, so it accepts only what it made itself;
- somebody else could still put something there: `CREATE` on one of the schemas
  or on the database, `TRIGGER` or `REFERENCES` on a table, a grant that may be
  passed on or was made by another role than the owner, or default privileges
  for KyPost's schemas or roles;
- a schema is gone: restore the database from a backup;
- a newer release provisioned the database: use that release's image.

`kypost-server shared-v2 check`, run with the runtime role's
`KYPOST_DATABASE_URL`, fails unless that role is contained (no superuser, no
`BYPASSRLS`, no `CREATE`, no access to the key table) and a forged capability is
refused.

#### The first set-up of a cell

`kypost-server shared-v2 provision --first-setup <database> …` makes a new cell's database ready in
one run. Create the empty database first, stop every KyPost process, also those that use
another database of the cluster, and run it with the daemon's environment. Besides what
provisioning does, it:

- refuses unless the superuser URL leads to the database you named and to the same PostgreSQL
  cluster as `KYPOST_DATABASE_URL`. That URL must sign in, whichever of the cluster's databases
  it names. So create the role `kypost` with its password before, also on a new cluster;
- waits up to 90 seconds until no session of a KyPost role is left in the cluster and nobody
  else is in this database (its own connections aside), and refuses with their roles, databases and ages otherwise.
  PgBouncer closes the idle ones it kept after its `server_idle_timeout`, 60 seconds on a
  hosted cell;
- refuses PostgreSQL's own `postgres` database, another encoding or locale, somebody else's
  schemas, tables or functions, a database of the per-store layout, and one in which a server has already stored something;
- gives `kypost_system` and `kypost_purge` the passwords in `KYPOST_SYSTEM_DATABASE_URL` and
  `KYPOST_PURGE_DATABASE_URL` (or their `_FILE`); `kypost` keeps its own. PostgreSQL gets
  salted verifiers, never a password, and does not log those statements. Then it signs in as
  each role.

All of it but the last check is one transaction. If it stops, nothing has changed; run it
again. It may also run again after it finished, until a server has started on the database.
For later releases and for new keys use [`--later-release`](#a-later-release-that-changes-tables), or `provision` without a switch.

Provisioning, with or without the switch, sets timeouts on the roles, and those hold in
**every database of the PostgreSQL cluster**. They are too short for servers of the per-store
layout, which use the role `kypost` too. An installation of that layout may stay beside the new
database, but stopped: the command sees only what is connected, and nothing keeps a server from
starting afterwards. The command prints the settings before and after. To go back to servers of
that layout, stop every KyPost process and run

```
kypost-server shared-v2 role-settings --database-url-file <file> per-store
```

with the superuser URL. It gives those settings the values of the per-store layout; any other
value you had set yourself is in the first command's output, for you to set again. It refuses while a KyPost role is
connected. `shared` in place of `per-store` sets them again.

#### A later release that changes tables

`kypost-server shared-v2 provision --later-release <database> …` is for a database that is in use. Without a
switch the command provisions whatever database the superuser URL names, an empty one too. With this one it

- refuses unless the superuser URL and `KYPOST_DATABASE_URL` both lead to the database you named, in the same cluster;
- refuses a database that was never set up;
- waits up to 90 seconds until no session of a KyPost role is left in the cluster, and refuses with their
  roles, databases and ages otherwise.

So stop every KyPost process, run it with the new release's image, the daemon's environment and **every** key that is still in
use (a key that is missing from the files is switched off), then start the new release. It takes about a second on an empty
cell; a release that rewrites a large table says so in the changelog. It is one transaction: if it stops, nothing has changed, and it may run again at any time.
It changes no password.

To go back, start the release before again. The database still lists it, and nothing has to be undone. Provisioning with an older image is refused.
"The release before" is one that this database was provisioned with. An update may skip a release, but the one it skipped does not start on the database.
A release that moves data has its own rules for going back:

##### Going back from release 21

Release 21 (`backend/internal/dbbackend/sharedv2/release.txt`) shortens how long some records are kept. No dump and no step
down is needed: stop every KyPost process, then start the image the database came from.

| The database was provisioned with | Goes back to |
|---|---|
| 19, then 21 | 19. An image of 20 refuses to start: the database was never provisioned for it. |
| 20, then 21 | 20 |
| 19, then 20, then 21 | 20 or 19 |

To keep 20 as a way back from an update that starts at 19, provision with the image of 20 and then with that of 21, in the same
stop. How many parts the mail tables have makes no difference. To go forward again, stop every process, provision with the
image of 21 and start it.

While the older release runs, records that 21 deleted stay gone, and two things are different:

- a message that has been retried for more than 24 hours can be reported as failed a second time;
- the erasure of a person or an organization stops after their access has ended, and finishes once 21 runs again.

##### Going back from release 22

Release 22 changes no table and no right, only the list of code that uses them. A database provisioned with 21 and then 22 goes
back to 21: stop every KyPost process and start the image of 21. A database that went from 19 or 20 straight to 22 goes back
to that release, not to 21, which it was never provisioned for. The section above says what differs while 19 or 20 runs.

##### Going back past the masked address table

The release that adds `kypost_user_state.masked_addresses` moves each account's masked addresses out of its settings
within a few minutes of its first start. The release before reads only the list in the settings, which stays as it was at the
move. This way back is for a cell without customers. **Once real mail has arrived, fix forward**: the dump would lose that mail.

1. Before the update: stop every KyPost process, then take a dump of the database. Nothing may start in between.
2. To go back, stop every KyPost process, restore that dump and start the release before.

Without the dump, the release before may run on the same database only if no masked address was made or changed since the
move. With every KyPost process stopped, ask as the superuser (other roles see no rows and would always get 0):

```sql
SELECT count(*) AS changed_addresses, count(DISTINCT (org_id, scope_id)) AS accounts
  FROM kypost_user_state.masked_addresses WHERE changed_at > 0;
```

Both 0: start the release before. Anything else: use the dump. The release before would not know the addresses made since, so
their owners could not see, pause or delete them while mail to them still arrives. It would also have the older state of those
changed since, so an owner could resume an address they had deleted.

#### Load run of the connection pools

`TestPoolLoad` (`backend/internal/app/pool_load_test.go`) compares the two layouts' connection
pools under load. It starts two web servers and a daemon, each a process of its own, with
invented people, and a bucket, a KyIdentity and a DNS server of its own on loopback. Build it with
`GOOS=linux go test -c -o app.test ./internal/app` in `backend` and run it on the
machine you want to measure. It creates and drops databases, creates KyPost's roles and changes
their settings: give it a **throwaway** PostgreSQL 18 cluster behind a throwaway PgBouncer, never one
that holds anything. Both listen on loopback only and trust their clients (`trust`), because the
driver uses no passwords.

```
POOL_LOAD=shared POOL_LOAD_TENANT=8 POOL_LOAD_SYSTEM=8 POOL_LOAD_OUT=<directory> \
POOL_LOAD_STAGES=<reads:sends:accepts:seconds,…> \
KYPOST_TEST_DATABASE_URL=<superuser URL, direct> POOL_LOAD_BOUNCER=<host:port of PgBouncer> \
./app.test -test.run '^TestPoolLoad$' -test.v -test.timeout 60m
```

`POOL_LOAD=base` runs the per-store layout with one pool of `POOL_LOAD_TENANT` connections.
`POOL_LOAD_STAGES` lists the stages: reads, sends and incoming mails per second, and how many
seconds the stage lasts (`40:1:4:45,80:2:8:120`). The
result is `report.txt` in the directory: response times and errors per stage, and what waited in
PgBouncer and PostgreSQL. Stop the run if anything else on the machine suffers.

#### Erasing mail

When KyIdentity deletes an organisation or erases a member, the web server ends
their access and stops receiving for them. Their stored mail is erased by the
daemon, and only with an order that KyIdentity signed for exactly that erasure:

- KyIdentity tells the web server about an erased member with a signed message. If that
  message is lost for good, the erasure starts all the same: one replica also asks for
  KyIdentity's list of erased people (`GET /api/suite/erased`) every minute, for what is
  new, and reads the whole list once a day and after each start. Only somebody on the
  list is ever erased.
- The log line `an erased person's purge cannot start; the next poll tries again` has the
  `revision` of the first entry in KyIdentity's list that waits; the entries after it
  don't wait for it. One line can come from an organisation this server has not
  heard of yet. If it returns every minute, find out why: for example,
  KyIdentity and KyPost name different organisations for the same person
  (then `org binding refused` stands in the log too), or the person's account or binding here
  belongs to another sign-in provider (issuer). That person is not erased until it is settled.
  `the list of erased people not read` means that KyIdentity or the database did not answer.
- Provisioning creates a third login role, `kypost_purge`, the only one that may
  erase mail. Give its URL to the daemon alone, with
  `KYPOST_PURGE_DATABASE_URL_FILE`; a web server that finds it refuses to start.
  Without it nothing is erased, and the daemon's log says so every minute.
  On a restored copy, give it only after
  [`fence-restored-database`](#after-restoring-a-hosted-database) has finished.
- Every minute the daemon looks for erasures that wait. The database lists what
  belongs to the organisation or the member, the daemon asks KyIdentity
  (`POST /api/suite/purge-orders`, with KyPost's own client credentials), and
  KyIdentity signs only what it has recorded as erased itself. The database
  checks both signatures, that the order is for this database and cell, is not older than
  five minutes and was not used before, and that it covers exactly its own list.
- The daemon erases the rows, then the web server looks at the bucket itself and
  removes the accounts. The daemon goes on looking at the bucket: every minute for
  another hour, then once a day, and a last time before it records that the backups
  have expired. If a write brought an object late, it goes too and
  `storage_erasure_due_at` moves with it.
- A member's erasure takes the shared mailboxes that this member founded, unless
  one has ever passed to somebody else. Such a mailbox stays, without an owner and
  closed if nobody can take it over, and goes with the whole organisation.
- An erasure stops with an error if any record gives one of its accounts or
  mailboxes to another organisation. Find out which record is wrong before you
  change anything.
- The [purge status](API.md#api-highlights) says what an erasure waits for. The
  audit log has the order's SHA-256 hash (`tenancy.purge_order`, `verified`), counts
  after the rows and after the bucket (`tenancy.purge_rows`, `tenancy.purge_storage`),
  and each reason for which one did not start (`tenancy.purge_order`, `failed`). It is tried again every
  minute, also when KyIdentity answers that it is busy (503, only logged), and after a refusal by KyIdentity every hour, because a person has to
  settle that: KyIdentity's `purge_refused` alert and its contract name the reasons.
  Nothing has to be started by hand.
- An erasure that was interrupted goes on where it stopped, with the same order.
  What it covers no longer changes once the order is recorded.
- To change KyIdentity's keys: add the new line, provision, switch KyIdentity
  over, then remove the old line and provision again. Erasures already started
  need no new order.

Backups still hold the erased mail until they expire; `storage_erasure_due_at`
in the status is 35 days after the erasure.

### After restoring a hosted database

A hosted cell's PostgreSQL is restored by PostgreSQL's own backup (for example
pgBackRest), which knows nothing about mail: every queued mail is queued again,
and every device, session and permission removed since the backup is valid again.
Run `kypost-server fence-restored-database` after **every** such restore, before
any KyPost process starts. The [start check](#the-start-check-for-a-restored-database)
refuses a start without it in most cases, not in all.
On the shared-table layout it first gives the copy a name of its own, without which
an erasure order that the original has used could work in the copy once more.

1. Keep every KyPost process stopped (servers, workers, MX hosts), and keep
   monitors and `psql` out of the database. PgBouncer may stay: the command waits
   10 seconds for what it or a stopped process leaves behind, so it needs a short
   `server_lifetime` for this database. That closes no session a running process
   still holds. If one is left, the refusal names its user, its age and, if it is a
   known one, its application. KyPost's servers have an empty one.
2. With the cell's own environment, keys and image version, run
   `kypost-server fence-restored-database`. It prints a report and exits non-zero.
   On the shared-table layout add `--database-url-file <file>` here and in step 3,
   a file holding a **superuser** URL of the restored database, as `shared-v2
   provision` takes: the servers' roles cannot change every organisation's mail.
   Delete the file afterwards.
   Every connection it uses is read-only for PostgreSQL, so it changes nothing, not
   even the tables of an older version. Keep the report: it lists the access the
   next step removes. `restoreSeen` says whether the bucket's restore mark shows that this
   database was restored. If it is `false`, check that the URL is not the live database's.
3. Run it again with `--confirm <cell> --reason <text>`, the cell as `KY_CELLS`
   names it. The reason and the report go to the audit log before the first
   change. If it stops, keep everything stopped and repeat the same command until
   it says it has fenced. While `restoreSeen` is `false` it changes nothing, so that it can't
   fence the live database by mistake. If you are sure that this is the restored one, add
   `--without-restore-mark`: after a backup that was only minutes old, with a new bucket that
   has no marks, or to run it again after it finished. A server of this version or a newer one that starts
   meanwhile waits for it to end and sends nothing; an older one does not wait.
4. Start KyPost with `KYPOST_NATIVE_RESTORE_RELEASE=true`. Native mail is held.
   Until the release nothing is deleted from storage: organisations deleted and people
   erased since the backup are only written down, and their data goes right after it. The
   content of deleted messages stays 15 days more, counted from the restore.
   Follow [the release of a hosted cell](RESTORE.md#releasing-a-hosted-cell-or-more-than-256-people)
   as a staff administrator: challenge, resync, parts, repair, release. It is refused until KyIdentity has
   answered since the restore. Afterwards stop KyPost, remove the variable, run
   `kypost-server accept-replica-config` (it is a setting every replica must
   share) and start again.
5. Go through the report's two lists of removed access, [as described below](#access-that-the-report-lists),
   and re-check what it says it does not cover.

On a PostgreSQL server that other applications share, the command holds nothing of
theirs up for long: each mailbox and each account's state has a short transaction of
its own. Only three cover every account at once: the notes of paired phones, local
passwords and then sign-in tokens. With PostgreSQL on the same machine, the first
took 0.2 seconds for 25,000 phones, the most it notes. The other two took 2.6 and 1.1
seconds for 10,000 accounts, each with a password. Allow several times that over a
network. While one of them is open, PostgreSQL keeps what finished serializable transactions of
every database on the server read, so don't run it in the others' busiest hour.

Its last step, after every fence and the release's marker, lets KyPost start again
on this database. A run that ends before that leaves every start refused.

It refuses, changing nothing, when another session is connected, when `--confirm`
names another cell, when nothing shows that the database was restored, and when the database holds a table, document or setting this
version does not know or a key that does not open (`refusals`): use the version that ran
before the restore, or a newer one. It also stops, changing nothing, when the
tables are too old for this version to read: then use the version that ran before
the restore. It stops the same way when the address ledger's tables are damaged:
restore another backup. Only a run that is confirmed and not refused brings tables up to date.

What it does: queued mail is stopped for good and a mail that was being sent stays
uncertain, so nothing is sent twice; scheduled mail returns to Drafts;
forwarding is off; message references, sessions, paired devices, push targets,
agent tokens, app passwords, local passwords and stored outside passwords end;
sign-in tokens from before the restore are refused; outside sending waits 24
hours; the organisation list is read again from KyIdentity, and storage reports
continue above every number used before.

The report (IDs, counts and public keys; no address, subject or secret):

- `sharedMailboxes` (mailbox, members and who may report junk, member or not, as
  IDs, per organisation) and `gateways` (ID and key fingerprint): removed, because a member
  or key may have been revoked since the backup. They are
  [candidates to confirm](#access-that-the-report-lists), not a list to add back.
- `changesMissingSince`: everything up to this time was restored; changes after it are
  missing or may be. Empty if KyPost never set its mark in this database.
- `missingBodies`: messages per mailbox whose content the bucket no longer holds, and
  `missingBodiesTotal`, their number altogether.
- `dkim`: the DNS records the restored signing keys need. `receiptKeys`: the
  receipt signing keys and their restored state.
- `notCovered`: read it every time. Above all, a single message deleted for good
  after the backup can appear again.

##### Access that the report lists

`sharedMailboxes` and `gateways` show who had access at the time of the backup. The
restored database cannot know what was revoked after `changesMissingSince`, so adding
an entry back unchecked could give someone access that was already taken away. Until
an entry is added again, nobody has that access. For each one:

- **Members and junk reporters:** send each organisation's administrator their own
  entries only, with names instead of IDs, and ask who should have access today. Add
  only those the administrator confirms. The administrator can also add them.
- **Gateways:** add a key only if the host is still in service, the host holds that key
  now (`openssl pkey -in mx.key -pubout -outform DER | openssl dgst -sha256 -r` prints its
  fingerprint; OpenSSL 3.5 or newer), and your own record of
  changes shows no `receiving gateway revoke` or `retire` for it since then. KyPost logs
  these commands only in the output of the command itself. If anything is unclear, make a
  new key on the host with `receiving gateway keygen` and add that one.
- **Confirm the shared mailboxes before the release** (step 4 above;
  [the calls](RESTORE.md#confirming-the-members-of-a-shared-mailbox)). A mailbox passes to
  a member when its owner is deleted, and only people on the confirmed list can take it.
  A mailbox whose owner was only deleted stays with them until the list is saved.
  While native mail is held, the erasure of an owner waits for that list, and the log
  names the mailbox: `its members are not confirmed since the restore`. Save the list, or
  an empty one if nobody else has access. After the release a mailbox without a list
  counts as one without members and is erased with its owner.
  The mailboxes that are due to pass on do so at the release.
- **Anything that nobody confirms stays out.** Note who confirmed what, and when.

`scripts/test-pgbackrest-restore.sh` proves the whole path, from a real pgBackRest
restore to mail received and sent and through PgBouncer, on a throwaway database.

#### The start check for a restored database

The database and the bucket hold the same mark: the database's clock in seconds,
which only goes up. Running processes check it every minute. About every five
minutes one of them, under a lock, raises it, first in the database and then in the
bucket. A database whose
mark is below the bucket's has lost what it had already stored: it was restored.
Then `--mode server`, `--mode daemon` and `receiving serve` refuse to start before
they open a store, and so do the commands that work on the database themselves:
`receiving init`, `bind`, `accept`, `quarantine`, `blocks`, `gateway add`, `revoke`
and `retire`, `cloudflare` (not its `init` and `status`), `accept-replica-config`,
`migrate-native` and `body-size-histogram`. Every process also checks each new database connection before
anything uses it, from before it opens its first store, and compares the marks once
more before it serves. PostgreSQL ends every connection when it is restored. The
first new connection to a PostgreSQL that was started again, or to another database,
therefore reads the bucket's mark once for the whole process, so the process does
nothing on the restored database and stops (`/readyz` turns 503 first). If the bucket
does not answer then, new connections fail until it does. The log line says how far back the database is and
names the command. Kubernetes starts the process again and again; it never becomes
ready, and the line is also in the container's termination message.

What the check cannot detect:

- a restore that goes back less than about five minutes from the last moment
  KyPost ran, or longer if the bucket could not be written in that time;
- a restore to a time before this version first ran, if the bucket never got a mark;
- a mark that was deleted from the bucket, or a restored copy that is started with
  another bucket or prefix;
- a dump loaded into the database without ending its connections: a running process
  notices within about a minute.

So run the command after every restore, also when KyPost would start.

What does not trip it:

- a failover to a synchronous standby, a rolling update, and several replicas
  starting at once;
- a bucket that does not answer: a start fails and is tried again, as before, and a
  running process logs it and goes on, unless PostgreSQL was started again too;
- an existing cell without a mark: it starts and creates one;
- a new database beside an old bucket. New means that KyPost's catalog lists no store
  at all; a database with any other store and no mark is refused once the bucket has one,
  also one that was restored right after a first start had found it empty;
- any change of `KY_CELLS`, also one made together with a restore: the mark belongs to
  the database, not to a cell.

A database of the shared-table layout starts for the first time only with a prefix that has
no mark yet. As provisioning leaves it, it looks the same as a backup from before the first
start, and with a mark in the bucket KyPost takes it for one. Such a copy holds no data, and
`fence-restored-database` cannot help it: restore a later backup, or, if the database really is
new, give it its own prefix.

An existing database that has no mark yet is refused if the bucket already has a mark
under the same prefix, since it could be a backup from before the first mark. So give
each deployment its own prefix (`KYPOST_S3_PREFIX`) before it runs this version.

**A copy of a database always gets its own bucket or its own prefix**, also for a short
test. Two running copies with the same bucket and prefix write to the same message
objects, and one can overwrite or delete what the other still needs. The mark is no
protection: it stops one of the two, and that can be the live one. If it happened:

1. Stop every process of the copy at once and take its bucket settings away.
2. If the live cell runs, leave it running. If it refuses to start, its mark is only
   behind the copy's. It still has to be fenced: treat it as a restore and run the command.
3. Look for messages whose content is missing or damaged. For each affected object, bring
   back the version from before the copy started ([how long the bucket
   keeps old versions](#how-long-the-bucket-keeps-hidden-files)).

A new database whose very first start is interrupted within its first moments is
refused as well: it has one store and no mark. `fence-restored-database` cannot help,
since there is nothing to fence, and says so. If
`SELECT path FROM kypost_catalog.stores` lists only `state/state.db`, nothing was
ever stored in it: drop the database, create it again, empty, and start KyPost. In the
shared-table layout the same holds if `SELECT key FROM kypost_state.meta` lists only
`mail_source` and `storage_layout`: drop it, create it and provision it again.

A failover that lost committed changes is refused too, as the small restore it is.
Treat it as one: stop every KyPost process and run the command.

Each mark is one small object, `<prefix>/restore/<name>/<mark>`, and the highest counts, so
a write that storage carries out late cannot put an older mark in its place. After writing
one, KyPost deletes the lower ones. The name is random, is made with the first mark and stays
in the database (`restore_id` in the state store's `meta`), so a restored database still finds
its marks. The objects are outside `cells/`, so no purge, orphan check or storage report meets
them. The deleted ones, about 700 versions and delete markers a day, expire with the
bucket's other noncurrent versions. Never expire a current object under `<prefix>/restore/`.

### How long the bucket keeps hidden files

On a hosted server the bucket's rule for noncurrent versions decides how long a hidden file
stays, usually 35 days. KyPost can't read that rule. `KYPOST_S3_VERSION_DAYS` tells it the
number, and the date in the staff purge status counts with it, up to the next midnight UTC.
The log says the number at start. To shorten the time, for example to 32 days:

1. Change the bucket's rule and read it back.
2. Only when it is in force, set `KYPOST_S3_VERSION_DAYS=32` and restart KyPost.

The other way round, the status promises an erasure earlier than it happens. To lengthen the
time, do it in reverse: the setting first, then the rule. Dates already written down stay,
and a longer rule also holds what was hidden before it. So after lengthening, add the
difference to every date that is still to come.
Without the setting KyPost counts 35 days, so a server that keeps 35 needs nothing.

### Body size histogram

`kypost-server body-size-histogram -corpus synthetic|real -mail-rate N
-read-rate N` measures the stored message body sizes of a hosted PostgreSQL
install and models each candidate `KYPOST_BODY_OBJECT_THRESHOLD`
([CONFIGURATION.md](CONFIGURATION.md)) against them. The hosted build runs it.
It prints JSON aggregates (no org, mailbox or message identifier). Run it as the
runtime role (the runtime `KYPOST_DATABASE_URL`) from the same image version as
the servers: it refuses bad flags before connecting, then runs the database
startup check (`dbbackend.Check`, which creates the `citext` extension and the
catalog if they are missing), refuses [a restored database](#the-start-check-for-a-restored-database)
in multi-tenant mode, and measures in read-only transactions. A database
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

#### Slow object storage

When a message body doesn't arrive from the bucket, the server logs `object storage did not
give a message body`, at most once every 10 seconds. `skipped` is how many more there were
since the line before. The mail itself is not lost, and the person who opened it is told so.

| Field | Meaning |
|---|---|
| `phase` | Where the last try stopped: `connect`, `first_byte`, `body`, or `error_answer` (the storage answered with an error) |
| `status` | The storage's HTTP status, 0 if there was none |
| `duration_ms`, `attempts` | The time all tries took together, and how many there were |
| `storage_request_id` | The storage's own number for the last request, for its support; empty if it never answered |

### PostgreSQL failover

Run a cell's PostgreSQL with a synchronous standby, and promote only that one. When a
connection breaks during a commit, KyPost asks the database for up to ten seconds what
became of that very transaction, and reports the message as stored if it was. For that, each such
transaction leaves a random mark in `kypost_catalog.commit_marks`; marks are deleted after about
a day and need no backup. A promoted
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
upgrade is a short full outage. All servers stop before the first new one starts; an older
one beside a newer one can leave a new person's mailbox unusable, or run the same
background work as a newer one for a moment. The same goes for a step back to an earlier version.

On PostgreSQL each account has its own tables. A release that changes them changes every
account's once, one after the other, after the first start: about a minute for 300 people,
and mail waits meanwhile. Plan for it on a large install.

Each PostgreSQL server that starts also lists the paired phones of accounts that are not in the shared list
(`kypost_catalog.devices`) yet, in the background and without stopping mail. Until that is
done, a phone that is not listed is answered `503` (try again), or `429` if its address asks more than 20 times a second for
long. If one account cannot be listed, for example because its
tables are damaged or another program holds them, the others are still listed, and the log says every minute "the phones of an account are not listed for
the other servers" with the account's ID and since when. An hour after the account was entered an unknown phone is
refused (`401`) again, and the log line stays until the account is repaired. The line "two accounts had one device ID" names a phone that must sign in again.
Going back to an earlier version needs no step: it keeps pairing and removing phones, and
the next update lists what it added.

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

### A request answered 500

Every such answer leaves one log line, `a request failed`, with the route's pattern
(`route`), the time taken (`duration_ms`) and the kind of error (`error_kind`): `pool_wait`
(no free database connection), `document_busy` (other writers were faster at every try),
`lock_wait`, `database_<SQLSTATE>`, `deadline`, `transaction_ended`, `connection_ended`,
`missing`, `network` and some more, or the error's type in the program. `unstated` means
that the route gave no reason; often a line just before has it. The line never has the
error's text, an address, a person or an object's name. A request whose caller left is
not logged.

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
