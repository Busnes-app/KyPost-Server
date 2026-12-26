# Hosted alias and send-as name checks

KyIdentity owns the reserved-name policy. In multi-tenant mode KyPost checks new
native aliases, reassignment of a released alias, and send-as address/label pairs
before creating a pending record or sending its proof. It rechecks the same
pending send-as ID before code or DKIM activation. An approval from KyIdentity,
including a staff exception for the exact pending claim, still needs the usual
mailbox ownership or sender proof. Mail paths use an authorized address and a
stored sender label, not a newly supplied inline label.

Generated masked addresses are not checked. Nobody chooses them: the server draws
two words from fixed lists and a random ending. A test keeps those lists clear of
KyIdentity's built-in names. KyPost itself refuses them for an organisation that
is suspended, switched off, unknown or in another cell. An address somebody types
is always checked, also on a masked address domain. Words staff add to the policy
later do not apply to them, and the masked address domains need not be on
KyIdentity's mail domain list.

The server uses the configured `kypost` confidential client and reads the home cell
of the admitted org from its own tenancy cache. KyIdentity must register that cell
for the client. See [KyIdentity's suite writer contract][suite]. A short, bounded
check must return HTTP 200 with both a decision ID and a policy revision. KyPost
neither follows redirects nor uses an earlier approval when KyIdentity is down.
The name check runs before the address ledger lock; the ledger still enforces its
own ownership, domain, uniqueness and tombstone rules. An accepted write logs the
decision ID as `correlation_id` alongside its local identifier, not the address
or label.

KyPost returns `409` with `code: "name_unavailable"` for an unavailable name,
including an occupied native alias. A failed or unusable KyIdentity check returns
`503` and asks to try again in a minute; invalid claims can return `400`. None returns
the matched rule or an upstream error. If KyIdentity answers `404`, it does not know this
server for the cell or the organisation there: the log says so, since trying again won't help. Existing active aliases, stored sender identities, and single-tenant
installs do not need the checker to keep working. Resuming a paused masked address
is not a new claim. Primary addresses assigned by KyIdentity are checked there.

This change does not enable hosted rollout or new kinds of aliases. Before cell
rollout, inventory existing claims without changing them and verify every enabled
writer against the cell's actual KyIdentity endpoint. Staff exceptions for
send-as activation use the original pending ID. This change does not add a support
request workflow for claims that were refused before a record existed.

[suite]: https://github.com/Busnes-app/KyIdentity-server/blob/ef086f7a89d4c76c902efcebb8b5cf6f75bb1d0d/docs/SUITE-DIRECTORY.md#suite-writers
