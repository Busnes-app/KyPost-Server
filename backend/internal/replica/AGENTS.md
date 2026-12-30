# replica

## Purpose

The PostgreSQL replica startup checks: one volume set, one host, no single-consumer receiver, and one shared configuration. Replicas share local volumes on one Docker host, because host-local `flock`s fence the JSON stores, the authority and domain fences and DKIM keys.

## Ownership

`topology.go` (`Start`: receiver refusal, volume IDs, boot ID, instance registration) and `config.go` (`Shared`/`PerHost` classification, `Fingerprint`, `CheckConfig`, `Accept`).

## Local Contracts

- `KYPOST_COMPLAINT_LISTEN` is a per-host private API address. Enabled hosted API replicas fingerprint the dedicated certificate, key and complaint epoch keyring. The elected API sweeper also uses database leases and claim tokens for cross-cell attempts.

- Only PostgreSQL starts call this package; SQLite records nothing.
- `Start` runs under the `replica-topology` lock before any listener or worker. The first start writes one random ID to `replica-volume.id` in CONFIG_DIR, SECRET_DIR and STATE_DIR (exclusive create) and records it as meta `replica_volume_id`; later starts refuse a root whose file is missing or different (`ErrVolumes`). A live instance with another `/proc/sys/kernel/random/boot_id` refuses the start (`ErrHost`). `KYPOST_NATIVE_RECEIVER` refuses (`ErrReceiver`, O2). In table mode (`Process.Table`, MH7) the volume-ID and boot-ID checks are skipped and no ID file is written; the instance records meta `replica_volume_id` (minted in the database on first use). The caller (`app.startReplica`) first runs the volume-free assertion (`tenancy.AssertVolumeFree` over `tenancy.Targets`), and `app.Run` runs `checkTableTransport` (TLS listener, `sslmode=verify-full` and dead-connection bounds off loopback, https peers). Single mode is unchanged byte for byte.
- Logs are per container in the replica profile, so LOG_DIR carries no volume ID.
- The fingerprint is HMAC-SHA256 per shared setting under the HKDF subkey `kypost:replica-config` of `totp-secret.key`, stored as meta `replica_config_fingerprint`. Refusals name settings, never values; a different key is reported alone. A setting the record lacks is merged in (upgrade); one the build no longer knows is ignored.
- In table mode (`app.provisionedKeys`, MH5) `CheckConfig` and `Accept` also take every provisioned key file by name: its entry is the HMAC of the file's SHA-256, so a host with a different key is refused naming the key, never a value (`SECRET_DIR/rls-scope.key`, the shared_v2 capability key, joins once present on today's layout and is required on the shared layout (callers pass `dbbackend.SharedLayoutSeen()`), where a replica without it fails the check by name: `TestReplicaFingerprintTakesTheScopeKeyOncePresent`), and an offline `accept-replica-config` records a rotation. Single mode passes none, so its record is unchanged.
- Hosted `KYPOST_EXTERNAL_CELL_RECIPIENTS_PER_DAY` fingerprints its effective default500 even when unset, so replicas cannot silently use different cell ceilings; `KYPOST_MASKED_CREATIONS_PER_HOUR` does the same with its own default. Unset single-mode records remain unchanged.

- `KYPOST_DIRECT_REPORTERS` joins the shared fingerprint only when set; replicas must use the same exact report enrollment rules. Historical empty settings do not rewrite a single-tenant fingerprint. `KYPOST_FEEDBACK_DKIM_SELECTOR` fingerprints its enabled or disabled state in multi mode, and sending replicas fingerprint the provisioned `feedback-dkim.pem` when enabled.
- Every environment variable the docs, `.env.example` or the backend's own reads name is in `Shared` or `PerHost`; `TestEveryEnvironmentVariableIsClassified` enforces it. Network lists compare parsed and masked.
- `KYPOST_TENANCY` and `KYPOST_STAFF_ORG_ID` are `PerHost` on purpose: adding them to `Shared` would merge two entries into every upgraded install's record. A multi-tenant install's own `meta` record (`internal/tenancy`) refuses a replica with another mode or staff org, and takes the same `replica-config` lock.

- Outbound scanner settings are `Shared` and compared as their effective values (unset is the default; `KYPOST_OUTBOUND_SCAN` is `PerHost` because the build and the shared URL decide it), so a replica without scanning is refused beside one that scans, in either start order. Upgraded records merge the five entries once.

- `KY_ANDROID_ASSETLINKS_JSON` and `KY_APPLE_APP_ID` join only when set. In multi mode with either one set (`phoneSignIn`), ` native_signin` is added to the recorded `SERVER_BASE_URL`, which every version compares: a server from before that column, with or without the setting, never runs beside one with sign-in on, and switching sign-in on or off needs `accept-replica-config`. Adding the second platform and updating with sign-in off stay rolling (`TestNativeSignInRefusesServersWithoutTheColumn`, `TestSwitchingPhoneSignInOnNeedsAccept`).

- `KYPOST_SSO_START_PER_MINUTE` joins the fingerprint only when set to something other than its default (300; `unlessDefault`), so unset and the Compose default leave every existing record unchanged (`TestSSOStartRateDefaultKeepsTheRecord`). Each replica meters SSO starts in its own memory.

- `KYPOST_DATABASE_MAX_SCHEMAS_PER_CONN` is `Shared` and compared as its effective value (`number("64")`), so a replica cannot silently disable schema retirement (`0`) or run a different cap; changing it requires stopping all replicas and running `accept-replica-config` (`TestMaxSchemasPerConnIsSharedAndNormalized`). `KYPOST_DATABASE_MAX_CONN_LIFETIME` stays `PerHost` alongside `KYPOST_DATABASE_POOL_SIZE` and `KYPOST_DATABASE_MIN_CONNS` because pool sizing/lifetime is process-local and startup enforces a mandatory `10s..24h` floor (cannot be disabled).

- `KYPOST_RECEIPT_SIGNER_DATABASE_URL` belongs to receiving processes only and stays outside the shared replica fingerprint.

## Verification

- `go test -race ./internal/replica/` checks the classification on any driver; with `KYPOST_TEST_DATABASE_URL` also every refusal and allowed start of `TestTopologyGuard`, `TestReplicaConfigRecordsAndRefuses`, `TestProvisionedKeysAreFingerprinted` and `TestFirstStartsRaceThroughTheRecord`.

## Child DOX Index
