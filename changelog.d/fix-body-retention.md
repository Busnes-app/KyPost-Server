Fixed

- **A large deleted message leaves the bucket after 14 days instead of 30 (hosted servers).** That is the time a database can be restored to, so a restored server still finds every message it lists. Messages under 128 KiB were always deleted from the database at once. The readable original of an own copy that was encrypted later (`KYPOST_SEAL_STORED_COPIES=on`) is also kept for 14 days, not for 30.
- **Nothing is deleted from storage while a restored hosted server waits for its release.** Organisations deleted and people erased since the backup are written down, and their data goes right after the release. The report of `fence-restored-database` also gives the number of all missing message bodies (`missingBodiesTotal`).
- **The days the bucket keeps hidden files can be set (hosted servers).** `KYPOST_S3_VERSION_DAYS` says what the bucket's rule for noncurrent versions says, 35 if unset. The staff purge status counts with it. Change the bucket's rule first.
