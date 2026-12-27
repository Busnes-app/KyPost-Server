Added

- **`shared-v2 provision --later-release <database>`** prepares a shared-table database that is already in use for a release that changes tables, or for new keys. It refuses another database than the one you name and your servers use, one that was never set up, and it waits until every KyPost server is stopped. See "A later release that changes tables" in docs/OPERATIONS.md.
