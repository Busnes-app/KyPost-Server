Fixed

- **A hosted server starts on the shared-table layout (pre-release).** It needs to read the receipt keys, and the check of the database's rights refused exactly that. The check now allows `kypost_system` to read them, and nothing else there, as long as nobody can sign in as the tables' owner ([guide](docs/RECEIVING_SETUP.md#receiving-receipts)). The layout's release is 16: run `kypost-server shared-v2 provision --later-release <database>` before you start this version on a database that was provisioned earlier.
