Added

- **A new cell's shared-table database is set up in one run (pre-release).** `kypost-server shared-v2 provision --first-setup` refuses a database that is in use and any KyPost process still connected, gives the login roles the passwords of the servers' own URLs, and changes nothing if it is stopped. `kypost-server shared-v2 role-settings` takes back, or sets again, the timeouts that provisioning gives KyPost's roles in the whole PostgreSQL cluster.
