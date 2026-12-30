Changed

- **More, smaller parts for the mail tables of a new shared database.** A database newly set up with `shared-v2 provision` splits its three large mail tables into 32 parts instead of 16, so that each part stays small in a large install. A database that already has 16 parts keeps them and takes this release without any change to its mail. Provisioning, and the start of a server, now refuse a database in which one of these parts is missing.
