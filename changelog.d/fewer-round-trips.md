Changed

- **Fewer round trips to PostgreSQL.** A single read now goes to the database together with its settings, in one round trip instead of three or four, and a connection that only ran such reads goes back to the pool without a reset. On the shared-table layout, the inbox list, opening a message and sending need about half as many round trips as before, so they answer sooner where the database is in another data centre, and each connection serves more people.
