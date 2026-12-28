Fixed

- **The steps for stopping a receiving server that was taken over also work behind a connection pooler.** Behind PgBouncer, for example, the address of a database session does not tell the two servers apart.
