Fixed

- **A server that is stopping counts as running until its work is done.** On PostgreSQL with more than one server process, the others now see it as running until it has finished, and as stopped as soon as it has. `accept-replica-config` therefore refuses until every process has ended. A mail import that is canceled because its server stops now records that before the server ends.
