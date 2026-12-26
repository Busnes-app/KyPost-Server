Fixed

- **Deleting an organisation or a person finishes on a busy hosted server, and mail keeps arriving meanwhile.** KyPost looks through the records of the last 30 days of received mail for the deleted addresses. It did so in one long transaction with a query for each recipient. On a server with much mail PostgreSQL ended that after 30 seconds, and each new try began again. It now works in short steps and keeps what is done.
