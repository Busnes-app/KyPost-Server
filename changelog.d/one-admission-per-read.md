Changed

- **Reading mail asks the database far less.** On the shared-table layout, a request for the inbox list or a message now checks the account and its mailbox once and uses that answer for at most five seconds, instead of checking again before each step. The inbox list needs 22 round trips to PostgreSQL instead of 99, opening a message 18 instead of 49. A sign-out, a disabled account or a changed role still counts from the next request on, and sending or changing mail is still checked before every step.
