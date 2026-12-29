Changed

- **Faster set-up of new mailboxes.** When KyIdentity adds a person, a server with a PostgreSQL database now needs less than half as many exchanges with the database to set up the mailbox. This helps most when the database runs on another machine and when many people are added at once: mailboxes are set up one after the other, and before, a set-up often took longer than the time a request may wait, so it was only finished by a later attempt. Nothing changes in what is stored or checked.
