Changed

- **The server follows the layout its database records (KyPost database redesign; not used at runtime yet).** On the shared-table layout a server now uses two connection pools: `kypost_system` for what works across organisations and `kypost` for one organisation's mail and mailbox state, so a mail query on the wrong one is refused by the database. Sign-in, mailbox admission and the mail and state stores find an account's organisation from its own binding. No release switches the layout on yet, and today's layout is unchanged.
