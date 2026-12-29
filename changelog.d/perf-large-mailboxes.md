Changed

- **Searching a large mailbox is much faster.** A search through message texts no longer guesses the character set of every message; text that is plainly in the character set it names is read as it says. This also corrects some messages whose accented letters were shown wrongly. On the shared database tables, the first look at an inbox after new mail or a restart takes far fewer database round trips.
- **Many searches at once share a fixed part of the server's memory.** One server searches the texts of four mailboxes at a time, at most two for one account. Together they hold a few megabytes of mail, or one larger message. Further searches wait a moment and are then asked to try again shortly, and the page says so instead of "nothing found". While you type, the page ends a search that a newer one replaces.
- **One large HTML message no longer ends a search.** A search that met an HTML message of about 10 MiB or more failed altogether; now it is searched like any other.
- **KyPost keeps to its container's memory limit.** It frees memory sooner once it uses three quarters of the limit. `GOMEMLIMIT` replaces that value.
