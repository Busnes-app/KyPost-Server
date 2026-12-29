Changed

- **Searching a large mailbox is much faster.** A search through message texts no longer guesses the character set of every message; text that is plainly in the character set it names is read as it says. This also corrects some messages whose accented letters were shown wrongly. On the shared database tables, the first look at an inbox after new mail or a restart takes far fewer database round trips.
- **Many searches at once can't exhaust the server's memory.** One server searches the texts of four mailboxes at a time, at most two for one account. Further searches wait a moment and are then asked to try again shortly. While you type, the page ends a search that a newer one replaces.
