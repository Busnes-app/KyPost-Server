Fixed

- **After a restore, a phone whose person has left still erases its mail.** The restore removes every phone, and until now it kept no trace, so all of them only asked for a new sign-in. The server now remembers them for 100 days, without a name or address. Once the restored server is released, a phone hears "sign in again", or to erase its mail if its person lost access or was deleted. See [the restore steps](docs/RESTORE.md#releasing-a-hosted-cell-or-more-than-256-people).
