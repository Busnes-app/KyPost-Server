Changed

- **Sending mail no longer waits in one line (installs with several servers).** Every send and every delivery to a mailbox on the same install held the sign-on settings for itself while it worked, so only one could go ahead at a time across all servers. They now run beside each other. Changing the settings still waits for the ones in progress and holds back those that come after it.
