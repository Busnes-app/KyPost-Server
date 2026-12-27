Fixed

- **Slow object storage no longer holds up a mailbox.** On hosted servers, encrypting an arrived message, sealing an older copy and re-encrypting mail read and wrote the message in object storage while they held the mailbox's database lock. They now do that before, and only check inside the lock that the message is still the same one.
