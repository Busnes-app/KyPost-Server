Changed

- **A limit for nested multiparts.** A message may now nest up to 16 multiparts in each other; ordinary mail nests a handful. One with more is kept unchanged but handled like any other message that can't be read. In a mailbox on another mail server, a message that can't be read is now shown as unreadable instead of as missing, and is reported once when it arrives.
