Fixed

- **A short database fault no longer stops a queued message.** If the server could not read the sender's account or mailbox just then, because the database was down, busy or slow, it could take that for a withdrawn permission and never send that copy. The copy now stays queued and goes out once the database answers. A message is still stopped when the account, address or device really may not send any more, and the server log now gives the kind of reason, without names or addresses.
