Fixed

- **An erased person's mail goes even if KyIdentity's message about it never arrived (hosted).** KyPost used to read KyIdentity's list of erased people only after a restore. It now asks for new entries every minute and reads the whole list once a day, so an erasure whose message was lost starts by itself. Self-hosted servers are unchanged, and nothing has to be set up.
