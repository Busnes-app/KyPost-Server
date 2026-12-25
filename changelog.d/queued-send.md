Fixed

- **Mail that waits for the recipient's mailbox no longer looks like a failed send.** When a mailbox or server can't take a message for the moment, KyPost keeps it and tries again by itself. The sender now reads that, compose closes, and the message isn't sent twice. An error remains only for mail that was refused, wasn't stored, or whose fate nobody can tell, and it says which in plain words.
