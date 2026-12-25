Fixed

- **Mail that waits for the recipient's mailbox no longer looks like a failed send.** When a mailbox or server can't take a message for the moment, KyPost keeps it and tries again by itself. The sender now reads that, compose closes, and the message isn't sent twice. An error remains only for mail that was refused, wasn't stored, or whose fate nobody can tell, and it says which in plain words.
- **The notice that a message wasn't sent is in the tab that opens first.** It was sorted like other mail and could end up in "Uncategorized", where it is easy to miss. Neither rules nor automatic sorting move it now, whatever the tabs are called. If the message is back in Drafts, "Open the draft" in the notice opens it. The notice that a Sent copy couldn't be kept shows in the same tab.
