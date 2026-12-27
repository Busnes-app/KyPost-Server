Fixed

- **Encrypted mail opens from search and from older pages.** Opening a message or a draft now asks the server whether it is encrypted or signed and has files, so it is decrypted, checked and shown wherever it was found. An encrypted draft that this browser can't decrypt stays closed and says why.
- **Shared mailboxes stay open for their members.** Members can read them on the web again. Search, folders, flags and other changes are shown only to the owner; a member's replies and new mail go from their own mailbox. Its folders are listed as in an own mailbox, without a second inbox.
- **Replies, forwards and prints of encrypted mail carry its real subject** instead of the placeholder.
- **Printing and forwarding wait until a message is open.** One that is still loading, closed or failed can't be printed or forwarded, and the list says how many of the selected messages are closed. Replying waits only while the text loads.
- **An opened message stays with its own text** when the mail server numbers a folder anew, and it closes when its number names another message.
