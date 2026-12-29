Fixed

- **A new person's mailbox is set up right after they are activated.** Setting up a mailbox that took longer than a second was stopped and started again only at the next pass, up to a minute later. It now goes on after the directory event is answered, and people who arrive while others are being set up follow as soon as there is room. While mailboxes are being set up, other directory changes, such as a deactivation, also wait less.
