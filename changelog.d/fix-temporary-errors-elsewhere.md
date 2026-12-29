Fixed

- **A short database problem no longer counts as a refusal (hosted).** A new person whose mailbox could not be set up at that moment waited 5 minutes or longer for the next try; now it is tried again within about a minute. KyCalendar was told that the sender's address isn't active, and so gave up on the invitation; now it is asked to try again. Saving a rule at that moment could switch off its forwarding to an outside address; now the rule stays as it was, and Mail asks to try again.
- **Signing out stops a mailbox set-up that is still running in the page (hosted).** Before, the page could go on asking, and even start a new sign-in. If the set-up was refused, the page now says so at once instead of waiting 10 minutes.
- **Two log lines about the mailbox set-up no longer name a person.** One held the person's ID, the other could hold their ID or an address.
