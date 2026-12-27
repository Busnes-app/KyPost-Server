Changed

- **Masked addresses no longer need the name check on hosted servers.** The server makes these addresses from its own word lists, so it doesn't ask KyIdentity about them any more. Their domains therefore need not be on KyIdentity's mail domain list, where they would also be open to ordinary mailboxes. The organisation must be served, and its limit is read, at the moment the address is made. Aliases, send-as addresses and sender names are checked as before. **Roll back** by installing the earlier version; addresses made meanwhile keep working.
