Changed

- With PostgreSQL, deleting an account or an organisation no longer reads the whole list of received messages to find the addresses that go; it looks them up. This matters on servers that have received a lot of mail. The first start after the update builds an index for it, and mail that arrives in that moment waits until it is done.
