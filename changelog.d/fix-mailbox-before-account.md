Fixed

- **Many new people can join at once without slowing the database.** A new mailbox's storage is now built before the short database transaction that adds the account, not inside it. If a server stops in between, another one takes the storage over; if the person was removed meanwhile, no account appears and the storage goes. An organisation that is suspended or being deleted gets no new accounts until that ends.
