Added

- **An organization's own mail domain has a sending pause of its own (off with `KYPOST_CUSTOM_DOMAINS`).** More than 2% hard bounces, or 0.1% complaints from at least two people, over at least 50 recipients in 30 days stop sending from that domain until platform staff lift it. `GET /api/admin/send-pauses` lists it with the scope `domain`. Receiving goes on, and whoever holds the domain next counts from zero, but a pause still open goes with the domain. **PostgreSQL:** the upgrade adds the table `domain_messages`; an earlier version ignores it. Self-hosted servers are unchanged.
