Added

- **Hosted servers answer for customers' own mail domains when mail arrives (off).** With `KYPOST_CUSTOMER_DOMAINS=true` a server asks a sender to try again while a domain is not proven yet or its list of domains is out of date, and refuses mail for a removed or unknown domain. No customer address exists yet, so nothing is delivered. **Hosted MX hosts:** update them before turning this on, then generate their receiving profile again. Self-hosted servers are unchanged.
