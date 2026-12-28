Added

- **Hosted servers can follow customers' own mail domains (off).** With `KYPOST_CUSTOMER_DOMAINS=true` a hosted server reads from KyIdentity, every 30 seconds, which domains the organizations it serves have proven, and forgets them when an organization is deleted or moves to another cell. Nothing receives or sends for these domains yet. Self-hosted servers are unchanged and refuse the setting. **PostgreSQL:** the upgrade adds two tables, `mail_domains` and `mail_domain_poll`; an earlier version ignores them.
