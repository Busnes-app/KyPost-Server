Changed

- **Shorter retention on hosted servers.** Sorting decisions, the record of administrators' actions and the record of an organization's sender blocks are deleted after 24 hours, and records of forwarding settings after 30 days. A sweep runs every 10 minutes. Self-hosted servers keep what they kept. On the shared-table layout (pre-release), stop every KyPost process and run `kypost-server shared-v2 provision --later-release <database>` before you start this version.
