Added

- **A hosted receiving server says how it is.** `receiving serve --tls` answers `/livez` and `/readyz` on the loopback address of its own container, so an orchestrator can take a server that hangs, or has lost its spam scanner or database, out of service ([probes](docs/RECEIVING_SETUP.md#health)). A database failover of up to a minute takes none out.
