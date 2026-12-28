Added

- **An outbound mail gateway can read the list of customers' mail domains (hosted, off).** With its key pin in `KYPOST_SENDING_GATEWAY_PINS`, `kypost-server receiving sending-domains` prints the proven domains; the key can do nothing else. If the gateway answers that it does not list a domain yet, mail from that domain waits up to 5 days instead of failing after six tries. Self-hosted servers are unchanged.
