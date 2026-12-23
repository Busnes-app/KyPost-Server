### Added

- **Erasing mail on the shared-table layout needs KyIdentity's signature (KyPost database redesign).** Mail of a deleted organisation or an erased member is deleted by the daemon under a database role of its own, and only with an order that KyIdentity signed for that erasure, with Ed25519 and SLH-DSA-SHA2-192s. The database checks both signatures and compares the order with its own list of what belongs to them. The web servers cannot erase mail.
