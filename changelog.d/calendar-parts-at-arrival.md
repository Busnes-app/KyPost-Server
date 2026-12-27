Added

- **Calendar mail from outside for KyCalendar (hosted, off by default).** The receiving process can take the invitation, cancellation or answer out of an arriving mail, seal it for the recipient's KyCalendar and hand it over. It needs a new secret, `calendar-hash.key`, and a KyCalendar that supports it; until then nothing changes. It covers a person's own mailbox with its aliases ([contract](docs/calendar-sealed-send-v2.md), section 4).
