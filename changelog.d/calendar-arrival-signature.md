Added

- **KyPost signs calendar mail from outside when it arrives (hosted, off by default).** The receiving process can sign each part it seals for KyCalendar, so that the recipient's browser can check it with a key of its own build. The keys come from a file that only the receiving process gets, `KYPOST_CALENDAR_ARRIVAL_KEYS_FILE`; without it nothing changes. Set it only after KyCalendar supports the signature ([contract](docs/calendar-sealed-send-v2.md), section 4.7).
