Added

- **Limits for calendar invitations to guests outside Krotri (hosted).** They are counted for each person, organization and address ([contract](docs/calendar-sealed-send-v2.md), section 3c), with keyed hashes instead of addresses. Hourly sending limits don't apply to them, because one list has up to 25 guests. Where calendar sending is on, a tenth of `KYPOST_EXTERNAL_CELL_RECIPIENTS_PER_DAY` is kept for changes and cancellations of open invitations: other mail to outside addresses waits from 90 % on, and staff see the budget without that tenth.
