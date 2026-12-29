Fixed

- **A lock is free as soon as its work ends.** On PostgreSQL, a lock released at the moment its connection was being checked could stay taken for a short while. The next backup was then refused with "a backup is already in progress", and a background role could start later than needed. The release now waits for that check to be answered, for at most as long as the check itself may take.
