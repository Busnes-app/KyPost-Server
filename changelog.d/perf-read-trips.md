Changed

- **Fewer database round trips when sending, second part.** Database transactions that only read no longer need round trips of their own to begin, to select their store and to clear up afterwards: these steps now travel with the first statement and with the end of the transaction. This also helps signing in, delivering mail and other steps that read the same data.
