Changed

- **The receiving server takes less memory for very large messages.** It takes the memory before it reads one and answers "try again later" when there's none, so that other mail goes on meanwhile. Encrypted copies for several people wait on disk instead of in memory until they are stored.
