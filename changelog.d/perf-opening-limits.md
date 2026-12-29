Changed

- **Very large messages take turns.** When many messages over 4 MiB are opened at the same moment, the next one waits a few seconds and then says "try again shortly", so the server stays inside its memory. Other messages never wait.
