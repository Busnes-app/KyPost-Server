Changed

- **Very large messages take turns.** When many messages over 1 MiB are opened at the same moment, the next one waits a few seconds and then says "try again shortly", so the server stays inside its memory. Smaller messages don't wait for that. The message list asks again by itself.
