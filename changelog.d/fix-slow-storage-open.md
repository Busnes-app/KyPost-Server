Fixed

- **Opening a mail while the storage is slow (hosted).** When the object storage took more than a few seconds to answer, KyPost only said that the message couldn't be loaded. It now waits longer for a message of up to 1 MiB. If that isn't enough, the web page says that the storage is slow and your message is safe, and tries again by itself for about a minute. After that there is a "Try again" button. Servers that keep mail on their own disk or in their database work as before.
- **The log says where a slow storage stopped.** It names the phase, status, time and the storage's request number, never a person, organisation or message, and at most once every 10 seconds.
