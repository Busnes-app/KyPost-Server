Changed

- **Fewer database round trips when sending.** The check that every recipient on this server gets an encrypted copy read each recipient's keys and devices twice. It now reads them once per check. The check still runs again just before a message is queued, with everything read anew, so a device or an account that ended in between still stops the message.
