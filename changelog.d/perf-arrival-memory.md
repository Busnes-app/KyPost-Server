Changed

- **Very large messages take less memory when they arrive.** This goes for reading, sorting and encrypting them. They share one part of the server's memory with those people open, and wait a moment when it is taken; other mail goes on meanwhile. A message with more than 1 MiB of header lines is kept unchanged but handled like any other message that can't be read.
