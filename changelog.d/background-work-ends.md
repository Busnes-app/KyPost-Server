Fixed

- **Stopping a server while it starts is no longer reported as an error (hosted).** A server told to stop during its last look at the restore mark now ends normally, without having served anything. A refused database is still reported.
