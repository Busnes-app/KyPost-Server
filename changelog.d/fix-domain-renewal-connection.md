Fixed

- **Sending no longer waits for a server that is out of database connections.** A server that renews the proof of a mail domain now gets the next free connection, and stops after two seconds if there is none. Until then, sends on every server waited behind it. While the saved proof is still valid, mail goes on with it.
