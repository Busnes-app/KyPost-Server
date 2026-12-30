Fixed

- **The mail list stays when the server is busy for a moment.** When several devices or servers updated the same account's mail list at once, KyPost could answer "failed to sync mail cache" and the web app emptied the list. The server now waits briefly between its tries, answers "try again" (`503` with `Retry-After`) if they all fail, and the web app keeps the list it shows and asks again.
- **Every request answered with an internal error leaves a log line** with the route, the kind of error and the time taken, and nothing about a person or a message ([guide](docs/OPERATIONS.md#a-request-answered-500)).
