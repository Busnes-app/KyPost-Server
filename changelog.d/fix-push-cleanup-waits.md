Fixed

- **PostgreSQL: the one-time clean-up of browser push keys now waits for older database transactions.** It is recorded as done only once it covered every row. If another transaction or another replica holds it up, KyPost starts normally, writes one line to the log and goes on at the next start. Installs that finished the clean-up with an earlier release run it once more; it takes a moment per account, and one start spends at most about half a minute on rewriting and waiting. SQLite and the shared-table layout are not affected.
