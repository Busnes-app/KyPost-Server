Fixed

- **A two-step reset that arrives late no longer signs people out a second time.** When KyIdentity could deliver the news of a reset only later, Mail also ended the sign-ins that the person had made since. With a KyIdentity that sends the time of the reset, browsers and phones signed in with KyIdentity after it now stay signed in, and signing in again needn't wait. Everything older still ends, and so do app passwords for contacts, AI agent tokens and unfinished pairings, whenever they were made. An older KyIdentity changes nothing: everything ends, as before.
