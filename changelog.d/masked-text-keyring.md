Fixed

- **A page can open the mail key again after the browser's storage failed once.** When the browser couldn't open its key storage, or closed it later, the mail key stayed out of reach until the page was reloaded. "Try again" now works (ky-ui 0.22.1).
- **The hosted service no longer sends people to their administrator for masked addresses.** With none set up it says that they aren't available yet. Self-hosted servers keep their text.
