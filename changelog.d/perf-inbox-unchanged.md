Changed

- **An open inbox costs the server less.** The web page asks for new mail every 30 seconds. While nothing has changed, a server on the shared database tables now answers just that instead of sending the whole list again. Loading the inbox and opening a message also take fewer database round trips. Phones and other apps keep working as before.
