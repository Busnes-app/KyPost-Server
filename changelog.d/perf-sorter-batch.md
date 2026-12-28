Changed

- **Loading the inbox asks the database less often.** To learn from labels you changed, the server looked up the sorter's own label for each message separately, about 30 queries for a full page of the inbox. It now reads them all in one query.
