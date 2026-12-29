package imap

// fetchEmailsBoundedWith fetches uids in pages, stopping once the decoded content passes
// unreadFetchByteBudget. fetchPage does the FETCH, so the bound can be tested without an
// IMAP server.
//
// go-imap's GetEmails buffers and MIME-decodes EVERY message in a call before
// returning any of it, at roughly 3.3x the wire bytes, and the per-message
// SEARCH LARGER filter on EachMessageBody bounds one message, not a batch.
//
// The budget is a RUNNING TOTAL across pages, not a per-page comparison: with a
// per-page check the map GetMessageBodies collects still grows without limit.
//
// It reports whether the budget stopped the fetch before every UID was retrieved.
func fetchEmailsBoundedWith(uids []int, fetchPage func([]int) (map[int]int64, error)) (map[int]int64, bool, error) {
	seen := make(map[int]int64, len(uids))
	var fetchedBytes int64

	for start := 0; start < len(uids); start += unreadFetchPageSize {
		end := min(start+unreadFetchPageSize, len(uids))
		page, perr := fetchPage(uids[start:end])
		if perr != nil {
			return nil, false, perr
		}
		for uid, size := range page {
			seen[uid] = size
			fetchedBytes += size
		}
		// Checked AFTER the page, so a batch that fits in one page behaves
		// exactly as it did before.
		if fetchedBytes >= unreadFetchByteBudget && end < len(uids) {
			return seen, true, nil
		}
	}
	return seen, false, nil
}
