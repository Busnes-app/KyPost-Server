package api

import (
	"context"
	"errors"
	"net/http"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// openRetryAfter is the Retry-After of a 503 for a large message that found no memory.
const openRetryAfter = "5"

// openingMail, listingMail and mailOpened are mailbox.Opening, Listing and Opened for files where mailbox is
// a folder's name.
func openingMail(ctx context.Context) (context.Context, func()) { return mailbox.Opening(ctx) }

func listingMail(ctx context.Context) (context.Context, func()) { return mailbox.Listing(ctx) }

func mailOpened(ctx context.Context, n int) { mailbox.Opened(ctx, n) }

// opensMail marks a route that opens whole messages: a large one waits for its memory, which
// the request then holds until it is answered (mailbox.Opening).
func opensMail(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, done := openingMail(r.Context())
		defer done()
		next(w, r.WithContext(ctx))
	}
}

// writeOpenBusy answers imapadapter.ErrOpenBusy and says whether err was that.
func writeOpenBusy(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, imapadapter.ErrOpenBusy) {
		return false
	}
	w.Header().Set("Retry-After", openRetryAfter)
	http.Error(w, imapadapter.ErrOpenBusy.Error(), http.StatusServiceUnavailable)
	return true
}
