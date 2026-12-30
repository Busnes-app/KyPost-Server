package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// openRetryAfter is the Retry-After of a 503 for a large message that found no memory.
const openRetryAfter = "5"

// storageHeader says on a failed opening that object storage did not answer in time, so the web
// page explains that and asks again by itself. The status and the text stay what they were for
// every other client.
const storageHeader = "X-KyPost-Storage"

// openingMail, listingMail, openingOne and mailOpened are mailbox.Opening, Listing, Patient and
// Opened for files where mailbox is a folder's name.
func openingMail(ctx context.Context) (context.Context, func()) { return mailbox.Opening(ctx) }

func listingMail(ctx context.Context) (context.Context, func()) { return mailbox.Listing(ctx) }

func openingOne(ctx context.Context) context.Context { return mailbox.Patient(ctx) }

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

// writeBodyUnavailable answers for one message whose body can't be read now. silent is
// MessageContent.Silent, which vol.Object.ReadBody has logged, within its limit.
func (s *Server) writeBodyUnavailable(w http.ResponseWriter, uid int, silent bool) {
	if silent {
		w.Header().Set(storageHeader, "slow")
	} else {
		s.logger.Error("message body unavailable", "uid", strconv.Itoa(uid))
	}
	http.Error(w, "failed to fetch message", http.StatusBadGateway)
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
