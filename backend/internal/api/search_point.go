package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// continuingSearch is a mail client whose search can go on where the last one stopped.
type continuingSearch interface {
	SearchFrom(ctx context.Context, folder, field, query string, limit int, from mailbox.SearchPoint) (mailbox.SearchRun, error)
}

// maxSearchPointText bounds what a request can hand in; a full point stays well below it.
const maxSearchPointText = 4096

// searchPoints writes and reads the points of one search: one person's, in one folder of one
// mailbox as it is since its last restore, for the same words. A point grants nothing, access
// is asked in every run; it is keyed so that nobody can use one for another search.
type searchPoints struct {
	key    []byte
	search []any
}

func (s *Server) searchPointsFor(ac AuthContext, mail imapadapter.Client, folder, field, query string) searchPoints {
	return searchPoints{[]byte(s.pairingSecret), []any{ac.UserID, ac.Mailbox, imapadapter.MailSourceIdentity(mail),
		imapadapter.MessageReference(mail, "0"), folder, field, query}}
}

func (p searchPoints) sum(point []byte) []byte {
	mac := hmac.New(sha256.New, p.key)
	_, _ = mac.Write([]byte("kypost:search-point:v1\x00"))
	bound, _ := json.Marshal([]any{p.search, string(point)}) // strings only
	_, _ = mac.Write(bound)
	return mac.Sum(nil)
}

// text is empty when there is nothing to go on from, or no key to protect it with.
func (p searchPoints) text(next *mailbox.SearchPoint) string {
	if next == nil || len(p.key) == 0 {
		return ""
	}
	point, err := json.Marshal(next)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(point) + "." + base64.RawURLEncoding.EncodeToString(p.sum(point))
}

// point reads what text wrote. Anything else is the beginning: the search then starts anew.
func (p searchPoints) point(text string) mailbox.SearchPoint {
	var at mailbox.SearchPoint
	head, tail, ok := strings.Cut(text, ".")
	if !ok || len(p.key) == 0 || len(text) > maxSearchPointText {
		return at
	}
	point, err := base64.RawURLEncoding.DecodeString(head)
	sum, sumErr := base64.RawURLEncoding.DecodeString(tail)
	if err != nil || sumErr != nil || !hmac.Equal(sum, p.sum(point)) || json.Unmarshal(point, &at) != nil {
		return mailbox.SearchPoint{}
	}
	return at
}
