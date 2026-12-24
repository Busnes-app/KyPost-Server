package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handleReviewPairing is an explicit Play-review escape hatch for the one
// account named by REVIEW_PAIRING_USERNAME (exact match). It takes the same
// derived credential and the same protections as handleLogin (verifyLogin);
// any other username fails like a wrong password.
func (s *Server) handleReviewPairing(w http.ResponseWriter, r *http.Request) {
	reviewUsername := users.NormalizeUsername(strings.TrimSpace(os.Getenv("REVIEW_PAIRING_USERNAME")))
	if reviewUsername == "" {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Username     string `json:"username"`
		AuthSecret   string `json:"authSecret"`
		CaptchaToken string `json:"captchaToken,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// The account is the configured one, not the one the request names, so the answer's timing
	// says nothing. A name nobody has keeps the zero stamp, and verifyLogin refuses it.
	var proof proofStamp
	if review, err := s.users.GetByUsername(reviewUsername); err == nil {
		if proof, err = s.stampProof(r.Context(), review.ID); err != nil {
			writeUnavailable(w)
			return
		}
	}
	u, ok := s.verifyLogin(w, r, s.reviewPairingLockout, req.Username, req.AuthSecret, req.CaptchaToken, func(u users.User) bool {
		return users.NormalizeUsername(u.Username) == reviewUsername
	})
	if !ok {
		return
	}
	// The password was right for u, and checking it may have upgraded the stored hash. The ID and
	// the mark stay those from before it.
	proof.Credential = signInVersion(u)
	if u.MustChangePassword || u.TOTPEnabled || u.PushMFAEnabled {
		http.Error(w, "review account requires an interactive sign-in", http.StatusForbidden)
		return
	}
	store, subscriberID, ok := s.provenPairingSubscriber(r.Context(), w, u.ID, proof, nil, func() { writeSignInChanged(w) })
	if ok {
		// direct: the token goes back to the client that proved the credential itself.
		s.writePairingResponseWithSSO(w, store, u.ID, subscriberID, proof, true, nil)
	}
}
