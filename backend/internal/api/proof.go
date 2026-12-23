package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// proofStamp is what was true of an account BEFORE somebody's proof was checked: a password, a
// second factor, a provider's answer. The proof counts only while all of it still is
// (proofStands), so none outlives a revocation, and one that could not write everything is
// still noticed by what it did write.
//
// Read it first, check the proof, then ask proofStands under the user's pairing lock
// (holdUserPairing) right before the device, link or token is given out.
type proofStamp struct {
	Revocations uint64 // revocationMark
	Credential  string // signInVersion
	Subscriber  string // the pairing ID, which rotates when the devices are revoked
}

func (s *Server) stampProof(ctx context.Context, userID string) (proofStamp, error) {
	mark, err := s.revocationMark(ctx)
	if err != nil {
		return proofStamp{}, err
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return proofStamp{}, err
	}
	store, err := s.userStore(userID)
	if err != nil {
		return proofStamp{}, err
	}
	subscriber, err := store.GetOrCreateSubscriberID()
	return proofStamp{Revocations: mark, Credential: signInVersion(u), Subscriber: subscriber}, err
}

// stampSSOProof is stampProof for the account a provider's token names, or the zero stamp when
// there is none yet.
func (s *Server) stampSSOProof(ctx context.Context, claims *sso.SSOTokenClaims) (proofStamp, error) {
	u, err := s.users.GetBySSOSubIssuer(claims.Issuer, claims.Sub)
	if errors.Is(err, users.ErrNotFound) || errors.Is(err, users.ErrNativeAccountConflict) {
		return proofStamp{}, nil // resolveSSOUser provisions or refuses it
	}
	if err != nil {
		return proofStamp{}, err
	}
	return s.stampProof(ctx, u.ID)
}

// proofStands reports whether userID's sign-in is unchanged since p was read. The zero p, as in
// a session row an older version wrote, never stands.
func (s *Server) proofStands(ctx context.Context, userID string, p proofStamp) (bool, error) {
	if p.Subscriber == "" {
		return false, nil
	}
	now, err := s.stampProof(ctx, userID)
	if errors.Is(err, users.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	revoked, err := s.revokedSince(ctx, userID, p.Revocations)
	return !revoked && now.Credential == p.Credential && now.Subscriber == p.Subscriber, err
}

// signInVersion changes with whatever signs u in: the password, the SSO link, the role or a
// deactivation. The two-factor secret is left out: turning it on asks for no new proof, and
// turning it off or resetting it revokes.
//
// ponytail: an upgrade of the password hash's cost changes it too, so the proof that caused the
// upgrade is asked for once more. Version the password itself if that ever happens often.
func signInVersion(u users.User) string {
	b, _ := json.Marshal([]any{u.Active, u.CredentialGeneration, u.PasswordHash, u.AuthDerivation, u.LoginSalt, u.LoginIterations, u.SSOIssuer, u.SSOSub, u.SSOLinkRevokedAt})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// sessionStands reports whether r's session is still signed in as userID and, when page is
// set, its page step-up is still fresh.
func (s *Server) sessionStands(r *http.Request, userID string, page bool) (bool, error) {
	now, live, err := s.currentUser(r)
	return err == nil && live && now.UserID == userID && (!page || s.stepUpFresh(r, securityPageStepUpWindow)), err
}

// refuseLapsedProof answers a session whose proof no longer counts: the person confirms again,
// or signs in again when the session itself is over.
func (s *Server) refuseLapsedProof(w http.ResponseWriter, r *http.Request) {
	_, live, err := s.currentUser(r)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if !live {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	writeStepUpRequired(w)
}

func writeStepUpRequired(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "step_up_required", "message": "Confirm it's you again"})
}

// writeSignInChanged answers a client that proved itself without a session.
func writeSignInChanged(w http.ResponseWriter) {
	http.Error(w, "Access denied: your account's sign-in changed. Sign in again.", http.StatusForbidden)
}
