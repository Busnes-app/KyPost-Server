package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// proofStamp is what was true of an account BEFORE somebody's proof was checked: a password, a
// second factor, a provider's answer. The proof counts only while all of it still is
// (proofStands), so none outlives a revocation, and one that could not write everything is
// still noticed by what it did write.
//
// Read it first, check the proof, then ask proofStands under the user's pairing lock
// (holdUserPairing) right before the device, link or token is given out; mintSession asks it
// for a session, once that is written. A sign-in names the account only when it is proven: read
// proofFence first then, and stampSince once it is known.
type proofStamp struct {
	Revocations uint64 // revocationMark
	Credential  string // signInVersion
	Subscriber  string // the pairing ID, which rotates when the devices are revoked; "" when there was none yet
	// Since is set by proofFence: a pairing ID rotated from then on (Unix milliseconds by the
	// database's clock) ends the proof, although Subscriber was read later.
	Since int64 `json:",omitempty"`
}

// stampProof reads the pairing ID, then the revocation mark, then the account. Keep this order;
// it is on purpose not proofFence's, whose margin would refuse somebody who confirms right
// after changing the password. A revocation changes the account first, then sets the mark, then
// rotates the ID. One that falls between these reads and lost a half is caught all the same:
//   - its mark was lost: the ID read here is the one it rotated, so the proof doesn't stand;
//   - its rotation was lost: the proof stands, but it is checked after the revocation, against
//     the account as changed, and by a session that ended with the mark (sessionStands).
func (s *Server) stampProof(ctx context.Context, userID string) (proofStamp, error) {
	subscriber, _, err := s.subscriberOf(userID)
	if err != nil {
		return proofStamp{}, err
	}
	if s.stampAfterSubscriber != nil {
		s.stampAfterSubscriber()
	}
	mark, err := s.revocationMark(ctx)
	if err != nil {
		return proofStamp{}, err
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return proofStamp{}, err
	}
	return proofStamp{Revocations: mark, Credential: signInVersion(u), Subscriber: subscriber}, nil
}

// fenceMargin covers a rotation that read the clock just before proofFence and was committed
// just after it. A sign-in begun this soon after a revocation is asked to begin again.
const fenceMargin = 2 * time.Second

// proofFence is the part of a proofStamp that needs no account.
func (s *Server) proofFence(ctx context.Context) (proofStamp, error) {
	mark, err := s.revocationMark(ctx)
	now := time.Now().UnixMilli()
	if err == nil && s.shared != nil {
		ctx, cancel := context.WithTimeout(ctx, sharedTimeout)
		defer cancel()
		now, err = s.shared.NowMillis(ctx)
	}
	return proofStamp{Revocations: mark, Since: now - fenceMargin.Milliseconds()}, err
}

// stampSince completes fence with u, the account as the caller checks it.
func (s *Server) stampSince(fence proofStamp, u users.User) (proofStamp, error) {
	subscriber, _, err := s.subscriberOf(u.ID)
	fence.Credential, fence.Subscriber = signInVersion(u), subscriber
	return fence, err
}

// subscriberOf reads userID's pairing ID and when it was last rotated. It creates none: a
// request that has proven nothing yet writes nothing. An account whose mailbox is still being
// set up has none. Whoever gives a device out opens the store with its full checks (userStore).
func (s *Server) subscriberOf(userID string) (id string, rotatedAt int64, err error) {
	u, err := s.users.Get(userID)
	if err != nil {
		return "", 0, err
	}
	store, err := s.signInStore(u)
	if err != nil || store == nil {
		return "", 0, err
	}
	return store.Subscriber()
}

// proofStands reports whether userID's sign-in is unchanged since p was read. The zero p, as in
// a session row an older version wrote, never stands: no account has an empty Credential.
func (s *Server) proofStands(ctx context.Context, userID string, p proofStamp) (bool, error) {
	u, err := s.users.Get(userID)
	if errors.Is(err, users.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	subscriber, rotatedAt, err := s.subscriberOf(userID)
	if err != nil {
		return false, err
	}
	revoked, err := s.revokedSince(ctx, userID, p.Revocations)
	// The first ID may be created meanwhile, by anybody; that one was never rotated.
	same := subscriber == p.Subscriber || p.Subscriber == "" && rotatedAt == 0
	return !revoked && same && signInVersion(u) == p.Credential && (p.Since == 0 || rotatedAt < p.Since), err
}

// signInVersion changes with whatever signs u in: the password, the SSO link, whether a second
// factor is on, the role or a deactivation. A request that turns a factor on itself carries its
// session's step-up over (carryStepUp).
//
// ponytail: an upgrade of the password hash's cost changes it too, so a confirmation from before
// the upgrade is asked for once more. Version the password itself if that ever happens often.
func signInVersion(u users.User) string {
	b, _ := json.Marshal([]any{u.Active, u.CredentialGeneration, u.PasswordHash, u.AuthDerivation, u.LoginSalt, u.LoginIterations, u.SSOIssuer, u.SSOSub, u.SSOLinkRevokedAt, u.TOTPEnabled, u.PushMFAEnabled})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// sessionStands reports whether r's session is still signed in as userID and, when page is
// set, its page step-up is still fresh.
func (s *Server) sessionStands(r *http.Request, userID string, page bool) (bool, error) {
	now, live, err := s.currentUser(r)
	if err != nil || !live || now.UserID != userID || !page {
		return err == nil && live && now.UserID == userID, err
	}
	return s.stepUpFresh(r, securityPageStepUpWindow)
}

// carryStepUp keeps this session's page step-up over a change of the account's second factors
// that this request made after confirming the person: before and after are the account without
// and with that one change. The step-up lasts no longer for it, and every other session's ends.
func (s *Server) carryStepUp(r *http.Request, before, after users.User) {
	old, now := signInVersion(before), signInVersion(after)
	if _, err := s.changeSession(r.Context(), currentSessionToken(r), func(sess *Session) bool {
		if sess.StepUpProof.Credential != old {
			return false
		}
		sess.StepUpProof.Credential = now
		return true
	}); err != nil {
		s.logger.Error("the page asks to confirm again: its step-up could not be carried over", "error", err.Error())
	}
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
