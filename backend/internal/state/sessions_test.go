package state

import (
	"testing"
	"time"
)

// TestRevokeSeveralUsers: one call ends the sessions and agent tokens of every user it names,
// except the session it is told to keep, and touches nobody else's.
func TestRevokeSeveralUsers(t *testing.T) {
	s := newScheduledStore(t)
	ctx, expires := t.Context(), time.Now().Add(time.Hour).UnixMilli()
	users := []string{"one", `t"wo`, "other"}
	for _, u := range users {
		for _, n := range []string{"-a", "-b"} {
			if err := s.PutSession(ctx, u+n, u, "", "{}", expires, SessionFence{}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateAgentToken(ctx, AgentToken{ID: u + n, UserID: u, Hash: u + n, Scope: AgentScopeRead}, 5); err != nil {
				t.Fatal(err)
			}
		}
	}
	seq, err := s.RevokeUserSessions(ctx, []string{"one-a"}, users[:2]...)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUserAgentTokens(ctx, users[:2]...); err != nil {
		t.Fatal(err)
	}
	for i, u := range users {
		want, tokens := seq, 0
		if i == 2 {
			want, tokens = 0, 2
		}
		if gen, err := s.RevocationGen(ctx, u); err != nil || gen != want {
			t.Errorf("%s: revocation %d %v, want %d", u, gen, err, want)
		}
		if list, err := s.AgentTokens(ctx, u); err != nil || len(list) != tokens {
			t.Errorf("%s: %d agent tokens %v, want %d", u, len(list), err, tokens)
		}
		for _, n := range []string{"-a", "-b"} {
			if _, ok, err := s.Session(ctx, u+n); err != nil || ok != (i == 2 || u+n == "one-a") {
				t.Errorf("session %s live=%v %v", u+n, ok, err)
			}
		}
	}
}
