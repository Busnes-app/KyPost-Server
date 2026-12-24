package state

import (
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func TestAgentTokenStore(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "restore fences run on the SQLite files of restore staging")
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok := func(id, user string, created int64) AgentToken {
		return AgentToken{ID: id, UserID: user, Label: "agent", Hash: "h", Scope: AgentScopeRead, CreatedAt: created}
	}
	if err := s.CreateAgentToken(ctx, AgentToken{ID: "x", UserID: "u", Scope: "dav"}, 5); err == nil {
		t.Error("a dav-scoped agent token was stored")
	}
	for i, id := range []string{"a", "b"} {
		if err := s.CreateAgentToken(ctx, tok(id, "u1", int64(100+i)), 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateAgentToken(ctx, tok("c", "u1", 102), 2); !errors.Is(err, ErrAgentTokenLimit) {
		t.Errorf("third token past a cap of 2: %v", err)
	}
	if err := s.CreateAgentToken(ctx, tok("d", "u2", 50), 2); err != nil {
		t.Errorf("the cap is per user: %v", err)
	}
	if err := s.SetAgentTokenScope(ctx, "u2", "a", AgentScopeOrganize); !errors.Is(err, ErrAgentTokenNotFound) {
		t.Errorf("another user's token changed: %v", err)
	}
	if err := s.DeleteAgentToken(ctx, "u2", "a"); !errors.Is(err, ErrAgentTokenNotFound) {
		t.Errorf("another user's token deleted: %v", err)
	}
	if err := s.TouchAgentToken(ctx, "a", 1000); err != nil {
		t.Fatal(err)
	}
	gone, err := s.ExpireIdleAgentTokens(ctx, 500, "")
	if err != nil || len(gone) != 2 {
		t.Fatalf("expired %+v %v, want b and d (a was used at 1000)", gone, err)
	}
	if list, _ := s.AgentTokens(ctx, "u1"); len(list) != 1 || list[0].ID != "a" || list[0].LastActive() != 1000 {
		t.Errorf("left %+v", list)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := FenceRestoredAgentTokens(dir); err != nil {
		t.Fatal(err)
	}
	s, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if list, _ := s.AgentTokens(ctx, "u1"); len(list) != 0 {
		t.Errorf("a restore kept %d agent tokens", len(list))
	}
	if err := FenceRestoredAgentTokens(t.TempDir()); err != nil {
		t.Errorf("a restore with no state.db: %v", err)
	}
}

func TestAgentTokenExpiryBackfillAndRenew(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	const now int64 = 1_800_000_000
	const ttl int64 = 90 * 86400

	// Legacy token older than 90d -> gets now + 90d; recent legacy token -> created_at + 90d;
	// token with explicit expires_at -> untouched.
	for _, tok := range []AgentToken{
		{ID: "old", UserID: "u1", Label: "old", Hash: "h1", Scope: AgentScopeRead, CreatedAt: now - 120*86400},
		{ID: "mid", UserID: "u1", Label: "mid", Hash: "h2", Scope: AgentScopeRead, CreatedAt: now - 30*86400},
		{ID: "set", UserID: "u1", Label: "set", Hash: "h3", Scope: AgentScopeRead, CreatedAt: now - 10*86400, ExpiresAt: now + 500},
	} {
		if err := s.CreateAgentToken(ctx, tok, 10); err != nil {
			t.Fatalf("CreateAgentToken(%s): %v", tok.ID, err)
		}
	}
	if err := s.BackfillAgentTokenExpiry(ctx, now, ttl, "u1", ""); err != nil {
		t.Fatalf("BackfillAgentTokenExpiry: %v", err)
	}
	gotOld, _ := s.AgentToken(ctx, "old")
	gotMid, _ := s.AgentToken(ctx, "mid")
	gotSet, _ := s.AgentToken(ctx, "set")
	if gotOld.ExpiresAt != now+ttl {
		t.Fatalf("old.ExpiresAt = %d, want %d", gotOld.ExpiresAt, now+ttl)
	}
	if gotMid.ExpiresAt != (now-30*86400)+ttl {
		t.Fatalf("mid.ExpiresAt = %d, want %d", gotMid.ExpiresAt, (now-30*86400)+ttl)
	}
	if gotSet.ExpiresAt != now+500 {
		t.Fatalf("set.ExpiresAt = %d, want %d (untouched)", gotSet.ExpiresAt, now+500)
	}
	if err := s.RenewAgentToken(ctx, "u2", "old", "h-wrong", now+10, now+10+ttl, 0, "p"); !errors.Is(err, ErrAgentTokenNotFound) {
		t.Fatalf("cross-user renew: %v, want ErrAgentTokenNotFound", err)
	}
	if err := s.RenewAgentToken(ctx, "u1", "old", "h-new", now+10, now+10+ttl, 3, "p"); err != nil {
		t.Fatalf("RenewAgentToken: %v", err)
	}
	gotRenewed, _ := s.AgentToken(ctx, "old")
	if gotRenewed.Hash != "h-new" || gotRenewed.CreatedAt != now+10 || gotRenewed.LastUsedAt != 0 || gotRenewed.ExpiresAt != now+10+ttl {
		t.Fatalf("renewed row = %+v", gotRenewed)
	}
}
