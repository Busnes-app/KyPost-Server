package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// Agent token scopes. The scope lives in the row, never in the token, so a
// token cannot claim one.
const (
	// AgentScopeRead reads mail metadata, unencrypted bodies, folders and labels.
	AgentScopeRead = "mcp:read"
	// AgentScopeOrganize adds labelling, moving, archiving and saving drafts.
	AgentScopeOrganize = "mcp:organize"
)

// IsAgentScope reports whether scope is one an agent token may carry.
func IsAgentScope(scope string) bool {
	return scope == AgentScopeRead || scope == AgentScopeOrganize
}

var (
	ErrAgentTokenNotFound = errors.New("agent token not found")
	ErrAgentTokenLimit    = errors.New("agent token limit reached")
)

// AgentToken is one /mcp credential. Times are unix seconds; LastUsedAt is 0
// until the token is first presented; ExpiresAt is 0 when uncapped (single-tenant).
type AgentToken struct {
	ID         string
	UserID     string
	Label      string
	Hash       string
	Scope      string
	CreatedAt  int64
	LastUsedAt int64
	ExpiresAt  int64
	// CredentialGeneration is the account's users.User.CredentialGeneration
	// when the token was created; a token from another generation is refused.
	CredentialGeneration uint64
}

// LastActive is when t was last used, or created if never used.
func (t AgentToken) LastActive() int64 {
	if t.LastUsedAt > 0 {
		return t.LastUsedAt
	}
	return t.CreatedAt
}

const agentTokenColumns = `id,user_id,label,hash,scope,created_at,last_used_at,expires_at,credential_generation`

func scanAgentToken(row interface{ Scan(...any) error }) (AgentToken, error) {
	var t AgentToken
	err := row.Scan(&t.ID, &t.UserID, &t.Label, &t.Hash, &t.Scope, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt, &t.CredentialGeneration)
	return t, err
}

// CreateAgentToken stores t unless its user already holds max tokens; the
// count and the insert are one statement, so concurrent creates cannot both fit.
func (s *Store) CreateAgentToken(ctx context.Context, t AgentToken, max int) error {
	if !IsAgentScope(t.Scope) {
		return errors.New("unknown agent token scope")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO agent_tokens(`+agentTokenColumns+`)
		SELECT ?,?,?,?,?,?,0,?,? WHERE (SELECT count(*) FROM agent_tokens WHERE user_id=?) < ?`,
		t.ID, t.UserID, t.Label, t.Hash, t.Scope, t.CreatedAt, t.ExpiresAt, t.CredentialGeneration, t.UserID, max)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return ErrAgentTokenLimit
}

// AgentTokens lists userID's tokens, oldest first.
func (s *Store) AgentTokens(ctx context.Context, userID string) ([]AgentToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentTokenColumns+` FROM agent_tokens WHERE user_id=? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentToken{}
	for rows.Next() {
		t, err := scanAgentToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AgentToken looks one token up by ID.
func (s *Store) AgentToken(ctx context.Context, id string) (AgentToken, error) {
	t, err := scanAgentToken(s.db.QueryRowContext(ctx, `SELECT `+agentTokenColumns+` FROM agent_tokens WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentToken{}, ErrAgentTokenNotFound
	}
	return t, err
}

// SetAgentTokenScope changes the scope of userID's token id.
func (s *Store) SetAgentTokenScope(ctx context.Context, userID, id, scope string) error {
	if !IsAgentScope(scope) {
		return errors.New("unknown agent token scope")
	}
	return s.oneAgentToken(s.db.ExecContext(ctx, `UPDATE agent_tokens SET scope=? WHERE id=? AND user_id=?`, scope, id, userID))
}

// DeleteStaleAgentTokens deletes userID's tokens from before generation. Never a
// later one: a caller holding an old generation must not end what a newer sign-in made.
func (s *Store) DeleteStaleAgentTokens(ctx context.Context, userID string, generation uint64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM agent_tokens WHERE user_id = ? AND credential_generation < ?`, userID, generation)
	return err
}

// RenewAgentToken rotates userID's token id to a fresh secret hash and lifetime.
func (s *Store) RenewAgentToken(ctx context.Context, userID, id, hash string, createdAt, expiresAt int64, generation uint64) error {
	return s.oneAgentToken(s.db.ExecContext(ctx,
		`UPDATE agent_tokens SET hash=?, created_at=?, last_used_at=0, expires_at=?, credential_generation=? WHERE id=? AND user_id=?`,
		hash, createdAt, expiresAt, generation, id, userID))
}

// BackfillAgentTokenExpiry populates expires_at on legacy rows (expires_at = 0):
// created_at + ttlSeconds when still in the future, otherwise now + ttlSeconds
// so older tokens are never silently invalidated on upgrade. Empty userID/id
// scopes to all rows.
func (s *Store) BackfillAgentTokenExpiry(ctx context.Context, now, ttlSeconds int64, userID, id string) error {
	fallback := now + ttlSeconds
	_, err := s.db.ExecContext(ctx, `UPDATE agent_tokens
		SET expires_at = CASE
			WHEN created_at > 0 AND created_at + ? > ? THEN created_at + ?
			ELSE ?
		END
		WHERE expires_at = 0 AND (?='' OR user_id=?) AND (?='' OR id=?)`,
		ttlSeconds, now, ttlSeconds, fallback, userID, userID, id, id)
	return err
}

// DeleteAgentToken revokes userID's token id.
func (s *Store) DeleteAgentToken(ctx context.Context, userID, id string) error {
	return s.oneAgentToken(s.db.ExecContext(ctx, `DELETE FROM agent_tokens WHERE id=? AND user_id=?`, id, userID))
}

func (s *Store) oneAgentToken(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return ErrAgentTokenNotFound
}

// DeleteUserAgentTokens revokes every token the users hold.
func (s *Store) DeleteUserAgentTokens(ctx context.Context, userIDs ...string) error {
	ids, err := json.Marshal(userIDs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM agent_tokens WHERE user_id IN (SELECT value FROM `+eachID()+`)`, string(ids))
	return err
}

// DeleteAgentTokensCreatedBy revokes userID's tokens created, or last renewed, at or before
// until, and returns how many.
func (s *Store) DeleteAgentTokensCreatedBy(ctx context.Context, userID string, until int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM agent_tokens WHERE user_id=? AND created_at<=?`, userID, until)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TouchAgentToken records a use of id at now.
func (s *Store) TouchAgentToken(ctx context.Context, id string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agent_tokens SET last_used_at=? WHERE id=?`, now, id)
	return err
}

// ExpireIdleAgentTokens deletes tokens last active at or before cutoff and
// returns them; a non-empty id limits it to that one token.
func (s *Store) ExpireIdleAgentTokens(ctx context.Context, cutoff int64, id string) ([]AgentToken, error) {
	rows, err := s.db.QueryContext(ctx, `DELETE FROM agent_tokens
		WHERE (CASE WHEN last_used_at>0 THEN last_used_at ELSE created_at END) <= ? AND (?='' OR id=?)
		RETURNING `+agentTokenColumns, cutoff, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var gone []AgentToken
	for rows.Next() {
		t, err := scanAgentToken(rows)
		if err != nil {
			return nil, err
		}
		gone = append(gone, t)
	}
	return gone, rows.Err()
}

// FenceRestoredAgentTokens runs on stopped restore staging and revokes every
// agent token: the backup may hold tokens the user had already revoked, and an
// agent reconnects with a fresh token after a restore.
func FenceRestoredAgentTokens(stateDir string) (err error) {
	if err := dbbackend.SQLiteOnly(filepath.Join(stateDir, "state.db")); err != nil {
		return err
	}
	absolute, err := filepath.Abs(filepath.Join(stateDir, "state.db"))
	if err != nil {
		return err
	}
	if _, err := os.Lstat(absolute); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: absolute}).String()+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	var tables int
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='agent_tokens'").Scan(&tables); err != nil || tables == 0 {
		return err
	}
	_, err = db.Exec(`DELETE FROM agent_tokens`)
	return err
}
