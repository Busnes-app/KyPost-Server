package state

import (
	"context"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The breaker of one customer domain (hosted custom domains spec, section 3). It counts by the
// domain's binding, so whoever has the domain next starts with no history. A pause that is still
// open is the domain's, like a hold by staff: it holds for the next binding until they lift it.

// The foreign key makes retention and account erasure remove the rows with their messages.
const domainMessagesSchema = `
CREATE TABLE IF NOT EXISTS domain_messages (
 message_id TEXT PRIMARY KEY REFERENCES ses_messages(message_id) ON DELETE CASCADE,
 binding TEXT NOT NULL,
 counted BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS domain_messages_binding ON domain_messages(binding);
`

const sesDomainKey = "domain:" // ses_pauses key prefix: domain:<org>:<binding>

// DomainPauseKey is the ses_pauses key of the breaker of org's domain bound as binding. It
// names org so that the erasure of an organisation finds it.
func DomainPauseKey(org, binding string) string { return sesDomainKey + org + ":" + binding }

func splitDomainPauseKey(key string) (org, binding string, ok bool) {
	rest, ok := strings.CutPrefix(key, sesDomainKey)
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":")
}

// domainPausesOf is a LIKE pattern for every domain breaker of an "org:" key; "" for any other.
func domainPausesOf(key string) string {
	org, ok := strings.CutPrefix(key, sesOrgKey)
	if !ok || strings.ContainsAny(org, `%_\`) {
		return ""
	}
	return DomainPauseKey(org, "%")
}

func domainScope(org, binding string) sesScope {
	return sesScope{DomainPauseKey(org, binding), `m.message_id IN (SELECT d.message_id FROM domain_messages d WHERE d.binding=? AND d.counted=1)`, []any{binding}, sesOrgRule}
}

// BindDomainMessage counts a recorded message for the breaker of the domain it is from. A retry
// keeps the first binding.
func (s *Store) BindDomainMessage(ctx context.Context, messageID, binding string) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `INSERT INTO domain_messages(message_id,binding) VALUES(?,?) ON CONFLICT(message_id) DO NOTHING`, messageID, binding)
	return err
}

// DomainRefusal is ErrSendPaused when the domain's breaker is open, or one of earlier: the pause
// keys of the bindings that had the domain before. It applies the breaker first, like SendRefusal.
func (s *Store) DomainRefusal(ctx context.Context, org, binding string, earlier []string, now time.Time) error {
	sc := domainScope(org, binding)
	if _, _, err := s.evaluateScope(ctx, sc, now.Unix()); err != nil {
		return err
	}
	args := []any{sc.key}
	for _, key := range earlier {
		args = append(args, key)
	}
	var paused bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_pauses WHERE user_id IN (?`+strings.Repeat(",?", len(earlier))+`) AND paused=1)`, args...).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return ErrSendPaused
	}
	return nil
}

// domainScopes is the breakers of the customer domains the account wrote from.
func (s *Store) domainScopes(ctx context.Context, userID, orgID string, now int64) ([]sesScope, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT d.binding FROM domain_messages d JOIN ses_messages m ON m.message_id=d.message_id
		WHERE m.user_id=? AND m.org_id=? AND m.at>? AND d.counted=1 ORDER BY d.binding`, userID, orgID, now-sesWindow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sesScope
	for rows.Next() {
		var binding string
		if err := rows.Scan(&binding); err != nil {
			return nil, err
		}
		out = append(out, domainScope(orgID, binding))
	}
	return out, rows.Err()
}
