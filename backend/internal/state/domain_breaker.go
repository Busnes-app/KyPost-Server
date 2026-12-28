package state

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The breaker of one customer domain (hosted custom domains spec, section 3). It belongs to the
// domain's name, like a hold by staff: adding the domain again, moving it or deleting its
// organisation ends no pause, and what still counts goes on counting.

// The foreign key makes retention and account erasure remove the rows with their messages.
const domainMessagesSchema = `
CREATE TABLE IF NOT EXISTS domain_messages (
 message_id TEXT PRIMARY KEY REFERENCES ses_messages(message_id) ON DELETE CASCADE,
 domain TEXT NOT NULL,
 counted BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS domain_messages_domain ON domain_messages(domain);
`

const sesDomainKey = "domain:" // ses_pauses key prefix of a customer domain's breaker

// DomainPauseKey is the ses_pauses key of domain's breaker. Never log it: it holds the name.
func DomainPauseKey(domain string) string { return sesDomainKey + domain }

// PausedDomain is the domain of a DomainPauseKey, false for any other key.
func PausedDomain(key string) (string, bool) { return strings.CutPrefix(key, sesDomainKey) }

func domainScope(domain string) sesScope {
	return sesScope{DomainPauseKey(domain), `m.message_id IN (SELECT d.message_id FROM domain_messages d WHERE d.domain=? AND d.counted=1)`, []any{domain}, sesOrgRule}
}

// BindDomainMessage counts a recorded message for the breaker of the domain it is from. A retry
// changes nothing. It is for a direct attempt, which leaves only once this is done; relayed mail
// has left already and takes RecordDomainMessage.
func (s *Store) BindDomainMessage(ctx context.Context, messageID, domain string) error {
	return bindDomain(pgdialect.AtomicWrite(ctx), s.db, messageID, domain)
}

func bindDomain(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, messageID, domain string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO domain_messages(message_id,domain) VALUES(?,?) ON CONFLICT(message_id) DO NOTHING`, messageID, domain)
	return err
}

// DomainRefusal is ErrSendPaused when the domain's breaker is open. It applies the breaker first,
// like SendRefusal.
func (s *Store) DomainRefusal(ctx context.Context, domain string, now time.Time) error {
	sc := domainScope(domain)
	if _, _, err := s.evaluateScope(ctx, sc, now.Unix()); err != nil {
		return err
	}
	var paused bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ses_pauses WHERE user_id=? AND paused=1)`, sc.key).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return ErrSendPaused
	}
	return nil
}

// domainScopes is the breakers of the customer domains the account wrote from.
func (s *Store) domainScopes(ctx context.Context, userID string, now int64) ([]sesScope, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT d.domain FROM domain_messages d JOIN ses_messages m ON m.message_id=d.message_id
		WHERE m.user_id=? AND m.at>? AND d.counted=1 ORDER BY d.domain`, userID, now-sesWindow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sesScope
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		out = append(out, domainScope(domain))
	}
	return out, rows.Err()
}
