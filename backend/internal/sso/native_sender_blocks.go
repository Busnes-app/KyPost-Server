package sso

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// MailBlockScopes translates already-admitted assignments, not SMTP aliases,
// into the personal/organization policy namespaces used by the receiving store.
func MailBlockScopes(ctx context.Context, db *sql.DB, current map[string]NativeAssignment) (map[string]ingress.MailBlockScope, error) {
	scopes := make(map[string]ingress.MailBlockScope, len(current))
	for id, a := range current {
		scope := ingress.MailBlockScope{Account: a.UserID()}
		if db != nil {
			org, err := tenancy.SubjectOrg(ctx, db, a.Owner.Issuer, a.Owner.Subject)
			if err != nil {
				return nil, err
			}
			if org == "" {
				return nil, tenancy.ErrNotServed
			}
			scope.Org = org
			members, err := tenancy.MailboxMembers(ctx, db, id)
			if err != nil {
				return nil, err
			}
			if len(members) != 0 {
				scope.Account = ""
			}
		}
		scopes[id] = scope
	}
	return scopes, nil
}
