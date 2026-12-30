package sso

import (
	"context"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
)

// MailBlockOwnerResolver gets the org and shared status for an admitted owner.
// Single-tenant receiving has neither and supplies no resolver.
type MailBlockOwnerResolver func(ctx context.Context, issuer, subject, mailbox string) (org string, shared bool, err error)

// MailBlockScopes uses admitted assignments rather than aliases or SMTP input.
func MailBlockScopes(ctx context.Context, current map[string]NativeAssignment, resolve MailBlockOwnerResolver) (map[string]ingress.MailBlockScope, error) {
	scopes := make(map[string]ingress.MailBlockScope, len(current))
	for id, a := range current {
		scope := ingress.MailBlockScope{Account: a.UserID()}
		if resolve != nil {
			read, end := context.WithTimeout(ctx, HeldReadWait) // every caller holds the domain fence
			org, shared, err := resolve(read, a.Owner.Issuer, a.Owner.Subject, id)
			end()
			if err != nil {
				return nil, err
			}
			if org == "" {
				return nil, ErrNativeProvisioning
			}
			scope.Org = org
			if shared {
				scope.Account = ""
			}
		}
		scopes[id] = scope
	}
	return scopes, nil
}
