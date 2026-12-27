package processor

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// LedgerDomains answers the address ledger's questions about customers' own mail domains from
// the tenancy store. nil where they are off: the ledger then has none.
func LedgerDomains(db *sql.DB, settings *sso.Store) sso.CustomDomains {
	// Startup refused a bad value.
	if on, err := config.CustomDomainsEnabled(); err != nil || !on || db == nil {
		return nil
	}
	return ledgerDomains{db: db, settings: settings}
}

type ledgerDomains struct {
	db       *sql.DB
	settings *sso.Store
}

func (l ledgerDomains) Live(ctx context.Context, domain string) (map[string]sso.CustomDomain, error) {
	rows, _, err := tenancy.LiveMailDomains(ctx, l.db, domain)
	if err != nil {
		return nil, err
	}
	issuer := l.settings.Load().IssuerURL
	live := make(map[string]sso.CustomDomain, len(rows))
	for _, d := range rows {
		live[d.Domain] = sso.CustomDomain{Scope: d.Scope, Org: d.Org, HolderIssuer: issuer, HolderSubject: d.Holder, HolderKnown: d.HolderKnown}
	}
	return live, nil
}

func (l ledgerDomains) Dormant(ctx context.Context) (map[string]bool, error) {
	_, rows, err := tenancy.LiveMailDomains(ctx, l.db, "")
	if err != nil {
		return nil, err
	}
	scopes := make(map[string]bool, len(rows))
	for _, d := range rows {
		scopes[d.Scope] = true
	}
	return scopes, nil
}

func (l ledgerDomains) SubjectOrg(ctx context.Context, issuer, subject string) (string, error) {
	return tenancy.SubjectOrg(ctx, l.db, issuer, subject)
}
