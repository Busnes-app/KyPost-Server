package sso

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// NativeAddressOwnerShared resolves a recipient or sender address to the
// opaque (org, mailbox) that owns it on the shared_v2 layout
// (kypost_native_authority.sys_resolve_address, KyPost database redesign
// PR 3c): the dispatch bootstrap of local delivery and out-of-office, which
// hold no capability yet. Plus addressing follows NativeAddressFor: the
// address as written when the ledger holds it, in any state, else its
// PlusBase. Unknown, inactive and unbound addresses all return ok false; the
// rest of the ledger row is read under the resolved org's capability. No
// runtime path calls it until its area moves.
// ponytail: address must be a ledger key by then; one on an organisation's own domain needs
// its scope first (customAddress).
func NativeAddressOwnerShared(ctx context.Context, address string) (org, mailbox string, ok bool, err error) {
	address = strings.ToLower(strings.TrimSpace(address))
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id FROM kypost_native_authority.sys_resolve_address($1, $2)`, address, PlusBase(address))
		if err != nil {
			return err
		}
		org, mailbox, ok, err = dbbackend.ResolvedScope(rows)
		return err
	})
	return org, mailbox, ok, err
}
