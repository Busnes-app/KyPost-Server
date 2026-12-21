package processor

import (
	"context"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// oooAddressOrgShared is oooAddressOrg on the shared_v2 layout: the org of
// the active mailbox an active native address belongs to, "" on any miss or
// error, without loading the ledger or the owner's account. No runtime path
// calls it until the cutover.
func oooAddressOrgShared(ctx context.Context, addr string) string {
	org, _, ok, err := sso.NativeAddressOwnerShared(ctx, addr)
	if err != nil || !ok {
		return ""
	}
	return org
}
