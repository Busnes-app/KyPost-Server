package pgdialect

import (
	"context"
	"slices"
	"testing"
)

func TestNewWriteScopesDistinctAndOrdered(t *testing.T) {
	// Existing scope numbers must never shift across rolling upgrades.
	if SendOrg != 1 || SessionUser != 2 || SESMessage != 3 || SESAccount != 4 || IngressDelivery != 5 || ScheduledUser != 6 || MaskedOrg != 7 ||
		VolOwner != 8 || TenancyStorageOrg != 9 || IngressRoute != 10 || MailboxWrite != 11 || UserStateWrite != 12 || KeyLookupOrg != 13 || NewDomainSends != 14 || MaskedPlatform != 15 {
		t.Fatalf("existing write scope numbering shifted")
	}
	scopes := []WriteScope{SendOrg, SessionUser, SESMessage, SESAccount, IngressDelivery, ScheduledUser, MaskedOrg, VolOwner, TenancyStorageOrg, IngressRoute, MailboxWrite, UserStateWrite, KeyLookupOrg, NewDomainSends, MaskedPlatform}
	seen := map[WriteKey]WriteScope{}
	for _, sc := range scopes {
		k := sc.Key("same-id")
		if prev, dup := seen[k]; dup {
			t.Fatalf("scope %d collided with scope %d on identical identifier", sc, prev)
		}
		seen[k] = sc
	}

	k1 := TenancyStorageOrg.Key("org-a")
	k2 := TenancyStorageOrg.Key("org-b")
	ctx := ScopedWrite(context.Background(), k2, k1, k2)
	keys, _ := ctx.Value(writeKeysKey{}).([]WriteKey)
	if len(keys) != 2 || !slices.IsSorted(keys) {
		t.Fatalf("expected 2 sorted deduplicated keys, got %v", keys)
	}
}
