package api

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func TestNativeSendErrorReasonBounded(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{mailmsg.ErrDomainRelay, "domain_relay"},
		{sso.ErrNativeDomain, "domain_proof"},
		{sso.ErrNativeRestoreHold, "restore_hold"},
		{sso.ErrCustomerDomainWaits, "customer_domain_waits"},
		{sso.ErrCustomerDomainGone, "customer_domain_gone"},
		{sso.ErrNativeOutboundStale, "stale_authority"},
		{sso.ErrNativeProvisioning, "provisioning"},
		{sso.ErrNativeOutboundHeld, "held"},
		{sso.ErrNativeOutboundSuppressed, "suppressed"},
		{fmt.Errorf("%w: /kypost/state/users/secret-id/mailbox: no such file", mailbox.ErrCapacity), "capacity"},
		{mailbox.ErrOutbound, "outbox_storage"},
		{errors.New("alice@example.test failed with raw detail"), "unconfirmed"},
	}
	for _, tc := range cases {
		if got := nativeSendErrorReason(tc.err); got != tc.want {
			t.Errorf("nativeSendErrorReason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
