package app

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The hosted profile's two bind checks (RX "Exit codes", "The masked relay domain"). Both
// run only in multi mode (r.tenancy set); single-tenant binds never reach them.

// The refused-recipient budget (RX open question 5): relay-domain refusals per source IP
// (IPv4 /32, IPv6 /64), probeLimit in probeWindow, then exit 13 for probeBlock.
//
// The windows (`receiving-probe:` and `receiving-probe-block:` in security_windows) store
// the sending server's /32 or /64 unhashed: it is mail-transit data, which the hosted
// privacy rule keeps for at most a rolling 30 days (backend/AGENTS.md, Privacy). A window
// never slides (TakeAttempt keeps its first expiry), so a row lives at most its window
// plus one coordinationCleanupInterval; probeTTL caps every window so that stays inside
// probeRetention, whatever the variables below are set to.
var (
	probeLimit  = 50
	probeWindow = 10 * time.Minute
	probeBlock  = 10 * time.Minute
)

// probeRetention is the mail-transit retention limit for a stored probe source.
const probeRetention = 30 * 24 * time.Hour

// probeTTL is d capped so the row, swept up to coordinationCleanupInterval after it
// expires, is gone within probeRetention.
func probeTTL(d time.Duration) time.Duration {
	return min(d, probeRetention-coordinationCleanupInterval)
}

var (
	errOrgUnavailable = &receivingCommandError{err: errors.New("the recipient's org is not receiving now"), code: 12}
	errProbeBudget    = &receivingCommandError{err: errors.New("too many refused relay-domain recipients from this source"), code: 13}
	errProbeSource    = errors.New("a relay-domain recipient needs the peer IP to apply its probe budget")
)

// orgReceives is K's org check after the assignment: a suspended, disabled or uncached
// org is exit 12 (451 4.2.1), deletion_scheduled and deleted the unknown-address 550.
// The staff org always receives (K8).
func (r *receivingRuntime) orgReceives(ctx context.Context, a sso.NativeAssignment) (context.Context, error) {
	if r.tenancy == nil {
		return ctx, nil
	}
	org, err := tenancy.SubjectOrg(ctx, r.tenancy, a.Owner.Issuer, a.Owner.Subject)
	if err != nil {
		return ctx, err
	}
	ctx = dbbackend.WithOrg(ctx, org)
	if _, staff, err := config.Tenancy(); err != nil || org != "" && org == staff {
		return ctx, err
	}
	if org == "" {
		return ctx, errOrgUnavailable
	}
	o, err := tenancy.LookupOrg(ctx, r.tenancy, org)
	if err != nil {
		return ctx, err
	}
	switch o.Receiving() {
	case tenancy.ReceiveAccept:
		return ctx, nil
	case tenancy.ReceiveUnknown:
		return ctx, ingress.ErrRoute
	}
	return ctx, errOrgUnavailable
}

// probeBudget applies the budget to a relay-domain recipient: past it, exit 13 for live
// and unknown addresses alike. Otherwise it returns the call that counts a refusal, or
// nil for a primary domain, which is never budgeted. The relay domains are the install's
// masked-address domains (M D2: one platform relay domain, apart from the primaries).
func (r *receivingRuntime) probeBudget(ctx context.Context, recipient, source string) (func(context.Context) error, error) {
	if r.tenancy == nil {
		return nil, nil
	}
	if r.state == nil {
		return nil, errProbeSource
	}
	relay, err := r.state.Setting(state.MaskedDomainsSetting)
	if errors.Is(err, state.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains(strings.Split(relay, ","), sso.AddressDomain(strings.ToLower(recipient))) {
		return nil, nil
	}
	ip, err := netip.ParseAddr(source)
	if err != nil || ip.Zone() != "" {
		return nil, errProbeSource
	}
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	prefix := netip.PrefixFrom(ip, bits).Masked().String()
	blocked := "receiving-probe-block:" + prefix
	if hits, _, err := r.state.AttemptHits(ctx, blocked); err != nil || hits > 0 {
		if err == nil {
			err = errProbeBudget
		}
		return nil, err
	}
	return func(ctx context.Context) error {
		// The probeLimit-th refusal in a window starts the block.
		_, _, ok, err := r.state.TakeAttempt(ctx, "receiving-probe:"+prefix, probeLimit-1, probeTTL(probeWindow))
		if err == nil && !ok {
			_, _, _, err = r.state.TakeAttempt(ctx, blocked, 1, probeTTL(probeBlock))
		}
		return err
	}, nil
}
