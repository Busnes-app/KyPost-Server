package sso

import (
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Only a mailbox that will come by itself counts as being set up.
func TestOnlyAnUnfinishedMailboxIsPending(t *testing.T) {
	type pair struct {
		u users.User
		a NativeAssignment
	}
	for name, c := range map[string]struct {
		change  func(*pair)
		want    error
		pending bool
	}{
		"not acknowledged yet": {func(*pair) {}, ErrNativeMailboxPending, true},
		"ready":                {func(p *pair) { p.a.Source = p.u.NativeMailboxSource }, nil, false},
		"another source":       {func(p *pair) { p.a.Source = "other" }, ErrNativeProvisioning, false},
		"another owner":        {func(p *pair) { p.a.Owner.Mailbox = "other" }, ErrNativeProvisioning, false},
		"another root":         {func(p *pair) { p.a.StateRoot = "other" }, ErrNativeProvisioning, false},
		"switched off":         {func(p *pair) { p.a.DesiredActive = false }, ErrNativeProvisioning, false},
		"inactive account":     {func(p *pair) { p.u.Active = false }, ErrNativeProvisioning, false},
		"administrator":        {func(p *pair) { p.u.Role = users.RoleAdmin }, ErrNativeAdministrator, false},
		"address refused":      {func(p *pair) { p.a.Status, p.a.Failure = "failed", "address_conflict" }, ErrNativeProvisioning, false},
		"storage failed":       {func(p *pair) { p.a.Status, p.a.Failure = "failed", "storage_conflict_or_unavailable" }, ErrNativeMailboxPending, true},
		"domain not verified":  {func(p *pair) { p.a.Status, p.a.Failure = "failed", "primary_domain_unavailable" }, ErrNativeMailboxPending, true},
		"earlier mixed use":    {func(p *pair) { p.u.Role, p.a.LegacyMixedUse = users.RoleAdmin, true }, ErrNativeMailboxPending, true},
	} {
		p := pair{
			users.User{ID: "box", Active: true, Role: users.RoleUser, SSOSub: "sub", NativeMailboxIssuer: nativeIssuer, NativeMailboxSource: "source"},
			NativeAssignment{Owner: mailbox.Owner{Issuer: nativeIssuer, Subject: "sub", Mailbox: "box"}, StateRoot: "root", DesiredActive: true},
		}
		c.change(&p)
		err := matchNativeAssignment("root", p.u, p.a, true)
		if !errors.Is(err, c.want) || errors.Is(err, ErrNativeMailboxPending) != c.pending {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := matchNativeAssignment("root", users.User{}, NativeAssignment{}, false); err == nil || errors.Is(err, ErrNativeMailboxPending) {
		t.Errorf("no assignment: %v", err)
	}
}
