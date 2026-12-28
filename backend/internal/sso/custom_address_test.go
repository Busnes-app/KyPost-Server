//go:build linux

package sso

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
)

const (
	orgA   = "11111111-1111-4111-8111-111111111111"
	orgB   = "22222222-2222-4222-8222-222222222222"
	scopeA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	scopeB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// fakeDomains answers for customers' domains and their people.
type fakeDomains struct {
	live    map[string]CustomDomain
	dormant map[string]bool
	orgs    map[string]string // subject -> org
	err     error
}

func (f *fakeDomains) Dormant(context.Context) (map[string]bool, error) { return f.dormant, f.err }

func (f *fakeDomains) Live(_ context.Context, domain string) (map[string]CustomDomain, error) {
	out := map[string]CustomDomain{}
	for name, d := range f.live {
		if domain == "" || domain == name {
			out[name] = d
		}
	}
	return out, f.err
}

func (f *fakeDomains) SubjectOrg(_ context.Context, issuer, subject string) (string, error) {
	if issuer != nativeIssuer {
		return "", nil
	}
	return f.orgs[subject], f.err
}

func (f *fakeDomains) bind(domain, scope, org, holder string) {
	f.live[domain] = CustomDomain{Scope: scope, Org: org, HolderIssuer: nativeIssuer, HolderSubject: holder, HolderKnown: true}
}

// customFixture has "one" and "two" in org A, which holds acme.example with "two" as its
// account holder, and "rival" in org B.
func customFixture(t *testing.T) (addressFixture, *fakeDomains) {
	t.Helper()
	f := newAddressFixture(t, "one", "two", "rival")
	d := &fakeDomains{live: map[string]CustomDomain{}, orgs: map[string]string{"one": orgA, "two": orgA, "rival": orgB}}
	d.bind("acme.example", scopeA, orgA, "two")
	f.life.Custom = d
	return f, d
}

// holder is ctx for the account holder of address's domain, or ctx where it is not a customer's.
func (f addressFixture) holder(ctx context.Context, address string) context.Context {
	if d, ok := f.life.Custom.(*fakeDomains).live[AddressDomain(strings.ToLower(address))]; ok {
		return WithAccountHolder(ctx, AccountHolder{d.Org, d.HolderIssuer, d.HolderSubject})
	}
	return ctx
}

func (f addressFixture) add(t *testing.T, sub, address string) NativeAddress {
	t.Helper()
	x, err := f.life.AddNativeAlias(f.holder(context.Background(), address), f.root, f.ids[sub], address)
	if err != nil {
		t.Fatalf("add %s: %v", address, err)
	}
	return x
}

// found is NativeAddressFor as "<subject> <state>", "-" for nobody.
func (f addressFixture) found(t *testing.T, address string) string {
	t.Helper()
	x, tagged, err := f.life.NativeAddressFor(address)
	if err != nil {
		t.Fatalf("%s: %v", address, err)
	}
	if x.Address == "" {
		return "-"
	}
	out := x.Mailbox
	for sub, id := range f.ids {
		if id == x.Mailbox {
			out = sub
		}
	}
	if tagged {
		out += "+"
	}
	return out + " " + x.State
}

func TestCustomAddressResolves(t *testing.T) {
	f, d := customFixture(t)
	key := "info@acme.example." + scopeA + ".invalid"
	x := f.add(t, "one", "Info@Acme.example")
	if x.Address != "info@acme.example" || x.Key() != key || x.Scope() != scopeA || x.Kind != "alias" || x.State != "active" {
		t.Fatalf("added %+v, key %s", x, x.Key())
	}
	for address, want := range map[string]string{
		"info@acme.example":       "one active",
		"info+shop@acme.example":  "one+ active",
		"nobody@acme.example":     "-", // no catch-all
		"postmaster@acme.example": "two active",
		"abuse@acme.example":      "two active",
		"abuse+x@acme.example":    "two+ active",
		"postmaster@unknown.test": "-",
		"postmaster@example.test": "-", // the platform's own has no holder
		"info@sub.acme.example":   "-",
		key:                       "-", // a key is nobody's address
	} {
		if got := f.found(t, address); got != want {
			t.Errorf("%s: %s, want %s", address, got, want)
		}
	}
	if x, _, _ := f.life.NativeAddressFor("abuse@acme.example"); x.Address != "two@example.test" || x.Key() != "two@example.test."+scopeA+".holder.invalid" {
		t.Errorf("abuse@ is %+v, not the holder's own address for that domain", x)
	}
	// An address of that name wins over the holder.
	f.add(t, "one", "abuse@acme.example")
	if got := f.found(t, "abuse@acme.example"); got != "one active" {
		t.Errorf("abuse@ given out: %s", got)
	}
	if _, err := f.life.ReleaseNativeAlias(f.holder(t.Context(), "abuse@acme.example"), f.root, "abuse@acme.example"); err != nil {
		t.Fatal(err)
	}
	if got := f.found(t, "abuse@acme.example"); got != "two active" {
		t.Errorf("abuse@ released: %s", got)
	}
	// Without a holder nobody gets it.
	d.bind("acme.example", scopeA, orgA, "")
	if got := f.found(t, "postmaster@acme.example"); got != "-" {
		t.Errorf("postmaster@ without a holder: %s", got)
	}
	for address, want := range map[string]bool{"x@acme.example": true, "x@nobody.example": false} {
		if owns, err := f.life.OwnsCustomDomain(t.Context(), address, nativeIssuer, "one"); err != nil || owns != want {
			t.Errorf("OwnsCustomDomain(%s) = %t, %v", address, owns, err)
		}
	}
	if owns, err := f.life.OwnsCustomDomain(t.Context(), "x@acme.example", nativeIssuer, "rival"); err != nil || owns {
		t.Error("another organisation owns the domain", err)
	}
	// A failed read is never "no such address".
	d.err = errors.New("down")
	if _, _, err := f.life.NativeAddressFor("info@acme.example"); err == nil {
		t.Error("the domains could not be read and nobody was told")
	}
}

func TestCustomAddressRules(t *testing.T) {
	f, d := customFixture(t)
	ctx := t.Context()
	for name, tc := range map[string]struct {
		sub, address string
		want         error
	}{
		"another organisation":  {"rival", "info@acme.example", ErrNativeAddressDomain},
		"a domain nobody holds": {"one", "info@nobody.example", ErrNativeAddressDomain},
		"a subdomain":           {"one", "info@sub.acme.example", ErrNativeAddressDomain},
		"a tag":                 {"one", "info+x@acme.example", ErrNativeAddressInvalid},
		"not ASCII":             {"one", "bücher@acme.example", ErrNativeAddressInvalid},
		"a key":                 {"one", "info@acme.example." + scopeA + ".invalid", ErrNativeAddressInvalid},
	} {
		if _, err := f.life.AddNativeAlias(f.holder(ctx, tc.address), f.root, f.ids[tc.sub], tc.address); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	ctx = f.holder(ctx, "x@acme.example")
	f.add(t, "one", "info@acme.example")
	if _, err := f.life.AddNativeAlias(ctx, f.root, f.ids["two"], "info@acme.example"); !errors.Is(err, ErrNativeAddressConflict) {
		t.Error("taken twice", err)
	}
	if _, err := f.life.ReleaseNativeAlias(ctx, f.root, "info@acme.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.ReassignNativeAddress(ctx, f.root, "info@acme.example", f.ids["rival"]); !errors.Is(err, ErrNativeAddressDomain) {
		t.Error("passed to another organisation", err)
	}
	if x, err := f.life.ReassignNativeAddress(ctx, f.root, "info@acme.example", f.ids["two"]); err != nil || x.State != "active" || x.Generation != 3 {
		t.Error("passed to a colleague", x, err)
	}

	// The limit counts one mailbox's addresses, released ones too.
	for i := range customAddressLimit {
		f.add(t, "one", fmt.Sprintf("a%d@acme.example", i))
	}
	if _, err := f.life.ReleaseNativeAlias(ctx, f.root, "a0@acme.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.AddNativeAlias(ctx, f.root, f.ids["one"], "more@acme.example"); !errors.Is(err, ErrNativeAddressLimit) {
		t.Error("over the limit", err)
	}
	if _, err := f.life.ReassignNativeAddress(ctx, f.root, "a0@acme.example", f.ids["one"]); err != nil {
		t.Error("its own released address back at the limit", err)
	}
	f.add(t, "one", "platform@example.test")
	f.add(t, "two", "more@acme.example")
	// Addresses of a binding that may come back take room, those of one that is gone do not.
	d.bind("acme.example", scopeB, orgA, "two")
	d.dormant = map[string]bool{scopeA: true}
	if _, err := f.life.AddNativeAlias(ctx, f.root, f.ids["one"], "more@acme.example"); !errors.Is(err, ErrNativeAddressLimit) {
		t.Error("over the limit once the first binding is back", err)
	}
	d.dormant = nil
	f.add(t, "one", "more@acme.example")
}

// The ledger itself asks whether a change of an address on a customer's domain is the present
// account holder's, and lets such a request change nothing else.
func TestCustomAddressChangesAreTheHolders(t *testing.T) {
	f, d := customFixture(t)
	f.add(t, "one", "info@acme.example")
	f.add(t, "one", "sales@acme.example")
	if _, err := f.life.ReleaseNativeAlias(f.holder(t.Context(), "x@acme.example"), f.root, "sales@acme.example"); err != nil {
		t.Fatal(err)
	}
	f.add(t, "one", "alias@example.test")
	refuse := func(what string, ctx context.Context, want error) {
		t.Helper()
		_, add := f.life.AddNativeAlias(ctx, f.root, f.ids["one"], "new@acme.example")
		_, release := f.life.ReleaseNativeAlias(ctx, f.root, "info@acme.example")
		_, reassign := f.life.ReassignNativeAddress(ctx, f.root, "sales@acme.example", f.ids["two"])
		for name, err := range map[string]error{"add": add, "release": release, "reassign": reassign} {
			if !errors.Is(err, want) {
				t.Errorf("%s, %s: %v, want %v", what, name, err, want)
			}
		}
		if got := f.found(t, "info@acme.example") + ", " + f.found(t, "sales@acme.example"); got != "one active, one reserved" {
			t.Errorf("%s: %s", what, got)
		}
	}
	as := func(org, issuer, subject string) context.Context {
		return WithAccountHolder(t.Context(), AccountHolder{org, issuer, subject})
	}
	refuse("staff", t.Context(), ErrNativeAddressDomain)
	refuse("a colleague", as(orgA, nativeIssuer, "one"), ErrAccountHolder)
	refuse("another organisation's", as(orgB, nativeIssuer, "two"), ErrAccountHolder)
	refuse("another issuer's", as(orgA, "https://other.test", "two"), ErrAccountHolder)
	before := as(orgA, nativeIssuer, "two")
	d.bind("acme.example", scopeA, orgA, "one")
	refuse("the former holder", before, ErrAccountHolder)
	d.bind("acme.example", scopeA, orgA, "")
	refuse("nobody", as(orgA, nativeIssuer, ""), ErrAccountHolder)
	d.bind("acme.example", scopeA, orgA, "two")
	if _, err := f.life.ReleaseNativeAlias(before, f.root, "alias@example.test"); !errors.Is(err, ErrNativeAddressDomain) {
		t.Error("the holder released a platform address", err)
	}
	if _, err := f.life.AddNativeAlias(before, f.root, f.ids["one"], "more@example.test"); !errors.Is(err, ErrNativeAddressDomain) {
		t.Error("the holder made a platform address", err)
	}
}

// Mail bound to a key goes to its owner only while the owner's organisation holds the domain
// under the key's scope, whatever the ledger's row still says.
func TestCustomKeyStands(t *testing.T) {
	f, d := customFixture(t)
	key := f.add(t, "one", "info@acme.example").Key()
	stands := func(what, key string, want bool) {
		t.Helper()
		if got, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "one"); err != nil || got != want {
			t.Errorf("%s: %t %v", what, got, err)
		}
	}
	stands("bound", key, true)
	stands("the platform's", "one@example.test", true)
	d.bind("acme.example", scopeB, orgB, "rival")
	stands("another organisation's", key, false)
	d.bind("acme.example", scopeB, orgA, "two")
	stands("bound afresh", key, false)
	d.bind("acme.example", scopeA, orgA, "two")
	d.orgs["one"] = orgB
	stands("the owner moved", key, false)
	d.orgs["one"] = orgA
	delete(d.live, "acme.example")
	stands("nobody's", key, false)
	d.err = errors.New("down")
	if _, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "one"); err == nil {
		t.Error("the domains could not be read and nobody was told")
	}
	f.life.Custom = nil
	if ok, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "one"); ok || !errors.Is(err, ErrCustomDomainsOff) {
		t.Errorf("a store without customers' domains: %t %v", ok, err)
	}
	stands("the platform's in such a store", "one@example.test", true)
}

// Mail for postmaster@ and abuse@ is the account holder's only for as long as the same domain is
// their organisation's and they are its holder.
func TestHolderKeyStands(t *testing.T) {
	f, d := customFixture(t)
	x, _, err := f.life.NativeAddressFor("postmaster@acme.example")
	if err != nil || HolderScope(x.Key()) != scopeA {
		t.Fatalf("%+v %v", x, err)
	}
	key := x.Key()
	stands := func(what string, want bool) {
		t.Helper()
		if got, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "two"); err != nil || got != want {
			t.Errorf("%s: %t %v", what, got, err)
		}
	}
	stands("bound", true)
	// The key finds the holder's own row, and what comes of it keeps the key.
	if y, err := f.life.NativeAddress(key); err != nil || y != x || y.Mailbox != f.ids["two"] {
		t.Errorf("%+v %v", y, err)
	}
	if a, found, err := f.life.NativeAssignmentForAddress(nativeIssuer, key); err != nil || !found || a.Owner.Mailbox != f.ids["two"] {
		t.Errorf("assignment %+v %t %v", a, found, err)
	}
	if held, err := f.life.NativeAddressMailboxes(key); err != nil || !slices.Equal(held, []string{f.ids["two"]}) {
		t.Errorf("held by %v %v", held, err)
	}
	unknown := d.live["acme.example"]
	unknown.HolderSubject, unknown.HolderKnown = "", false
	d.live["acme.example"] = unknown
	if ok, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "two"); ok || !errors.Is(err, errHolderUnknown) {
		t.Errorf("the holder is not known now: %t %v", ok, err)
	}
	for _, address := range []string{"postmaster@acme.example", "abuse+tag@acme.example"} {
		if x, _, err := f.life.NativeAddressFor(address); x.Address != "" || !errors.Is(err, errHolderUnknown) {
			t.Errorf("%s while the holder is not known: %+v %v", address, x, err)
		}
		if x, err := f.life.NativeKeyAddress(t.Context(), address); !errors.Is(err, errHolderUnknown) {
			t.Errorf("the key of %s while the holder is not known: %+v %v", address, x, err)
		}
	}
	if x, _, err := f.life.NativeAddressFor("nobody@acme.example"); x.Address != "" || err != nil {
		t.Errorf("another address has nothing to do with the holder: %+v %v", x, err)
	}
	d.bind("acme.example", scopeA, orgA, "")
	stands("nobody is the holder", false)
	d.bind("acme.example", scopeA, orgA, "one")
	stands("a colleague is the holder", false)
	d.bind("acme.example", scopeB, orgB, "rival")
	stands("another organisation's", false)
	d.bind("acme.example", scopeB, orgA, "two")
	stands("bound afresh", false)
	d.bind("acme.example", scopeA, orgA, "two")
	d.orgs["two"] = orgB
	stands("the holder moved", false)
	d.orgs["two"] = orgA
	delete(d.live, "acme.example")
	stands("nobody's", false)
	d.err = errors.New("down")
	if _, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "two"); err == nil {
		t.Error("the domains could not be read and nobody was told")
	}
	f.life.Custom = nil
	if ok, err := f.life.CustomKeyStands(t.Context(), key, nativeIssuer, "two"); ok || !errors.Is(err, ErrCustomDomainsOff) {
		t.Errorf("a store without customers' domains: %t %v", ok, err)
	}
}

// Nobody changes an address while a domain or its account holder passes on.
func TestHoldDomainsStopsAddressChanges(t *testing.T) {
	f, _ := customFixture(t)
	held, release, err := HoldDomains(f.config)(t.Context())
	if err != nil || held.Err() != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.holder(t.Context(), "info@acme.example"), 300*time.Millisecond)
	defer cancel()
	if _, err := f.life.AddNativeAlias(ctx, f.root, f.ids["one"], "info@acme.example"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("changed meanwhile: %v", err)
	}
	release()
	f.add(t, "one", "info@acme.example")
}

// The coordinator's rule: an address on a customer's domain is never a mailbox's own one.
func TestCustomAddressIsNeverPrimary(t *testing.T) {
	f, _ := customFixture(t)
	ctx := t.Context()
	key := f.add(t, "one", "info@acme.example")
	f.life.Custom.(*fakeDomains).orgs["new"] = orgA
	nativeDesired(t, f.life, "new", "new@acme.example", 1, true)
	if u, err := f.life.AllocateNativeAccount(ctx, f.root, nativeIssuer, "new", f.domains, f.accounts, nativeLimits, ""); err == nil {
		t.Errorf("KyIdentity's address on a customer's domain made mailbox %s", u.ID)
	}
	if addresses, err := f.life.NativeAddresses(); err != nil || slices.ContainsFunc(mapKeys(addresses), func(k string) bool { return strings.HasPrefix(k, "new@") }) {
		t.Errorf("ledger: %v %v", addresses, err)
	}
	ledger, err := f.life.loadNative()
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(l *nativeLedger){
		"primary": func(l *nativeLedger) {
			x := l.Addresses[key.Key()]
			delete(l.Addresses, "one@example.test")
			x.Kind = "primary"
			l.Addresses[key.Key()] = x
		},
		"an unusable key": func(l *nativeLedger) {
			l.Addresses["in fo@acme.example."+scopeA+".invalid"] = l.Addresses[key.Key()]
		},
	} {
		l := ledger.stored
		l.Addresses = map[string]nativeLedgerAddress{}
		for k, x := range ledger.stored.Addresses {
			l.Addresses[k] = x
		}
		if _, _, err := validateNativeLedger(l); err != nil {
			t.Fatal("control", err)
		}
		edit(&l)
		if _, _, err := validateNativeLedger(l); !errors.Is(err, ErrNativeProvisioning) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func mapKeys[V any](m map[string]V) (keys []string) {
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// A domain that goes takes its addresses out of service and keeps their rows; the same scope
// brings them back, another one never does.
func TestCustomAddressFollowsItsDomain(t *testing.T) {
	f, d := customFixture(t)
	key := f.add(t, "one", "info@acme.example").Key()
	settle := func(what, state string, generation int64) {
		t.Helper()
		if err := f.life.ReconcileNativeAddresses(t.Context()); err != nil {
			t.Fatal(what, err)
		}
		if x := f.address(t, key); x.State != state || x.Generation != generation || x.Mailbox != f.ids["one"] {
			t.Errorf("%s: %+v, want %s %d", what, x, state, generation)
		}
	}
	settle("bound", "active", 1)
	delete(d.live, "acme.example")
	settle("removed", "disabled", 2)
	if got := f.found(t, "info@acme.example"); got != "-" {
		t.Error("removed domain still answers", got)
	}
	d.bind("acme.example", scopeB, orgB, "rival")
	settle("held by another organisation", "disabled", 2)
	if got := f.found(t, "info@acme.example"); got != "-" {
		t.Error("another organisation's domain finds the old address", got)
	}
	f.add(t, "rival", "info@acme.example")
	if got := f.found(t, "info@acme.example"); got != "rival active" {
		t.Error("the new holder's address", got)
	}
	d.bind("acme.example", scopeA, orgA, "two")
	settle("back", "active", 3)
	if got := f.found(t, "info@acme.example"); got != "one active" {
		t.Error("back", got)
	}
	// The domains can't be read, or this store was not told of them: nothing changes.
	d.err = errors.New("down")
	if err := f.life.ReconcileNativeAddresses(t.Context()); err == nil {
		t.Error("settled without knowing the domains")
	}
	d.err = nil
	settle("after the failed read", "active", 3)
	f.life.Custom = nil
	settle("a store without customers' domains", "active", 3)
	nativeDesired(t, f.life, "one", "one@example.test", 2, false)
	if x := f.address(t, key); x.State != "disabled" || x.Generation != 4 {
		t.Error("its owner's end did not end it", x)
	}
}

// A purge writes a tombstone for an address on the organisation's own domain too, which does
// not keep a colleague from having it next.
func TestCustomAddressPurge(t *testing.T) {
	f, _ := customFixture(t)
	key := f.add(t, "one", "info@acme.example").Key()
	// Addresses the member once had are a colleague's now and get no tombstone.
	f.add(t, "one", "sales@acme.example")
	f.add(t, "one", "alias@example.test")
	for _, address := range []string{"sales@acme.example", "alias@example.test"} {
		ctx := f.holder(t.Context(), address)
		if _, err := f.life.ReleaseNativeAlias(ctx, f.root, address); err != nil {
			t.Fatal(err)
		}
		if _, err := f.life.ReassignNativeAddress(ctx, f.root, address, f.ids["two"]); err != nil {
			t.Fatal(err)
		}
	}
	var tombs []string
	err := f.life.PurgeNative(t.Context(), []PurgeOwner{{Issuer: nativeIssuer, Subject: "one"}}, func() error { return nil }, func(addresses []string) error {
		tombs = append(tombs, addresses...)
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(tombs)
	if !slices.Equal(tombs, []string{key, "one@example.test"}) {
		t.Error("tombstones", tombs)
	}
	if x := f.address(t, key); x.Address != "" {
		t.Error("kept", x)
	}
	f.life.Tombstoned = func(address string) (bool, error) { return slices.Contains(tombs, address), nil }
	if x := f.add(t, "two", "info@acme.example"); x.Key() != key || x.State != "active" {
		t.Error("a colleague's", x)
	}
	// Its turns count from 1 again, so a release meant for the erased member names both the
	// same address and the same generation: the mailbox tells them apart.
	before, ctx := f.address(t, key), f.holder(t.Context(), "info@acme.example")
	if _, err := f.life.ReleaseNativeAliasFrom(ctx, f.root, "info@acme.example", f.ids["one"], before.Generation); before.Generation != 1 || !errors.Is(err, ErrNativeAddressConflict) || f.address(t, key) != before {
		t.Error("released for the erased member", before, err)
	}
	if x, err := f.life.ReleaseNativeAliasFrom(ctx, f.root, "info@acme.example", f.ids["two"], before.Generation); err != nil || x.State != "reserved" {
		t.Error("the colleague's own release", x, err)
	}
	if got := f.found(t, "sales@acme.example"); got != "two active" {
		t.Error("the colleague's address after the purge", got)
	}
}

func TestCustomAddressForwardingAndHistory(t *testing.T) {
	f, d := customFixture(t)
	key := f.add(t, "one", "info@acme.example").Key()
	for _, address := range []string{"info@acme.example", key} {
		if held, err := f.life.NativeAddressMailboxes(address); err != nil || !slices.Equal(held, []string{f.ids["one"]}) {
			t.Errorf("%s was held by %v, %v", address, held, err)
		}
	}
	settings := NewStore(f.config)
	if err := settings.Save(SSOSettings{Enabled: true, IssuerURL: nativeIssuer, ClientID: "kypost", ClientSecret: "secret"}); err != nil {
		t.Fatal(err)
	}
	forward := func(to string) error {
		return f.life.WithNativeForwardingAccess(t.Context(), f.root, f.config, settings, f.domains, f.accounts, f.ids["one"], to, func(context.Context, string) error { return nil })
	}
	if err := forward("friend@elsewhere.example"); err != nil {
		t.Fatal("control", err)
	}
	// The same answer whether or not the address exists.
	for _, to := range []string{"info@acme.example", "nobody@Acme.example"} {
		if err := forward(to); !errors.Is(err, ingress.ErrForwardDestination) {
			t.Errorf("forwarding to %s: %v", to, err)
		}
	}
	d.err = errors.New("down")
	if err := forward("info@acme.example"); err == nil || errors.Is(err, ingress.ErrForwardDestination) {
		t.Error("forwarding without knowing the domains", err)
	}
}

func TestSplitCustomKey(t *testing.T) {
	good := "info@acme.example." + scopeA + ".invalid"
	if !validCustomKey(good) || VisibleAddress(good) != "info@acme.example" {
		t.Error(good)
	}
	for _, s := range []string{"info@acme.example", "info@acme.invalid", "info@.invalid", "info@acme.example.not-a-uuid.invalid", "@" + scopeA + ".invalid", "", ".invalid",
		"Info@acme.example." + scopeA + ".invalid", good + "."} {
		if validCustomKey(s) {
			t.Errorf("%q passes for a key", s)
		}
	}
	holder := "one@example.test." + scopeA + ".holder.invalid"
	if validCustomKey(holder) || VisibleAddress(holder) != "one@example.test" || HolderScope(holder) != scopeA || LedgerKey(holder) != "one@example.test" {
		t.Error("holder's key:", validCustomKey(holder), VisibleAddress(holder), HolderScope(holder), LedgerKey(holder))
	}
	for _, s := range []string{good, "one@example.test", "one@example.test.holder.invalid", "one@example.test.not-a-uuid.holder.invalid"} {
		if HolderScope(s) != "" || LedgerKey(s) != s {
			t.Errorf("%q passes for a holder's key", s)
		}
	}
}
