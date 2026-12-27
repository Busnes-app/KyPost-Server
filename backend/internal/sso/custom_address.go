package sso

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Addresses on an organisation's own mail domain (KyIdentity-server
// docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md, "Addresses").
//
// A domain can pass from one organisation to another, and a ledger address never can. So the
// ledger key of such an address names the scope of the domain's binding too:
//
//	info@example.org  ->  info@example.org.<scope>.invalid
//
// The key is an ordinary address for the ledger, the receiving routes and the frozen
// bindings. Its domain is reserved (RFC 2606) and never in the platform's set, so code that
// does not know about customer domains refuses it. People only ever see the address.

// customSuffix ends every ledger key of an address on a customer's domain.
const customSuffix = ".invalid"

// customAddressLimit is how many addresses on customers' domains one mailbox holds, released
// ones included.
const customAddressLimit = 20

// CustomDomain is one customer domain whose addresses work now.
type CustomDomain struct {
	Scope string // of the binding: the same one after a short absence (tenancy.ApplyMailDomains)
	Org   string
	// The account holder, who gets the mail for postmaster@ and abuse@. "" is none where
	// HolderKnown, else nobody can say who it is just now.
	HolderIssuer, HolderSubject string
	HolderKnown                 bool
}

// CustomDomains is what the ledger asks about customers' domains. tenancy answers it; a
// store for one organisation has none.
type CustomDomains interface {
	// Live is the customer domains whose addresses work, or only domain unless that is "".
	Live(ctx context.Context, domain string) (map[string]CustomDomain, error)
	// Dormant is the scopes of the domains whose addresses do not work but may again.
	Dormant(ctx context.Context) (map[string]bool, error)
	// SubjectOrg is the organisation a mailbox's owner belongs to, "" when unknown.
	SubjectOrg(ctx context.Context, issuer, subject string) (string, error)
}

// CustomerSending says whether an organisation may send from its own mail domain now, and with
// which key. tenancy answers it.
type CustomerSending interface {
	// SendGrant fails with ErrCustomerDomainWaits, then with the Scope alone if there is one,
	// or with ErrCustomerDomainGone. Any other error says nothing about the domain.
	SendGrant(ctx context.Context, domain, org string) (CustomerGrant, error)
}

// CustomerGrant is the authority for one message from a customer's domain.
type CustomerGrant struct {
	Binding, Scope string
	Key            mailmsg.DKIMKey
	Until          time.Time // no delivery begins after it; one that began may take tenancy's sendTime
	NewDomain      string    // the name a new domain's cap counts under, "" where none applies
}

var (
	// ErrCustomerDomainWaits: the domain can't send now, by its DNS, its policy, a payment or
	// staff. Queued mail waits customerDomainWait.
	ErrCustomerDomainWaits = fmt.Errorf("the organisation's own domain can't send now: %w", ErrNativeOutboundHeld)
	// ErrCustomerDomainGone: the domain isn't the sender's organisation's any more.
	ErrCustomerDomainGone = fmt.Errorf("the domain is not the organisation's any more: %w", ErrNativeOutboundStale)
	// errCustomerUnknown: whether the domain may send could not be asked. Queued mail is tried
	// again, no longer than for ErrCustomerDomainWaits.
	errCustomerUnknown = errors.New("can't tell whether the organisation's own domain can send")
)

// AccountHolder is who gives out addresses on their organisation's own domains.
type AccountHolder struct{ Org, Issuer, Subject string }

type accountHolderKey struct{}

// WithAccountHolder makes the ledger changes under ctx h's. Only such a change reaches an
// address on a customer's domain, and it reaches no other address.
func WithAccountHolder(ctx context.Context, h AccountHolder) context.Context {
	return context.WithValue(ctx, accountHolderKey{}, h)
}

// ErrAccountHolder refuses a change by somebody who is not, or no longer, the account holder
// of the organisation that holds the domain.
var ErrAccountHolder = errors.New("only your organization's account holder can change addresses on its own domains")

// errHolderUnknown is mail for an account holder while nobody can say who that is.
var errHolderUnknown = errors.New("the organization's account holder is not known just now")

// ErrCustomDomainsOff is mail for a customer's domain in a store that was not told about those.
var ErrCustomDomainsOff = errors.New("customers' own mail domains are off here")

// HoldDomains takes the native-domains fence alone. Whoever gives a customer's domain or an
// organisation to another account holder commits under it: a ledger change holds it too, from its check
// of both to its commit, and receiving shares it until the mail is written.
func HoldDomains(configDir string) func(context.Context) (context.Context, func(), error) {
	return func(ctx context.Context) (context.Context, func(), error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		held, release, err := vol.Lock(ctx, filepath.Join(configDir, NativeDomainsFile), vol.FenceNativeDomains, vol.Gated)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		return held, func() { release(); cancel() }, nil
	}
}

// admitHolder decides on the change under ctx of an address on d, the zero one for a domain
// that is not a customer's.
func admitHolder(ctx context.Context, d CustomDomain) error {
	h, holder := ctx.Value(accountHolderKey{}).(AccountHolder)
	switch {
	case holder != (d.Scope != ""):
		return ErrNativeAddressDomain
	case holder && (h.Org == "" || h.Subject == "" || h != AccountHolder{d.Org, d.HolderIssuer, d.HolderSubject}):
		return ErrAccountHolder
	}
	return nil
}

// customKey is the ledger key of address on the domain bound with scope.
func customKey(address, scope string) string { return address + "." + scope + customSuffix }

// holderSuffix ends the key of mail for an organisation's postmaster@ or abuse@, which goes to
// its account holder's own address: "one@platform.<scope>.holder.invalid". Routes and bindings
// hold it, the ledger never does: the row behind it is the address's own (LedgerKey). It keeps
// the domain the mail was for, and the row's generation keeps the holder's.
const holderSuffix = ".holder" + customSuffix

func holderKey(address, scope string) string { return address + "." + scope + holderSuffix }

// HolderScope is the scope of the domain a holder's key names, "" for any other key.
func HolderScope(key string) string {
	if !strings.HasSuffix(key, holderSuffix) {
		return ""
	}
	_, scope, _ := splitCustomKey(key)
	return scope
}

// LedgerKey is the key of the ledger row behind key.
func LedgerKey(key string) string {
	if HolderScope(key) != "" {
		return VisibleAddress(key)
	}
	return key
}

// splitCustomKey reads a key of mail for a customer's domain: a ledger key or a holder's.
func splitCustomKey(key string) (address, scope string, ok bool) {
	rest, ok := strings.CutSuffix(key, holderSuffix)
	if !ok {
		rest, ok = strings.CutSuffix(key, customSuffix)
	}
	dot := strings.LastIndexByte(rest, '.')
	if !ok || dot < 0 || !config.ValidOrgID(rest[dot+1:]) {
		return key, "", false
	}
	return rest[:dot], rest[dot+1:], true
}

// VisibleAddress is the address people see for a ledger key, a stored route's or a frozen
// binding's address included.
func VisibleAddress(key string) string {
	address, _, _ := splitCustomKey(key)
	return address
}

// validCustomKey reports whether key is one the ledger may hold.
func validCustomKey(key string) bool {
	address, _, ok := splitCustomKey(key)
	if !ok || HolderScope(key) != "" {
		return false
	}
	canonical, err := CanonicalNativeAddress(address)
	return err == nil && canonical == address
}

// Key is the address's key in the ledger, its routes and its bindings.
func (a NativeAddress) Key() string {
	if a.key != "" {
		return a.key
	}
	return a.Address
}

// Scope is the scope of an address on an organisation's own domain (CustomDomain), else "".
func (a NativeAddress) Scope() string {
	_, scope, _ := splitCustomKey(a.Key())
	return scope
}

// live is Custom.Live within a bound time; nil without customers' domains.
func (s *LifecycleStore) live(ctx context.Context, domain string) (map[string]CustomDomain, error) {
	if s.Custom == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.Custom.Live(ctx, domain)
}

// liveFor is live for every domain when l holds an address on a customer's one, else nil.
func (s *LifecycleStore) liveFor(l *nativeLedger) (map[string]CustomDomain, error) {
	for key := range l.Addresses {
		if _, _, custom := splitCustomKey(key); custom {
			return s.live(context.Background(), "")
		}
	}
	return nil, nil
}

// addressConfigured reports whether key's domain works now: the platform's is in its set, a
// customer's is bound with the scope the key names. A store that was not told about
// customers' domains cannot know, so it leaves the address as it is; the worker's pass, which
// can, runs every minute.
func (s *LifecycleStore) addressConfigured(key, state string, domains NativeDomainSet, live map[string]CustomDomain) bool {
	address, scope, custom := splitCustomKey(key)
	if !custom {
		_, ok := domains.Domains[AddressDomain(key)]
		return ok
	}
	if s.Custom == nil {
		return state == "active"
	}
	d, ok := live[AddressDomain(address)]
	return ok && d.Scope == scope
}

// customAddress reads the ledger's address for one people see on a customer's domain.
func (s *LifecycleStore) customAddress(ctx context.Context, address string) (NativeAddress, CustomDomain, error) {
	domain := AddressDomain(address)
	live, err := s.live(ctx, domain)
	d, ok := live[domain]
	if err != nil || !ok {
		return NativeAddress{}, CustomDomain{}, err
	}
	x, err := s.ledgerAddress(ctx, customKey(strings.ToLower(address), d.Scope))
	return x, d, err
}

// OwnsCustomDomain reports whether an account belongs to the organisation that holds
// address's domain now; false for a domain nobody holds. Receiving asks it before it routes
// mail for a domain that is not the platform's.
func (s *LifecycleStore) OwnsCustomDomain(ctx context.Context, address, issuer, subject string) (bool, error) {
	return s.holdsDomain(ctx, address, "", issuer, subject)
}

// CustomKeyStands reports whether mail bound to a ledger key may still go to its owner: the
// key's domain is bound with the key's scope, to the owner's organisation. A binding is as old
// as the RCPT it was made for, and the ledger's row follows the domain only within a minute.
// Mail for postmaster@ or abuse@ also needs the owner to be the account holder still; an
// organisation without one has nobody who may get it. Always true for an address that is not on
// a customer's domain. An error where nobody can say, and the mail waits: a store that was not
// told about those domains, or an account holder not known just now.
//
// Callers hold the native-domains fence, which HoldDomains takes before a domain or its holder
// passes to somebody else, so the answer stands until they let go.
func (s *LifecycleStore) CustomKeyStands(ctx context.Context, key, issuer, subject string) (bool, error) {
	address, scope, custom := splitCustomKey(key)
	switch {
	case !custom:
		return true, nil
	case s.Custom == nil:
		return false, ErrCustomDomainsOff
	case HolderScope(key) != "":
		live, err := s.live(ctx, "")
		if err != nil {
			return false, err
		}
		for _, d := range live {
			switch {
			case d.Scope != scope:
				continue
			case !d.HolderKnown:
				return false, errHolderUnknown
			case d.HolderSubject == "" || d.HolderIssuer != issuer || d.HolderSubject != subject:
				return false, nil
			}
			org, err := s.Custom.SubjectOrg(ctx, issuer, subject)
			return err == nil && org != "" && org == d.Org, err
		}
		return false, nil
	}
	return s.holdsDomain(ctx, address, scope, issuer, subject)
}

// holdsDomain reports whether the account's organisation holds address's domain now, with
// scope unless that is "".
func (s *LifecycleStore) holdsDomain(ctx context.Context, address, scope, issuer, subject string) (bool, error) {
	domain := AddressDomain(address)
	live, err := s.live(ctx, domain)
	d, ok := live[domain]
	if err != nil || !ok || scope != "" && scope != d.Scope {
		return false, err
	}
	org, err := s.Custom.SubjectOrg(ctx, issuer, subject)
	return err == nil && org != "" && org == d.Org, err
}

// addressOrHolder is nativeAddress, and the account holder's address for postmaster@ and
// abuse@ on an organisation's own domain.
func (s *LifecycleStore) addressOrHolder(ctx context.Context, address string) (NativeAddress, error) {
	x, err := s.ledgerAddress(ctx, address)
	if err != nil || x.Address != "" {
		return x, err
	}
	x, d, err := s.customAddress(ctx, address)
	if err != nil || x.State == "active" {
		return x, err
	}
	if h, err := s.holderAddress(ctx, address, d); err != nil || h.Address != "" {
		return h, err
	}
	return x, nil
}

// holderAddress is the account holder's own address, which gets the mail for an
// organisation's postmaster@ and abuse@ while it has no active address of that name
// (RFC 5321, 4.5.1; RFC 2142). Its key names the domain's scope (holderSuffix).
func (s *LifecycleStore) holderAddress(ctx context.Context, address string, d CustomDomain) (x NativeAddress, err error) {
	local, _, _ := strings.Cut(strings.ToLower(address), "@")
	if local != "postmaster" && local != "abuse" || d.Scope == "" {
		return NativeAddress{}, nil
	}
	if !d.HolderKnown {
		return NativeAddress{}, errHolderUnknown // "try again later", not "no such address"
	}
	if d.HolderSubject == "" {
		return NativeAddress{}, nil
	}
	err = s.authority().View(ctx, func(r authorityReader) error {
		a, ok, err := r.Account(d.HolderIssuer, d.HolderSubject)
		if err != nil || !ok || a.Address == "" {
			return err
		}
		row, ok, err := r.Address(a.Address)
		if ok {
			x = row.public(holderKey(a.Address, d.Scope))
		}
		return err
	})
	return x, err
}

// ErrNativeAddressLimit refuses one more address on a customer's domain for a mailbox.
var ErrNativeAddressLimit = errors.New("this mailbox has the most addresses on your own domains it can have")

// admitCustom refuses key for the mailbox it is about to route to unless the mailbox's owner
// belongs to the organisation that holds the domain, and the mailbox has room for one more. An
// address whose domain may come back takes room too, or it would come back over the limit.
func (s *LifecycleStore) admitCustom(ctx context.Context, l nativeLedger, key, mailboxID string, d CustomDomain, live map[string]CustomDomain) error {
	m := l.Mailboxes[mailboxID]
	org, err := s.Custom.SubjectOrg(ctx, m.Owner.Issuer, m.Owner.Subject)
	if err != nil {
		return err
	}
	if org == "" || org != d.Org {
		return ErrNativeAddressDomain
	}
	dormant, err := s.Custom.Dormant(ctx)
	if err != nil {
		return err
	}
	held := 0
	for other, x := range l.Addresses {
		if x.Mailbox != mailboxID || other == key {
			continue
		}
		if address, scope, custom := splitCustomKey(other); custom && (dormant[scope] || live[AddressDomain(address)].Scope == scope) {
			held++
		}
	}
	if held >= customAddressLimit {
		return ErrNativeAddressLimit
	}
	return nil
}
