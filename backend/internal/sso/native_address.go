package sso

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

var (
	ErrNativeAddressInvalid       = errors.New("address must be a bare ASCII dot-atom address")
	ErrNativeAddressUnknown       = errors.New("mailbox or address not found")
	ErrNativeAddressConflict      = errors.New("address is taken, reserved, a primary address or not in the required state")
	ErrNativeAddressAdministrator = errors.New("administrator identities own no aliases; use the everyday identity's mailbox")
	ErrNativeAddressDomain        = errors.New("address domain is not a configured mail domain")
	ErrNativeAddressDirectory     = errors.New("address is a KyIdentity primary address")
)

// NativeAddress is one ledger address. It locates ownership, not permission:
// only an active address routes or may be used as From.
type NativeAddress struct {
	Address    string `json:"address"`
	Mailbox    string `json:"mailbox"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	Generation int64  `json:"generation"`
	key        string // the ledger's, when it is not Address (Key)
}

// NativeMailbox lists a mailbox and its addresses for administrators. User is
// the owning account's ID (its primary mailbox ID).
type NativeMailbox struct {
	ID    string `json:"mailbox"`
	User  string `json:"user"`
	Kind  string `json:"kind"`
	State string `json:"state"`
	// Prepared is false while a creation has reserved the mailbox but not yet
	// published its storage; nothing may poll, send from or open it.
	Prepared  bool            `json:"prepared"`
	Addresses []NativeAddress `json:"addresses"`
	// QuotaBytes is the mailbox's storage quota; Dir its storage directory.
	QuotaBytes int64  `json:"quotaBytes"`
	Dir        string `json:"-"`
}

func (x nativeLedgerAddress) public(key string) NativeAddress {
	a := NativeAddress{Address: VisibleAddress(key), Mailbox: x.Mailbox, Kind: x.Kind, State: x.State, Generation: x.Generation}
	if a.Address != key {
		a.key = key
	}
	return a
}

// NativeAddresses reads every ledger address, by its key (NativeAddress.Key). Callers that act on the answer
// hold the directory lock.
func (s *LifecycleStore) NativeAddresses() (map[string]NativeAddress, error) {
	f, err := s.loadNative()
	if err != nil {
		return nil, err
	}
	addresses := make(map[string]NativeAddress, len(f.stored.Addresses))
	for address, x := range f.stored.Addresses {
		addresses[address] = x.public(address)
	}
	return addresses, nil
}

// NativeAddress reads one ledger address, the zero value when it has none. address is one
// people see or a key: callers with an outsider's address use NativeAddressFor.
// Callers that act on the answer hold the directory lock.
func (s *LifecycleStore) NativeAddress(address string) (NativeAddress, error) {
	return s.NativeAddressContext(context.Background(), address)
}

// NativeAddressContext is NativeAddress within ctx, for a caller that holds a fence.
func (s *LifecycleStore) NativeAddressContext(ctx context.Context, address string) (NativeAddress, error) {
	a, err := s.ledgerAddress(ctx, address)
	if err != nil || a.Address != "" {
		return a, err
	}
	a, _, err = s.customAddress(ctx, address)
	return a, err
}

// ledgerAddress reads one address by its key.
func (s *LifecycleStore) ledgerAddress(ctx context.Context, address string) (a NativeAddress, err error) {
	err = s.authority().View(ctx, func(r authorityReader) error {
		x, ok, err := r.Address(LedgerKey(address))
		if ok {
			a = x.public(address)
		}
		return err
	})
	if err != nil {
		return NativeAddress{}, err
	}
	return a, nil
}

// NativeAddressMailboxes lists every mailbox that has held address, oldest first;
// none when the ledger has no such address. It takes a key too, as a frozen binding holds.
func (s *LifecycleStore) NativeAddressMailboxes(address string) (held []string, err error) {
	address = LedgerKey(address)
	if !validCustomKey(address) {
		if address, err = CanonicalNativeAddress(address); err != nil {
			return nil, err
		}
	}
	x, err := s.NativeAddress(address)
	if err != nil {
		return nil, err
	}
	address = x.Key()
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		x, _, err := r.Address(address)
		for _, h := range x.History {
			held = append(held, h.Mailbox)
		}
		return err
	})
	return held, err
}

// NativeAddressFor resolves a recipient or From under plus addressing: the
// full address whenever the ledger holds it, in any state (one issued before
// new addresses refused "+" keeps its owner, and an inactive one refuses
// rather than falling to the base's owner); otherwise the part before the
// first +. tagged reports that the tag was dropped; no record is the zero value.
// A ledger key is nobody's address. postmaster@ and abuse@ on an organisation's own domain
// are its account holder's unless it has an active address of that name (holderAddress).
func (s *LifecycleStore) NativeAddressFor(address string) (NativeAddress, bool, error) {
	return s.NativeAddressForContext(context.Background(), address)
}

// NativeAddressForContext applies NativeAddressFor's rule within the caller's deadline.
func (s *LifecycleStore) NativeAddressForContext(ctx context.Context, address string) (x NativeAddress, tagged bool, err error) {
	if VisibleAddress(address) != address {
		return NativeAddress{}, false, nil
	}
	x, err = s.addressOrHolder(ctx, address)
	base := PlusBase(address)
	if err != nil || x.Address != "" || base == address {
		return x, false, err
	}
	x, err = s.addressOrHolder(ctx, base)
	return x, true, err
}

// NativeMailboxes lists mailboxes, sorted, with their addresses sorted.
func (s *LifecycleStore) NativeMailboxes() ([]NativeMailbox, error) {
	f, err := s.loadNative()
	if err != nil {
		return nil, err
	}
	return nativeMailboxes(f, func(string) bool { return true }), nil
}

// NativeMailboxesWithoutAddresses is NativeMailboxes with Addresses nil, read
// without the address rows or a whole-ledger decode: discovery for the outbox
// and extra-mailbox polling. It grants nothing; every operation admits afresh.
func (s *LifecycleStore) NativeMailboxesWithoutAddresses() (mailboxes []NativeMailbox, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		mailboxes, err = r.Mailboxes()
		return err
	})
	if err != nil {
		return nil, err
	}
	return mailboxes, nil
}

// NativeMailboxesOf is NativeMailboxes for one owning account's mailboxes,
// read by owner (OwnerMailboxes), not from the whole ledger.
func (s *LifecycleStore) NativeMailboxesOf(userID string) (mailboxes []NativeMailbox, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		f, err := r.OwnerMailboxes(userID)
		mailboxes = nativeMailboxes(f, func(user string) bool { return user == userID })
		return err
	})
	if err != nil {
		return nil, err
	}
	return mailboxes, nil
}

// nativeMailboxes lists the mailboxes of f whose owning user keep accepts.
func nativeMailboxes(f nativeAssignments, keep func(user string) bool) []NativeMailbox {
	// One pass over the sorted addresses groups them by mailbox, in order.
	addresses := map[string][]NativeAddress{}
	for _, address := range slices.Sorted(maps.Keys(f.stored.Addresses)) {
		x := f.stored.Addresses[address]
		addresses[x.Mailbox] = append(addresses[x.Mailbox], x.public(address))
	}
	mailboxes := []NativeMailbox{}
	for _, id := range slices.Sorted(maps.Keys(f.stored.Mailboxes)) {
		m := f.stored.Mailboxes[id]
		box := NativeMailbox{ID: id, User: f.stored.Accounts[m.account()].PrimaryMailbox, Kind: m.Kind, State: m.State, Prepared: m.Source != "", Addresses: append([]NativeAddress{}, addresses[id]...), QuotaBytes: m.Limits.PayloadBytes}
		if !keep(box.User) {
			continue
		}
		if a, _, ok := f.mailboxStorage(id); ok {
			box.Dir = a.Dir(a.StateRoot)
		}
		mailboxes = append(mailboxes, box)
	}
	return mailboxes
}

// ReconcileNativeAddresses is the worker's level-triggered pass. It first
// validates the whole store, then commits only when an address state diverged
// from the rule (for example after a retired domain is re-added), or the
// hand-over rule changes a mailbox, which an error kept from it before, so a
// healthy ledger is not rewritten; it always retries routes_pending.
func (s *LifecycleStore) ReconcileNativeAddresses(ctx context.Context) error {
	// The pass runs every minute and almost always changes nothing: decide that under the
	// shared fence, so only a real change takes the exclusive one sign-in waits behind.
	if idle, err := s.addressesSettled(ctx); err == nil && idle {
		return nil
	}
	ctx, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	decided, err := s.decide(ctx, "", allMailboxes, nil)
	if err != nil {
		return err
	}
	return s.updateDirectory(ctx, decided, func(w authorityWriter) error {
		// Whole-store validation (owner decision Q5): a failure refuses this
		// pass's writes only; the worker logs it.
		if err := w.Check(); err != nil {
			return err
		}
		f, directory, err := w.Snapshot()
		if err != nil || len(f.Accounts) == 0 {
			return err
		}
		if err := decided.into(&f); err != nil {
			return err
		}
		l := f.ledger(directory)
		before := maps.Clone(l.Addresses)
		inactive, err := s.syncAddressStates(&l, directory)
		if err != nil {
			return err
		}
		if len(decided) == 0 && maps.EqualFunc(before, l.Addresses, func(a, b nativeLedgerAddress) bool { return a.State == b.State && a.Generation == b.Generation }) {
			return w.MarkRoutesPending(inactive)
		}
		return s.writeNative(w, f, nil, true)
	})
}

// addressesSettled reports whether a reconcile would write nothing: no address changes
// state and none is waiting for its route to go inactive. Any read failure is "not settled".
func (s *LifecycleStore) addressesSettled(ctx context.Context) (bool, error) {
	ctx, release, err := s.lockDirectoryShared(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	settled := false
	var f nativeAssignments
	var directory map[string]DirectoryState
	err = s.authority().View(ctx, func(r authorityReader) error {
		if err := r.Check(); err != nil {
			return err
		}
		if f, directory, err = r.Snapshot(); err != nil {
			return err
		}
		if len(f.Accounts) == 0 {
			settled = true
			return nil
		}
		l := f.ledger(directory)
		before := maps.Clone(l.Addresses)
		inactive, err := s.syncAddressStates(&l, directory)
		if err != nil {
			return err
		}
		settled = len(inactive) == 0 && maps.EqualFunc(before, l.Addresses, func(a, b nativeLedgerAddress) bool { return a.State == b.State && a.Generation == b.Generation })
		return nil
	})
	if err != nil || !settled || s.Shared == nil {
		return settled, err
	}
	decided, err := s.passOn(ctx, f, directory, "", allMailboxes(f))
	return err == nil && len(decided) == 0, err
}

// AddNativeAlias gives an everyday identity's mailbox a new address. Records
// are never deleted, so an address the ledger has ever held is refused; a
// released one comes back only through ReassignNativeAddress. A local part
// with a "+" is never issued: plus addressing reads it as a tag.
func (s *LifecycleStore) AddNativeAlias(ctx context.Context, stateRoot, mailboxID, address string) (NativeAddress, error) {
	if strings.Contains(address, "@") && PlusBase(address) != address {
		return NativeAddress{}, ErrNativeAddressInvalid
	}
	return s.changeNativeAddress(ctx, stateRoot, address, func(f nativeAssignments, directory map[string]DirectoryState, x nativeLedgerAddress, exists bool) (nativeLedgerAddress, error) {
		if exists {
			return x, ErrNativeAddressConflict
		}
		if err := f.stored.aliasOwner(mailboxID, address, directory); err != nil {
			return x, err
		}
		return nativeLedgerAddress{Mailbox: mailboxID, Kind: "alias", State: "disabled", Generation: 1, History: []nativeAddressHistory{{Mailbox: mailboxID, Generation: 1}}}, nil
	})
}

// ReleaseNativeAlias reserves an alias: generation+1 and its route inactive
// in the same action. It stays reserved until deliberately reassigned.
func (s *LifecycleStore) ReleaseNativeAlias(ctx context.Context, stateRoot, address string) (NativeAddress, error) {
	return s.releaseNativeAlias(ctx, stateRoot, address, func(nativeLedgerAddress) bool { return true })
}

// ReleaseNativeAliasFrom releases an alias only while mailbox holds it at
// generation, as the caller saw it. Neither is enough alone: an erased member's
// address starts again at generation 1, and a mailbox can get an address back.
func (s *LifecycleStore) ReleaseNativeAliasFrom(ctx context.Context, stateRoot, address, mailbox string, generation int64) (NativeAddress, error) {
	return s.releaseNativeAlias(ctx, stateRoot, address, func(x nativeLedgerAddress) bool { return x.Mailbox == mailbox && x.Generation == generation })
}

func (s *LifecycleStore) releaseNativeAlias(ctx context.Context, stateRoot, address string, wanted func(nativeLedgerAddress) bool) (NativeAddress, error) {
	return s.changeNativeAddress(ctx, stateRoot, address, func(_ nativeAssignments, _ map[string]DirectoryState, x nativeLedgerAddress, exists bool) (nativeLedgerAddress, error) {
		if !exists {
			return x, ErrNativeAddressUnknown
		}
		if x.Kind != "alias" || x.State == "reserved" || !wanted(x) {
			return x, ErrNativeAddressConflict
		}
		x.State = "reserved"
		x.Generation++
		return x, nil
	})
}

// ReassignNativeAddress hands a reserved alias to a mailbox (its former one
// included) at a new generation, so mail frozen against any earlier
// generation never matches it.
func (s *LifecycleStore) ReassignNativeAddress(ctx context.Context, stateRoot, address, mailboxID string) (NativeAddress, error) {
	return s.changeNativeAddress(ctx, stateRoot, address, func(f nativeAssignments, directory map[string]DirectoryState, x nativeLedgerAddress, exists bool) (nativeLedgerAddress, error) {
		if !exists {
			return x, ErrNativeAddressUnknown
		}
		if x.Kind != "alias" || x.State != "reserved" {
			return x, ErrNativeAddressConflict
		}
		if err := f.stored.aliasOwner(mailboxID, address, directory); err != nil {
			return x, err
		}
		x.Generation++
		x.Mailbox = mailboxID
		x.History = append(slices.Clone(x.History), nativeAddressHistory{Mailbox: mailboxID, Generation: x.Generation})
		x.State = "disabled"
		return x, nil
	})
}

// aliasOwner admits only an everyday identity's existing mailbox, and never an
// address any KyIdentity resource names as its primary: that subject may not
// have a ledger record yet, and its provisioning must not fail.
func (l nativeLedger) aliasOwner(mailboxID, address string, directory map[string]DirectoryState) error {
	m, ok := l.Mailboxes[mailboxID]
	if !ok {
		return ErrNativeAddressUnknown
	}
	key := m.account()
	return everydayOwner(l.Accounts[key], directory[key], address, directory)
}

// everydayOwner admits an everyday (non-administrator, non-legacyMixedUse)
// owner and refuses an address any KyIdentity resource names as its primary.
func everydayOwner(a nativeLedgerAccount, d DirectoryState, address string, directory map[string]DirectoryState) error {
	if d.Resource == nil || HasAdminRole(d.Resource.Roles) || a.LegacyMixedUse {
		return ErrNativeAddressAdministrator
	}
	for _, d := range directory {
		if d.Resource == nil {
			continue
		}
		for _, email := range d.Resource.Emails {
			if email.Primary && strings.EqualFold(strings.TrimSpace(email.Value), address) {
				return ErrNativeAddressDirectory
			}
		}
	}
	return nil
}

// CanonicalNativeAddress validates an address exactly as the native ledger does.
func CanonicalNativeAddress(address string) (string, error) {
	if !strings.Contains(address, "@") {
		return "", ErrNativeAddressInvalid
	}
	address, err := nativeAddress(address, AddressDomain(address))
	if err != nil || !nativeDomain(AddressDomain(address)) || VisibleAddress(address) != address {
		return "", ErrNativeAddressInvalid
	}
	return address, nil
}

// changeNativeAddress holds domain -> directory locks (the retirement order)
// so the domain check and the ledger write are one decision. change leaves an address that
// is not reserved disabled; whether it is active is decided here.
func (s *LifecycleStore) changeNativeAddress(ctx context.Context, stateRoot, address string, change func(nativeAssignments, map[string]DirectoryState, nativeLedgerAddress, bool) (nativeLedgerAddress, error)) (NativeAddress, error) {
	address, err := CanonicalNativeAddress(address)
	if err != nil {
		return NativeAddress{}, err
	}
	if err := RequireNativeRestoreReleased(stateRoot); err != nil {
		return NativeAddress{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, release, err := vol.Lock(ctx, filepath.Join(filepath.Dir(s.path), NativeDomainsFile), vol.FenceNativeDomains, vol.Gated)
	if err != nil {
		return NativeAddress{}, err
	}
	defer release()
	ctx, releaseDirectory, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return NativeAddress{}, err
	}
	defer releaseDirectory()
	domains, err := NewNativeDomainStore(filepath.Dir(s.path)).ReadSet()
	if err != nil {
		return NativeAddress{}, err
	}
	var f nativeAssignments
	var directory map[string]DirectoryState
	err = s.authority().View(ctx, func(r authorityReader) error {
		f, directory, err = r.Snapshot()
		return err
	})
	if err != nil {
		return NativeAddress{}, err
	}
	key, custom, live := address, CustomDomain{}, map[string]CustomDomain(nil)
	if !domains.Known(AddressDomain(address)) {
		if live, err = s.live(ctx, ""); err != nil {
			return NativeAddress{}, err
		}
		if d, ok := live[AddressDomain(address)]; ok {
			key, custom = customKey(address, d.Scope), d
		}
	}
	if err := admitHolder(ctx, custom); err != nil {
		return NativeAddress{}, err
	}
	x, exists := f.stored.Addresses[key]
	// A purge writes its tombstones before its ledger commit: stopped in between, it leaves
	// a reserved address that must not pass on.
	if custom.Scope == "" && (!exists || x.State == "reserved") {
		if err := s.tombstoned(address); err != nil {
			return NativeAddress{}, err
		}
	}
	x, err = change(f, directory, x, exists)
	if err != nil {
		return NativeAddress{}, err
	}
	// Release needs no domain: retired domains must still be able to shed aliases.
	if x.State != "reserved" {
		if !s.addressConfigured(key, x.State, domains, live) {
			return NativeAddress{}, ErrNativeAddressDomain
		}
		if custom.Scope != "" {
			if err := s.admitCustom(ctx, f.stored, key, x.Mailbox, custom, live); err != nil {
				return NativeAddress{}, err
			}
		}
		if f.stored.desiredActive(x.Mailbox, directory, true) {
			x.State = "active"
		}
	}
	f.stored.Addresses[key] = x
	if err := s.commitNative(f, nil); err != nil {
		if errors.Is(err, ErrNativeRoutesPending) {
			return x.public(key), err
		}
		return NativeAddress{}, err
	}
	return x.public(key), nil
}
