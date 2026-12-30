package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

var ErrNativeProvisioning = errors.New("native provisioning refused; preserve storage and reconcile verified identity, domain and address ownership")

// ErrNativeAdministrator is the administrator-separation refusal. It wraps
// ErrNativeProvisioning, so every existing refusal path still applies.
var ErrNativeAdministrator = fmt.Errorf("%w: administrator identities have no mailbox; use your everyday identity", ErrNativeProvisioning)

// ErrNativeMailboxPending refuses an account whose mailbox is reserved and not published yet. It
// wraps ErrNativeProvisioning and is the only refusal that ends by itself.
var ErrNativeMailboxPending = fmt.Errorf("%w: the mailbox is still being set up", ErrNativeProvisioning)

// NativeAssignment is preparation evidence, never an access or receiving grant.
// Owner, address, root and limits stay reserved even after failure/offboarding.
type NativeAssignment struct {
	Owner         mailbox.Owner  `json:"owner"`
	Address       string         `json:"address"`
	StateRoot     string         `json:"stateRoot"`
	Limits        mailbox.Limits `json:"limits"`
	Revision      int64          `json:"revision"`
	Digest        string         `json:"digest"`
	DesiredActive bool           `json:"desiredActive"`
	Status        string         `json:"status"`
	Failure       string         `json:"failure,omitempty"`
	Source        string         `json:"source,omitempty"`
	// LegacyMixedUse exempts an administrator subject from the admission
	// refusal. Set only by migration; cleared when an active resource lacks
	// the administrator role. Hashed into the recovery authority digest.
	LegacyMixedUse bool `json:"legacyMixedUse,omitempty"`
	// extra marks an administrator-created mailbox: Owner.Mailbox is its own
	// ID and its storage is under $STATE/mailboxes, not $STATE/users. Its Owner is
	// its founder, whom its storage is bound to; UserID is who owns it now.
	extra bool
	user  string
	// Kept is the extra mailbox's nativeLedgerMailbox.Kept.
	Kept string `json:"-"`
}

// UserID is the owning account's ID (the primary mailbox ID).
func (a NativeAssignment) UserID() string {
	if a.extra {
		return a.user
	}
	return a.Owner.Mailbox
}

// Dir is the mailbox's storage directory under stateRoot.
func (a NativeAssignment) Dir(stateRoot string) string {
	if a.extra {
		return filepath.Join(stateRoot, nativeMailboxesDir, a.Owner.Mailbox)
	}
	return filepath.Join(stateRoot, "users", a.Owner.Mailbox)
}

// nativeAssignments is the single-mailbox view callers use. stored keeps the
// version-2 fields that view does not model (generations, history).
type nativeAssignments struct {
	Accounts map[string]NativeAssignment
	stored   nativeLedger
}

const nativeProvisioningFile = "native-provisioning.json"

// nativeLedger is native-provisioning.json version 2: primary mailboxes (ID =
// user ID), their primary addresses and administrator-managed aliases.
type nativeLedger struct {
	Version   int                            `json:"version"`
	Accounts  map[string]nativeLedgerAccount `json:"accounts"`
	Mailboxes map[string]nativeLedgerMailbox `json:"mailboxes"`
	Addresses map[string]nativeLedgerAddress `json:"addresses"`
	// AddressGenerations marks generations as authoritative: from the first
	// write with it set they change only on reassign, disable, re-enable and
	// release. Files without it were written while routes carried the
	// directory revision, so loading raises each generation to that revision.
	AddressGenerations bool `json:"addressGenerations,omitempty"`
}

type nativeLedgerAccount struct {
	Revision       int64  `json:"revision"`
	Digest         string `json:"digest"`
	DesiredActive  bool   `json:"desiredActive"`
	Status         string `json:"status"`
	Failure        string `json:"failure,omitempty"`
	PrimaryMailbox string `json:"primaryMailbox"`
	LegacyMixedUse bool   `json:"legacyMixedUse"`
}

type nativeLedgerMailbox struct {
	Owner struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	} `json:"owner"`
	Kind      string         `json:"kind"`
	State     string         `json:"state"`
	StateRoot string         `json:"stateRoot"`
	Limits    mailbox.Limits `json:"limits"`
	Source    string         `json:"source,omitempty"`
	// HandedTo is the key of the account that owns a handed-over extra mailbox now, ""
	// while its founder (Owner) does. Only the v3 store records it.
	HandedTo string `json:"handedTo,omitempty"`
	// Kept is MembersOpen or MembersPaused while an extra mailbox is there for its members
	// although its owner cannot use it, else "" (mailbox_handover.go).
	Kept string `json:"kept,omitempty"`
	// Passed is set from the commit of a hand-over until all that belongs to it is done
	// outside the ledger (finishHandOvers).
	Passed passedFrom `json:"-"`
}

type nativeLedgerAddress struct {
	Mailbox    string                 `json:"mailbox"`
	Kind       string                 `json:"kind"`
	State      string                 `json:"state"`
	Generation int64                  `json:"generation"`
	History    []nativeAddressHistory `json:"history"`
}

type nativeAddressHistory struct {
	Mailbox    string `json:"mailbox"`
	Generation int64  `json:"generation"`
}

// validHistory: strictly increasing generations, the last entry is the
// current mailbox and never above the current generation.
func (x nativeLedgerAddress) validHistory() bool {
	if len(x.History) == 0 || x.History[len(x.History)-1].Mailbox != x.Mailbox || x.History[len(x.History)-1].Generation > x.Generation {
		return false
	}
	for i, h := range x.History {
		if h.Generation < 1 || i > 0 && h.Generation <= x.History[i-1].Generation {
			return false
		}
	}
	return true
}

// heldBy reports whether mailbox held the address at generation: some
// history entry i names it and history[i] <= generation < history[i+1], or
// i is last and history[i] <= generation <= the current generation.
func (x nativeLedgerAddress) heldBy(mailbox string, generation int64) bool {
	for i, h := range x.History {
		upper := x.Generation + 1
		if i+1 < len(x.History) {
			upper = x.History[i+1].Generation
		}
		if h.Mailbox == mailbox && h.Generation <= generation && generation < upper {
			return true
		}
	}
	return false
}

// parseNativeLedger returns the file's version. Version 1 is accepted only for
// historical snapshots and migration; the runtime reads version 2 alone.
func parseNativeLedger(raw []byte, historical bool) (nativeAssignments, int, error) {
	var l nativeLedger
	// Current ledgers need one typed decode. Keep historical and malformed
	// input dispatch below so version/error behavior remains unchanged.
	if !historical && json.Unmarshal(raw, &l) == nil && l.Version == 2 {
		return validateNativeLedger(l)
	}
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nativeAssignments{}, 0, err
	}
	if head.Version == 1 && historical {
		// Current ledgers must not allocate and decode a discarded v1 view.
		var legacy struct {
			Accounts map[string]NativeAssignment `json:"accounts"`
		}
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nativeAssignments{}, 0, err
		}
		if legacy.Accounts != nil {
			return nativeAssignments{Accounts: legacy.Accounts}, 1, nil
		}
	}
	// A failed current decode may have populated maps before reporting an
	// error. The compatibility path must decode into a fresh value.
	l = nativeLedger{}
	if head.Version != 2 || json.Unmarshal(raw, &l) != nil {
		return nativeAssignments{}, head.Version, ErrNativeProvisioning
	}
	return validateNativeLedger(l)
}

func validateNativeLedger(l nativeLedger) (nativeAssignments, int, error) {
	if l.Accounts == nil || l.Mailboxes == nil || l.Addresses == nil {
		return nativeAssignments{}, 2, ErrNativeProvisioning
	}
	addressOf := map[string]string{}
	for address, x := range l.Addresses {
		_, ok := l.Mailboxes[x.Mailbox]
		primary := x.Kind == "primary" && (x.State == "active" || x.State == "disabled") && addressOf[x.Mailbox] == ""
		alias := x.Kind == "alias" && (x.State == "active" || x.State == "disabled" || x.State == "reserved")
		if _, _, custom := splitCustomKey(address); custom && (!alias || !validCustomKey(address)) {
			return nativeAssignments{}, 2, ErrNativeProvisioning // never a mailbox's own address
		}
		if !ok || !primary && !alias || x.Generation < 1 || !x.validHistory() || address != strings.ToLower(address) {
			return nativeAssignments{}, 2, ErrNativeProvisioning
		}
		if primary {
			addressOf[x.Mailbox] = address
		}
	}
	f := nativeAssignments{Accounts: map[string]NativeAssignment{}, stored: l}
	for key, a := range l.Accounts {
		m, ok := l.Mailboxes[a.PrimaryMailbox]
		if !ok || m.Kind != "primary" || key != directoryKey(m.Owner.Issuer, m.Owner.Subject) {
			return nativeAssignments{}, 2, ErrNativeProvisioning
		}
		f.Accounts[key] = NativeAssignment{
			Owner:   mailbox.Owner{Issuer: m.Owner.Issuer, Subject: m.Owner.Subject, Mailbox: a.PrimaryMailbox},
			Address: addressOf[a.PrimaryMailbox], StateRoot: m.StateRoot, Limits: m.Limits,
			Revision: a.Revision, Digest: a.Digest, DesiredActive: a.DesiredActive, Status: a.Status, Failure: a.Failure, Source: m.Source,
			LegacyMixedUse: a.LegacyMixedUse,
		}
	}
	// Every other mailbox is an extra one of an existing account, with its
	// own primary address and an ID that is no account's (the account loop
	// above gave every account ID its own primary mailbox).
	for id, m := range l.Mailboxes {
		key := directoryKey(m.Owner.Issuer, m.Owner.Subject)
		if _, owned := l.Accounts[m.account()]; m.HandedTo != "" && !owned || !m.passedOnValid() ||
			m.Passed.User != "" && (l.Mailboxes[m.Passed.User].Kind != "primary" || l.Accounts[m.account()].PrimaryMailbox == m.Passed.User) {
			return nativeAssignments{}, 2, ErrNativeProvisioning
		}
		if a, ok := l.Accounts[key]; ok && a.PrimaryMailbox == id && m.Kind == "primary" {
			continue
		}
		if _, owned := l.Accounts[key]; !owned || m.Kind != "extra" || m.State != "active" && m.State != "disabled" || addressOf[id] == "" {
			return nativeAssignments{}, 2, ErrNativeProvisioning
		}
	}
	return f, 2, nil
}

// mailbox resolves a ledger mailbox: a primary one is its account; an extra
// one carries its account's authority with its own ID, primary address and
// storage. It locates ownership, not permission.
func (f nativeAssignments) mailbox(id string) (NativeAssignment, nativeLedgerMailbox, bool) {
	a, m, ok := f.mailboxStorage(id)
	if ok && a.extra {
		for address, x := range f.stored.Addresses {
			if x.Mailbox == id && x.Kind == "primary" {
				a.Address = address
			}
		}
	}
	return a, m, ok
}

// mailboxStorage is mailbox minus an extra mailbox's primary address (left
// empty), whose lookup scans every address.
func (f nativeAssignments) mailboxStorage(id string) (NativeAssignment, nativeLedgerMailbox, bool) {
	m, ok := f.stored.Mailboxes[id]
	a, owned := f.Accounts[m.account()]
	if !ok || !owned || m.Kind == "primary" && a.Owner.Mailbox != id || m.Kind != "primary" && m.Kind != "extra" {
		return NativeAssignment{}, m, false
	}
	if m.Kind == "primary" {
		return a, m, true
	}
	if !filepath.IsLocal(id) { // id names the extra mailbox's directory
		return NativeAssignment{}, m, false
	}
	a.user = a.Owner.Mailbox
	a.Owner = mailbox.Owner{Issuer: m.Owner.Issuer, Subject: m.Owner.Subject, Mailbox: id}
	a.StateRoot, a.Limits, a.Source, a.extra = m.StateRoot, m.Limits, m.Source, true
	a.Kept, a.Address = m.Kept, ""
	return a, m, true
}

// mailboxes lists every mailbox, primary and extra.
func (f nativeAssignments) mailboxes() []NativeAssignment {
	all := []NativeAssignment{}
	for id := range f.stored.Mailboxes {
		if a, _, ok := f.mailbox(id); ok {
			all = append(all, a)
		}
	}
	return all
}

// seedGenerations is the one-time switch to authoritative generations. Routes
// and bindings written before it carry a directory revision no newer than the
// subject's current one, so raising to it keeps every generation at least as
// high as anything already written; the next save freezes the result.
func (l *nativeLedger) seedGenerations(directory map[string]DirectoryState) {
	if l.AddressGenerations {
		return
	}
	for address, x := range l.Addresses {
		if m, ok := l.Mailboxes[x.Mailbox]; ok {
			x.Generation = max(x.Generation, directory[directoryKey(m.Owner.Issuer, m.Owner.Subject)].Revision)
			l.Addresses[address] = x
		}
	}
}

// ledger renders version 2. Existing address records are kept as they are
// (syncAddressStates owns their state); a new primary address starts at the
// subject's directory revision, which is what version-1 routes and bindings
// carry, with history from generation 1.
func (f nativeAssignments) ledger(directory map[string]DirectoryState) nativeLedger {
	l := nativeLedger{Version: 2, AddressGenerations: true, Accounts: map[string]nativeLedgerAccount{}, Mailboxes: map[string]nativeLedgerMailbox{}, Addresses: map[string]nativeLedgerAddress{}}
	for address, x := range f.stored.Addresses {
		l.Addresses[address] = x
	}
	for id, m := range f.stored.Mailboxes {
		if m.Kind == "extra" {
			l.Mailboxes[id] = m
		}
	}
	for key, a := range f.Accounts {
		state := "disabled"
		if a.DesiredActive {
			state = "active"
		}
		l.Accounts[key] = nativeLedgerAccount{Revision: a.Revision, Digest: a.Digest, DesiredActive: a.DesiredActive, Status: a.Status, Failure: a.Failure, PrimaryMailbox: a.Owner.Mailbox, LegacyMixedUse: a.LegacyMixedUse}
		m := nativeLedgerMailbox{Kind: "primary", State: state, StateRoot: a.StateRoot, Limits: a.Limits, Source: a.Source}
		m.Owner.Issuer, m.Owner.Subject = a.Owner.Issuer, a.Owner.Subject
		l.Mailboxes[a.Owner.Mailbox] = m
		if _, ok := l.Addresses[a.Address]; a.Address == "" || ok {
			continue
		}
		l.Addresses[a.Address] = nativeLedgerAddress{Mailbox: a.Owner.Mailbox, Kind: "primary", State: state, Generation: max(directory[key].Revision, 1), History: []nativeAddressHistory{{Mailbox: a.Owner.Mailbox, Generation: 1}}}
	}
	return l
}

func (s *LifecycleStore) nativePath() string {
	return filepath.Join(filepath.Dir(s.path), nativeProvisioningFile)
}

func (s *LifecycleStore) loadNative() (f nativeAssignments, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		f, _, err = r.Snapshot()
		return err
	})
	return f, err
}

// loadNativeLedger also reports the file's version (0 when absent). A v3
// database reads through the store (version 3), so a write still in its WAL
// is seen. Historical reads (staging, release planning) use the offline
// store, which takes whichever format it finds.
func (s *LifecycleStore) loadNativeLedger(historical bool) (nativeAssignments, int, error) {
	if historical {
		s = s.staged()
	}
	db := filepath.Join(filepath.Dir(s.path), NativeAuthorityFile)
	var exists bool
	pg, err := onPostgres(db)
	if err != nil {
		return nativeAssignments{}, 0, err
	}
	if s.offline && !pg {
		_, err := os.Lstat(db)
		exists = err == nil
	} else if held, err := authorityExists(context.Background(), db); err != nil {
		return nativeAssignments{}, 0, err
	} else {
		exists = held
	}
	if exists {
		f, err := s.loadNative()
		return f, 3, err
	}
	lifecycle, err := s.load()
	if err != nil {
		return nativeAssignments{}, 0, err
	}
	return s.readNativeLedger(lifecycle, historical)
}

// readNativeLedger uses the initialization and generation metadata supplied by
// this read. Runtime admission supplies its own current directory-fenced snapshot.
func (s *LifecycleStore) readNativeLedger(lifecycle lifecycleFile, historical bool) (nativeAssignments, int, error) {
	raw, err := os.ReadFile(s.nativePath())
	return decodeNativeLedger(raw, err, lifecycle, historical)
}

// decodeNativeLedger takes one ledger read and its error.
func decodeNativeLedger(raw []byte, err error, lifecycle lifecycleFile, historical bool) (nativeAssignments, int, error) {
	f := nativeAssignments{Accounts: map[string]NativeAssignment{}}
	version := 0
	switch {
	case errors.Is(err, os.ErrNotExist):
		err = nil
		if lifecycle.NativeProvisioningInitialized {
			err = ErrNativeProvisioning
		}
	case err == nil:
		parsed, parsedVersion, parseErr := parseNativeLedger(raw, historical)
		if parseErr != nil {
			// Preserve the prior RawMessage reader's syntax errors and empty
			// result. Successful parses already validate all JSON, without
			// the extra whole-file scan and RawMessage copy.
			var syntaxProbe json.RawMessage
			if syntaxErr := json.Unmarshal(raw, &syntaxProbe); syntaxErr != nil {
				err = syntaxErr
				break
			}
		}
		f, version = parsed, parsedVersion
		if parseErr != nil || !lifecycle.NativeProvisioningInitialized {
			err = ErrNativeProvisioning
		}
	}
	f.stored.seedGenerations(lifecycle.Directory)
	return f, version, err
}

// saveNative is the format write (migration, empty ledger): no state rule.
func (s *LifecycleStore) saveNative(f nativeAssignments) error {
	return s.persistNative(f, nil, false)
}

// commitNative applies the desired-state rule, persists the ledger and then
// writes every non-active address's route inactive. The caller holds the
// directory lock; overlay carries a directory state not yet recorded.
func (s *LifecycleStore) commitNative(f nativeAssignments, overlay map[string]DirectoryState) error {
	return s.persistNative(f, overlay, true)
}

// Initialization fences missing-ledger repair. A crash after the fence but
// before the first ledger requires explicit recovery; it never frees addresses.
func (s *LifecycleStore) persistNative(f nativeAssignments, overlay map[string]DirectoryState, sync bool) error {
	return s.authority().Update(context.Background(), func(w authorityWriter) error {
		return s.writeNative(w, f, overlay, sync)
	})
}

// writeNative renders f as the whole ledger and puts every record.
func (s *LifecycleStore) writeNative(w authorityWriter, f nativeAssignments, overlay map[string]DirectoryState, sync bool) error {
	// nativeUserOwnership relies on this flag preceding every ledger write.
	if err := w.SetInitialized(); err != nil {
		return err
	}
	lifecycle, err := w.Lifecycle()
	if err != nil {
		return err
	}
	directory := maps.Clone(lifecycle.Directory)
	maps.Copy(directory, overlay)
	l := f.ledger(directory)
	if sync {
		inactive, err := s.syncAddressStates(&l, directory)
		if err != nil {
			return err
		}
		if err = w.MarkRoutesPending(inactive); err != nil {
			return err
		}
	}
	for key, a := range l.Accounts {
		if err = w.PutAccount(key, a); err != nil {
			return err
		}
	}
	for id, m := range l.Mailboxes {
		if err = w.PutMailbox(id, m); err != nil {
			return err
		}
	}
	for address, x := range l.Addresses {
		if err = w.PutAddress(address, x); err != nil {
			return err
		}
	}
	return nil
}

// ErrNativeRoutesPending: the ledger change is durable but a route could not be
// written inactive yet. Every later commit and the worker pass retry it; until
// then import still quarantines on the ledger generation.
var ErrNativeRoutesPending = errors.New("address change saved, but its receiving route is not yet inactive; it is retried automatically, check the receiving store if this persists")

// deactivateRoutes writes the routes of non-active addresses inactive under
// the ledger's state root (all mailboxes share it; "" when it has none).
func deactivateRoutes(root string, inactive map[string]int64) error {
	if root == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ingress.DeactivateRoutes(ctx, filepath.Join(root, "receiving"), inactive); err != nil {
		return fmt.Errorf("%w: %w", ErrNativeRoutesPending, err)
	}
	return nil
}

// syncAddressStates is the level-triggered desired-state rule: active iff the
// owner is active, has no administrator role (or is legacyMixedUse), or the
// mailbox is kept open for its members (Kept), and the
// domain is configured (addressConfigured), not retired; reserved stays reserved. Every change
// bumps the generation. It returns each non-active address's generation.
// The v3 backend writes only the rows this changes, and only their routes
// plus routes_pending (section 3); the evaluation itself stays in memory over
// the whole ledger the writer already read.
func (s *LifecycleStore) syncAddressStates(l *nativeLedger, directory map[string]DirectoryState) (map[string]int64, error) {
	inactive := map[string]int64{}
	if len(l.Addresses) == 0 {
		return inactive, nil
	}
	ds := NewNativeDomainStore(filepath.Dir(s.path))
	var domains NativeDomainSet
	var err error
	if s.offline {
		domains, err = ds.readSet()
	} else {
		domains, err = ds.ReadSet()
	}
	if err != nil {
		return nil, err
	}
	live, err := s.liveFor(l)
	if err != nil {
		return nil, err
	}
	for address, x := range l.Addresses {
		if x.State != "reserved" {
			state := "disabled"
			if l.desiredActive(x.Mailbox, directory, s.addressConfigured(address, x.State, domains, live)) {
				state = "active"
			}
			if x.State != state {
				x.State = state
				x.Generation++
				l.Addresses[address] = x
			}
		}
		if x.State != "active" {
			inactive[address] = x.Generation
		}
	}
	return inactive, nil
}

func (l nativeLedger) desiredActive(mailboxID string, directory map[string]DirectoryState, configured bool) bool {
	m := l.Mailboxes[mailboxID]
	key := m.account()
	d := directory[key]
	// An extra mailbox routes only once prepared and while not disabled.
	enabled := m.Kind != "extra" || m.State == "active" && m.Source != ""
	if m.Kept != "" {
		return configured && enabled // whoever owns it (passOn)
	}
	return configured && enabled && d.Active && d.Resource != nil && (!HasAdminRole(d.Resource.Roles) || l.Accounts[key].LegacyMixedUse)
}

// ensureNativeLedger creates an empty version-2 ledger when none exists. A
// fenced (initialized) deployment with a lost ledger still refuses.
func (s *LifecycleStore) ensureNativeLedger(ctx context.Context) error {
	_, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.ensureNativeLedgerLocked()
}

// An existing ledger counts only when it is current; a version-1 one means
// migration has not finished and must never be adopted behind its back (the
// format checks refuse it).
func (s *LifecycleStore) ensureNativeLedgerLocked() error {
	return s.authority().Update(context.Background(), func(w authorityWriter) error {
		f, _, err := w.Snapshot()
		if err != nil || f.stored.Accounts != nil {
			return err
		}
		return s.writeNative(w, f, nil, false)
	})
}

// NativeChange is the ledger's publication mark (meta.change): it grows with
// every committed mailbox or address change.
func (s *LifecycleStore) NativeChange() (n int64, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		n, err = r.Change()
		return err
	})
	return n, err
}

// NativeAssignment reads persisted status only. Consumers must recheck the live
// directory fence: this snapshot may precede a newer deactivation.
func (s *LifecycleStore) NativeAssignment(issuer, subject string) (a NativeAssignment, ok bool, err error) {
	err = storeAuthority{s}.viewOne(context.Background(), issuer, subject, func(r authorityReader) error {
		a, ok, err = r.Account(issuer, subject)
		return err
	})
	return a, ok, err
}

// NativeAssignmentForAddress locates the account whose mailbox currently
// records address (primary or alias, any state): ownership, not permission.
// Receiving callers must still admit the account and check the address under
// the directory fence before binding mail.
func (s *LifecycleStore) NativeAssignmentForAddress(issuer, address string) (a NativeAssignment, found bool, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		x, ok, err := r.Address(LedgerKey(address))
		if err != nil || !ok {
			return err
		}
		a, _, found, err = r.Mailbox(x.Mailbox)
		found = found && a.Owner.Issuer == issuer
		return err
	})
	if err != nil || !found {
		return NativeAssignment{}, false, err
	}
	return a, true, nil
}

// NativeMailboxAssignment reads one mailbox, primary or extra: ownership, not
// permission. Import uses it to open frozen owners' storage.
func (s *LifecycleStore) NativeMailboxAssignment(mailboxID string) (a NativeAssignment, ok bool, err error) {
	return s.NativeMailboxAssignmentContext(context.Background(), mailboxID)
}

// NativeMailboxAssignmentContext is NativeMailboxAssignment within ctx, for a caller that holds
// a fence.
func (s *LifecycleStore) NativeMailboxAssignmentContext(ctx context.Context, mailboxID string) (a NativeAssignment, ok bool, err error) {
	err = s.authority().View(ctx, func(r authorityReader) error {
		a, _, ok, err = r.Mailbox(mailboxID)
		return err
	})
	return a, ok, err
}

// NativeMailboxUser is the account that owns the mailbox now, "" when the ledger has none.
func (s *LifecycleStore) NativeMailboxUser(ctx context.Context, mailboxID string) (user string, err error) {
	err = s.authority().View(ctx, func(r authorityReader) error {
		a, _, _, err := r.Mailbox(mailboxID)
		user = a.UserID()
		return err
	})
	return user, err
}

// ReconcileNativeMailbox is the blocking internal compatibility wrapper.
// The caller proves domain authority and that localID is the NEW account bound
// to this issuer/subject, before publishing that account to ordinary state users.
// SCIM email is only a requested primary address, never domain proof or aliases.
func (s *LifecycleStore) ReconcileNativeMailbox(stateRoot, issuer, subject, localID, verifiedDomain string, limits mailbox.Limits) (NativeAssignment, error) {
	return s.ReconcileNativeMailboxContext(context.Background(), stateRoot, issuer, subject, localID, verifiedDomain, limits)
}

func (s *LifecycleStore) ReconcileNativeMailboxContext(ctx context.Context, stateRoot, issuer, subject, localID, verifiedDomain string, limits mailbox.Limits) (NativeAssignment, error) {
	return s.reconcileNativeMailboxContext(ctx, stateRoot, issuer, subject, localID, verifiedDomain, limits, false, mailbox.PrepareAccountContext)
}

// prepareStorage makes or finishes an account's storage, under the held locks of the context
// it is given, and returns its source, "" if there is none to acknowledge.
type prepareStorage func(ctx context.Context, root string, owner mailbox.Owner, address string, limits mailbox.Limits) (string, error)

// DisableNativeMailboxContext records a deactivation without domain proof. It
// refuses, changing nothing, if the subject is active again by the time the
// directory fence is held: reactivation needs allocation's fresh proof. An account whose
// allocation stopped before its acknowledgement is finished first, so the ledger and the
// account always name the same source.
func (s *LifecycleStore) DisableNativeMailboxContext(ctx context.Context, stateRoot, issuer, subject, localID, addressDomain string, limits mailbox.Limits, accounts *users.Store) (NativeAssignment, error) {
	if accounts == nil {
		return NativeAssignment{}, ErrNativeProvisioning
	}
	finish := func(ctx context.Context, root string, owner mailbox.Owner, address string, limits mailbox.Limits) (string, error) {
		u, err := accounts.Get(owner.Mailbox)
		if errors.Is(err, users.ErrNotFound) || err == nil && u.NativeMailboxSource == "" {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		return finishAccount(u)(ctx, root, owner, address, limits)
	}
	return s.reconcileNativeMailboxContext(ctx, stateRoot, issuer, subject, localID, addressDomain, limits, true, finish)
}

// finishAccount completes the storage of an account that exists. It never builds any.
func finishAccount(u users.User) prepareStorage {
	return func(ctx context.Context, root string, owner mailbox.Owner, address string, limits mailbox.Limits) (string, error) {
		return mailbox.FinishAccountContext(ctx, root, owner, address, limits, u.NativeMailboxSource)
	}
}

func (s *LifecycleStore) reconcileNativeMailboxContext(ctx context.Context, stateRoot, issuer, subject, localID, domain string, limits mailbox.Limits, disableOnly bool, prepare prepareStorage) (NativeAssignment, error) {
	var result NativeAssignment
	if stateRoot == "" || !fsutil.SafePathComponent(localID) || !directoryIdentifier(issuer) || !directoryIdentifier(subject) || !nativeDomain(domain) || limits.MessageBytes <= 0 || limits.MessageBytes > mailmsg.MaxInboundMessageBytes || limits.PayloadBytes < limits.MessageBytes || limits.Records <= 0 {
		return result, ErrNativeProvisioning
	}
	root, err := filepath.Abs(stateRoot)
	if err != nil {
		return result, err
	}
	// ponytail: instance-wide directory lock covers local preparation,
	// never network work. Split locks only after measuring contention and keeping
	// the same revision/revocation fence across publication.
	ctx, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return result, err
	}
	defer release()
	return s.reconcileNativeMailboxLocked(ctx, root, issuer, subject, localID, domain, limits, disableOnly, false, false, prepare)
}

// domain is the freshly proven domain; "" means the requested primary is not on
// a configured domain, which is recorded as a failure for an active subject.
func (s *LifecycleStore) reconcileNativeMailboxLocked(ctx context.Context, root, issuer, subject, localID, domain string, limits mailbox.Limits, disableOnly, hosted, deferManifest bool, prepare prepareStorage) (NativeAssignment, error) {
	var result NativeAssignment
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !filepath.IsAbs(root) || !fsutil.SafePathComponent(localID) || !directoryIdentifier(issuer) || !directoryIdentifier(subject) || domain != "" && !nativeDomain(domain) || limits.MessageBytes <= 0 || limits.MessageBytes > mailmsg.MaxInboundMessageBytes || limits.PayloadBytes < limits.MessageBytes || limits.Records <= 0 {
		return result, ErrNativeProvisioning
	}
	err := func() error {
		d, known, e := s.Directory(issuer, subject)
		if e != nil {
			return e
		}
		if !known || d.Resource == nil || d.Resource.ID != subject || d.Resource.Active == nil || *d.Resource.Active != d.Active {
			return ErrNativeProvisioning
		}
		revision, e := d.Resource.Revision("user.updated")
		if e != nil || revision != d.Revision || disableOnly && d.Active {
			return ErrNativeProvisioning
		}
		if e = s.CheckNativeReleaseFloor(issuer, subject, d); e != nil {
			return e
		}
		f, e := s.loadNative()
		if e != nil {
			return e
		}
		key := directoryKey(issuer, subject)
		a, exists := f.Accounts[key]
		owner := mailbox.Owner{Issuer: issuer, Subject: subject, Mailbox: localID}
		if shared, e := dbbackend.ServesShared(ctx); e != nil {
			return e
		} else if shared && exists {
			// Read before this fence, or configured since: ConvergeNativeLimits applies those.
			limits = a.Limits
		}
		if exists && (a.Owner != owner || a.StateRoot != root || a.Limits != limits || a.Revision > d.Revision || (a.Revision == d.Revision && a.Digest != d.Digest)) {
			return ErrNativeProvisioning
		}
		// Administrator subjects get a mailbox-less account; never reserve one.
		if !exists && (!d.Active || HasAdminRole(d.Resource.Roles)) {
			return ErrNativeProvisioning
		}
		for otherKey, other := range f.Accounts {
			if otherKey != key && other.Owner.Mailbox == localID {
				return ErrNativeProvisioning
			}
		}
		if m, taken := f.stored.Mailboxes[localID]; taken && m.Kind != "primary" {
			return ErrNativeProvisioning
		}
		a.Owner = owner
		a.StateRoot = root
		a.Limits = limits
		a.Revision = d.Revision
		a.Digest = d.Digest
		a.DesiredActive = d.Active
		if directoryDemoted(*d.Resource) {
			a.LegacyMixedUse = false
		}
		fail := func(code string) error {
			a.Status = "failed"
			a.Failure = code
			result = a
			f.Accounts[key] = a
			if err := s.commitNative(f, nil); err != nil {
				return err
			}
			return ErrNativeProvisioning
		}
		if !d.Active && a.Address == "" {
			// Never had an address, or erased since: there is nothing to disable. An active
			// subject still gets its address below.
			a.Status, a.Failure = "applied", ""
			result = a
			f.Accounts[key] = a
			return s.commitNative(f, nil)
		}
		address := a.Address
		if hosted && d.Active {
			hasMailbox := false
			for _, email := range d.Resource.Emails {
				hasMailbox = hasMailbox || email.Type == "mailbox"
			}
			if !hasMailbox {
				a.Status, a.Failure = "pending", "mailbox_address_missing"
				result = a
				f.Accounts[key] = a
				if err := s.commitNative(f, nil); err != nil {
					return err
				}
				return ErrNativeProvisioning
			}
		}
		if d.Active && domain == "" {
			return fail("primary_domain_unavailable")
		}
		if d.Active {
			address, e = nativePrimary(*d.Resource, domain, hosted)
			if e != nil {
				return fail("invalid_primary_address")
			}
			if exists && a.Address != "" && a.Address != address {
				return fail("primary_address_change")
			}
		} else if !strings.HasSuffix(address, "@"+domain) {
			return fail("domain_change")
		}
		for otherKey, other := range f.Accounts {
			if otherKey != key && other.Address == address {
				return fail("address_conflict")
			}
		}
		// An alias or reserved address of any mailbox is never a new primary.
		if x, taken := f.stored.Addresses[address]; taken && (x.Mailbox != localID || x.Kind != "primary") {
			return fail("address_conflict")
		}
		if _, taken := f.stored.Addresses[address]; !taken {
			if e = s.tombstoned(address); errors.Is(e, ErrNativeAddressConflict) {
				return fail("address_conflict")
			} else if e != nil {
				return e
			}
		}
		a.Address = address
		a.Status = "pending"
		a.Failure = ""
		stored := f.Accounts[key]
		f.Accounts[key] = a
		if e = ctx.Err(); e != nil {
			return e
		}
		// Reserve durably BEFORE touching account files; a killed writer is repairable. The
		// reservation an earlier step or attempt committed needs no second write: the last
		// commit below applies the desired-state rule either way.
		if a != stored {
			if e = s.commitNative(f, nil); e != nil {
				return e
			}
		}
		if a.Source != "" {
			result.Source, e = mailbox.ValidatePreparedAccount(root, owner, address, limits)
			if e == nil && result.Source != a.Source {
				e = mailbox.ErrPreparation
			}
		} else if d.Active || disableOnly {
			result.Source, e = prepare(ctx, root, owner, address, limits)
		}
		if e != nil {
			a.Status = "failed"
			a.Failure = "storage_conflict_or_unavailable"
		} else if deferManifest && a.Source == "" {
			src := result.Source
			result = a
			result.Source = src
			return nil
		} else {
			a.Status = "applied"
			if result.Source != "" {
				a.Source = result.Source
			}
		}
		result = a
		f.Accounts[key] = a
		if saveErr := s.commitNative(f, nil); saveErr != nil {
			return saveErr
		}
		return e
	}()
	return result, err
}

// Conservative ASCII DNS names and case-insensitive bare dot-atom mailboxes.
// Refuse quoted/SMTPUTF8 addresses until an end-to-end transport contract exists.
func nativeDomain(domain string) bool {
	if len(domain) > 253 || !strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func nativePrimary(u DirectoryUser, domain string, hosted bool) (string, error) {
	address := ""
	count := 0
	for _, email := range u.Emails {
		if !hosted && email.Primary || hosted && email.Type == "mailbox" {
			count++
			address = email.Value
		}
	}
	if count != 1 {
		return "", ErrNativeProvisioning
	}
	return nativeAddress(address, domain)
}

// nativeAddress canonicalizes a bare ASCII dot-atom address on domain.
func nativeAddress(address, domain string) (string, error) {
	a, e := mail.ParseAddress(address)
	local, host, ok := strings.Cut(address, "@")
	if e != nil || a.Address != address || !ok || len(address) > 254 || len(local) == 0 || len(local) > 64 || strings.ToLower(host) != domain || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", ErrNativeProvisioning
	}
	for _, r := range local {
		valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-/=?^_`{|}~.", r)
		if !valid {
			return "", fmt.Errorf("%w: unsupported address", ErrNativeProvisioning)
		}
	}
	return strings.ToLower(address), nil
}
