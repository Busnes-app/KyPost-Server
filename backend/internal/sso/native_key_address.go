package sso

import (
	"context"
	"fmt"
	"strings"
)

// KeyAddressState is what the ledger states about an address for finding its key. These
// three are all: whatever else the ledger may hold is an error, never one of them.
type KeyAddressState int

const (
	// KeyAddressUnknown: the ledger has no such address.
	KeyAddressUnknown KeyAddressState = iota
	// KeyAddressOff: disabled or reserved, so it takes no mail.
	KeyAddressOff
	// KeyAddressHeld: active, on a working mailbox of an active account, or on a shared one
	// that is kept for its members without its owner (mailbox_handover.go).
	KeyAddressHeld
)

// KeyAddress is one address as NativeKeyAddress found it. User is the account that holds
// it; Mailbox and User are empty unless State is KeyAddressHeld.
type KeyAddress struct {
	State   KeyAddressState
	Address string // without the tag, when Tagged
	Tagged  bool
	Mailbox string
	User    string
}

// keyAddressQuery and keyAccountQuery are the same two statements for every address, held or
// not, so that neither the reads nor their number tell anything about it. Each returns exactly
// one row. ?1 is the address, ?2 the same without its plus tag; see NativeAddressFor for the
// order. The account is the one that owns the mailbox now, not its founder.
const keyAddressQuery = `SELECT a.address, a.state, a.mailbox,
  (SELECT h.mailbox FROM address_history h WHERE h.address = a.address ORDER BY h.generation DESC LIMIT 1),
  m.kind, m.state, m.source, m.issuer, m.subject
FROM (SELECT 1) one
LEFT JOIN addresses a ON a.address = CASE WHEN EXISTS (SELECT 1 FROM addresses WHERE address = ?1) THEN ?1 ELSE ?2 END
LEFT JOIN mailboxes m ON m.id = a.mailbox`

const keyAccountQuery = `SELECT c.desired_active, c.primary_mailbox, p.kind
FROM (SELECT 1) one
LEFT JOIN accounts c ON c.issuer = ?1 AND c.subject = ?2
LEFT JOIN mailboxes p ON p.id = c.primary_mailbox AND p.issuer = c.issuer AND p.subject = c.subject`

// NativeKeyAddress reads address (bare, lower case) in one snapshot, so no change to the
// ledger can fall between its parts. On an organisation's own domain it is that domain's.
func (s *LifecycleStore) NativeKeyAddress(ctx context.Context, address string) (x KeyAddress, err error) {
	// The one more read is of the domain, not of the address.
	domain := AddressDomain(address)
	live, err := s.live(ctx, domain)
	if err != nil {
		return KeyAddress{}, err
	}
	d, custom := live[domain]
	key := func(address string) string { return address }
	if custom {
		key = func(address string) string { return customKey(address, d.Scope) }
	}
	b, err := storeAuthority{s}.backend(ctx, false)
	if err != nil {
		return KeyAddress{}, err
	}
	db, ok := b.(sqliteAuthority)
	if !ok {
		return KeyAddress{}, nil // a fresh install: no ledger yet
	}
	_, err = db.run(ctx, false, nil, func(t *sqliteTx) error {
		x, err = t.keyAddress(key(address), key(PlusBase(address)))
		return err
	})
	// An address the ledger holds with its tag never falls to the one without (NativeAddressFor).
	if base := PlusBase(address); err == nil && custom && x.State != KeyAddressHeld && (x.Address == "" || x.Address == key(base)) {
		tagged := base != address
		x, err = s.holderKeyAddress(ctx, db, base, d, tagged, x)
	}
	if err != nil {
		return KeyAddress{}, err
	}
	x.Address = VisibleAddress(x.Address)
	return x, nil
}

// holderKeyAddress is the account holder's address where that gets the mail for address
// (NativeAddressFor), else x.
func (s *LifecycleStore) holderKeyAddress(ctx context.Context, db sqliteAuthority, address string, d CustomDomain, tagged bool, x KeyAddress) (KeyAddress, error) {
	h, err := s.holderAddress(ctx, address, d)
	if err != nil || h.Address == "" {
		return x, err
	}
	_, err = db.run(ctx, false, nil, func(t *sqliteTx) error {
		x, err = t.keyAddress(h.Address, h.Address)
		x.Tagged = tagged && x.Address != ""
		return err
	})
	return x, err
}

// keyAddress reads the ledger keys of an address and of the same without its plus tag.
func (t *sqliteTx) keyAddress(address, base string) (KeyAddress, error) {
	row, ok, err := t.row(keyAddressQuery, address, base)
	if err != nil {
		return KeyAddress{}, err
	}
	if !ok || len(row) != 9 {
		return KeyAddress{}, ErrNativeProvisioning
	}
	rows, err := handovers(t.meta["meta"])
	if err != nil {
		return KeyAddress{}, err
	}
	box, _ := row[2].(string)
	issuer, subject := row[7], row[8]
	if key, ok := rows.handed[box]; ok {
		issuer, subject, _ = strings.Cut(key, "\x00")
	}
	account, ok, err := t.row(keyAccountQuery, issuer, subject)
	if err != nil {
		return KeyAddress{}, err
	}
	if !ok || len(account) != 3 {
		return KeyAddress{}, ErrNativeProvisioning
	}
	if row[0] == nil {
		return KeyAddress{State: KeyAddressUnknown}, nil
	}
	if initialized, _ := t.Initialized(); !initialized {
		return KeyAddress{}, ErrNativeProvisioning // ledger rows behind an unset flag
	}
	d := &rowDecoder{}
	x := KeyAddress{Address: d.str(row[0]), State: KeyAddressOff}
	x.Tagged = x.Address != address
	state, mailbox := d.str(row[1]), d.str(row[2])
	if d.err != nil {
		return KeyAddress{}, d.err
	}
	hole := func(what string) (KeyAddress, error) {
		return KeyAddress{}, fmt.Errorf("%w: an address in use on mailbox %q has %s", ErrNativeProvisioning, mailbox, what)
	}
	switch {
	case state == "disabled" || state == "reserved":
		return x, nil
	case state != "active":
		return hole("an unknown state")
	case row[3] != row[2]:
		return hole("another mailbox in its history")
	case row[4] == nil:
		return hole("no such mailbox")
	case account[0] == nil:
		return hole("no account behind it")
	case account[2] != "primary" || row[4] != "extra" && (row[4] != "primary" || account[1] != row[2]):
		return hole("an account with another mailbox")
	case row[5] != "active" || !d.bool(account[0]) && rows.kept[box] == "":
		return hole("a mailbox or account that is switched off")
	case row[6] == "":
		return hole("no storage yet")
	}
	x.State, x.Mailbox, x.User = KeyAddressHeld, mailbox, d.str(account[1])
	return x, d.err
}
