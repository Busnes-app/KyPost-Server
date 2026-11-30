package ingress

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// Import commits one local copy per frozen owner before releasing holding bytes.
// resolve opens that verified owner, never today's email-address destination.
// Callers own stores and their lifetimes. Partial failures resume via receipts.
// The opt-in app importer holds current authority through this bridge.
func (s *Store) Import(ctx context.Context, gateway, id string, resolve func(mailbox.Owner) (*mailbox.Store, error)) error {
	return s.deliver(ctx, gateway, id, false, false, "INBOX", resolve, nil, nil)
}

// ImportTo is Import into folder, "INBOX" or "Junk". A hosted gateway files
// mail its scanner rejected after the provider accepted it into Junk; the
// caller keeps that verdict durable until the delivery is archived.
func (s *Store) ImportTo(ctx context.Context, gateway, id, folder string, resolve func(mailbox.Owner) (*mailbox.Store, error)) error {
	return s.deliver(ctx, gateway, id, false, false, folder, resolve, nil, nil)
}

// ImportForwarding settles qualified single-install SMTP obligations. A waiting
// forward holds only its own copy; other owners' receipts still commit normally.
func (s *Store) ImportForwarding(ctx context.Context, id, folder string, resolve func(mailbox.Owner) (*mailbox.Store, error)) error {
	return s.deliver(ctx, LocalSMTPGateway, id, false, s.orgOf == nil, folder, resolve, nil, nil)
}

// ReleaseSettling also settles blocked obligations without opening their payload.
func (s *Store) ReleaseSettling(ctx context.Context, gateway, id string, resolve func(mailbox.Owner) (*mailbox.Store, error), expected []Binding, drops map[string]MailBlockScope) error {
	return s.deliver(ctx, gateway, id, true, false, "INBOX", resolve, expected, drops)
}

func (s *Store) deliver(ctx context.Context, gateway, id string, release, forwarding bool, folder string, resolve func(mailbox.Owner) (*mailbox.Store, error), expected []Binding, drops map[string]MailBlockScope) error {
	d, err := s.claim(ctx, gateway, id, 5*time.Minute, release, expected, drops)
	if err != nil {
		return err
	}
	if d.State == "archived" && d.Disposition == "released" {
		return nil
	}
	groups := map[mailbox.Owner][]mailbox.Recipient{}
	for _, b := range d.Bindings {
		owner := mailbox.Owner{Issuer: b.Issuer, Subject: b.Subject, Mailbox: b.Mailbox}
		groups[owner] = append(groups[owner], mailbox.Recipient{Address: b.Address, Generation: b.Generation})
	}
	// Stable order makes recovery reproducible; multiple aliases get one copy.
	owners := make([]mailbox.Owner, 0, len(groups))
	for owner := range groups {
		owners = append(owners, owner)
	}
	sort.Slice(owners, func(i, j int) bool {
		a, b := owners[i], owners[j]
		if a.Issuer != b.Issuer {
			return a.Issuer < b.Issuer
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Mailbox < b.Mailbox
	})
	waiting := false
	for _, owner := range owners {
		if forwarding && d.Scan == ScanClean {
			wait, omit, err := s.forwardLocalDisposition(ctx, d, owner.Mailbox)
			if err != nil {
				return err
			}
			waiting = waiting || wait
			sealedFallback := d.Copies[owner.Mailbox].Verdict != nil
			if sealedFallback && (wait || omit) {
				continue
			}
		}
		store, err := resolve(owner)
		if err != nil {
			return err
		}
		if store == nil {
			return errors.New("mailbox provisioning unavailable; retain holding copy and reconcile")
		}
		if store.Owner() != owner {
			return mailbox.ErrOwner
		}
		receipt := mailbox.Receipt{Gateway: d.Gateway, Delivery: d.ID, Sender: d.Sender, Recipients: groups[owner], Folder: folder}
		if err := d.importInto(ctx, store, receipt); err != nil {
			return err
		}
	}
	if waiting {
		_, err := s.db.ExecContext(ctx, `UPDATE deliveries SET lease='',lease_until=0 WHERE gateway=? AND id=? AND lease=?`, d.Gateway, d.ID, d.Lease)
		return err
	}
	return s.acknowledge(ctx, d.Gateway, d.ID, d.Lease, d.Digest, release)
}
