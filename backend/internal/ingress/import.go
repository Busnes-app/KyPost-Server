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
	return s.deliver(ctx, gateway, id, false, "INBOX", resolve, nil, nil)
}

// ImportTo is Import into folder, "INBOX" or "Junk". A hosted gateway files
// mail its scanner rejected after the provider accepted it into Junk; the
// caller keeps that verdict durable until the delivery is archived.
func (s *Store) ImportTo(ctx context.Context, gateway, id, folder string, resolve func(mailbox.Owner) (*mailbox.Store, error)) error {
	return s.deliver(ctx, gateway, id, false, folder, resolve, nil, nil)
}

// Release is Import for a quarantined delivery: the same frozen owners and
// mailbox receipts, ending in a released tombstone. It skips the address
// route check, so the caller must re-admit every frozen owner under the same
// authority fences first. An interrupted release resumes via the receipts.
func (s *Store) Release(ctx context.Context, gateway, id string, resolve func(mailbox.Owner) (*mailbox.Store, error)) error {
	return s.deliver(ctx, gateway, id, true, "INBOX", resolve, nil, nil)
}

// ReleaseSettling also settles blocked obligations without opening their payload.
func (s *Store) ReleaseSettling(ctx context.Context, gateway, id string, resolve func(mailbox.Owner) (*mailbox.Store, error), expected []Binding, drops map[string]MailBlockScope) error {
	return s.deliver(ctx, gateway, id, true, "INBOX", resolve, expected, drops)
}

func (s *Store) deliver(ctx context.Context, gateway, id string, release bool, folder string, resolve func(mailbox.Owner) (*mailbox.Store, error), expected []Binding, drops map[string]MailBlockScope) error {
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
	for _, owner := range owners {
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
	return s.acknowledge(ctx, d.Gateway, d.ID, d.Lease, d.Digest, release)
}
