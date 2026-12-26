package processor

import (
	"context"
	"path/filepath"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// DisableAISorting is startup-only, before Start launches goroutines. It
// overrides every user's auto-apply setting, so no message reaches the
// embedding sorter or Ollama.
func (p *Poller) DisableAISorting() { p.aiSortingDisabled = true }

// EnableNativeMail is startup-only, before Start launches goroutines.
func (p *Poller) EnableNativeMail() { p.nativeMail = true }

func (p *Poller) nativeMailAssignment(ctx context.Context, userID string) (sso.NativeAssignment, bool, error) {
	return p.nativeMailboxAssignment(ctx, userID, "")
}

// nativeMailboxAssignment is sso.AdmitUserMailbox ("" is the primary).
func (p *Poller) nativeMailboxAssignment(ctx context.Context, userID, mailboxID string) (sso.NativeAssignment, bool, error) {
	return p.openMailboxAssignment(ctx, userID, mailboxID, nil)
}

func (p *Poller) ssoSettingsStore() *sso.Store {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if p.ssoStore == nil {
		p.ssoStore = sso.NewStore(p.configDir)
	}
	return p.ssoStore
}

func (p *Poller) lifecycleStore() *sso.LifecycleStore {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if p.ssoLifecycle == nil {
		p.ssoLifecycle = sso.NewLifecycleStore(p.configDir)
		if g, ok := p.orgGate.(*tenancy.Gate); ok && g != nil {
			p.ssoLifecycle.Custom = LedgerDomains(g.DB, sso.NewStore(p.configDir))
		}
	}
	return p.ssoLifecycle
}

func (p *Poller) openMailboxAssignment(ctx context.Context, userID, mailboxID string, held *mailbox.Prepared) (sso.NativeAssignment, bool, error) {
	return sso.AdmitUserMailbox(ctx, p.nativeMail, p.ssoSettingsStore(), p.lifecycleStore(), p.users, p.stateDir, userID, mailboxID, held)
}

// mailClientForMailbox returns the admitted mailbox's client ("" is the
// primary); clients are cached by mailbox ID, which for a primary is the user
// ID. The assignment is zero for an IMAP account.
func (p *Poller) mailClientForMailbox(userID, mailboxID string, modTime time.Time) (imapadapter.Client, sso.NativeAssignment, error) {
	if p.users == nil {
		return p.userMailClient(userID, modTime), sso.NativeAssignment{}, nil
	}
	a, native, err := p.nativeMailboxAssignment(p.lifetimeCtx(), userID, mailboxID)
	if err != nil {
		return nil, a, err
	}
	if !native {
		return p.userMailClient(userID, modTime), a, nil
	}
	key := a.Owner.Mailbox
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if entry, ok := p.nativeMailClients[key]; ok && entry.source == a.Source && entry.user == userID {
		return entry.client, a, nil
	}
	client, err := mailbox.OpenClient(filepath.Join(a.Dir(p.stateDir), "mailbox"), a.Owner, a.Limits, a.Address, a.Source, func(ctx context.Context, held *mailbox.Prepared) error {
		current, _, err := p.openMailboxAssignment(ctx, userID, mailboxID, held)
		if err != nil {
			return err
		}
		if current.Source != a.Source {
			return sso.ErrNativeProvisioning
		}
		return nil
	})
	if err != nil {
		return nil, a, err
	}
	if p.nativeMailClients == nil {
		p.nativeMailClients = map[string]*mailClientEntry{}
	}
	retainPollerResourceLimit(p.nativeMailClients, key, &mailClientEntry{client: client, source: a.Source, user: userID}, nativePollerClientLimit())
	return client, a, nil
}

// mailboxStore opens an admitted extra mailbox's mail-only state, cached by
// mailbox ID; the caller admitted a this tick.
func (p *Poller) mailboxStore(a sso.NativeAssignment) (*state.Store, error) {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.stores[a.Owner.Mailbox]; ok {
		return st, nil
	}
	st, err := state.OpenNative(a.Dir(p.stateDir), a.Source)
	if err != nil {
		return nil, err
	}
	retainPollerResource(p.stores, a.Owner.Mailbox, st)
	return st, nil
}

// mailboxCacheStore is userMailCacheStore for the polled mailbox; a is zero
// for an IMAP account and is the primary's assignment for a primary mailbox.
func (p *Poller) mailboxCacheStore(userID string, a sso.NativeAssignment) (*mailcache.Store, error) {
	if a.Owner.Mailbox == "" || a.Owner.Mailbox == userID {
		return p.userMailCacheStore(userID)
	}
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.mailCaches[a.Owner.Mailbox]; ok {
		return st, nil
	}
	st, err := mailcache.New(a.Dir(p.stateDir))
	if err != nil {
		return nil, err
	}
	p.mailCaches[a.Owner.Mailbox] = st
	return st, nil
}
