package processor

import (
	"bytes"
	"context"
	"net"
	"net/mail"
	"path/filepath"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// SortHostedIncoming runs before any durable write. The reply verdict records
// only the settings period; the sealed envelope already has From and Message-ID.
func (p *Poller) SortHostedIncoming(ctx, optional context.Context, owner mailbox.Owner, raw []byte, sender string, recipients []string, lookupTXT func(context.Context, string) ([]string, error)) (mailbox.Verdict, bool, error) {
	if lookupTXT == nil {
		lookupTXT = net.DefaultResolver.LookupTXT
	}
	return p.sortIncoming(ctx, owner, raw, false, false, &hostedSort{optional: optional, autoReply: func(ctx context.Context, u users.User, uc userCtx, h mail.Header) string {
		if u.ID != owner.Mailbox || u.OrgID == "" || usableIncomingKey(u) != nil || sender == "" || len(recipients) == 0 {
			return ""
		}
		settings, err := config.LoadUserSettingsContext(ctx, p.userSettingsPath(u.ID))
		now := time.Now()
		if err != nil || !settings.OutOfOffice.ActiveAt(now) || maskedReceipt(settings, recipients) {
			return ""
		}
		own := map[string]bool{}
		for _, address := range recipients {
			own[strings.ToLower(address)] = true
		}
		orig, reason := oooEligible(h, own)
		if reason != "" {
			return ""
		}
		if sent, err := h.Date(); err == nil && now.Sub(sent) > time.Duration(state.OOOSenderWindow)*time.Second {
			return ""
		}
		cfg, err := config.LoadContext(ctx, filepath.Join(p.configDir, "config.yaml"))
		if err != nil {
			return ""
		}
		uc.mailbox, uc.ooo = owner.Mailbox, settings.OutOfOffice
		text, reason := p.oooText(ctx, uc, u, orig.sender, cfg)
		if reason != "" || strings.TrimSpace(text) == "" {
			return ""
		}
		required := []string{"message-id"}
		for _, name := range []string{"To", "Cc", "Date"} {
			if len(h[name]) != 0 {
				required = append(required, strings.ToLower(name))
			}
		}
		if imapadapter.DKIMAlignedFrom(raw, func(name string) ([]string, error) {
			return lookupTXT(ctx, name)
		}, required...) != orig.sender {
			return ""
		}
		return uc.ooo.Period
	}})
}

func maskedReceipt(settings config.UserSettings, recipients []string) bool {
	for _, address := range recipients {
		address = strings.ToLower(address)
		_, masked := settings.Masked(address)
		_, baseMasked := settings.Masked(sso.PlusBase(address))
		if masked || baseMasked {
			return true
		}
	}
	return false
}

// SendHostedReply consumes only a trusted verdict, after a successful mailbox write
// and outside its authority locks. It never decrypts mail or echoes its subject/body.
func (p *Poller) SendHostedReply(ctx context.Context, owner mailbox.Owner, account, period string, recipients []string, ciphertext []byte, domains *sso.NativeDomainStore) {
	g, ok := p.orgGate.(*tenancy.Gate)
	if !ok || g == nil || g.DB == nil || account == "" || period == "" {
		return
	}
	u, err := p.users.GetBySSOSubIssuer(owner.Issuer, owner.Subject)
	if err != nil || !u.Active || u.ID != owner.Mailbox || u.OrgID == "" {
		return
	}
	settings, err := config.LoadUserSettingsContext(ctx, p.userSettingsPath(u.ID))
	now := time.Now()
	if err != nil || !settings.OutOfOffice.ActiveAt(now) || settings.OutOfOffice.Period != period || maskedReceipt(settings, recipients) {
		return
	}
	cfg, err := config.LoadContext(ctx, filepath.Join(p.configDir, "config.yaml"))
	if err != nil {
		return
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(ciphertext))
	if err != nil {
		return
	}
	from, err := parsed.Header.AddressList("From")
	ids := mailmsg.MessageIDs(parsed.Header.Get("Message-Id"))
	if err != nil || len(parsed.Header["From"]) != 1 || len(from) != 1 || len(ids) != 1 {
		return
	}
	if sent, err := parsed.Header.Date(); err == nil && now.Sub(sent) > time.Duration(state.OOOSenderWindow)*time.Second {
		return
	}
	sender := strings.ToLower(from[0].Address)
	store, err := p.userStore(u.ID)
	if err != nil {
		return
	}
	uc := userCtx{id: u.ID, mailbox: owner.Mailbox, primary: store, ooo: settings.OutOfOffice}
	if p.ownAddresses(uc, account)[sender] {
		return
	}
	if uc.ooo.RemoteMode() == config.RemoteContacts {
		if cs, err := p.userContactsStore(u.ID); err == nil {
			uc.knownSenders, _ = knownSenders(cs)
		}
	}
	p.sendOutOfOffice(ctx, uc, oooOriginal{sender: sender, messageID: ids[0]}, account, "Automatic reply", "hosted receipt", now, func(reason string) {
		p.log.Info("hosted out-of-office reply not queued", "user_id", u.ID, "reason", reason)
	}, cfg, domains)
}
