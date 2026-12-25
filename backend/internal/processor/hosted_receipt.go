package processor

import (
	"bytes"
	"context"
	"maps"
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
	p.sendOutOfOffice(ctx, uc, oooOriginal{sender: sender, messageID: ids[0]}, account, "Automatic reply", "hosted receipt", now, func(reason string) {
		p.log.Info("hosted out-of-office reply not queued", "user_id", u.ID, "reason", reason)
	}, cfg, domains)
}

// SetMemberKeys gives the poller the hosted server's key lookup (api.MemberKeys). Without it
// a hosted server sends no automatic reply.
func (p *Poller) SetMemberKeys(lookup func(ctx context.Context, address string) (armored string, member bool, err error)) {
	p.memberKey = lookup
}

// maxLocalReplies bounds the messages kept for LocalReplies. Only those to people who are away
// get there; past it, a reply is lost, as at a stop.
const maxLocalReplies = 64

// LocalReplies answers mail between people on this server while the recipient is away
// (sso.NativeOutbound.Arrived), one message after another until ctx ends. The returned
// function never waits, so no sender waits for a reply.
func (p *Poller) LocalReplies(ctx context.Context, domains *sso.NativeDomainStore) func(sso.LocalArrival) {
	waiting := make(chan sso.LocalArrival, maxLocalReplies)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case a := <-waiting:
				one, cancel := context.WithTimeout(ctx, 30*time.Second)
				p.replyToLocal(one, a, domains)
				cancel()
			}
		}
	}()
	return func(a sso.LocalArrival) {
		select {
		case waiting <- a:
		default:
			p.log.Info("hosted out-of-office reply not queued", "user_id", a.Owner.Mailbox, "reason", "busy")
		}
	}
}

// replyToLocal answers one message that reached its owner without leaving the server. The
// outbox has proved the sender's address, so no signature is asked for.
func (p *Poller) replyToLocal(ctx context.Context, a sso.LocalArrival, domains *sso.NativeDomainStore) {
	skip := func(reason string) {
		p.log.Info("hosted out-of-office reply not queued", "user_id", a.Owner.Mailbox, "reason", reason)
	}
	g := p.hostedGate()
	u, err := p.users.GetBySSOSubIssuer(a.Owner.Issuer, a.Owner.Subject)
	if g == nil || err != nil || u.ID != a.Owner.Mailbox || u.OrgID == "" {
		skip("account")
		return
	}
	settings, err := config.LoadUserSettingsContext(ctx, p.userSettingsPath(u.ID))
	now := time.Now()
	if err != nil || !settings.OutOfOffice.ActiveAt(now) {
		skip("off")
		return
	}
	if maskedReceipt(settings, []string{a.To}) {
		skip("masked_recipient")
		return
	}
	if _, shared, err := g.MailBlockOwners()(ctx, a.Owner.Issuer, a.Owner.Subject, a.Owner.Mailbox); err != nil || shared {
		skip("shared_mailbox")
		return
	}
	cfg, err := config.LoadContext(ctx, filepath.Join(p.configDir, "config.yaml"))
	if err != nil {
		skip("settings_unreadable")
		return
	}
	parsed, err := imapadapter.ParseRawContent(a.Raw)
	if err != nil {
		skip("unreadable")
		return
	}
	store, err := p.userStore(u.ID)
	if err != nil {
		skip("account")
		return
	}
	activeRules, complete := p.checkedRules(u.ID)
	uc := userCtx{id: u.ID, mailbox: a.Owner.Mailbox, primary: store, ooo: settings.OutOfOffice, rules: activeRules,
		headers: map[int]map[string][]string{0: parsed.Header}}
	// Mail an app encrypted shows no Message-ID. The delivery's own number is as good to answer
	// each message once, and no sender chooses it.
	header := maps.Clone(parsed.Header) // the rules see the real one
	header["Message-Id"] = []string{"<" + a.ID + "@outbox.local>"}
	orig, reason := oooEligible(header, p.ownAddresses(uc, a.Account))
	o := parsed.Overview
	msg := imapadapter.Message{ID: "local", Subject: o.Subject, Sender: o.Sender, SentTo: o.SentTo, CC: o.CC, BCC: o.BCC, PGPEncrypted: parsed.Content.PGPEncrypted}
	if !msg.PGPEncrypted {
		msg.Body, msg.BodyHTML = parsed.Text, parsed.HTML
	}
	sent, dateErr := parsed.Header.Date()
	switch {
	case reason != "":
	case orig.sender != strings.ToLower(a.From):
		reason = "bad_from"
	case dateErr == nil && now.Sub(sent) > time.Duration(state.OOOSenderWindow)*time.Second:
		reason = "old"
	case !complete:
		reason = "rules_unreadable"
	case ruledJunk(ctx, uc, msg, 0) || scanForAppImpersonation(msg.Subject, msg.Body, msg.BodyHTML).Reason != "":
		reason = "junk"
	}
	if reason != "" {
		skip(reason)
		return
	}
	p.sendOutOfOffice(ctx, uc, orig, a.Account, "Automatic reply", "local delivery", now, skip, cfg, domains)
}
