package processor

import (
	"bytes"
	"context"
	"maps"
	"net"
	"net/mail"
	"path/filepath"
	"strings"
	"sync"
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
		if err != nil || !settings.OutOfOffice.ActiveAt(now) || MaskedReceipt(settings, recipients) {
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

// MaskedReceipt says whether a message's envelope recipients name a masked address of the account,
// plus tag or not.
func MaskedReceipt(settings config.UserSettings, recipients []string) bool {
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
	if err != nil || !settings.OutOfOffice.ActiveAt(now) || settings.OutOfOffice.Period != period || MaskedReceipt(settings, recipients) {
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

// maxLocalReplies bounds the messages kept for LocalReplies, each with maxInlineRawBytes at
// most. Only those to people who are away get there; past it, a reply is lost, as at a stop.
const maxLocalReplies = 64

// localReplyDrain is how long the replies that still wait may take at a stop.
var localReplyDrain = 10 * time.Second

// localArrival is what a waiting reply keeps of its message.
type localArrival struct {
	sso.LocalArrival        // Raw is the whole message if it is readable, else its header alone
	sealed           bool   // an app encrypted it
	unfit            string // why it gets no reply, "" if it may
}

// trimArrival drops what no reply looks at. The server can't read encrypted mail, so its header
// says all there is; readable mail is parsed only within SortLocalIncoming's limits.
func trimArrival(a sso.LocalArrival) localArrival {
	kept := localArrival{LocalArrival: a}
	head := a.Raw
	if end := bytes.Index(head, []byte("\r\n\r\n")); end >= 0 {
		head = head[:end+4]
	}
	h, err := mail.ReadMessage(bytes.NewReader(head[:min(len(head), maxInlineRawBytes)]))
	switch {
	case err != nil:
		kept.Raw, kept.unfit = nil, "unreadable"
	case imapadapter.SealedRoot(h.Header) && len(head) <= maxInlineHeaderBytes:
		kept.Raw, kept.sealed = bytes.Clone(head), true
	case !imapadapter.SealedRoot(h.Header) && len(a.Raw) <= maxInlineRawBytes:
		kept.Raw = bytes.Clone(a.Raw)
	default:
		kept.Raw, kept.unfit = nil, "too_large"
	}
	return kept
}

// LocalReplies answers mail between people on this server while the recipient is away
// (sso.NativeOutbound.Arrived), one message after another. take never waits, so no sender
// waits for a reply. stop is called after the last delivery and before the stores close: it
// answers what still waits, for localReplyDrain at most, and returns once nothing runs any more.
// The end of ctx alone stops nothing, since deliveries go on while a server drains.
func (p *Poller) LocalReplies(ctx context.Context, domains *sso.NativeDomainStore) (take func(sso.LocalArrival), stop func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	waiting := make(chan localArrival, maxLocalReplies)
	ending, done := make(chan struct{}), make(chan struct{})
	answer := func(a localArrival) {
		one, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		p.replyToLocal(one, a, domains)
	}
	go func() {
		defer close(done)
		for {
			select {
			case a := <-waiting:
				answer(a)
			case <-ending:
				for ctx.Err() == nil {
					select {
					case a := <-waiting:
						answer(a)
					default:
						return
					}
				}
				return
			}
		}
	}()
	return func(a sso.LocalArrival) {
			kept := trimArrival(a)
			if kept.unfit == "" {
				select {
				case waiting <- kept:
					return
				default:
					kept.unfit = "busy"
				}
			}
			p.log.Info("hosted out-of-office reply not queued", "user_id", a.Owner.Mailbox, "reason", kept.unfit)
		}, sync.OnceFunc(func() {
			close(ending)
			late := time.AfterFunc(localReplyDrain, cancel)
			<-done
			late.Stop()
			cancel()
		})
}

// replyToLocal answers one message that reached its owner without leaving the server. The
// outbox has proved the sender's address, so no signature is asked for.
func (p *Poller) replyToLocal(ctx context.Context, a localArrival, domains *sso.NativeDomainStore) {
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
	if err != nil || !settings.OutOfOffice.ActiveAt(now) || settings.OutOfOffice.Period != a.Period {
		skip("off") // or another absence than the one it came in
		return
	}
	if MaskedReceipt(settings, []string{a.To}) {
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
	raw, err := mail.ReadMessage(bytes.NewReader(a.Raw))
	if err != nil {
		skip("unreadable")
		return
	}
	o := imapadapter.OverviewFromHeaders(0, raw.Header)
	msg := imapadapter.Message{ID: "local", Subject: o.Subject, Sender: o.Sender, SentTo: o.SentTo, CC: o.CC, BCC: o.BCC, PGPEncrypted: a.sealed}
	if !a.sealed {
		parsed, err := imapadapter.ParseRawContentBounded(a.Raw, maxInlineRawBytes, maxInlineHeaderBytes, maxInlineMIMEParts)
		if err != nil {
			skip("unreadable")
			return
		}
		msg.Body, msg.BodyHTML = parsed.Text, parsed.HTML
	}
	store, err := p.userStore(u.ID)
	if err != nil {
		skip("account")
		return
	}
	activeRules, complete := p.checkedRules(u.ID)
	uc := userCtx{id: u.ID, mailbox: a.Owner.Mailbox, primary: store, ooo: settings.OutOfOffice, rules: activeRules,
		headers: map[int]map[string][]string{0: raw.Header}}
	// Mail an app encrypted shows no Message-ID. The delivery's own number is as good to answer
	// each message once, and no sender chooses it.
	header := maps.Clone(raw.Header) // the rules see the real one
	header["Message-Id"] = []string{"<" + a.ID + "@outbox.local>"}
	orig, reason := oooEligible(header, p.ownAddresses(uc, a.Account))
	sent, dateErr := raw.Header.Date()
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
