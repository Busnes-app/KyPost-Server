package processor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Test seams: SMTP for external accounts, the native outbox, and the suite
// directory lookup.
var (
	oooSendSMTP    = mailmsg.SMTPDeliver
	oooQueueNative = func(ctx context.Context, p *Poller, domains *sso.NativeDomainStore, mailboxID, id string, job mailbox.OutboundJob) error {
		if domains == nil {
			domains = sso.NewNativeDomainStore(p.configDir)
		}
		sender := sso.NativeOutbound{ConfigDir: p.configDir, StateRoot: p.stateDir, SecretDir: config.SecretDir(), Accounts: p.users,
			Domains: domains, Settings: sso.NewStore(p.configDir), Orgs: p.orgGate, Logger: p.log, SendLedger: p.globalStore, Safety: p.globalStore}
		a := p.oooAdmitter()
		if a.Tenancy != nil {
			sender.Admission = a.AdmitFrom
			if g, ok := p.orgGate.(*tenancy.Gate); ok {
				sender.Customers = DomainSending(g.DB, sender.Settings, p.globalStore, g.Cells)
			}
		}
		return sender.Queue(ctx, mailboxID, id, job)
	}
	// oooAddressOrg is the org of the account owning an active native
	// address, "" for none or on any read failure.
	oooAddressOrg = func(p *Poller, addr string) string {
		if owner := oooAddressOwner(p, addr); owner != "" {
			if u, err := p.users.Get(owner); err == nil {
				return u.OrgID
			}
		}
		return ""
	}
	oooSuiteMember = func(ctx context.Context, p *Poller, u users.User, addr string) bool {
		dir, ok := sso.NewStore(p.configDir).Load().SuiteDirectory()
		trim := func(s string) string { return strings.TrimRight(strings.TrimSpace(s), "/") }
		if !ok || u.SSOSub == "" || u.SSOLinkRevoked() || trim(u.SSOIssuer) != trim(dir.Issuer) {
			return false
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		people, err := dir.Resolve(ctx, u.SSOSub, []string{addr})
		if err != nil {
			p.log.Info("out-of-office directory lookup failed; treating sender as remote", "user_id", u.ID)
			return false
		}
		for _, person := range people {
			if strings.EqualFold(person.Email, addr) {
				return true
			}
		}
		return false
	}
)

const maxOOOSubjectRunes = 200

// oooOriginal is what an eligible message contributes to the reply.
type oooOriginal struct {
	sender, messageID, references, inReplyTo string
}

// nativeOwn adds the mailbox's active addresses to own, except masked ones:
// the reply comes from the account address, so answering mail sent to a
// masked address would reveal it.
func nativeOwn(own map[string]bool, mailboxes []sso.NativeMailbox, mailbox string, settings config.UserSettings) {
	for _, m := range mailboxes {
		for _, x := range m.Addresses {
			if _, masked := settings.Masked(x.Address); x.Mailbox == mailbox && x.State == "active" && !masked {
				own[strings.ToLower(x.Address)] = true
			}
		}
	}
}

// oooEligible applies RFC 3834 and the recipient rules to a message's header
// (docs/OUT_OF_OFFICE.md). It names the refusal, or "" with the original.
func oooEligible(h mail.Header, own map[string]bool) (oooOriginal, string) {
	if v := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); v != "" && v != "no" {
		return oooOriginal{}, "auto_submitted"
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk", "auto_reply":
		return oooOriginal{}, "precedence"
	}
	for name := range h {
		if strings.HasPrefix(textproto.CanonicalMIMEHeaderKey(name), "List-") {
			return oooOriginal{}, "list"
		}
	}
	for _, name := range []string{"X-Auto-Response-Suppress", "X-Autoreply", "X-Autorespond"} {
		if len(h[name]) > 0 {
			return oooOriginal{}, "auto_submitted"
		}
	}
	if strings.TrimSpace(h.Get("Return-Path")) == "<>" {
		return oooOriginal{}, "bounce"
	}
	if spamFlagged(h) {
		return oooOriginal{}, "junk"
	}
	from, err := h.AddressList("From")
	if err != nil || len(from) != 1 || len(h["From"]) != 1 {
		return oooOriginal{}, "bad_from"
	}
	sender := strings.ToLower(from[0].Address)
	local, _, _ := strings.Cut(sender, "@")
	switch {
	case local == "mailer-daemon", local == "postmaster", local == "donotreply",
		strings.Contains(local, "noreply"), strings.Contains(local, "no-reply"):
		return oooOriginal{}, "machine_sender"
	case own[sender]:
		return oooOriginal{}, "own_sender"
	}
	addressed := false
	for _, field := range []string{"To", "Cc"} {
		list, _ := h.AddressList(field)
		for _, a := range list {
			lower := strings.ToLower(a.Address)
			addressed = addressed || own[lower] || own[sso.PlusBase(lower)]
		}
	}
	if !addressed {
		return oooOriginal{}, "not_addressed"
	}
	ids := mailmsg.MessageIDs(h.Get("Message-Id"))
	if len(ids) != 1 {
		return oooOriginal{}, "no_message_id"
	}
	return oooOriginal{sender: sender, messageID: ids[0], references: h.Get("References"), inReplyTo: h.Get("In-Reply-To")}, ""
}

// spamFlagged reads an upstream filter's verdict. Sender-forgeable, which is
// safe here: forging it only suppresses a reply.
func spamFlagged(h mail.Header) bool {
	for _, v := range h["X-Spam-Flag"] {
		if strings.EqualFold(strings.TrimSpace(v), "yes") {
			return true
		}
	}
	for _, name := range []string{"X-Spam", "X-Spam-Status"} {
		for _, v := range h[name] {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "yes") {
				return true
			}
		}
	}
	return false
}

// ruledJunk reports whether one of the user's rules would mark the message
// as spam, delete it or move it to Junk or Trash.
func ruledJunk(ctx context.Context, uc userCtx, msg imapadapter.Message, uid int) bool {
	out := rules.Evaluate(ctx, rules.EvalInput{UID: uid, MessageID: msg.ID, From: msg.Sender, To: msg.SentTo, CC: msg.CC, BCC: msg.BCC,
		Subject: msg.Subject, Body: msg.Body, Keywords: msg.Keywords, Folder: "INBOX", Headers: uc.headers[uid], Encrypted: msg.PGPEncrypted}, uc.rules)
	for _, a := range out.Applied {
		value := strings.TrimSpace(a.Value)
		if a.Type == "spam" || a.Type == "delete" || a.Type == "move" && (strings.EqualFold(value, "Junk") || strings.EqualFold(value, "Trash")) {
			return true
		}
	}
	return false
}

// ownAddresses are the polled primary mailbox's own addresses: the account
// address plus verified send-as aliases (external) or nativeOwn (native).
func (p *Poller) ownAddresses(uc userCtx, account string) map[string]bool {
	own := map[string]bool{strings.ToLower(account): true}
	if uc.mailbox != "" && p.users != nil {
		settings, err := config.LoadUserSettings(config.UserSettingsPath(p.configDir, uc.id))
		if all, ledgerErr := sso.NewLifecycleStore(p.configDir).NativeMailboxesOf(uc.id); err == nil && ledgerErr == nil {
			nativeOwn(own, all, uc.mailbox, settings)
		}
		return own
	}
	if st, err := p.userSendAsStore(uc.id); err == nil {
		if aliases, err := st.ListVerified(); err == nil {
			for _, a := range aliases {
				own[strings.ToLower(a.Email)] = true
			}
		}
	}
	return own
}

// repliesNow reports whether new mail in this mailbox gets the user's automatic reply.
func (uc userCtx) repliesNow() bool { return uc.ooo.ActiveAt(time.Now()) && !uc.extraMailbox() }

// outOfOfficeReply answers a new primary-mailbox message while the user's
// reply is on. Best effort: it never fails the message, and logs IDs and a
// reason only. The claim in the state store makes it once per message.
func (p *Poller) outOfOfficeReply(ctx context.Context, uc userCtx, msg imapadapter.Message, account string) {
	now := time.Now()
	if !uc.repliesNow() || msg.TooLarge || msg.ParseError || account == "" || p.users == nil {
		return
	}
	skip := func(reason string) {
		p.log.Info("out-of-office reply not sent", "user_id", uc.id, "message_id", msg.ID, "reason", reason)
	}
	// Native mail delivered to a masked address, tagged or not, never answers: the reply
	// comes from the account address. The receipt, not the headers (which
	// may also name a regular alias), says where it was delivered. Mail without
	// one (an import) gets no answer when the account has such addresses.
	settings, err := config.LoadUserSettings(config.UserSettingsPath(p.configDir, uc.id))
	if err != nil {
		skip("settings_unreadable")
		return
	}
	if len(settings.MaskedAddresses) > 0 && len(msg.DeliveredTo) == 0 || MaskedReceipt(settings, msg.DeliveredTo) {
		skip("masked_recipient")
		return
	}
	uid, err := strconv.Atoi(strings.TrimSpace(msg.ID))
	if err != nil {
		return
	}
	raw, err := rawMessage(ctx, uc, uid)
	if err != nil || len(raw) == 0 {
		skip("unreadable")
		return
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		skip("unreadable")
		return
	}
	orig, reason := oooEligible(parsed.Header, p.ownAddresses(uc, account))
	// A UID reset re-offers old mail as new; never answer it.
	if sent, err := parsed.Header.Date(); reason == "" && err == nil && now.Sub(sent) > time.Duration(state.OOOSenderWindow)*time.Second {
		reason = "old"
	}
	if reason == "" && ruledJunk(ctx, uc, msg, uid) {
		reason = "junk"
	}
	if reason == "" && dkimAlignedFrom(raw) != orig.sender {
		reason = "unauthenticated"
	}
	if reason != "" {
		skip(reason)
		return
	}
	p.sendOutOfOffice(ctx, uc, orig, account, "Automatic reply: "+oooSubject(msg.Subject), msg.ID, now, skip, p.currentConfig(), nil)
}

func (p *Poller) sendOutOfOffice(ctx context.Context, uc userCtx, orig oooOriginal, account, subject, logID string, now time.Time, skip func(string), cfg config.Config, domains *sso.NativeDomainStore) {
	u, err := p.users.Get(uc.id)
	if err != nil || !u.Active || u.Paused {
		skip("account")
		return
	}
	text, reason := p.oooText(ctx, uc, u, orig.sender, cfg)
	if reason != "" {
		skip(reason)
		return
	}
	if strings.TrimSpace(text) == "" {
		skip("no_text")
		return
	}
	var inReplyTo string
	var refs []string
	if domains == nil {
		inReplyTo, refs = mailmsg.ReplyThreading(orig.messageID, orig.references, orig.inReplyTo)
	}
	reply := mailmsg.Message{From: account, To: []string{orig.sender}, Subject: subject,
		Body: text, Mode: "plain", InReplyTo: inReplyTo, References: refs, AutoReplied: true}.Stamp().Build()
	wire, reason := p.oooWire(ctx, u, orig.sender, reply)
	if reason != "" {
		skip(reason)
		return
	}
	sum := sha256.Sum256([]byte(uc.id + "\x00" + uc.mailbox + "\x00" + orig.messageID))
	key := hex.EncodeToString(sum[:])
	// One person counts once, whatever tag they write from; the reply goes to the address they used.
	if ok, err := uc.primaryStore().ClaimOutOfOfficeReply(ctx, key, sso.PlusBase(orig.sender), uc.ooo.Period, now.Unix()); err != nil || !ok {
		skip("already_answered")
		return
	}
	if refused := p.admitOOO(ctx, u, key, orig.sender, now, cfg.SendQuota); refused != "" {
		skip(refused)
		return
	}
	if err := p.sendOOO(ctx, uc, u, account, orig.sender, reply, wire, now, domains); err != nil {
		if domains != nil {
			p.log.Error("out-of-office reply failed", "user_id", uc.id, "message_id", logID)
		} else {
			p.log.Error("out-of-office reply failed", "user_id", uc.id, "message_id", logID, "error_kind", mailmsg.SMTPErrorKind(err))
		}
		return
	}
	p.log.Info("out-of-office reply sent", "user_id", uc.id, "message_id", logID)
}

// oooWire is reply as it goes to sender. On a hosted server it goes nowhere for an
// organisation that isn't served, and a person on the same server gets it encrypted to their
// current key or not at all: none for a masked address, whose owner that would give away.
func (p *Poller) oooWire(ctx context.Context, u users.User, sender string, reply []byte) (wire []byte, refused string) {
	g := p.hostedGate()
	if g == nil {
		return reply, ""
	}
	if err := g.Serve(ctx, u.OrgID); err != nil {
		return nil, "org_not_served"
	}
	if p.memberKey == nil {
		return nil, "keys_unreadable"
	}
	key, member, err := p.memberKey(ctx, sender)
	switch {
	case err != nil:
		return nil, "keys_unreadable"
	case !member:
		return reply, ""
	case key == "":
		return nil, "no_key"
	}
	if wire, err = pgpmail.EncryptLikeApps(reply, []string{key}); err != nil {
		return nil, "not_encrypted"
	}
	return wire, ""
}

// hostedGate is the gate of a server with many organisations, else nil.
func (p *Poller) hostedGate() *tenancy.Gate {
	if g, ok := p.orgGate.(*tenancy.Gate); ok && g != nil && g.DB != nil {
		return g
	}
	return nil
}

func (p *Poller) oooText(ctx context.Context, uc userCtx, u users.User, sender string, cfg config.Config) (string, string) {
	if p.oooLocal(ctx, uc, u, sender) {
		return uc.ooo.LocalMessage, ""
	}
	if !cfg.OutOfOfficeRemote || uc.ooo.RemoteMode() == config.RemoteOff {
		return "", "remote_off"
	}
	// A hosted server can't read the contacts: "my contacts" is refused there, and an older one is nobody.
	if uc.ooo.RemoteMode() == config.RemoteContacts && (p.hostedGate() != nil || !uc.knownSenders[sender]) {
		return "", "not_contact"
	}
	return uc.ooo.RemoteMessage, ""
}

// oooSubject is the original subject, header-sanitised and cut.
func oooSubject(s string) string {
	s = mailmsg.SanitizeHeaderValue(strings.ToValidUTF8(s, ""))
	if utf8.RuneCountInString(s) > maxOOOSubjectRunes {
		s = string([]rune(s)[:maxOOOSubjectRunes])
	}
	return s
}

// oooLocal reports whether sender is inside the organisation: at an
// established native mail domain (native mailbox) or a suite member in
// KyIdentity. Retired domains prove nothing: they may now belong to anyone.
//
// In multi mode one native domain is shared by every org, so a domain or a
// directory match proves nothing (KyPost H1): a colleague is the owner of an
// active native address who belongs to u's own org.
func (p *Poller) oooLocal(ctx context.Context, uc userCtx, u users.User, sender string) bool {
	if p.hostedGate() != nil {
		return p.oooSameOrg(u, sender)
	}
	if uc.mailbox != "" {
		if set, err := sso.NewNativeDomainStore(p.configDir).ReadSet(); err == nil && set.Domains[sso.AddressDomain(sender)].Established {
			return true
		}
	}
	return oooSuiteMember(ctx, p, u, sender)
}

// oooAddressOwner is the account owning addr's mailbox when addr is an
// active native address (plus tags resolved), else "".
func oooAddressOwner(p *Poller, addr string) string {
	ledger := sso.NewLifecycleStore(p.configDir)
	x, _, err := ledger.NativeAddressFor(strings.ToLower(strings.TrimSpace(addr)))
	if err != nil || x.Mailbox == "" || x.State != "active" {
		return ""
	}
	a, ok, err := ledger.NativeMailboxAssignment(x.Mailbox)
	if err != nil || !ok {
		return ""
	}
	return a.UserID()
}

// oooSameOrg reports whether sender is in u's org (oooAddressOrg).
func (p *Poller) oooSameOrg(u users.User, sender string) bool {
	return u.OrgID != "" && oooAddressOrg(p, sender) == u.OrgID
}

// Hosted native charges use the immutable outbox ID, including later retries.
func (p *Poller) oooAdmitter() sendadmit.Admitter {
	a := sendadmit.Admitter{Store: p.globalStore}
	if g, ok := p.orgGate.(*tenancy.Gate); ok && g != nil {
		a.Tenancy, a.StaffOrg = g.DB, g.StaffOrg
		a.LocalDomains = sso.NewNativeDomainStore(p.configDir).InternalSendDomains()
	}
	return a
}

func (p *Poller) admitOOO(ctx context.Context, u users.User, key, sender string, now time.Time, install config.SendQuota) string {
	a := p.oooAdmitter()
	a.CheckOnly = a.Tenancy != nil && u.NativeMailboxSource != ""
	_, err := a.Admit(ctx, "ooo-"+key, u, []string{sender}, install, now)
	var external *tenancy.ExternalSendError
	var suppressed *state.SuppressedError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &external):
		return "external_send_blocked"
	case errors.Is(err, state.ErrSendPaused):
		return "send_paused"
	case errors.As(err, &suppressed):
		return "suppressed"
	case errors.Is(err, tenancy.ErrStale):
		return "unavailable"
	case errors.Is(err, tenancy.ErrNotServed):
		return "org_not_served"
	default:
		return "quota"
	}
}

// maxOOOWait is how long a queued reply may still go out.
const maxOOOWait = time.Hour

// oooExpiry is when a reply written now is no longer worth sending: with the absence, and
// after maxOOOWait.
func oooExpiry(ooo config.OutOfOffice, now time.Time) time.Time {
	at := now.Add(maxOOOWait)
	if _, end := ooo.Window(); !end.IsZero() && end.Before(at) {
		return end
	}
	return at
}

// sendOOO sends the reply from the mailbox: native mail through the outbox,
// which files Sent; an external account through its SMTP server, then Sent. raw is for Sent
// and wire, which may be encrypted, for the outbox.
func (p *Poller) sendOOO(ctx context.Context, uc userCtx, u users.User, from, to string, raw, wire []byte, now time.Time, domains *sso.NativeDomainStore) error {
	if uc.mailbox != "" {
		wire, err := mailmsg.NormalizeSMTPMessage(wire)
		if err != nil {
			return err
		}
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		job := mailbox.OutboundJob{From: from, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{to}, Raw: wire}}, Sent: raw,
			NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Account: u.ID, AutoReply: true, ExpiresAt: oooExpiry(uc.ooo, now).Unix()}
		if u.PGPKeyring != nil {
			job.MaterialGeneration = u.PGPKeyring.MaterialGeneration
		}
		return oooQueueNative(ctx, p, domains, uc.mailbox, id, job)
	}
	payload, exists, err := mailmsg.ReadIMAPConfigPayload(p.userIMAPConfigPath(uc.id), p.imapKeyPath)
	if err != nil || !exists {
		return errors.New("no outgoing mail server")
	}
	host, port, addr, err := mailmsg.ResolveSMTPTarget(payload)
	if err != nil {
		return err
	}
	if err := oooSendSMTP(host, port, addr, payload.Username, payload.Password, from, []string{to}, raw); err != nil && !errors.Is(err, mailmsg.ErrSMTPAcceptedThenFailed) {
		return err
	}
	if err := uc.mail.SaveSent(ctx, imapadapter.DraftMessage{To: []string{to}, Raw: raw}); err != nil {
		p.log.Error("out-of-office reply sent but not saved to Sent", "user_id", uc.id)
	}
	return nil
}
