package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Retry bounds for plaintext forwards KyCalendar did not take (unreachable, 429
// or 5xx, as its 503 while its own account copy is out of date): pauses from 1 min
// doubling to forwardRetryMax, retried at the user's next tick once due, until
// forwardRetryFor after the first attempt. Every pass and every add first drops
// the expired forwards of all users, so an account no longer polled does not
// keep its place. One user holds at most maxForwardPerUser, all users together
// maxForwardPending and maxForwardBytes; whatever is dropped is logged.
// ponytail: in memory, so a restart drops pending retries; the mail itself stays
// an ordinary message with a working RSVP card. Not the sealed path's on-disk
// queue: that holds the object under a server key, weaker at rest than mail a
// user has encrypted to their own key.
const (
	forwardRetryFor   = 6 * time.Hour
	forwardRetryMax   = 30 * time.Minute
	maxForwardPending = 256
	maxForwardPerUser = 16
	maxForwardBytes   = 8 << 20
	forwardTimeout    = 15 * time.Second
)

// forwardRetry is the pause after a forward's attempts-th failed attempt.
func forwardRetry(attempts int) time.Duration {
	return min(time.Minute<<min(max(attempts-1, 0), 10), forwardRetryMax)
}

// dkimAlignedFrom is the alignment check, a var so tests need no DNS.
var dkimAlignedFrom = func(raw []byte) string { return imapadapter.DKIMAlignedFrom(raw, nil) }

// ownAddressOf is the user's own address, a var so tests need no sealed IMAP config.
var ownAddressOf = func(p *Poller, userID string) string { return p.accountAddress(userID) }

// itipForwarder holds what the poller needs to forward invitations.
type itipForwarder struct {
	client  *kycalendar.Client
	mu      sync.Mutex
	pending []pendingForward
	bytes   int // the pending forwards' sizes
	// e2ee caches kycalendar.E2EEMarker once set: it is never unset while running.
	e2ee atomic.Bool
}

type pendingForward struct {
	userID, eventID string
	// identity is the KyCalendar account the body names (forwardIdentity): a
	// retry for an account linked anew since is dropped, never posted.
	identity    string
	body        map[string]any
	size        int // the object and sender's bytes, counted against maxForwardBytes
	attempts    int
	first, next time.Time // the first attempt; when the next is due
}

// forwardIdentity is the KyCalendar account a forward body names.
func forwardIdentity(body map[string]any) string {
	return fmt.Sprint(body["sub"], "\x00", body["issuer"], "\x00", body["org_id"])
}

// SetKyCalendar pairs KyCalendar. Startup-only, before Start; nil or an
// unpaired Client leaves forwarding off.
func (p *Poller) SetKyCalendar(c *kycalendar.Client) {
	if c != nil {
		p.itip = &itipForwarder{client: c}
	}
}

// kyCalendarIdentity is the subject and issuer KyCalendar knows the user by,
// or "" when forwarding is off for them: the server is not paired, the user
// has not turned KyCalendar on, or the account has no live SSO link.
func (p *Poller) kyCalendarIdentity(u users.User, settings config.UserSettings) (string, string) {
	if p.itip == nil || !p.itip.client.Available() || !settings.KyCalendarOn(p.itip.client.DefaultOn()) || u.SSOSub == "" || u.SSOIssuer == "" || u.SSOLinkRevokedAt != 0 {
		return "", ""
	}
	return u.SSOSub, u.SSOIssuer
}

// forwardInvitation hands a new message's iTIP part to KyCalendar when a DKIM
// signature aligned to its From domain covers From. Best effort: it never
// fails the message, and logs IDs only.
func (p *Poller) forwardInvitation(ctx context.Context, uc userCtx, msg imapadapter.Message) {
	if uc.kycalSub == "" || !msg.HasAttachments || msg.TooLarge || msg.ParseError || msg.PGPEncrypted || imapadapter.CalendarLooked(uc.mail, msg.Keywords) {
		return
	}
	// The account's calendar answers from the account address, so what came to a masked one stays out,
	// and so does mail without a receipt (an import) when the account has such addresses.
	settings, err := config.LoadUserSettings(config.UserSettingsPath(p.configDir, uc.id))
	if err != nil {
		p.log.Error("invitation not forwarded: settings unreadable", "user_id", uc.id, "message_id", msg.ID)
		return
	}
	if len(settings.MaskedAddresses) > 0 && len(msg.DeliveredTo) == 0 || MaskedReceipt(settings, msg.DeliveredTo) {
		return
	}
	uid, err := strconv.Atoi(strings.TrimSpace(msg.ID))
	if err != nil {
		return
	}
	raw, err := rawMessage(ctx, uc, uid)
	if err != nil || len(raw) == 0 {
		return
	}
	turn, err := mailbox.ParseTurn(ctx, len(raw))
	if err != nil {
		return
	}
	parsed, err := imapadapter.ParseRawContent(raw)
	turn()
	if err != nil {
		return
	}
	var it mailmsg.ITIP
	var ics []byte
	for _, a := range parsed.Attachments {
		mediaType, _, _ := mime.ParseMediaType(a.MimeType)
		method := imapadapter.CalendarMethod(a.Content)
		if !strings.EqualFold(mediaType, "text/calendar") || (method != "REQUEST" && method != "REPLY" && method != "CANCEL") {
			continue
		}
		if it, ics, err = mailmsg.ParseITIP(string(a.Content), method); err == nil {
			break
		}
	}
	if ics == nil {
		return
	}
	from := dkimAlignedFrom(raw)
	if from == "" {
		return
	}
	// Provenance for a later REPLY: only an organizer who signed the mail
	// themselves can be answered, so a third party's invitation cannot aim
	// the user's replies at an arbitrary address.
	if it.Method == "REQUEST" && it.Organizer == from {
		if err := kycalendar.OpenInvitations(p.userStateDir(uc.id)).Record(it.UID, it.Organizer); err != nil {
			p.log.Error("kycalendar invitation not recorded", "user_id", uc.id, "message_id", msg.ID)
		}
	}
	sum := sha256.Sum256([]byte(uc.id + "\x00" + uc.mailbox + "\x00" + msg.ID))
	item := kycalendar.DeferredItem{EventID: "kypost-inbound-" + hex.EncodeToString(sum[:16]), From: from, Method: it.Method, ICS: ics}
	p.deliverInbound(ctx, uc, item)
}

// inboxAnswer is what KyCalendar said about the account's inbox key.
type inboxAnswer int

const (
	inboxLegacy inboxAnswer = iota // a KyCalendar without end-to-end encryption: plaintext forward
	inboxNoUser                    // no KyCalendar account: nothing to do
	inboxDefer                     // not enrolled yet: hold
	inboxKey                       // seal to the key
	inboxRetry                     // unreachable or failing: hold and try again
)

// askInboxKey asks KyCalendar for the account's inbox key (contract section 4a).
func (p *Poller) askInboxKey(ctx context.Context, uc userCtx) (key kycalendar.InboxKey, meaning inboxAnswer, reached bool) {
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		return kycalendar.InboxKey{}, inboxRetry, false
	}
	status, answer, err := p.itip.client.Post(ctx, "/api/kypost/inbox-key", kycalendar.EventInboxKey, "kypost-inbox-key-"+id, uc.kycalBody())
	reached = err == nil && kycalendar.Answered(status, answer)
	var a struct {
		kycalendar.InboxKey
		Enrolled *bool `json:"enrolled"`
	}
	switch {
	case err != nil || status != http.StatusOK && status != http.StatusNotFound:
		return kycalendar.InboxKey{}, inboxRetry, reached
	case status == http.StatusNotFound && kycalendar.Outcome(answer) == "no_user":
		return kycalendar.InboxKey{}, inboxNoUser, reached
	case status == http.StatusNotFound && kycalendar.Outcome(answer) == "e2ee_off":
		return kycalendar.InboxKey{}, inboxLegacy, reached
	case status == http.StatusNotFound:
		// A KyCalendar from before end-to-end encryption has no such route. Once this install
		// has seen the route answer, a bare 404 is a proxy, a deploy or a fault: hold.
		if p.sawE2EE() {
			return kycalendar.InboxKey{}, inboxRetry, reached
		}
		return kycalendar.InboxKey{}, inboxLegacy, reached
	case json.Unmarshal(answer, &a) != nil || a.Enrolled == nil:
		return kycalendar.InboxKey{}, inboxRetry, reached
	}
	p.markE2EE()
	switch {
	case !*a.Enrolled:
		return kycalendar.InboxKey{}, inboxDefer, reached
	case uc.kycalOrg != "" && a.OrgID != uc.kycalOrg:
		// Multi-tenant: a key for another org is never used.
		return kycalendar.InboxKey{}, inboxRetry, reached
	}
	return a.InboxKey, inboxKey, true
}

// sawE2EE reports whether KyCalendar has ever answered the inbox-key route on this install.
func (p *Poller) sawE2EE() bool {
	if p.itip.e2ee.Load() {
		return true
	}
	if kycalendar.OpenE2EEMarker(p.configDir).Seen() {
		p.itip.e2ee.Store(true)
		return true
	}
	return false
}

func (p *Poller) markE2EE() {
	if p.itip.e2ee.Load() {
		return
	}
	if err := kycalendar.OpenE2EEMarker(p.configDir).Mark(time.Now()); err != nil {
		p.log.Error("kycalendar end-to-end marker not written")
	}
	p.itip.e2ee.Store(true)
}

// kycalBody names the user to KyCalendar, with the org in multi-tenant mode (D10).
func (uc userCtx) kycalBody() map[string]any {
	body := map[string]any{"sub": uc.kycalSub, "issuer": uc.kycalIssuer}
	if uc.kycalOrg != "" {
		body["org_id"] = uc.kycalOrg
	}
	return body
}

// deliverInbound hands one invitation to KyCalendar: sealed to the inbox key, in plaintext
// to a KyCalendar without end-to-end encryption, or held when the account hasn't enrolled
// or KyCalendar can't take it now. An end-to-end encrypted KyCalendar never gets plaintext.
func (p *Poller) deliverInbound(ctx context.Context, uc userCtx, item kycalendar.DeferredItem) {
	key, answer, _ := p.askInboxKey(ctx, uc)
	if !p.mayAct(uc.id) { // paused while KyCalendar was asked: held for later
		answer = inboxRetry
	}
	switch answer {
	case inboxNoUser:
		return
	case inboxLegacy:
		p.forwardPlain(ctx, uc, item)
		return
	case inboxKey:
		done, transient := p.postSealed(ctx, uc, key, item)
		if done {
			return
		}
		p.hold(ctx, uc, item, transient)
		return
	}
	p.hold(ctx, uc, item, answer != inboxDefer)
}

// forwardPlain is KYCALENDAR.md's plaintext forward, for a KyCalendar without end-to-end
// encryption.
func (p *Poller) forwardPlain(ctx context.Context, uc userCtx, item kycalendar.DeferredItem) {
	body := uc.kycalBody()
	body["from"], body["dkim_aligned"], body["ics"] = item.From, true, string(item.ICS)
	p.postForward(ctx, pendingForward{userID: uc.id, eventID: item.EventID, identity: forwardIdentity(body), body: body, size: len(item.ICS) + len(item.From)})
}

// postSealed posts item sealed to key (contract section 4b) and reports whether KyCalendar
// is done with it (taken, or refused for good) and, if not, whether the answer was transient
// (409, 429, 5xx) so the queue is worth retrying at once. Any other answer waits for DeferCheckEvery.
func (p *Poller) postSealed(ctx context.Context, uc userCtx, key kycalendar.InboxKey, item kycalendar.DeferredItem) (done, transient bool) {
	var body map[string]any
	if p.orgGate != nil && key.Usable() {
		// A KyCalendar that takes version 2 refuses the older body for good.
		object, code := calpart.Parse(ctx, item.ICS, item.Method)
		var skeleton []byte
		switch {
		case code != calpart.None:
		case item.Method == "REPLY" && !strings.EqualFold(object.Attendee, item.From):
			code = calpart.NotAMeeting
		default:
			skeleton, code = object.Skeleton(ctx)
		}
		if code == calpart.Busy {
			return false, false // the process ends
		}
		if code != calpart.None {
			p.logCalendarPart(item.EventID, string(code))
			return true, false
		}
		// The check that let it in proves only that the domain signed From.
		a, err := kycalendar.SealArrival(key, item.EventID, kycalendar.Arrival{From: item.From, Method: item.Method,
			Proof: string(calpart.SenderPartly), Skeleton: string(skeleton)}, object.ICS)
		if err != nil {
			return false, false
		}
		body = arrivalBody(uc, a)
	} else {
		sealed, err := kycalendar.SealInbound(key, item.From, item.EventID, item.ICS)
		if err != nil {
			return false, false
		}
		body = uc.kycalBody()
		body["from"], body["dkim_aligned"], body["method"] = item.From, true, item.Method
		body["skeleton"], body["inbox_key_version"], body["sealed"] = string(kycalendar.Skeleton(item.ICS)), key.Version, sealed
	}
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	status, answer, err := p.itip.client.Post(ctx, "/api/itip/inbound", kycalendar.EventInbound, item.EventID, body)
	done = err == nil && sealedDone(status, kycalendar.Outcome(answer))
	transient = err == nil && (status == http.StatusConflict || status == http.StatusTooManyRequests || status >= 500)
	p.log.Info("kycalendar sealed invitation forwarded", "user_id", uc.id, "event_id", item.EventID,
		"result", strconv.Itoa(status)+" "+kycalendar.Outcome(answer))
	return done, transient
}

// sealedDone reports whether KyCalendar's answer to a sealed inbound post ends it: taken
// (2xx), no such account (404 no_user), or refused for good on its content (400, 422). A 401
// (a secret rotation), 403, any other 404 (a proxy, a deploy), 409 stale_key, 429 and 5xx hold
// it, and at the retention end the recipient is told.
func sealedDone(status int, code string) bool {
	switch {
	case status >= 200 && status < 300:
		return true
	case status == http.StatusNotFound:
		return code == "no_user"
	}
	return status == http.StatusBadRequest || status == http.StatusUnprocessableEntity
}

func (p *Poller) deferred(uc userCtx) kycalendar.Deferred {
	return kycalendar.OpenDeferred(p.userStateDir(uc.id), uc.id, kycalendar.DeferredKeyPath())
}

// hold keeps item for a later tick; a full queue fails it visibly at once.
func (p *Poller) hold(ctx context.Context, uc userCtx, item kycalendar.DeferredItem, due bool) {
	err := p.deferred(uc).Hold(item, time.Now(), due)
	switch {
	case errors.Is(err, kycalendar.ErrDeferFull):
		p.noticeDeferredFull(ctx, uc, item)
	case err != nil:
		p.log.Error("kycalendar invitation not held", "user_id", uc.id, "event_id", item.EventID)
	default:
		p.log.Info("kycalendar invitation held", "user_id", uc.id, "event_id", item.EventID)
	}
}

// processDeferred fails expired held invitations visibly and, when due, delivers the rest
// (contract section 4c). Runs on the user's primary mailbox tick. An item leaves the queue
// only once it is delivered or its recipient was told; anything else stays for a later tick (waiting).
func (p *Poller) processDeferred(ctx context.Context, uc userCtx) (waiting bool) {
	d := p.deferred(uc)
	expired, live, err := d.Pending(time.Now())
	if err != nil {
		p.log.Error("kycalendar held invitations unreadable", "user_id", uc.id)
		return true
	}
	var done []string
	for _, item := range expired {
		if !p.mayAct(uc.id) {
			break // kept: they are told once they are back
		}
		if p.noticeDeferredFailed(ctx, uc, item) {
			done = append(done, item.EventID)
		}
	}
	if len(live) > 0 && p.mayAct(uc.id) {
		key, answer, _ := p.askInboxKey(ctx, uc)
	deliver:
		for _, item := range live {
			if !p.mayAct(uc.id) {
				if _, err := d.MarkDue(); err != nil {
					p.log.Error("kycalendar held invitations not marked due", "user_id", uc.id)
				}
				break
			}
			switch {
			case item.ICS == nil:
				// Unreadable (the server key changed since the hold): kept, so at the
				// retention end its recipient is told, as for any invitation that never arrived.
				p.log.Error("kycalendar held invitation unreadable; kept for its expiry notice", "user_id", uc.id, "event_id", item.EventID)
				continue
			case answer == inboxKey:
				if ok, transient := p.postSealed(ctx, uc, key, item); !ok {
					if transient {
						if _, err := d.MarkDue(); err != nil {
							p.log.Error("kycalendar held invitations not marked due", "user_id", uc.id)
						}
					}
					break deliver
				}
			case answer == inboxLegacy:
				// KyCalendar runs without end-to-end encryption now: forward as a new arrival.
				p.forwardPlain(ctx, uc, item)
			case answer == inboxNoUser:
				// No KyCalendar account: nothing to deliver to, as for a new arrival.
			case answer == inboxRetry:
				if _, err := d.MarkDue(); err != nil {
					p.log.Error("kycalendar held invitations not marked due", "user_id", uc.id)
				}
				break deliver
			default: // still not enrolled
				break deliver
			}
			done = append(done, item.EventID)
		}
	}
	// Also after a pause began: done are only those delivered or told before it, and keeping
	// one would repeat it.
	if err := d.Done(done...); err != nil {
		p.log.Error("kycalendar finished invitations not removed", "user_id", uc.id)
	}
	return len(done) < len(expired)+len(live)
}

// noticeDeferredFailed tells the recipient, in their own inbox, that an invitation never
// reached their calendar. It names the sender only as noticeSender allows, and nothing from
// the invitation.
func (p *Poller) noticeDeferredFailed(ctx context.Context, uc userCtx, item kycalendar.DeferredItem) bool {
	return p.appendNotice(ctx, uc, item.EventID, "An invitation couldn't be added to your calendar",
		"An invitation from "+noticeSender(item.From)+" couldn't be added to your calendar because you hadn't set up "+
			"KyCalendar within 30 days. The original message is still in your mailbox.\r\n")
}

// noticeDeferredFull tells the recipient, at most once a day, that invitations are being
// turned away because too many are waiting. It names no sender: whoever filled the queue
// chose that text.
func (p *Poller) noticeDeferredFull(ctx context.Context, uc userCtx, item kycalendar.DeferredItem) {
	if claimed, err := p.deferred(uc).ClaimFullNotice(time.Now()); err != nil || !claimed {
		p.log.Info("kycalendar invitation not held; queue full", "user_id", uc.id, "event_id", item.EventID)
		return
	}
	p.appendNotice(ctx, uc, item.EventID, "Invitations couldn't be added to your calendar",
		"Some invitations couldn't be kept for your calendar because too many are waiting for you to set up "+
			"KyCalendar. The original messages are still in your mailbox.\r\n")
}

// appendNotice puts a KyPost-written notice in the user's inbox; false asks to try again.
func (p *Poller) appendNotice(ctx context.Context, uc userCtx, eventID, subject, body string) bool {
	own := ownAddressOf(p, uc.id)
	appender, ok := uc.mail.(interface {
		AppendInbox(context.Context, []byte) error
	})
	if !ok || own == "" {
		p.log.Error("kycalendar notice not possible for this mailbox", "user_id", uc.id, "event_id", eventID)
		return true
	}
	raw := mailmsg.Message{From: "KyCalendar <" + own + ">", To: []string{own}, Subject: subject, Body: body}.Build()
	if err := appender.AppendInbox(ctx, raw); err != nil {
		p.log.Error("kycalendar notice not delivered", "user_id", uc.id, "event_id", eventID)
		return false
	}
	p.log.Info("kycalendar notice delivered", "user_id", uc.id, "event_id", eventID)
	return true
}

var (
	plainLocal  = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*$`)
	plainDomain = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)
)

// noticeSender is how a KyPost-written notice names an outside sender: the address only when
// it is plain (an unquoted dot-atom local part and a host name, 254 bytes at most), else its
// domain, else no name at all. A quoted local part can carry any text the sender likes.
func noticeSender(from string) string {
	at := strings.LastIndexByte(from, '@')
	if at < 0 {
		return "an outside sender"
	}
	local, domain := from[:at], from[at+1:]
	switch {
	case !plainDomain.MatchString(domain) || len(domain) > 253:
		return "an outside sender"
	case len(from) <= 254 && len(local) <= 64 && plainLocal.MatchString(local):
		return from
	}
	return "a sender at " + domain
}

// postForward sends one forward, queueing it for a later tick when
// KyCalendar is unreachable, rate limiting or failing.
func (p *Poller) postForward(ctx context.Context, f pendingForward) {
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	status, answer, err := p.itip.client.Post(ctx, "/api/itip/inbound", kycalendar.EventInbound, f.eventID, f.body)
	if err == nil && status < 500 && status != 429 {
		p.log.Info("kycalendar invitation forwarded", "user_id", f.userID, "event_id", f.eventID,
			"result", strconv.Itoa(status)+" "+kycalendar.Outcome(answer))
		return
	}
	now := time.Now()
	if f.first.IsZero() {
		f.first = now
	}
	f.attempts++
	p.log.Info("kycalendar invitation not taken", "user_id", f.userID, "event_id", f.eventID, "result", strconv.Itoa(status))
	f.next = now.Add(forwardRetry(f.attempts))
	p.itip.mu.Lock()
	dropped := p.itip.expireLocked(now)
	reason := ""
	switch {
	case now.Sub(f.first) >= forwardRetryFor:
		reason = "expired"
	case p.itip.countLocked(f.userID) >= maxForwardPerUser:
		reason = "user_queue_full"
	case len(p.itip.pending) >= maxForwardPending || p.itip.bytes+f.size > maxForwardBytes:
		reason = "queue_full"
	default:
		p.itip.pending = append(p.itip.pending, f)
		p.itip.bytes += f.size
	}
	p.itip.mu.Unlock()
	p.dropForwards(dropped, "expired")
	if reason != "" {
		p.dropForwards([]pendingForward{f}, reason)
	}
}

// expireLocked removes and returns every user's forwards past forwardRetryFor.
func (q *itipForwarder) expireLocked(now time.Time) []pendingForward {
	var expired []pendingForward
	q.pending = slices.DeleteFunc(q.pending, func(f pendingForward) bool {
		if now.Sub(f.first) < forwardRetryFor {
			return false
		}
		expired = append(expired, f)
		q.bytes -= f.size
		return true
	})
	return expired
}

func (q *itipForwarder) countLocked(userID string) int {
	n := 0
	for _, f := range q.pending {
		if f.userID == userID {
			n++
		}
	}
	return n
}

// dropForwards logs each forward given up, and why.
func (p *Poller) dropForwards(dropped []pendingForward, reason string) {
	for _, f := range dropped {
		p.log.Error("kycalendar invitation not forwarded; retry dropped", "user_id", f.userID, "event_id", f.eventID,
			"reason", reason, "attempts", strconv.Itoa(f.attempts), "remedy", "the invitation stays in the mailbox; add it to the calendar from there")
	}
}

// retryForwards re-posts the user's due queued forwards, once each per tick,
// after dropping every user's expired ones; a forward naming another KyCalendar
// account than the user's current one is dropped, not posted.
func (p *Poller) retryForwards(ctx context.Context, uc userCtx) {
	now := time.Now()
	identity := forwardIdentity(uc.kycalBody())
	p.itip.mu.Lock()
	dropped := p.itip.expireLocked(now)
	var mine []pendingForward
	p.itip.pending = slices.DeleteFunc(p.itip.pending, func(f pendingForward) bool {
		if f.userID != uc.id || f.next.After(now) {
			return false
		}
		mine = append(mine, f)
		p.itip.bytes -= f.size
		return true
	})
	p.itip.mu.Unlock()
	p.dropForwards(dropped, "expired")
	for i, f := range mine {
		if !p.mayAct(uc.id) {
			p.itip.mu.Lock()
			for _, f := range mine[i:] {
				p.itip.pending = append(p.itip.pending, f)
				p.itip.bytes += f.size
			}
			p.itip.mu.Unlock()
			return
		}
		if f.identity != identity {
			p.dropForwards([]pendingForward{f}, "relinked")
			continue
		}
		p.postForward(ctx, f)
	}
}
