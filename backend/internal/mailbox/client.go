package mailbox

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/jhillyerd/enmime/v2"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/sync/semaphore"
)

// Client implements the existing mail interface over a permanent store.
// Construction requires a verified account's From address. Runtime source
// selection remains disabled until PGP recovery and source fences are complete.
type Client struct {
	store *Store
	from  string
	admit func(context.Context, *Prepared) error
	held  *Prepared
}

var _ imapadapter.Client = (*Client)(nil)

// MessageReferenceGeneration is wire identity, never the internal UID namespace.
func (c *Client) MessageReferenceGeneration() string { return c.store.MessageReferenceGeneration() }

const batchBytes = int64(192 << 20)

// searchBudget is batchBytes for one run of a search; a variable for the tests.
var searchBudget = batchBytes

const batchCount = 1000

// unreadBytes is how much text ListUnreadInbox hands over at once, or one message. The header
// lines count too, which the caller may ask for next. What follows is there for the next call.
const unreadBytes = 8 << 20

// NewClient borrows the store; the caller owns its lifetime and closure.
func NewClient(store *Store, from string) (*Client, error) {
	a, err := mail.ParseAddress(from)
	if store == nil || err != nil || a.Address != from {
		return nil, errors.New("native mailbox requires a store and verified account address")
	}
	return &Client{store: store, from: from}, nil
}

// OpenClient owns an existing runtime database. Cached clients retain storage
// identity only: every operation calls admit again, including PGP replacement,
// with the client's read-only preparation handles (dir's parent): the
// process's held ones when there are (opened before this store), else its own.
// Eviction drops the client; cleanup waits until its operations are unreachable.
func OpenClient(dir string, owner Owner, limits Limits, from, source string, admit func(context.Context, *Prepared) error) (*Client, error) {
	if admit == nil {
		return nil, ErrOwner
	}
	account, err := filepath.Abs(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	held, _ := useHeld(account)
	if s, e := held.check(context.Background(), owner, from, limits); e != nil || s != source {
		dropHeld(held)
		return nil, cmp.Or(e, ErrPreparation)
	}
	store, err := OpenExisting(dir, owner, limits, source)
	if err != nil {
		releaseHeld(held)
		return nil, err
	}
	c, err := NewClient(store, from)
	if err != nil {
		_ = store.Close()
		releaseHeld(held)
		return nil, err
	}
	c.admit, c.held = admit, held
	runtime.AddCleanup(c, func(s *Store) { _ = s.Close() }, store)
	runtime.AddCleanup(c, releaseHeld, held)
	return c, nil
}

func (c *Client) checkAccess(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.admit != nil {
		return c.admit(ctx, c.held)
	}
	return nil
}

type liveAccessKey struct{}

// WithLiveAccess marks the access check right before a write inside a reading operation.
func WithLiveAccess(ctx context.Context) context.Context {
	return context.WithValue(ctx, liveAccessKey{}, true)
}

// LiveAccess reports whether admit must ask live, whatever its caller keeps for the request.
func LiveAccess(ctx context.Context) bool { return ctx.Value(liveAccessKey{}) != nil }

// bodyLost is Store.bodyLost, which may record the failed read, with a live access check.
func (c *Client) bodyLost(ctx context.Context, id int64, readErr error) bool {
	return c.store.bodyLost(ctx, id, readErr, func(ctx context.Context) error {
		return c.checkAccess(WithLiveAccess(ctx))
	})
}

func normalizeFolder(folder string) (string, error) {
	folder = strings.TrimSpace(folder)
	if folder == "" {
		folder = "INBOX"
	}
	parts := strings.SplitN(folder, "/", 2)
	if strings.EqualFold(parts[0], "INBOX") {
		folder = "INBOX"
		if len(parts) == 2 {
			folder += "/" + parts[1]
		}
	}
	if err := imapadapter.ValidateMailboxName(folder); err != nil {
		return "", err
	}
	if !validFolder(folder) {
		return "", imapadapter.ErrUnsafeMailbox
	}
	return folder, nil
}
func nativeOverview(m Message) imapadapter.Overview {
	o := imapadapter.OverviewFromHeaders(int(m.ID), mail.Header{"From": {m.Sender}, "Subject": {m.Subject}, "To": {m.To}, "Cc": {m.CC}, "Bcc": {m.BCC}})
	o.AtUTC = m.AtUTC
	o.Keywords = append([]string{}, m.Labels...)
	o.Size = m.Size
	if m.Seen {
		o.Status = "read"
	}
	return o
}
func (c *Client) ListOverviews(ctx context.Context, folder string, limit int) ([]imapadapter.Overview, error) {
	if limit <= 0 {
		limit = 500
	}
	return c.listOverviews(ctx, folder, 0, limit)
}

// ListOverviewsBefore pages older mail below the internal ID before.
func (c *Client) ListOverviewsBefore(ctx context.Context, folder string, before, limit int) ([]imapadapter.Overview, bool, error) {
	if limit <= 0 {
		limit = 500
	}
	if before <= 1 {
		return []imapadapter.Overview{}, false, nil
	}
	out, err := c.listOverviews(ctx, folder, int64(before), limit+1)
	if err != nil || len(out) <= limit {
		return out, false, err
	}
	return out[:limit], true, nil
}

func (c *Client) listOverviews(ctx context.Context, folder string, before int64, limit int) ([]imapadapter.Overview, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	messages, err := c.store.List(ctx, folder, before, limit)
	if err != nil {
		return nil, err
	}
	out := make([]imapadapter.Overview, 0, len(messages))
	for _, m := range messages {
		out = append(out, nativeOverview(m))
	}
	return out, nil
}

// ChangeVersion names the mailbox's present contents: every change a list can show raises the
// counter, and a restore issues a new generation. Empty where the layout keeps no such counter.
func (c *Client) ChangeVersion(ctx context.Context) (string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return "", err
	}
	if c.store.shared == nil {
		return "", nil
	}
	return c.store.changeVersionShared(ctx)
}

func (c *Client) FetchRawMessage(ctx context.Context, folder string, uid int) ([]byte, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	return c.raw(ctx, folder, uid)
}

// raw reads one message for an operation that already admitted its access:
// admission takes the shared directory lock, so a batch admits once, not per
// message.
func (c *Client) raw(ctx context.Context, folder string, uid int) ([]byte, error) {
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	if uid <= 0 {
		return nil, ErrNotFound
	}
	raw, err := c.store.rawWithin(ctx, folder, int64(uid), mailmsg.MaxInboundMessageBytes)
	if denied := c.accessAfterWait(ctx); denied != nil {
		return nil, denied
	}
	return raw, err
}

// accessAfterWait asks for access live when the message just read had to wait, for its memory or its turn.
func (c *Client) accessAfterWait(ctx context.Context) error {
	if !WaitedToOpen(ctx) {
		return nil
	}
	return c.checkAccess(WithLiveAccess(ctx))
}

func int64s(ids []int) []int64 {
	out := make([]int64, len(ids))
	for i, id := range ids {
		out[i] = int64(id)
	}
	return out
}

// parsed reads through raw; its callers admit first.
func (c *Client) parsed(ctx context.Context, folder string, uid int) (imapadapter.ParsedContent, int64, error) {
	raw, err := c.raw(ctx, folder, uid)
	p, size, err := parseShown(ctx, raw, err)
	if denied := c.accessAfterWait(ctx); denied != nil {
		return imapadapter.ParsedContent{}, 0, denied
	}
	return p, size, err
}

// parseStored parses a stored message as read (or its read error) and prices the work.
func parseStored(ctx context.Context, raw []byte, err error) (imapadapter.ParsedContent, int64, error) {
	return parseWith(ctx, imapadapter.ParseStoredContent, raw, err)
}

// maxShownHeader is the largest header of a message that a marked request (Opening) reads. A pass
// over new mail, of which there are few at once, reads any: a rule may test it.
// Every line of a header is kept on its own, so one of short lines takes over twenty times its
// size: up to 6 MiB for this much, which no opening counts.
const maxShownHeader = 256 << 10

func unshownHeader(ctx context.Context, raw []byte) bool {
	return OpeningKind(ctx) != "" && !passing(ctx) && imapadapter.HeaderBlockExceeds(raw, maxShownHeader)
}

// parseShown is parseStored for a caller that takes only what a page shows. A message that has
// only HTML gets no text version: nobody would see it, and making it takes many times its size.
func parseShown(ctx context.Context, raw []byte, err error) (imapadapter.ParsedContent, int64, error) {
	if err == nil && unshownHeader(ctx, raw) {
		return imapadapter.ParsedContent{}, int64(len(raw)), imapadapter.ErrMalformedMIME
	}
	return parseWith(ctx, imapadapter.ParseLargeStoredContent, raw, err)
}

func parseWith(ctx context.Context, parse func([]byte) (imapadapter.ParsedContent, error), raw []byte, err error) (imapadapter.ParsedContent, int64, error) {
	if err != nil {
		return imapadapter.ParsedContent{}, 0, err
	}
	done, err := ParseTurn(ctx, len(raw))
	if err != nil {
		return imapadapter.ParsedContent{}, 0, err
	}
	defer done()
	parsed, err := parse(raw)
	if err == nil && parsed.Content.PGPEncryptedPayload == "" && bytes.HasPrefix(raw, []byte(receipt.HeaderName+": ")) {
		if line, _, ok := bytes.Cut(raw, []byte("\r\n")); ok && len(line) <= receipt.MaxHeader {
			if _, e := receipt.Inspect(string(line)); e == nil {
				parsed.Content.Receipt = string(line)
			}
		}
	}
	cost := int64(len(raw) + len(parsed.Text) + len(parsed.HTML))
	for _, a := range parsed.Attachments {
		cost += int64(len(a.Content))
	}
	return parsed, cost, err
}

// GetMessageBodies collects what EachMessageBody reads.
func (c *Client) GetMessageBodies(ctx context.Context, folder string, uids []int) (map[int]imapadapter.MessageContent, error) {
	out := map[int]imapadapter.MessageContent{}
	if err := c.EachMessageBody(ctx, folder, uids, func(uid int, content imapadapter.MessageContent) bool {
		out[uid] = content
		return true
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// EachMessageBody hands fn each message of uids in their order, once, as soon as it is read,
// so that a caller which keeps little of it never holds the page. It leaves out a message
// that is gone, and ends when fn returns false or with the work one batch may cost.
func (c *Client) EachMessageBody(ctx context.Context, folder string, uids []int, fn func(uid int, content imapadapter.MessageContent) bool) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if len(uids) > batchCount {
		return errors.New("mailbox body batch exceeds message limit")
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return err
	}
	delivered, err := c.store.deliveredTo(ctx, int64s(uids))
	if err != nil {
		return err
	}
	read := c.store.readAhead(ctx, folder, int64s(uids), mailmsg.MaxInboundMessageBytes, nil)
	seen := make(map[int]bool, len(uids))
	var used int64
	for i, uid := range uids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seen[uid] {
			continue
		}
		seen[uid] = true
		raw, err := read(i, batchBytes-used)
		p, size, err := parseShown(ctx, raw, err)
		if denied := c.accessAfterWait(ctx); denied != nil {
			return denied
		}
		if errors.Is(err, ErrNotFound) {
			continue
		}
		// One body the bucket does not give must not cost the caller the others.
		if errors.Is(err, errUnavailable) && ctx.Err() == nil {
			if !fn(uid, imapadapter.MessageContent{Unavailable: true, Silent: StorageSilent(err), Lost: c.bodyLost(ctx, int64(uid), err)}) {
				return nil
			}
			continue
		}
		if err != nil && !errors.Is(err, imapadapter.ErrMalformedMIME) && !errors.Is(err, mailmsg.ErrMessageTooLarge) {
			return err
		}
		// Charge wire/decoded work even when MIME is malformed and yields no body.
		if used+size > batchBytes {
			break
		}
		used += size
		content := p.Content
		switch {
		case errors.Is(err, imapadapter.ErrMalformedMIME):
			content = imapadapter.MessageContent{ParseError: true}
		case errors.Is(err, mailmsg.ErrMessageTooLarge):
			content = imapadapter.MessageContent{TooLarge: true}
		default:
			if content.DeliveredTo, err = delivered[int64(uid)].recipients(); err != nil {
				return err
			}
		}
		if !fn(uid, content) {
			return nil
		}
	}
	return nil
}

// NotifyMessage is what a resent new-mail notification for message id shows,
// and whether one is still due: false once the message left INBOX, was read
// or is gone (KyPost database redesign Part B, a pending notification stores
// no content).
func (c *Client) NotifyMessage(ctx context.Context, id string) (imapadapter.Message, bool, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return imapadapter.Message{}, false, err
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return imapadapter.Message{}, false, nil
	}
	m, err := c.store.metadata(ctx, "INBOX", n)
	if errors.Is(err, ErrNotFound) || err == nil && m.Seen {
		return imapadapter.Message{}, false, nil
	}
	if err != nil {
		return imapadapter.Message{}, false, err
	}
	o := nativeOverview(m)
	return imapadapter.Message{ID: id, Sender: o.Sender, Subject: o.Subject, Keywords: o.Keywords, PGPEncrypted: m.PGP}, true, nil
}

// ListUnreadInbox returns the unread messages after checkpoint, up to the limits of one page, and
// the checkpoint after them. A message there is no memory for now is Busy.
func (c *Client) ListUnreadInbox(ctx context.Context, checkpoint string) ([]imapadapter.Message, string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, checkpoint, err
	}
	after := int64(0)
	if checkpoint != "" {
		var err error
		after, err = strconv.ParseInt(checkpoint, 10, 64)
		if err != nil || after < 0 {
			return nil, checkpoint, errors.New("invalid native mailbox checkpoint")
		}
	}
	messages, err := c.store.unreadAfter(ctx, after, 200)
	if err != nil {
		return nil, checkpoint, err
	}
	ids := make([]int64, len(messages))
	for i, m := range messages {
		ids[i] = m.ID
	}
	delivered, err := c.store.deliveredTo(ctx, ids)
	if err != nil {
		return nil, checkpoint, err
	}
	read := c.store.readAhead(ctx, "INBOX", ids, mailmsg.MaxInboundMessageBytes, nil)
	out := []imapadapter.Message{}
	var used, kept int64
	next := after
	for i, m := range messages {
		o := nativeOverview(m)
		raw, err := read(i, batchBytes-used)
		header := int64(0)
		if err == nil && !imapadapter.HeaderBlockExceeds(raw, imapadapter.MaxHeader) {
			// A small message can have a header that takes as much as a large message.
			if header = int64(imapadapter.HeaderRoom(raw)); header > largeOpen {
				err = c.store.admitOpening(ctx, header)
			}
		}
		p, size, err := parseStored(ctx, raw, err)
		if denied := c.accessAfterWait(ctx); denied != nil {
			return nil, checkpoint, denied
		}
		if errors.Is(err, ErrNotFound) {
			continue
		}
		lost := err != nil && c.bodyLost(ctx, m.ID, err)
		// Hand over the mail before an unreadable body; the checkpoint stays before it.
		if errors.Is(err, errUnavailable) && !lost && len(out) > 0 {
			break
		}
		tooLarge := errors.Is(err, mailmsg.ErrMessageTooLarge)
		malformed := lost || errors.Is(err, imapadapter.ErrMalformedMIME)
		busy := errors.Is(err, imapadapter.ErrOpenBusy)
		if err != nil && !tooLarge && !malformed && !busy {
			return nil, checkpoint, err
		}
		kept += int64(len(p.Text)+len(p.HTML)) + header
		if !tooLarge && used+size > batchBytes || kept > unreadBytes && len(out) > 0 {
			break
		}
		used += size
		to, err := delivered[m.ID].recipients()
		if err != nil {
			return nil, checkpoint, err
		}
		out = append(out, imapadapter.Message{DeliveredTo: to, ID: o.MessageID, Subject: o.Subject, Sender: o.Sender, SentTo: o.SentTo, CC: o.CC, BCC: o.BCC, Keywords: o.Keywords, AtUTC: o.AtUTC, Body: p.Text, BodyHTML: p.HTML, HasAttachments: p.Content.HasAttachments, PGPEncrypted: p.Content.PGPEncrypted, TooLarge: tooLarge, ParseError: malformed, Lost: lost, Busy: busy})
		next = m.ID
	}
	return out, strconv.FormatInt(next, 10), nil
}
func (c *Client) ListAttachments(ctx context.Context, folder string, uid int) ([]imapadapter.AttachmentInfo, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	p, _, err := c.parsed(ctx, folder, uid)
	if err != nil {
		return nil, err
	}
	out := make([]imapadapter.AttachmentInfo, len(p.Attachments))
	for i, a := range p.Attachments {
		out[i] = imapadapter.NewAttachmentInfo(i, a)
	}
	return out, nil
}
func (c *Client) GetAttachment(ctx context.Context, folder string, uid, index int) (imapadapter.AttachmentInfo, []byte, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return imapadapter.AttachmentInfo{}, nil, err
	}
	p, _, err := c.parsed(ctx, folder, uid)
	if err != nil {
		return imapadapter.AttachmentInfo{}, nil, err
	}
	if index < 0 || index >= len(p.Attachments) {
		return imapadapter.AttachmentInfo{}, nil, imapadapter.ErrAttachmentNotFound
	}
	return imapadapter.NewAttachmentInfo(index, p.Attachments[index]), p.Attachments[index].Content, nil
}

// FetchHeaderFields collects what EachHeader reads. A pass gets what there was memory for beside
// ErrOpenBusy.
func (c *Client) FetchHeaderFields(ctx context.Context, folder string, uids []int, fields ...string) (map[int][]string, error) {
	out := map[int][]string{}
	if err := c.EachHeader(ctx, folder, uids, func(uid int, lines []string) { out[uid] = lines }, fields...); err != nil {
		if passing(ctx) && errors.Is(err, imapadapter.ErrOpenBusy) {
			return out, err
		}
		return nil, err
	}
	return out, nil
}

// EachHeader hands fn the named header lines of each message of uids in their order, once, as
// soon as they are read, so that a caller which keeps little of them never holds the page. It
// leaves out a message that is gone, lost or too large, and ends with the work one batch may
// cost. For a pass it also leaves out the messages there is no memory for, and says ErrOpenBusy
// after the others.
func (c *Client) EachHeader(ctx context.Context, folder string, uids []int, fn func(uid int, lines []string), fields ...string) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if len(uids) > batchCount || len(fields) > 100 {
		return errors.New("mailbox header batch exceeds limit")
	}
	for _, field := range fields {
		if err := imapadapter.ValidateHeaderFieldName(field); err != nil {
			return err
		}
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return err
	}
	read := c.store.readAhead(ctx, folder, int64s(uids), mailmsg.MaxInboundMessageBytes, nil)
	done := make(map[int]bool, len(uids))
	var used int64
	var busy error
	for i, uid := range uids {
		if done[uid] {
			continue
		}
		raw, err := read(i, batchBytes-used)
		if denied := c.accessAfterWait(ctx); denied != nil {
			return denied
		}
		if passing(ctx) && errors.Is(err, imapadapter.ErrOpenBusy) {
			busy = err
			continue
		}
		if errors.Is(err, ErrNotFound) || errors.Is(err, mailmsg.ErrMessageTooLarge) || err != nil && c.bodyLost(ctx, int64(uid), err) {
			continue
		}
		if err != nil {
			return err
		}
		if used+int64(len(raw)) > batchBytes {
			break
		}
		used += int64(len(raw))
		if unshownHeader(ctx, raw) {
			continue
		}
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		lines := []string{}
		seen := map[string]bool{}
		for _, field := range fields {
			key := strings.ToLower(field)
			if seen[key] {
				continue
			}
			seen[key] = true
			for name, values := range m.Header {
				if strings.EqualFold(name, field) {
					for _, v := range values {
						lines = append(lines, name+": "+v)
					}
				}
			}
		}
		done[uid] = true
		fn(uid, lines)
	}
	return busy
}

// SearchMessages returns the newest matches. When it cannot look at every message (one that
// cannot be read now, its time or its byte budget), it returns what it found with an error
// that is imapadapter.ErrIncomplete. A message whose body is lost is matched by its sender and
// subject only, and does not make a search incomplete; SearchFrom says how many, and can go on.
func (c *Client) SearchMessages(ctx context.Context, folder, field, query string, limit, before int) ([]imapadapter.Overview, error) {
	return c.search(ctx, folder, field, query, limit, &searchWalk{at: SearchPoint{Below: int64(before)}})
}

func (c *Client) search(ctx context.Context, folder, field, query string, limit int, walk *searchWalk) (result []imapadapter.Overview, err error) {
	defer runtime.KeepAlive(c)
	caller := ctx
	field = strings.ToLower(strings.TrimSpace(field))
	if field == "from" {
		field = "sender"
	}
	if field == "" {
		field = "all"
	}
	query = strings.TrimSpace(query)
	access := ctx
	if query != "" && (field == "body" || field == "all") {
		// Texts can be waited for in several places, so access is asked live once more for all
		// that was found, also by an incomplete search.
		defer func() {
			if err == nil || errors.Is(err, imapadapter.ErrIncomplete) {
				if ended := c.checkAccess(WithLiveAccess(caller)); ended != nil {
					result, err = nil, ended
				}
			}
		}()
		done, waited, err := c.store.bodySearch(ctx)
		if err != nil {
			return nil, err
		}
		defer done()
		if waited {
			access = WithLiveAccess(ctx)
		}
	}
	// After the wait, so that it answers for the reads that follow.
	if err := c.checkAccess(access); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	walk.found = []imapadapter.Overview{}
	if query == "" {
		walk.ended = true
		return walk.found, nil
	}
	folder, err = normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > batchCount || len(query) > 4096 || !walk.at.valid() {
		return nil, errors.New("invalid mailbox search")
	}
	if field != "sender" && field != "subject" && field != "body" && field != "all" {
		return nil, errors.New("invalid search field")
	}
	query = strings.ToLower(query)
	var used int64
	var incomplete error // the reason, once a body was left out
	unanswered := 0
	ctx, cancel := context.WithTimeout(ctx, searchTime)
	var denied error // access that ended while the search waited
	// stop ends the scan at err: with what was found if it is this search's own time or budget.
	stop := func(err error) ([]imapadapter.Overview, error) {
		if denied == nil && caller.Err() == nil && (ctx.Err() != nil || errors.Is(err, errSearchBudget)) {
			return walk.found, fmt.Errorf("%w: %w", imapadapter.ErrIncomplete, err)
		}
		return nil, err
	}
	defer cancel()
	var held int64 // this search's part of searchBytes
	free := func() {
		if held > searchBatchBytes {
			runtime.GC() // a large message leaves several times its size behind
		}
		searchBytes.Release(held)
		held = 0
	}
	defer free()
	take := func(n int64) error {
		free()
		n = min(n, searchBytesMax)
		if searchBytes.TryAcquire(n) {
			held = n
			return nil
		}
		err := searchBytes.Acquire(ctx, n)
		if err == nil {
			held = n
		}
		// After a wait access is asked live, also for what was found before it.
		if denied = c.checkAccess(WithLiveAccess(caller)); denied != nil {
			return denied
		}
		return err
	}
	// ponytail: bounded full scan, no plaintext search index. Add an index only
	// after representative storage tests; encrypted bodies are never decrypted.
	// look judges messages in their order, tells the walk of each one it is done with, and
	// reports whether the answer is full.
	look := func(messages []Message, done func(id int64)) (full bool, err error) {
		// Header matches first; then the bodies still needed for this page,
		// within the remaining byte budget (searchBodies bounds how many are
		// held at once). A body search skips OpenPGP mail, whose text never
		// matches. For "all", shared_v2 matches it by its row alone (sender,
		// recipients, subject); today's layout still reads its other plaintext
		// headers.
		found := make([]bool, len(messages))
		var need []int64
		sizes := map[int64]int64{}
		budget, short := used, int64(-1)
		for i, m := range messages {
			o := nativeOverview(m)
			found[i] = (field == "sender" || field == "all") && strings.Contains(strings.ToLower(o.Sender), query) || (field == "subject" || field == "all") && strings.Contains(strings.ToLower(o.Subject), query)
			row := m.PGP && c.store.shared != nil
			if row && field == "all" {
				found[i] = found[i] || strings.Contains(strings.ToLower(o.SentTo+"\n"+o.CC+"\n"+o.BCC), query)
			}
			if found[i] || field != "body" && field != "all" || row || m.PGP && field == "body" || short >= 0 || unanswered == maxUnanswered {
				continue
			}
			if budget += m.Size; budget > searchBudget {
				short = m.ID
				continue
			}
			need = append(need, m.ID)
			sizes[m.ID] = m.Size
		}
		body := c.store.searchBodies(ctx, folder, need, sizes, take)
		for i, m := range messages {
			if held > searchBatchBytes {
				free() // others wait for it; nothing of it is left to read
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			o := nativeOverview(m)
			if m.ID == short {
				if m.Size > searchBudget {
					return false, walk.stopAt(m.ID, done, true, errSearchBudget)
				}
				return false, errSearchBudget // the next run begins with it
			}
			if unanswered == maxUnanswered && !found[i] {
				walk.held = true
				continue
			}
			raw, fetched, err := body(m.ID)
			if errors.Is(err, errUnavailable) && ctx.Err() == nil {
				if vol.NoAnswer(err) {
					unanswered++
				}
				if c.bodyLost(ctx, m.ID, err) {
					walk.read(m.ID)
					walk.miss(m.ID)
					walk.lost = append(walk.lost, m.ID)
				} else {
					incomplete = fmt.Errorf("%w: %w", imapadapter.ErrIncomplete, err)
					walk.unread(m.ID)
				}
				walk.pass(m.ID, done)
				continue
			}
			if err != nil {
				return false, walk.stopAt(m.ID, done, false, err)
			}
			if !found[i] && fetched {
				used += int64(len(raw))
				if used > searchBudget {
					return false, walk.stopAt(m.ID, done, true, errSearchBudget)
				}
				ok, err := bodyMatches(ctx, raw, field, query, &used)
				if err != nil {
					return false, walk.stopAt(m.ID, done, errors.Is(err, errSearchBudget), err)
				}
				found[i] = ok
				walk.texts = true
			}
			walk.read(m.ID)
			walk.pass(m.ID, done)
			if found[i] {
				walk.add(o)
				if len(walk.found) == limit {
					return true, nil
				}
			} else {
				walk.miss(m.ID)
			}
		}
		return false, nil
	}
	full, err := c.store.walkSearch(ctx, folder, walk, look)
	if err != nil {
		return stop(err)
	}
	walk.ended = !full
	return walk.found, incomplete
}

// Searching a message text needs several times its size in memory. So one process runs four such
// searches at once, two of them in the mailboxes of one account, and together they hold at most
// searchBytesMax of mail: a batch each, or one larger message and nothing beside it.
// ponytail: fixed numbers, for a server with 512 MiB.
var (
	bodySearches = make(chan struct{}, 4)
	searchBytes  = semaphore.NewWeighted(searchBytesMax)
	searchWait   = 2 * time.Second // a variable for the tests

	accountSearchesMu sync.Mutex
	accountSearches   = map[Owner]*accountSearch{} // by Owner without Mailbox
)

type accountSearch struct {
	places chan struct{}
	users  int // searches that hold or wait for a place
}

// bodySearch waits up to searchWait for a place to search message texts, and returns what gives
// it back and whether it waited, or imapadapter.ErrSearchBusy. A search that waits for a place
// of its account holds none of the server's.
func (s *Store) bodySearch(ctx context.Context) (done func(), waited bool, err error) {
	key := Owner{Issuer: s.owner.Issuer, Subject: s.owner.Subject}
	accountSearchesMu.Lock()
	a := accountSearches[key]
	if a == nil {
		a = &accountSearch{places: make(chan struct{}, 2)}
		accountSearches[key] = a
	}
	a.users++
	accountSearchesMu.Unlock()
	held := []chan struct{}{}
	done = func() {
		for _, places := range held {
			<-places
		}
		accountSearchesMu.Lock()
		defer accountSearchesMu.Unlock()
		if a.users--; a.users == 0 {
			delete(accountSearches, key)
		}
	}
	timer := time.NewTimer(searchWait)
	defer timer.Stop()
	for _, places := range []chan struct{}{a.places, bodySearches} {
		select {
		case places <- struct{}{}:
			held = append(held, places)
			continue
		default:
			waited = true
		}
		select {
		case places <- struct{}{}:
			held = append(held, places)
		case <-ctx.Done():
			done()
			return nil, true, ctx.Err()
		case <-timer.C:
			done()
			return nil, true, imapadapter.ErrSearchBusy
		}
	}
	return done, waited, nil
}

// searchTime is how long one search may read; a variable for the tests of what it reads.
var searchTime = 5 * time.Second

var errSearchBudget = errors.New("mailbox search byte budget exceeded; narrow the search")

// bodyMatches reports whether raw's headers ("all") or decoded text contain
// query, charging the decoded text to used.
func bodyMatches(ctx context.Context, raw []byte, field, query string, used *int64) (bool, error) {
	if field == "all" {
		headers, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			return false, imapadapter.ErrMalformedMIME
		}
		for _, values := range headers.Header {
			for _, value := range values {
				if strings.Contains(strings.ToLower(enmime.DecodeRFC2047(value)), query) {
					return true, nil
				}
			}
		}
	}
	if len(raw) > largeOpen { // one at a time with the openings, as ParseTurn says
		if err := parsing.Acquire(ctx, 1); err != nil {
			return false, err
		}
		defer parsing.Release(1)
	}
	parse := imapadapter.ParseStoredContent
	if len(raw) > searchBatchBytes {
		parse = imapadapter.ParseLargeStoredContent
	}
	p, err := parse(raw)
	if errors.Is(err, imapadapter.ErrMalformedMIME) || errors.Is(err, mailmsg.ErrMessageTooLarge) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	*used += int64(len(p.Text) + len(p.HTML))
	if *used > searchBudget {
		return false, errSearchBudget
	}
	if p.Content.PGPEncrypted {
		return false, nil
	}
	if p.Text == p.HTML { // the message has no text of its own, and none was made
		return strings.Contains(strings.ToLower(p.HTML), query) || PageShows(p.HTML, query), nil
	}
	return strings.Contains(strings.ToLower(p.Text), query) || strings.Contains(strings.ToLower(p.HTML), query), nil
}

// PageShows reports whether what page says to a reader contains query, which is lower case: its
// text without tags and entities, each run of white space as one space, or the address of a link
// or the description of a picture. It keeps only a small part at a time, for a page whose whole
// text version would take too much memory. A text version writes the address of a link behind
// it, "text ( address )", so a query with a bracket is looked for in that form as well.
func PageShows(page, query string) bool {
	return PageReads(strings.NewReader(page), query) || strings.ContainsAny(query, "()") && pageSays(strings.NewReader(page), query, true)
}

// PageReads is PageShows for a page that is made while it is read, and a query without brackets.
func PageReads(page io.Reader, query string) bool { return pageSays(page, query, false) }

func pageSays(page io.Reader, query string, addresses bool) bool {
	space := func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return unicode.ToLower(r)
	}
	query = strings.Map(space, query)
	var seen []byte // the end of the text so far
	add := func(text []byte) bool {
		for len(text) > 0 {
			r, n := utf8.DecodeRune(text)
			text = text[n:]
			if r = space(r); r == ' ' && len(seen) > 0 && seen[len(seen)-1] == ' ' {
				continue
			}
			seen = utf8.AppendRune(seen, r)
			if len(seen) >= 2*len(query)+pageShowsBatch {
				if bytes.Contains(seen, []byte(query)) {
					return true
				}
				seen = append(seen[:0], seen[len(seen)-len(query):]...)
			}
		}
		return false
	}
	// The open link: its address, its picture's description, and whether its text is only the address.
	var address, picture string
	var bare, empty, after bool
	closeLink := func() bool {
		link, alt := address, picture
		address, picture = "", ""
		if empty && add([]byte(alt)) {
			return true
		}
		if link == "" || bare {
			return false
		}
		after = true
		return add([]byte(" ( " + link + " )"))
	}
	hidden := false
	for tokens := html.NewTokenizer(imapadapter.FullReader{Reader: page}); ; {
		switch kind := tokens.Next(); kind {
		case html.ErrorToken:
			return closeLink() || bytes.Contains(seen, []byte(query))
		case html.TextToken:
			if hidden {
				continue
			}
			text := tokens.Text()
			bare = empty && string(text) == address
			empty = empty && len(bytes.TrimSpace(text)) == 0
			if after && !bytes.HasPrefix(text, []byte(".")) && add([]byte(" ")) {
				return true
			}
			after = false
			if add(text) {
				return true
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, more := tokens.TagName()
			tag := atom.Lookup(name)
			hidden = kind == html.StartTagToken && (tag == atom.Style || tag == atom.Script)
			if addresses && tag == atom.A {
				if closeLink() {
					return true
				}
				bare, empty = false, kind == html.StartTagToken
			}
			if !inlineTags[tag] && add([]byte(" ")) {
				return true
			}
			for more {
				var key, value []byte
				key, value, more = tokens.TagAttr()
				k := string(key)
				if k != "href" && k != "alt" {
					continue
				}
				if strings.Contains(strings.Map(space, string(value)), query) {
					return true
				}
				switch {
				case !addresses:
				case k == "href" && tag == atom.A && kind == html.StartTagToken:
					address = strings.TrimPrefix(strings.TrimSpace(string(value)), "mailto:")
				case k == "alt" && tag == atom.Img && empty:
					picture = string(value)
				}
			}
		}
	}
}

// pageShowsBatch is how much text PageShows gathers before it looks for a match.
const pageShowsBatch = 32 << 10

// inlineTags don't end a word; any other tag, known or not, does.
var inlineTags = map[atom.Atom]bool{
	atom.A: true, atom.Abbr: true, atom.B: true, atom.Big: true, atom.Code: true, atom.Em: true, atom.Font: true, atom.I: true, atom.Mark: true,
	atom.S: true, atom.Small: true, atom.Span: true, atom.Strike: true, atom.Strong: true, atom.Sub: true, atom.Sup: true, atom.U: true, atom.Wbr: true,
}

// searchBatchBytes bounds one batched search fetch (a larger message
// comes alone).
const searchBatchBytes = 2 << 20

// searchBytesMax bounds what all searches of the process hold; a larger message takes all of it.
const searchBytesMax = 4 * searchBatchBytes

// searchFetched, when set by a test, sees every search body fetch.
var searchFetched func(ids []int64)

// searchBodies returns a reader of ids' bodies, asked for in ids' order;
// any other ID reads as absent. With object storage or shared_v2 it reads the
// next messages up to searchBatchBytes together (rawMany), so a search does not
// wait for one object after another; otherwise one message per call. A page
// never holds more than that, and take grants their size before they are read:
// one replaced by a larger one since is granted and read alone. A body that
// cannot be read is an error only when its message is reached: a page may be
// full before.
func (s *Store) searchBodies(ctx context.Context, folder string, ids []int64, sizes map[int64]int64, take func(int64) error) (body func(id int64) ([]byte, bool, error)) {
	var batch map[int64]bodyResult
	all := ids
	body = func(id int64) ([]byte, bool, error) {
		if r, ok := batch[id]; ok {
			delete(batch, id)
			if !errors.Is(r.err, errGrown) {
				return r.raw, true, r.err
			}
			// Replaced by a larger one since it was listed: it is read alone, and the rest
			// of its batch again after it.
			batch, sizes[id], ids = nil, aloneSize, all[slices.Index(all, id):]
		}
		if len(ids) == 0 || ids[0] != id {
			return nil, false, nil
		}
		n, total := 1, sizes[id]
		for (s.shared != nil || s.objects != nil) && n < len(ids) && total+sizes[ids[n]] <= searchBatchBytes {
			total += sizes[ids[n]]
			n++
		}
		if err := take(total); err != nil {
			return nil, false, err
		}
		if searchFetched != nil {
			searchFetched(ids[:n])
		}
		var err error
		if batch, err = s.rawMany(ctx, folder, ids[:n], mailmsg.MaxInboundMessageBytes, sizes); err != nil {
			return nil, false, err
		}
		ids = ids[n:]
		r, ok := batch[id]
		if errors.Is(r.err, errGrown) {
			return body(id)
		}
		delete(batch, id)
		return r.raw, ok, r.err
	}
	return body
}

// rawMany reads the live messages among ids in folder, each within limit and its size
// (errGrown), omitting missing ones, each other failure under its own ID; the shared_v2
// layout reads them in one query, and today's layout up to four at once when bodies may be
// objects.
func (s *Store) rawMany(ctx context.Context, folder string, ids []int64, limit int64, sizes map[int64]int64) (map[int64]bodyResult, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if s.shared != nil {
		return s.rawManyShared(ctx, folder, ids, limit, sizes)
	}
	out := make(map[int64]bodyResult, len(ids))
	read := s.readAhead(ctx, folder, ids, limit, sizes)
	for i, id := range ids {
		raw, err := read(i, searchBatchBytes)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		out[id] = bodyResult{raw, err}
	}
	return out, nil
}
func (c *Client) save(ctx context.Context, draft imapadapter.DraftMessage, folder string) error {
	if len(draft.To) == 0 {
		return errors.New("at least one TO recipient is required")
	}
	raw := draft.Raw
	if len(raw) == 0 {
		raw = mailmsg.Message{From: c.from, To: draft.To, CC: draft.CC, BCC: draft.BCC, Subject: draft.Subject, Body: draft.Body, Mode: draft.Mode, Attachments: draft.Attachments}.Build()
	}
	_, err := c.store.Append(ctx, folder, bytes.NewReader(raw), folder == "Drafts")
	return err
}
func (c *Client) SaveDraft(ctx context.Context, draft imapadapter.DraftMessage) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	return c.save(ctx, draft, "Drafts")
}

// AppendInbox adds a message KyPost wrote for the user (a notice) to their INBOX, unread.
func (c *Client) AppendInbox(ctx context.Context, raw []byte) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	_, err := c.store.Append(ctx, "INBOX", bytes.NewReader(raw), false)
	return err
}
func (c *Client) SaveSent(ctx context.Context, draft imapadapter.DraftMessage) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	return c.save(ctx, draft, "Sent")
}
func (c *Client) EnsureLabel(ctx context.Context, label string) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if err := imapadapter.ValidateKeyword(label); err != nil {
		return err
	}
	return c.store.ensureLabel(ctx, strings.TrimSpace(label))
}
func (c *Client) ListLabels(ctx context.Context) ([]string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	labels, err := c.store.labels(ctx)
	return imapadapter.ShownKeywords(labels), err
}
func (c *Client) ApplyLabel(ctx context.Context, id, label string) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if err := imapadapter.ValidateKeyword(label); err != nil {
		return err
	}
	uid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || uid <= 0 {
		return ErrNotFound
	}
	return c.store.editFlags(ctx, "", uid, nil, strings.TrimSpace(label), true)
}
func (c *Client) RemoveLabel(ctx context.Context, id, label string) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if err := imapadapter.ValidateKeyword(label); err != nil {
		return err
	}
	uid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || uid <= 0 {
		return ErrNotFound
	}
	return c.store.editFlags(ctx, "", uid, nil, strings.TrimSpace(label), false)
}
func (c *Client) ApplyInboxAction(ctx context.Context, id, action, folder, target string) error {
	return c.ApplyInboxActions(ctx, []string{id}, action, folder, target)[0]
}

// ApplyInboxActions admits once for the batch, then applies the action to each
// message; it returns one error per id, in order.
func (c *Client) ApplyInboxActions(ctx context.Context, ids []string, action, folder, target string) []error {
	defer runtime.KeepAlive(c)
	errs := make([]error, len(ids))
	if err := c.checkAccess(ctx); err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}
	for i, id := range ids {
		if errs[i] = ctx.Err(); errs[i] == nil {
			errs[i] = c.applyAction(ctx, id, action, folder, target)
		}
	}
	return errs
}

// applyAction requires an admitted batch.
func (c *Client) applyAction(ctx context.Context, id, action, folder, target string) error {
	folder, err := normalizeFolder(folder)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || uid <= 0 {
		return ErrNotFound
	}
	switch action {
	case "read", "unread":
		seen := action == "read"
		return c.store.editFlags(ctx, folder, uid, &seen, "", false)
	case "flag", "unflag":
		return c.store.setStarred(ctx, folder, uid, action == "flag")
	case "archive":
		m, err := c.store.metadata(ctx, folder, uid)
		if err != nil {
			return err
		}
		at, err := time.Parse(time.RFC3339, m.AtUTC)
		if err != nil {
			return err
		}
		target = fmt.Sprintf("Archive/%d", at.Year())
		if err = c.store.createFolder(ctx, "Archive", target); err != nil {
			return err
		}
	case "spam":
		target = "Junk"
	case "delete":
		if folder == "Trash" {
			return c.store.Delete(ctx, folder, uid)
		}
		target = "Trash"
	case "move":
		if strings.TrimSpace(target) == "" {
			return errors.New("target mailbox is required")
		}
		target, err = normalizeFolder(target)
		if err != nil {
			return err
		}
		// Create a missing target, as IMAP's move does; its parent must exist.
		parent := ""
		if i := strings.LastIndex(target, "/"); i > 0 {
			parent = target[:i]
		}
		if err = c.store.createFolder(ctx, parent, target); err != nil {
			return err
		}
	default:
		return errors.New("unsupported inbox action")
	}
	return c.store.Move(ctx, folder, uid, target)
}
func (c *Client) ListSubfolders(ctx context.Context, parent string) ([]string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	if parent != "" {
		var err error
		parent, err = normalizeFolder(parent)
		if err != nil {
			return nil, err
		}
	}
	folders, err := c.store.Folders(ctx)
	if err != nil {
		return nil, err
	}
	return ChildFolders(folders, parent), nil
}

// ChildFolders names the folders one level below parent, for an own and a shared mailbox alike.
// At the top, the inbox and Archive are left out (clients show both by themselves) and the
// inbox's own folders are listed.
func ChildFolders(folders []string, parent string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, folder := range folders {
		candidate := ""
		if parent == "" {
			if folder == "INBOX" || folder == "Archive" || strings.HasPrefix(folder, "Archive/") {
				continue
			}
			if strings.HasPrefix(folder, "INBOX/") {
				rest := strings.TrimPrefix(folder, "INBOX/")
				candidate = "INBOX/" + strings.Split(rest, "/")[0]
			} else {
				candidate = strings.Split(folder, "/")[0]
			}
		} else if strings.HasPrefix(folder, parent+"/") {
			candidate = parent + "/" + strings.Split(strings.TrimPrefix(folder, parent+"/"), "/")[0]
		}
		if candidate != "" && !seen[candidate] {
			out = append(out, candidate)
			seen[candidate] = true
		}
	}
	sort.Strings(out)
	return out
}
func leaf(name string) error {
	if strings.ContainsAny(name, "/.") {
		return imapadapter.ErrUnsafeMailbox
	}
	if err := imapadapter.ValidateMailboxName(name); err != nil {
		return err
	}
	if !validFolder(name) {
		return imapadapter.ErrUnsafeMailbox
	}
	return nil
}
func (c *Client) CreateFolder(ctx context.Context, parent, name string) (string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return "", err
	}
	parent = strings.TrimSpace(parent)
	name = strings.TrimSpace(name)
	if err := leaf(name); err != nil {
		return "", err
	}
	target := name
	if parent != "" {
		var err error
		parent, err = normalizeFolder(parent)
		if err != nil {
			return "", err
		}
		target = parent + "/" + name
	}
	if err := c.store.createFolder(ctx, parent, target); err != nil {
		return "", err
	}
	return target, nil
}
func (c *Client) RenameFolder(ctx context.Context, folder, name string) (string, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return "", err
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if err = leaf(name); err != nil {
		return "", err
	}
	i := strings.LastIndex(folder, "/")
	if i < 0 {
		return "", errors.New("folder must have a parent mailbox")
	}
	target := folder[:i+1] + name
	if target == folder {
		return folder, nil
	}
	return target, c.store.RenameFolder(ctx, folder, target)
}
func (c *Client) DeleteFolder(ctx context.Context, folder string) error {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return err
	}
	return c.store.deleteFolderToParent(ctx, folder)
}
