package processor

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
)

// busyMail has no memory for message 1 the first busy times it is asked for, nor for its header
// the first busyHeader times.
type busyMail struct {
	*noopMailClient
	raw              map[int][]byte
	fields           map[int][]string
	busy, busyHeader int
	reads            map[int]int
	labels           map[string][]string
	saved            int
}

func (b *busyMail) FetchRawMessage(_ context.Context, _ string, uid int) ([]byte, error) {
	b.reads[uid]++
	if uid == 1 && b.reads[uid] <= b.busy {
		return nil, imapadapter.ErrOpenBusy
	}
	return b.raw[uid], nil
}

func (b *busyMail) FetchHeaderFields(_ context.Context, _ string, uids []int, _ ...string) (map[int][]string, error) {
	out := map[int][]string{}
	var err error
	for _, uid := range uids {
		if uid == 1 && b.busyHeader > 0 {
			b.busyHeader--
			err = imapadapter.ErrOpenBusy
			continue
		}
		out[uid] = b.fields[uid]
	}
	return out, err
}

func (b *busyMail) ApplyLabel(_ context.Context, id, label string) error {
	b.labels[id] = append(b.labels[id], label)
	return nil
}

func (b *busyMail) ApplyInboxAction(_ context.Context, id, action, _, _ string) error {
	return b.ApplyLabel(context.Background(), id, action)
}

func (b *busyMail) SaveSent(context.Context, imapadapter.DraftMessage) error {
	b.saved++
	return nil
}

// A new message there is no memory for keeps what is done once for each message for the next
// pass, and the mail behind it goes on.
func TestBusyMessageIsHandledByTheNextPass(t *testing.T) {
	t.Run("message", func(t *testing.T) { busyMessageIsHandledByTheNextPass(t, 1, 0) })
	t.Run("key header", func(t *testing.T) { busyMessageIsHandledByTheNextPass(t, 0, 1) })
}

func busyMessageIsHandledByTheNextPass(t *testing.T, busy, busyHeader int) {
	h := newOOOHarness(t)
	h.member = true
	p := h.p
	forward, calendar := newForwardPoller(t)
	p.itip = forward.itip
	p.contactsStores = map[string]*contacts.Store{}
	previous := verifyAutocryptDKIM
	verifyAutocryptDKIM = func([]byte, string) bool { return true }
	t.Cleanup(func() { verifyAutocryptDKIM = previous })

	raw := append([]byte("Date: "+time.Now().Format(time.RFC1123Z)+"\r\nMessage-ID: <m1@example.com>\r\n"), inviteMail("alice@example.com", forwardICS)...)
	mail := &busyMail{noopMailClient: &noopMailClient{}, busy: busy, busyHeader: busyHeader, reads: map[int]int{}, labels: map[string][]string{},
		raw:    map[int][]byte{1: raw, 2: []byte("From: carol@example.net\r\n\r\nsmall\r\n")},
		fields: map[int][]string{1: {"Autocrypt: " + autocryptHeaderFor(t, "Alice", "alice@example.com"), "From: alice@example.com"}}}
	uc := h.ctx(t, oooOn())
	uc.mail, uc.kycalSub, uc.kycalIssuer = mail, "sub-1", "https://id.example.com"
	messages := []imapadapter.Message{{ID: "1", Sender: "alice@example.com", Subject: "Planning", HasAttachments: true}, {ID: "2", Sender: "carol@example.net", Subject: "Small"}}
	harvested := func() bool {
		store, err := p.userContactsStore(h.userID)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := must2(findContactByEmail(store, "alice@example.com"))
		return ok
	}

	res := p.processBatch(t.Context(), uc, messages, nil, false, nil)
	if !slices.Equal(res.deferredIDs, []string{"1"}) || res.processed != 1 || res.failed != 0 || len(mail.labels["2"]) == 0 {
		t.Fatalf("busy: %+v, labels %v", res, mail.labels)
	}
	if len(mail.labels["1"]) != 0 || harvested() || len(calendar.bodies) != 0 || len(h.sent) != 0 || mail.reads[1] != busy {
		t.Fatalf("busy: labels %v, harvested %v, forwarded %d, answered %d, %d reads", mail.labels, harvested(), len(calendar.bodies), len(h.sent), mail.reads[1])
	}

	res = p.processBatch(t.Context(), uc, messages, nil, false, nil)
	if len(res.deferredIDs) != 0 || res.processed != 1 || len(mail.labels["1"]) == 0 {
		t.Fatalf("next pass: %+v, labels %v", res, mail.labels)
	}
	if !harvested() || len(calendar.bodies) != 1 || len(h.sent) != 1 || mail.reads[1] != busy+1 {
		t.Fatalf("next pass: harvested %v, forwarded %d, answered %d, %d reads", harvested(), len(calendar.bodies), len(h.sent), mail.reads[1])
	}
}

// Without the memory to check who signed it, a message is neither flagged nor finished. One
// flagged by the pass that deferred it still gets no automatic reply.
func TestBusyMessageIsNotFlaggedUnchecked(t *testing.T) {
	withDKIMResult(t, true)
	h := newOOOHarness(t)
	h.member = true
	mail := &busyMail{noopMailClient: &noopMailClient{}, busy: 1, reads: map[int]int{}, labels: map[string][]string{},
		raw: map[int][]byte{1: []byte("From: bob@x.test\r\n\r\nnotice\r\n"), 2: []byte("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" + oooBase + "\r\nhello\r\n")}}
	uc := h.ctx(t, oooOn())
	uc.mail = mail
	own := []imapadapter.Message{{ID: "1", Sender: "bob@x.test", Subject: "Notice", Body: phishingBody}}
	for pass, deferred := range []int{1, 0} {
		res := h.p.processBatch(t.Context(), uc, own, nil, false, nil)
		if len(res.deferredIDs) != deferred || res.processed != 1-deferred || slices.Contains(mail.labels["1"], phishKeyword) {
			t.Fatalf("pass %d: %+v, labels %v", pass+1, res, mail.labels)
		}
	}
	flagged := []imapadapter.Message{{ID: "2", Sender: "alice@example.com", Subject: "Hello", Body: phishingBody, Keywords: []string{phishKeyword}}}
	if res := h.p.processBatch(t.Context(), uc, flagged, nil, false, nil); res.processed != 1 || len(h.sent) != 0 {
		t.Fatalf("flagged before: %+v, %d replies", res, len(h.sent))
	}
}

// A message listed without its text is not judged by its envelope, though there is memory again.
func TestBusyMessageIsNotJudgedUnread(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	mail := &busyMail{noopMailClient: &noopMailClient{}, reads: map[int]int{}, labels: map[string][]string{},
		raw: map[int][]byte{1: []byte("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" + oooBase + "\r\nhello\r\n")}}
	uc := h.ctx(t, oooOn())
	uc.mail = mail
	res := h.p.processBatch(t.Context(), uc, []imapadapter.Message{{ID: "1", Sender: "alice@example.com", Subject: "Lunch?", Busy: true}}, nil, false, nil)
	if !slices.Equal(res.deferredIDs, []string{"1"}) || res.busy != 1 || len(mail.labels) != 0 || len(mail.reads) != 0 || len(h.sent) != 0 {
		t.Fatalf("%+v, labels %v, %d replies", res, mail.labels, len(h.sent))
	}
}

// A message there is no memory to encrypt waits too, and is no failure.
func TestBusyMessageIsEncryptedLater(t *testing.T) {
	p, uc, mail := incomingPollerForTest(t)
	mail.prepareErr = imapadapter.ErrOpenBusy
	res := p.processBatch(t.Context(), uc, []imapadapter.Message{{ID: "7", Sender: "bob@example.com", Subject: "secret subject", Body: "secret body"}}, nil, false, nil)
	if !slices.Equal(res.deferredIDs, []string{"7"}) || res.busy != 1 || res.failed != 0 || res.ledgerErr != nil || mail.prepared != 1 || mail.calls != 0 {
		t.Fatalf("%+v, prepared %d, replaced %d", res, mail.prepared, mail.calls)
	}
}

// Without the headers a rule tests, that message alone waits: no reply is sent before the rule
// has decided. Without such a rule nothing waits for them.
func TestBusyHeadersHoldOnlyTheirMessage(t *testing.T) {
	h := newOOOHarness(t)
	h.member = true
	h.p.contactsStores = map[string]*contacts.Store{}
	date := "Date: " + time.Now().Format(time.RFC1123Z) + "\r\n"
	mail := &busyMail{noopMailClient: &noopMailClient{}, reads: map[int]int{}, labels: map[string][]string{},
		raw: map[int][]byte{1: []byte(date + oooBase + "\r\nhello\r\n"), 2: []byte("From: carol@example.net\r\n\r\nsmall\r\n")}, fields: map[int][]string{1: {"X-Bulk: yes"}, 2: {"X-Bulk: no"}}}
	messages := []imapadapter.Message{{ID: "1", Sender: "alice@example.com", Subject: "Lunch?"}, {ID: "2", Sender: "carol@example.net", Subject: "Small"}}
	toJunk := []rules.Rule{{Name: "bulk", Enabled: true, Match: rules.MatchGroup{Op: "anyof", Conditions: []rules.Condition{{Field: "header", Header: "X-Bulk", Comparator: "is", Value: "yes"}}},
		Actions: []rules.Action{{Type: "spam"}}}}
	for name, c := range map[string]struct {
		ooo      config.OutOfOffice
		rules    []rules.Rule
		deferred []string
		replies  int
	}{
		"rule and reply": {ooo: oooOn(), rules: toJunk, deferred: []string{"1"}},
		"rule":           {rules: toJunk, deferred: []string{"1"}},
		"no rule":        {ooo: oooOn(), replies: 1},
	} {
		t.Run(name, func(t *testing.T) {
			h.store, h.sent, mail.busyHeader = nil, nil, 1
			clear(mail.labels)
			uc := h.ctx(t, c.ooo)
			uc.mail, uc.rules = mail, c.rules
			pass := func() tickResult {
				needed, err := h.p.loadBatchHeaders(t.Context(), &uc, messages)
				if err != nil {
					t.Fatal(err)
				}
				return h.p.processBatch(t.Context(), uc, messages, nil, needed, err)
			}
			res := pass()
			if !slices.Equal(res.deferredIDs, c.deferred) || res.busy != len(c.deferred) || res.failed != 0 || res.ledgerErr != nil || res.processed != 2-len(c.deferred) {
				t.Fatalf("busy: %+v", res)
			}
			if len(mail.labels["2"]) == 0 || len(h.sent) != c.replies {
				t.Fatalf("busy: labels %v, %d replies", mail.labels, len(h.sent))
			}
			res = pass()
			if len(res.deferredIDs) != 0 || res.processed != len(c.deferred) || len(h.sent) != c.replies {
				t.Fatalf("next pass: %+v, %d replies", res, len(h.sent))
			}
			if slices.Contains(mail.labels["1"], "spam") != (c.rules != nil) {
				t.Fatalf("the rule did not decide: labels %v", mail.labels)
			}
		})
	}
}

// labelling runs then when a message gets its label.
type labelling struct {
	*mailbox.Client
	then func(id string)
}

func (l labelling) ApplyLabel(ctx context.Context, id, label string) error {
	l.then(id)
	return l.Client.ApplyLabel(ctx, id, label)
}

// The account of newTickTestPoller has no native mailbox.
func (labelling) MailSourceIdentity() string { return "imap" }

// While new mail is sorted, only its texts keep memory from others, and nothing does afterwards.
func TestTickHoldsOnlyTextsWhileItSorts(t *testing.T) {
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "tick-sub", Mailbox: "tick"}
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 8 << 20, PayloadBytes: 40 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	attached := "From: bob@example.com\r\nTo: alice@example.com\r\nSubject: large\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\ntext\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n" + strings.Repeat("some bytes\r\n", 3<<20/12) + "--b--\r\n"
	var want, labelled []string
	for _, delivery := range []string{"one", "two"} {
		id, err := store.Import(t.Context(), mailbox.Receipt{Gateway: "maddy", Delivery: delivery, Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, bytes.NewReader([]byte(attached)))
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, strconv.FormatInt(id, 10))
	}
	mail := labelling{Client: client, then: func(id string) {
		labelled = append(labelled, id)
		// Nearly all that one person may have.
		_, done, err := mailbox.Importing(context.Background(), owner, 11<<20)
		if err != nil {
			t.Errorf("message %s keeps its memory while it is sorted: %v", id, err)
			return
		}
		done()
	}}
	p, u := newTickTestPoller(t, mail)
	if err := p.tickUser(u, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(labelled, want) {
		t.Fatalf("labelled %v, want %v", labelled, want)
	}
	_, done, err := mailbox.Importing(t.Context(), owner, 25<<20)
	if err != nil {
		t.Fatalf("after the pass: %v", err)
	}
	done()
}

// A message there is no memory for keeps no other mail waiting, however much there is, and is
// handled once there is some.
func TestTickGoesOnBehindBusyMessages(t *testing.T) {
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "tick-sub", Mailbox: "tick"}
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 8 << 20, PayloadBytes: 40 << 20, Records: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	const small = 250 // more than one page
	var smalls, larges []string
	for i := range small + 2 {
		text, to := "text\r\n", &smalls
		if i == 0 || i == small {
			text, to = strings.Repeat("some words\r\n", 2<<20/12), &larges
		}
		id, err := store.Import(t.Context(), mailbox.Receipt{Gateway: "maddy", Delivery: strconv.Itoa(i), Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}},
			strings.NewReader("From: bob@example.com\r\nTo: alice@example.com\r\nSubject: new\r\n\r\n"+text))
		if err != nil {
			t.Fatal(err)
		}
		*to = append(*to, strconv.FormatInt(id, 10))
	}
	var labelled []string
	var waits time.Duration // of 5 s each; what is between two messages counts, so a slow machine doesn't
	var last time.Time
	labels := func() {
		waits += time.Since(last) / (5 * time.Second)
		last = time.Now()
	}
	p, u := newTickTestPoller(t, labelling{Client: client, then: func(id string) {
		labelled = append(labelled, id)
		labels()
	}})

	_, release, err := mailbox.Importing(t.Context(), owner, 25<<20) // all that this person may have
	if err != nil {
		t.Fatal(err)
	}
	last = time.Now()
	left, err := p.passMailbox(u, "", time.Now())
	labels()
	if err != nil || left != passWaiting {
		t.Fatalf("busy: %v, %v", left, err)
	}
	if waits > 1 {
		t.Errorf("waited for memory %d times, want once", waits)
	}
	if !slices.Equal(labelled, smalls) {
		t.Fatalf("busy: labelled %v, want %v", labelled, smalls)
	}
	first, _ := strconv.Atoi(larges[0])
	if at, _ := strconv.Atoi(checkpointOf(t, p.stores[u.ID])); at >= first {
		t.Fatalf("the checkpoint %d is past message %d", at, first)
	}
	cached := func() (n int) {
		t.Helper()
		rows, err := p.mailCaches[u.ID].ByUID("INBOX")
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range larges {
			uid, _ := strconv.Atoi(id)
			if _, ok := rows[uid]; ok {
				n++
			}
		}
		return n
	}
	if n := cached(); n != 0 {
		t.Fatalf("%d messages are in the cache without their text", n)
	}

	release()
	labelled = nil
	if left, err = p.passMailbox(u, "", time.Now()); err != nil || left != passMore {
		t.Fatalf("next pass: %v, %v", left, err)
	}
	if _, err = p.passMailbox(u, "", time.Now()); err != nil || !slices.Equal(labelled, larges) {
		t.Fatalf("next pass: labelled %v, want %v, %v", labelled, larges, err)
	}
	if n := cached(); n != len(larges) {
		t.Fatalf("%d large messages are in the cache", n)
	}
}

// A pass keeps the headers of its page for the rules, so a page of long ones is short, and a large
// message gives back all but them.
func TestPagesOfLongHeadersAreShort(t *testing.T) {
	owner := mailbox.Owner{Issuer: "https://identity.example.test", Subject: "tick-sub", Mailbox: "tick"}
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), owner, mailbox.Limits{MessageBytes: 8 << 20, PayloadBytes: 40 << 20, Records: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	p, u := newTickTestPoller(t, client)
	const count, lines = 4, imapadapter.MaxHeader / 5
	raw := "From: bob@example.com\r\nTo: alice@example.com\r\nSubject: new\r\n" + strings.Repeat("X:\r\n", lines) + "\r\ntext\r\n"
	for i := range count {
		if _, err := store.Import(t.Context(), mailbox.Receipt{Gateway: "maddy", Delivery: strconv.Itoa(i), Sender: "bob@example.com", Recipients: []mailbox.Recipient{{Address: "alice@example.com", Generation: 1}}}, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, done := mailbox.Passing(t.Context())
	defer done()
	uc := userCtx{id: u.ID, mail: client, rules: []rules.Rule{{Name: "x", Enabled: true, Match: rules.MatchGroup{Op: "anyof", Conditions: []rules.Condition{{Field: "header", Header: "X", Comparator: "is", Value: "yes"}}}, Actions: []rules.Action{{Type: "spam"}}}}}
	checkpoint := ""
	for i := range count {
		messages, next, err := client.ListUnreadInbox(ctx, checkpoint)
		if err != nil || len(messages) != 1 || messages[0].ParseError {
			t.Fatalf("page %d: %d messages, %v", i, len(messages), err)
		}
		if _, err := p.loadBatchHeaders(ctx, &uc, messages); err != nil {
			t.Fatal(err)
		}
		if kept := keptBytes(messages, uc.headers); kept < lines*imapadapter.HeaderLineRoom || kept > imapadapter.HeaderRoom([]byte(raw)) {
			t.Fatalf("page %d keeps %d bytes", i, kept)
		}
		checkpoint = next
	}
	if messages, _, err := client.ListUnreadInbox(ctx, checkpoint); err != nil || len(messages) != 0 {
		t.Fatalf("after the last page: %d messages, %v", len(messages), err)
	}
}
