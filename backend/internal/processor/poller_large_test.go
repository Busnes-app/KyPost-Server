package processor

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// busyMail has no memory for message 1 the first busy times it is asked for.
type busyMail struct {
	*noopMailClient
	raw    map[int][]byte
	fields map[int][]string
	busy   int
	reads  map[int]int
	labels map[string][]string
	saved  int
}

func (b *busyMail) FetchRawMessage(_ context.Context, _ string, uid int) ([]byte, error) {
	b.reads[uid]++
	if uid == 1 && b.reads[uid] <= b.busy {
		return nil, imapadapter.ErrOpenBusy
	}
	return b.raw[uid], nil
}

func (b *busyMail) FetchHeaderFields(_ context.Context, _ string, uids []int, _ ...string) (map[int][]string, error) {
	return b.fields, nil
}

func (b *busyMail) ApplyLabel(_ context.Context, id, label string) error {
	b.labels[id] = append(b.labels[id], label)
	return nil
}

func (b *busyMail) SaveSent(context.Context, imapadapter.DraftMessage) error {
	b.saved++
	return nil
}

// A new message there is no memory for keeps what is done once for each message for the next
// pass, and the mail behind it goes on.
func TestBusyMessageIsHandledByTheNextPass(t *testing.T) {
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
	mail := &busyMail{noopMailClient: &noopMailClient{}, busy: 1, reads: map[int]int{}, labels: map[string][]string{},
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
	if len(mail.labels["1"]) != 0 || harvested() || len(calendar.bodies) != 0 || len(h.sent) != 0 || mail.reads[1] != 1 {
		t.Fatalf("busy: labels %v, harvested %v, forwarded %d, answered %d, %d reads", mail.labels, harvested(), len(calendar.bodies), len(h.sent), mail.reads[1])
	}

	res = p.processBatch(t.Context(), uc, messages, nil, false, nil)
	if len(res.deferredIDs) != 0 || res.processed != 1 || len(mail.labels["1"]) == 0 {
		t.Fatalf("next pass: %+v, labels %v", res, mail.labels)
	}
	if !harvested() || len(calendar.bodies) != 1 || len(h.sent) != 1 || mail.reads[1] != 2 {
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

// Headers there is no memory for are not taken for missing ones.
func TestBusyHeadersHoldTheMessages(t *testing.T) {
	p, _ := newTickTestPoller(t, nil)
	uc := userCtx{id: "u1", mail: busyHeaders{&noopMailClient{}}}
	if _, err := p.loadBatchHeaders(t.Context(), &uc, []imapadapter.Message{{ID: "1"}}); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("got %v", err)
	}
}

type busyHeaders struct{ *noopMailClient }

func (busyHeaders) FetchHeaderFields(context.Context, string, []int, ...string) (map[int][]string, error) {
	return nil, imapadapter.ErrOpenBusy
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
