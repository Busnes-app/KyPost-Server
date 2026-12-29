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
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// busyRaws answers busy to its first requests for a raw message.
type busyRaws struct {
	noopMailClient
	busy, asked int
}

func (b *busyRaws) FetchRawMessage(context.Context, string, int) ([]byte, error) {
	if b.asked++; b.asked <= b.busy {
		return nil, imapadapter.ErrOpenBusy
	}
	return []byte("raw"), nil
}

// What is done once for a new message waits longer for the memory of a large one, not forever.
func TestRawMessageAsksAgain(t *testing.T) {
	for _, c := range []struct {
		busy, asked int
		raw         string
	}{{0, 1, "raw"}, {openTries - 1, openTries, "raw"}, {openTries, openTries, ""}} {
		mail := &busyRaws{busy: c.busy}
		if raw, err := rawMessage(t.Context(), userCtx{mail: mail}, 1); string(raw) != c.raw || (err == nil) != (c.raw != "") || mail.asked != c.asked {
			t.Errorf("busy %d times: %q, %v after %d", c.busy, raw, err, mail.asked)
		}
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
