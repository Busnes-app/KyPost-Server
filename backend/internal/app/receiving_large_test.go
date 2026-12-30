//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// oneRequest is a connection that sends one request and keeps the answer.
type oneRequest struct {
	net.Conn
	io.Reader
	answer bytes.Buffer
}

func (c *oneRequest) Read(p []byte) (int, error)  { return c.Reader.Read(p) }
func (c *oneRequest) Write(p []byte) (int, error) { return c.answer.Write(p) }
func (c *oneRequest) SetDeadline(time.Time) error { return nil }

// send has r answer an accept of raw as delivery id, and returns the exit code and how many
// bytes of the message were not read.
func sendAccept(t *testing.T, r *receivingRuntime, id string, raw []byte) (code byte, unread int) {
	t.Helper()
	header, err := json.Marshal(receivingRequest{V: receivingProtocol, Args: []string{"accept", id, tlsSender}, Deadline: time.Now().Add(20 * time.Second).UnixNano(), Length: int64(len(raw))})
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.NewReader(raw)
	conn := &oneRequest{Reader: io.MultiReader(bytes.NewReader(append(header, '\n')), body)}
	r.answer(conn, receivingProtocol)
	if conn.answer.Len() != 1 {
		t.Fatalf("%s: answer %v", id, conn.answer.Bytes())
	}
	return conn.answer.Bytes()[0], body.Len()
}

func bindTo(t *testing.T, r *receivingRuntime, id string, to ...string) {
	t.Helper()
	for _, address := range to {
		if err := r.bind(t.Context(), id, tlsSender, address); err != nil {
			t.Fatal(err)
		}
	}
}

func arriving(filling string, size int) []byte {
	return []byte("From: " + tlsSender + "\r\nTo: one@example.test\r\nSubject: arriving\r\n\r\n" + strings.Repeat(filling, size/len(filling)) + "\r\n")
}

// A message there is no memory for is refused for now, with its bytes read off the connection;
// small mail is accepted meanwhile, and the same message later.
func TestLargeMailIsAcceptedWhenThereIsMemory(t *testing.T) {
	r, _ := importFixture(t, receivingOrgA, receivingOrgB)
	large := arriving("some words to read\r\n", 3<<20)
	lines := arriving("a\n", 1<<20-1<<10) // small, but takes as much as a large one
	for _, id := range []string{"large", "lines", "small"} {
		bindTo(t, r, id, "one@example.test")
	}
	release := holdLargeMail(t)
	for id, raw := range map[string][]byte{"large": large, "lines": lines} {
		if code, unread := sendAccept(t, r, id, raw); code != 1 || unread != 0 {
			t.Errorf("%s without memory: code %d, %d bytes unread", id, code, unread)
		}
		if s := stateOf(t, r, receivingGateway, id); s != "staged" {
			t.Errorf("%s without memory is %s", id, s)
		}
	}
	if code, _ := sendAccept(t, r, "small", arriving("some words\r\n", 1<<10)); code != 0 {
		t.Errorf("small mail beside it: code %d", code)
	}
	release()
	for id, raw := range map[string][]byte{"large": large, "lines": lines} {
		if code, _ := sendAccept(t, r, id, raw); code != 0 {
			t.Errorf("%s with memory: code %d", id, code)
		}
	}
	if len(largeReceiving) != 0 {
		t.Errorf("%d places are still taken", len(largeReceiving))
	}
}

// Large messages leave handlers free for small mail: one more than their places is refused at once.
func TestLargeMailLeavesHandlersForSmallMail(t *testing.T) {
	r, _ := importFixture(t, receivingOrgA, receivingOrgB)
	bindTo(t, r, "large", "one@example.test")
	bindTo(t, r, "small", "one@example.test")
	for range receivingLargeHandlers {
		largeReceiving <- struct{}{}
	}
	start := time.Now()
	code, unread := sendAccept(t, r, "large", arriving("some words\r\n", 3<<20))
	if took := time.Since(start); code != 1 || unread != 0 || took > 2*time.Second {
		t.Errorf("large mail without a place: code %d, %d bytes unread, after %v", code, unread, took)
	}
	if code, _ := sendAccept(t, r, "small", arriving("some words\r\n", 1<<10)); code != 0 {
		t.Errorf("small mail beside it: code %d", code)
	}
	for range receivingLargeHandlers {
		<-largeReceiving
	}
	if code, _ := sendAccept(t, r, "unknown", arriving("some words\r\n", 3<<20)); code != 1 {
		t.Errorf("a delivery nobody knows: code %d", code)
	}
	if len(largeReceiving) != 0 {
		t.Errorf("%d places are still taken", len(largeReceiving))
	}
}

// Sealed copies that wait in a file are stored byte for byte, each for its own mailbox, and the
// file has no name.
func TestSealedCopiesWaitInAFile(t *testing.T) {
	temp := t.TempDir()
	id, err := pgpmailtest.GenerateIdentity("One", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	sealed := map[string][]byte{}
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if owner.Subject != "one" {
			return raw, nil, func() {}, nil // no usable key
		}
		out, err := pgpmail.EncryptStoredMIME(raw, id.ArmoredPublicKey)
		sealed[owner.Mailbox] = out
		return out, nil, func() {}, err
	}))
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	t.Setenv("TMPDIR", temp)

	current := map[string]sso.NativeAssignment{}
	for _, u := range created {
		a := assignment(t, r, u)
		current[a.Owner.Mailbox] = a
	}
	noise := make([]byte, 3<<20)
	_, _ = rand.Read(noise)
	inMemory := func(current map[string]sso.NativeAssignment) (size int) {
		var spill copySpill
		defer spill.close()
		copies, err := r.sealCopies(t.Context(), "d", noise, current, nil, &spill)
		if err != nil || len(copies) != len(current) {
			t.Fatalf("%d copies, %v", len(copies), err)
		}
		for m, c := range copies {
			if ingress.CopySize(c) < 3<<20 {
				t.Errorf("the copy of %s has %d bytes", m, ingress.CopySize(c))
			}
			size += len(c.Raw)
		}
		return size
	}
	if n := inMemory(current); int64(n) > spillAbove {
		t.Errorf("two copies hold %d bytes in memory", n)
	}
	t.Setenv("TMPDIR", filepath.Join(temp, "none"))
	if n := inMemory(current); n < 6<<20 {
		t.Errorf("without a file two copies hold %d bytes", n)
	}
	if !unspilled.TryAcquire(unspilledMax) {
		t.Fatal("copies that are gone still count")
	}
	var spill copySpill
	if _, err := r.sealCopies(t.Context(), "d", noise, current, nil, &spill); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Errorf("without a file and without memory: %v", err)
	}
	spill.close()
	unspilled.Release(unspilledMax)
	t.Setenv("TMPDIR", temp)
	delete(current, assignment(t, r, created[1]).Owner.Mailbox)
	if n := inMemory(current); n < 3<<20 {
		t.Errorf("a single copy left memory: %d bytes", n)
	}

	var long strings.Builder
	for i := 0; long.Len() < 3<<20; i++ {
		fmt.Fprintf(&long, "%x\r\n", i*i*2654435761)
	}
	bindTo(t, r, "both", "one@example.test", "two@example.test")
	if code, _ := sendAccept(t, r, "both", arriving(long.String(), long.Len())); code != 0 {
		t.Fatalf("code %d", code)
	}
	if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
	d, err := r.holding.Get(t.Context(), receivingGateway, "both")
	if err != nil || len(d.Copies) != 2 {
		t.Fatalf("%d copies, %v", len(d.Copies), err)
	}
	one := assignment(t, r, created[0]).Owner.Mailbox
	if c := d.Copies[one]; c.Kind != ingress.CopyOwner || !bytes.Equal(c.Raw, sealed[one]) {
		t.Errorf("one's copy of %d bytes isn't what was sealed (%d)", len(c.Raw), len(sealed[one]))
	}
	pass(t, r, "w")
	if s := stateOf(t, r, receivingGateway, "both"); s != "archived" {
		t.Errorf("delivery is %s", s)
	}
	if got := inbox(t, r, created[1]); len(got) != 1 || got[0] != "arriving" {
		t.Errorf("two's inbox %v", got)
	}
}
