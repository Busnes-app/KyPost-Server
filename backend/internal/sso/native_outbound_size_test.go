package sso

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Mail that a recipient's mailbox here would never take is refused before it is stored; what
// it takes, and what nobody can tell about, isn't.
func TestMailThatNeverFitsIsRefusedAtOnce(t *testing.T) {
	small := nativeLimits
	defer func() { nativeLimits = small }()
	nativeLimits.MessageBytes, nativeLimits.PayloadBytes = 8<<20, 64<<20
	const limit = 2 << 20
	fx := newLocalPairFixture(t, mailbox.Limits{MessageBytes: limit, PayloadBytes: 64 << 20, Records: 100})
	job := func(size int, to ...string) mailbox.OutboundJob {
		raw := makeRaw("alice@example.test", to[0], "s", strings.Repeat("a line of it\r\n", size/14))
		return mailbox.OutboundJob{From: "alice@example.test", Sent: raw, Deliveries: []mailbox.OutboundDelivery{{Recipients: to, Raw: raw, Local: true}}}
	}
	check := func(what string, j mailbox.OutboundJob, refused string) {
		t.Helper()
		err := fx.sender.CheckSize(t.Context(), j)
		var large *TooLargeError
		if errors.As(err, &large) != (refused != "") || large != nil && (large.Recipient != refused || !errors.Is(err, mailmsg.ErrMessageTooLarge)) {
			t.Errorf("%s: %v", what, err)
		}
	}
	const nearly = limit - limit/8
	check("over the limit", job(limit+1<<10, "bob@example.test"), "bob@example.test")
	check("over it, with a tag", job(limit+1<<10, "alice@example.test", "Bob+tag@example.test"), "Bob+tag@example.test")
	check("under it, stored as received", job(nearly, "bob@example.test"), "")
	check("nobody here", job(limit+1<<10, "nobody@example.test", "x@outside.test"), "")

	var sealErr error
	defer mailbox.InstallSeal(func(_ context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if owner.Mailbox == fx.bobBox.Owner.Mailbox && sealErr == nil {
			raw = append([]byte("sealed "), raw...)
		}
		return raw, nil, func() {}, sealErr
	})()
	check("under it, stored encrypted", job(nearly, "bob@example.test"), "bob@example.test")
	check("small enough encrypted", job(limit*2/3, "bob@example.test"), "")
	check("a mailbox without a key", job(nearly, "alice@example.test"), "")
	sealErr = errors.New("no answer about the key")
	check("nobody can tell", job(nearly, "bob@example.test"), "")
	sealErr = nil

	// Both ways to queue ask, and keep nothing of it.
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.sender.Queue(t.Context(), fx.alice.ID, id, job(nearly, "bob@example.test")); !errors.As(err, new(*TooLargeError)) {
		t.Error("queued:", err)
	}
	first, err := fx.sender.Send(t.Context(), fx.alice.ID, id, job(nearly, "bob@example.test"))
	if !errors.As(err, new(*TooLargeError)) || !first.NotStored {
		t.Errorf("sent: %+v %v", first, err)
	}
	if statuses, _, err := fx.sender.Status(t.Context(), fx.alice.ID, id); len(statuses) != 0 {
		t.Error("stored:", statuses, err)
	}
	if bytes.Contains([]byte((&TooLargeError{Recipient: "b", Fits: 18 << 20}).Error()), []byte("about 13 MB")) == false {
		t.Error((&TooLargeError{Recipient: "b", Fits: 18 << 20}).Error())
	}
}

// Without memory for it a large message isn't stored, and the sender hears so; small mail goes on.
func TestSendWithoutMemoryStoresNothing(t *testing.T) {
	small := nativeLimits
	defer func() { nativeLimits = small }()
	nativeLimits.MessageBytes, nativeLimits.PayloadBytes = 8<<20, 64<<20
	fx := newLocalPairFixture(t, nativeLimits)
	defer mailbox.SendBusyForTest()()
	for size, busy := range map[int]bool{100: false, 2 << 20: true} {
		raw := makeRaw("alice@example.test", "bob@example.test", "s", strings.Repeat("a line of it\r\n", size/14))
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		first, err := fx.sender.Send(t.Context(), fx.alice.ID, id, mailbox.OutboundJob{From: "alice@example.test", Sent: raw,
			Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw, Local: true}}})
		statuses, _, _ := fx.sender.Status(t.Context(), fx.alice.ID, id)
		if busy != Temporary(err) || busy != first.NotStored || busy != (len(statuses) == 0) || busy == first.Accepted {
			t.Errorf("%d bytes: %+v %v, %v", size, first, err, statuses)
		}
	}
}
