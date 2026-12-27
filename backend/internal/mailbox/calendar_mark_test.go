package mailbox

import (
	"bytes"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// That a mail was searched for its calendar part when it arrived stays with the stored message,
// whatever else is filed or changed, and nobody sees it as a label.
func TestCalendarLookedStaysWithTheMessage(t *testing.T) {
	ctx := t.Context()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	client, err := NewClient(s, "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	find := func(id int64) Message {
		t.Helper()
		list, err := s.List(ctx, "INBOX", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		at := slices.IndexFunc(list, func(m Message) bool { return m.ID == id })
		if at < 0 {
			t.Fatalf("message %d is gone", id)
		}
		return list[at]
	}
	take := func(delivery string, looked bool, v *Verdict) (int64, Message) {
		t.Helper()
		ctx := ctx
		if v != nil {
			ctx = WithVerdicts(ctx, map[Owner]Verdict{testOwner: *v})
		}
		id, err := s.Import(ctx, Receipt{Gateway: LocalDeliveryGateway, Delivery: delivery, Sender: "a@example.test", CopyDigest: hashIncoming([]byte(delivery)),
			Recipients: []Recipient{{Address: "alice@example.test", Generation: 1}}, CalendarLooked: looked}, bytes.NewReader([]byte("From: a@example.test\r\nSubject: "+delivery+"\r\n\r\nx\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		return id, find(id)
	}
	id, m := take("looked", true, nil)
	if !imapadapter.CalendarLooked(client, m.Labels) || len(imapadapter.ShownKeywords(m.Labels)) != 0 {
		t.Fatalf("labels %v", m.Labels)
	}
	if err := client.ApplyLabel(ctx, strconv.FormatInt(id, 10), "Work"); err != nil {
		t.Fatal(err)
	}
	if got := find(id); !imapadapter.CalendarLooked(client, got.Labels) || !slices.Equal(imapadapter.ShownKeywords(got.Labels), []string{"Work"}) {
		t.Fatal("a label of the user took the mark away", got.Labels)
	}
	if _, m = take("not-looked", false, nil); len(m.Labels) != 0 {
		t.Fatalf("labels %v", m.Labels)
	}
	id, m = take("sorted", true, &Verdict{Label: "Primary", Labels: []string{"Primary"}, Hosted: true})
	if !imapadapter.CalendarLooked(client, m.Labels) || !slices.Equal(imapadapter.ShownKeywords(m.Labels), []string{"Primary"}) {
		t.Fatalf("sorted at arrival: labels %v", m.Labels)
	}
	if _, found, err := client.ImportVerdict(ctx, id); err != nil || !found {
		t.Fatal(found, err)
	}
	if labels, err := client.ListLabels(ctx); err != nil || slices.Contains(labels, imapadapter.CalendarKeyword) {
		t.Fatal("offered as a label", labels, err)
	}
}
