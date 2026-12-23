package ingress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A message whose acceptance is stored, but whose commit brought no answer, is accepted: told
// "later", its server would send it again under another ID.
func TestAcceptedWithoutAnAnswer(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	route := Route{Address: "alice@example.test", Issuer: "https://id.test", Subject: "alice", Mailbox: "m1", Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}
	for _, err := range []error{s.SetRoute(t.Context(), route), s.Bind(t.Context(), "maddy", "d1", "a@outside.test", route.Address)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	arm(1)
	if err := s.Accept(t.Context(), "maddy", "d1", "a@outside.test", strings.NewReader("Subject: s\r\n\r\nbody\r\n")); err != nil {
		t.Errorf("stored, and answered with %v", err)
	}
	if cut() != 1 {
		t.Fatalf("%d commits lost their answer, want 1", cut())
	}
	if d, err := s.Get(t.Context(), "maddy", "d1"); err != nil || d.State != "pending" || !strings.Contains(string(d.Raw), "body") {
		t.Fatalf("%q %q %v", d.State, d.Raw, err)
	}
}

// Another acceptance of the same message, with other copies, is not this one: its commit never
// happened, so it has failed.
func TestLostAcceptanceIsNotAnothers(t *testing.T) {
	interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	route := Route{Address: "alice@example.test", Issuer: "https://id.test", Subject: "alice", Mailbox: "m1", Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}
	for _, err := range []error{s.SetRoute(t.Context(), route), s.Bind(t.Context(), "maddy", "d1", "a@outside.test", route.Address)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	accept := func(copy string) error {
		return s.AcceptSealed(t.Context(), "maddy", "d1", "a@outside.test", []byte("Subject: s\r\n\r\nbody\r\n"), map[string]Copy{"m1": {Raw: []byte(copy), Kind: CopyOwner}})
	}
	interrupt(false, func() {
		if err := accept("the other copy"); err != nil {
			t.Error(err)
		}
	})
	if err, ran := accept("this copy"), interrupted(); err == nil || !ran {
		t.Errorf("reported as accepted (%v), and another is", ran)
	}
	if d, err := s.Get(t.Context(), "maddy", "d1"); err != nil || string(d.Copies["m1"].Raw) != "the other copy" {
		t.Fatalf("%+v %v", d, err)
	}
}

// Even with the same transaction number, an acceptance that differs in one thing is another one,
// while the message is held and once it is in every mailbox.
func TestAcceptanceOfAnotherMessage(t *testing.T) {
	dbbackend.RequirePostgres(t)
	s, err := Open(filepath.Join(t.TempDir(), "receiving"), ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	route := Route{Address: "alice@example.test", Issuer: "https://id.test", Subject: "alice", Mailbox: "m1", Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}
	if err := s.SetRoute(t.Context(), route); err != nil {
		t.Fatal(err)
	}
	raw, sender := []byte("Subject: s\r\n\r\nbody\r\n"), "a@outside.test"
	sum := sha256.Sum256(raw)
	for _, sealed := range []bool{false, true} {
		id := map[bool]string{false: "plain", true: "sealed"}[sealed]
		own := acceptance{gateway: "maddy", id: id, sender: sender, digest: hex.EncodeToString(sum[:]), recipients: []string{route.Address}}
		if sealed {
			own.copies = map[string]Copy{"m1": {Raw: []byte("this copy"), Kind: CopyOwner}}
		}
		if err := s.Bind(t.Context(), "maddy", id, sender, route.Address); err != nil {
			t.Fatal(err)
		}
		if sealed {
			err = s.AcceptSealed(t.Context(), "maddy", id, sender, raw, own.copies)
		} else {
			err = s.Accept(t.Context(), "maddy", id, sender, bytes.NewReader(raw))
		}
		if err != nil {
			t.Fatal(err)
		}
		var xact string
		if err := s.db.QueryRow("SELECT xmin::text FROM deliveries WHERE id=?", id).Scan(&xact); err != nil {
			t.Fatal(err)
		}
		others := map[string]func(*acceptance){
			"id":              func(w *acceptance) { w.id = "x" },
			"sender":          func(w *acceptance) { w.sender = "b@outside.test" },
			"digest":          func(w *acceptance) { w.digest = "x" },
			"recipient":       func(w *acceptance) { w.recipients = []string{"bob@example.test"} },
			"more recipients": func(w *acceptance) { w.recipients = append([]string{"aa@example.test"}, w.recipients...) },
			"verdict":         func(w *acceptance) { w.verdict = ScanSuspect },
			"copy":            func(w *acceptance) { w.copies = map[string]Copy{"m1": {Raw: []byte("other copy"), Kind: CopyOwner}} },
		}
		check := func(when string) {
			t.Helper()
			if err := s.settleAccept(t.Context(), errors.New("no answer"), xact, own); err != nil {
				t.Errorf("%s, %s: its own row: %v", id, when, err)
			}
			for field, change := range others {
				w := own
				if change(&w); s.settleAccept(t.Context(), errors.New("no answer"), xact, w) == nil {
					t.Errorf("%s, %s: an acceptance with another %s takes the row for its own", id, when, field)
				}
			}
		}
		check("held")
		tx, err := s.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(archive(t.Context(), tx, true, "INSERT", "imported", "gateway=? AND id=?", "maddy", id), tx.Commit()); err != nil {
			t.Fatal(err)
		}
		delete(others, "verdict") // the tombstone keeps neither; the mail is delivered
		delete(others, "copy")
		check("delivered")
	}
}
