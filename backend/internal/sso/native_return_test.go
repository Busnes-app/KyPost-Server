package sso

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// folderTexts reads mailboxID's folder, newest first.
func folderTexts(t *testing.T, s NativeOutbound, mailboxID, folder string) []string {
	t.Helper()
	box, _, err := s.openStorage(mailboxID)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	messages, err := box.List(context.Background(), folder, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, m := range messages {
		raw, err := box.Raw(context.Background(), folder, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
		if strings.Contains(head, "base64") {
			plain, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\r\n", ""))
			if err != nil {
				t.Fatal(err)
			}
			body = string(plain)
		}
		texts = append(texts, head+"\r\n\r\n"+body)
	}
	return texts
}

// What the server stopped or nobody confirmed comes back to its sender: one by one if they
// are few, in one notice if they are many, and never while a restored server is held.
func TestFinishTellsTheSender(t *testing.T) {
	ctx := context.Background()
	s, u, job := outboundFixture(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	job.Sent = []byte("From: one@example.test\r\nTo: recipient@example.test\r\nSubject: retained\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nmessage\r\n")
	queue := func(id string, claimed bool) {
		t.Helper()
		if err := s.Queue(ctx, u.ID, id, job); err != nil {
			t.Fatal(err)
		}
		if !claimed {
			if err := s.Quarantine(ctx, u.ID, id, 0); err != nil {
				t.Fatal(err)
			}
			return
		}
		box, key, err := s.openStorage(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer box.Close()
		stored, _, _, err := box.ReadOutbound(ctx, key, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = box.ClaimOutbound(ctx, key, id, 0, stored.RelayGeneration); err != nil {
			t.Fatal(err)
		}
	}
	id := func(i int) string { return fmt.Sprintf("%08d-0000-4000-8000-000000000000", i) }
	expect := func(what string, drafts int, notices ...[]string) {
		t.Helper()
		if err := s.Finish(ctx, u.ID); err != nil {
			t.Fatal(what, err)
		}
		if got := folderTexts(t, s, u.ID, "Drafts"); len(got) != drafts {
			t.Errorf("%s: %d drafts, want %d", what, len(got), drafts)
		}
		got := folderTexts(t, s, u.ID, "INBOX")
		if len(got) != len(notices) {
			t.Fatalf("%s: %d notices, want %d:\n%s", what, len(got), len(notices), strings.Join(got, "\n---\n"))
		}
		for i, words := range notices {
			for _, word := range words {
				if !strings.Contains(got[i], word) {
					t.Errorf("%s: %q isn't in\n%s", what, word, got[i])
				}
			}
		}
	}
	stopped := []string{"A message may not have arrived", "22 December 2026, 10:00", "This server stopped the message", "recipient@example.test", "back in Drafts"}
	unconfirmed := []string{"A message may not have arrived", "It may have arrived", "recipient@example.test", "back in Drafts"}

	queue(id(1), false)
	queue(id(2), true)
	hold := filepath.Join(s.StateRoot, NativeRestoreHoldFile)
	if err := os.WriteFile(hold, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, u.ID); err == nil {
		t.Error("a held server told somebody")
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accounts.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	expect("a disabled account", 0)
	if _, err := s.Accounts.Reactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	expect("the stopped one", 1, stopped)
	expect("again", 1, stopped)
	now = now.Add(25 * time.Hour)
	expect("a day later", 2, unconfirmed, stopped)

	u, err := s.Accounts.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	job.NativeSendEpoch = u.NativeSendEpoch
	for i := 10; i < 15; i++ {
		queue(id(i), i%2 == 0)
	}
	now = now.Add(25 * time.Hour)
	expect("many", 7, []string{"5 messages you sent", "recipient@example.test (stopped by this server)", "recipient@example.test (not confirmed)", "go to Drafts", "kept until"}, unconfirmed, stopped)
	expect("many, again", 7, nil, nil, nil)

	// Mail that no person wrote ends without a word.
	job.AutoReply, job.Sent = true, nil
	queue(id(20), false)
	expect("an automatic reply", 7, nil, nil, nil)
	if statuses, _, err := s.Status(ctx, u.ID, id(20)); err != nil || statuses[0] != (mailbox.OutboundStatus{State: "failed", Attempts: 1}) {
		t.Errorf("%+v %v", statuses, err)
	}
}
