package sso

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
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
		texts = append(texts, plainText(t, raw))
	}
	return texts
}

func plainText(t *testing.T, raw []byte) string {
	t.Helper()
	head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
	if strings.Contains(head, "base64") {
		plain, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\r\n", ""))
		if err != nil {
			t.Fatal(err)
		}
		body = string(plain)
	}
	return head + "\r\n\r\n" + body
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
	expect("many", 7, []string{"5 messages you sent", "recipient@example.test (stopped by this server)", "recipient@example.test (not confirmed)", "go to Drafts", "kept at least until"}, unconfirmed, stopped)
	expect("many, again", 7, nil, nil, nil)

	// Mail that no person wrote ends without a word.
	job.AutoReply, job.Sent = true, nil
	queue(id(20), false)
	expect("an automatic reply", 7, nil, nil, nil)
	if statuses, _, err := s.Status(ctx, u.ID, id(20)); err != nil || statuses[0] != (mailbox.OutboundStatus{State: "failed", Attempts: 1}) {
		t.Errorf("%+v %v", statuses, err)
	}
}

// If somebody has the message, the notice names only those whose servers refused it.
func TestFinishNamesWhoWasRefused(t *testing.T) {
	ctx := context.Background()
	s, u, job := outboundFixture(t)
	relay, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(s.ConfigDir, "native-relay.json"), s.keyPath(), mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "mail.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	raw := job.Deliveries[0].Raw
	job.Independent, job.RelayGeneration, job.Deliveries = true, relay.Generation, nil
	for _, to := range []string{"has@outside.test", "refused@outside.test"} {
		job.Deliveries = append(job.Deliveries, mailbox.OutboundDelivery{Recipients: []string{to}, Raw: raw})
	}
	const id = "00000001-0000-4000-8000-000000000000"
	if err := s.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal(err)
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
	for sequence, answer := range []error{nil, &textproto.Error{Code: 550, Msg: "no"}} {
		_, claim, err := box.ClaimOutbound(ctx, key, id, sequence, stored.RelayGeneration)
		if err == nil {
			err = box.CompleteOutbound(ctx, key, id, sequence, claim, answer)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.Finish(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		got := folderTexts(t, s, u.ID, "INBOX")
		if len(got) != 1 || !strings.Contains(got[0], "A message didn't go to everyone") || !strings.Contains(got[0], "servers of these people refused the message:\r\n\r\nrefused@outside.test\r\n") || strings.Contains(got[0], "has@outside.test") {
			t.Fatalf("%d notices: %q", len(got), got)
		}
	}
}

// The first notice about a kept message says what is known: refused by all means nobody got it.
// A later one no longer has the reasons.
func TestReturnNoticeOfAKeptMessage(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	job := mailbox.OutboundJob{From: "one@example.test", Sent: []byte("Subject: x\r\n\r\nx"), Told: now.Unix()}
	refused := map[returnReason][]string{returnedRefused: {"recipient@example.test"}}
	for _, c := range []struct {
		r     mailbox.Returned
		words []string
	}{
		{mailbox.Returned{Kept: now.Add(mailbox.UnsentKeepFor)}, []string{"A message wasn't sent", "refused the message", "Nobody got it.", "at least until 25 January 2027"}},
		{mailbox.Returned{Draft: true}, []string{"A message is back in Drafts", "was meant for", "Nobody is known to have it."}},
		{mailbox.Returned{Gone: true}, []string{"may not have arrived is deleted", "was meant for", "Nobody is known to have it."}},
	} {
		got := plainText(t, returnNotice(job, refused, c.r, now))
		for _, word := range c.words {
			if !strings.Contains(got, word) {
				t.Errorf("%q isn't in\n%s", word, got)
			}
		}
	}
}

type servedOrgs struct{ err error }

func (o *servedOrgs) Serve(context.Context, string) error { return o.err }

func (o *servedOrgs) CheckExternal(context.Context, string, []string, []string, time.Time) ([]string, config.SendQuota, error) {
	return nil, config.SendQuota{}, o.err
}

func (o *servedOrgs) CheckCalendar(ctx context.Context, org string, to, local []string, now time.Time) ([]string, config.SendQuota, error) {
	return o.CheckExternal(ctx, org, to, local, now)
}

// While an account is paused or its organisation isn't served, nothing ends, nobody is told and
// no day counts towards the end of a kept message. Afterwards all of it goes on.
func TestFinishWaitsForAHeldAccount(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprintf("hosted %v", hosted), func(t *testing.T) {
			ctx := context.Background()
			s, u, job := outboundFixture(t)
			hold := func(held bool) {
				t.Helper()
				if _, err := s.Accounts.SetPaused(u.ID, held); err != nil {
					t.Fatal(err)
				}
			}
			if hosted {
				var err error
				hostedDomainsFixture(t, s.ConfigDir)
				hostedDesired(t, NewLifecycleStore(s.ConfigDir), "two", "two@example.test", "two@example.test", 1)
				if u, err = NewLifecycleStore(s.ConfigDir).AllocateNativeAccount(ctx, s.StateRoot, nativeIssuer, "two", s.Domains, s.Accounts, nativeLimits, heldOrg); err != nil {
					t.Fatal(err)
				}
				job = heldJob(u)
				s.CheckEncryption = func(context.Context, mailbox.OutboundJob) error { return nil }
				s.Admission = func(context.Context, string, users.User, []string, string, config.SendQuota, time.Time) (time.Duration, error) {
					return 0, nil
				}
				ledger, err := state.New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ledger.Close() })
				s.SendLedger = ledger
				s.Sealed = func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil }
				orgs := &servedOrgs{}
				s.Orgs = orgs
				hold = func(held bool) {
					orgs.err = nil
					if held {
						orgs.err = errors.New("suspended")
					}
				}
			}
			t.Cleanup(mailbox.InstallSeal(func(ctx context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
				if mailbox.IsOwnCopy(ctx) {
					return nil, nil, nil, mailbox.ErrOwnCopyUnsealable
				}
				return raw, nil, func() {}, nil
			}))
			now := time.Now()
			s.Now = func() time.Time { return now }
			job.Sent = []byte("From: " + job.From + "\r\nTo: recipient@example.test\r\nSubject: retained\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nmessage\r\n")
			const kept, stopped = "00000001-0000-4000-8000-000000000000", "00000002-0000-4000-8000-000000000000"
			for _, id := range []string{kept, stopped} {
				if err := s.Queue(ctx, u.ID, id, job); err != nil {
					t.Fatal(err)
				}
				if err := s.Quarantine(ctx, u.ID, id, 0); err != nil {
					t.Fatal(err)
				}
			}
			box, key, err := s.openStorage(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer box.Close()
			if _, err := box.TellUnsent(ctx, key, []string{kept}, now, func(jobs []mailbox.OutboundJob, r []mailbox.Returned) []byte {
				return returnList(jobs, r, now)
			}); err != nil {
				t.Fatal(err)
			}
			expect := func(what string, days, notices int, state string) {
				t.Helper()
				if err := s.Finish(ctx, u.ID); err != nil {
					t.Fatal(what, err)
				}
				if got := folderTexts(t, s, u.ID, "INBOX"); len(got) != notices {
					t.Errorf("%s: %d notices, want %d:\n%s", what, len(got), notices, strings.Join(got, "\n---\n"))
				}
				if j, _, _, err := box.ReadOutbound(ctx, key, kept); err != nil || j.Days != days || len(j.Sent) == 0 {
					t.Errorf("%s: %d days counted, want %d; the copy has %d bytes (%v)", what, j.Days, days, len(j.Sent), err)
				}
				if _, statuses, _, err := box.ReadOutbound(ctx, key, stopped); err != nil || statuses[0].State != state {
					t.Errorf("%s: %+v (%v), want %s", what, statuses, err, state)
				}
			}
			hold(true)
			expect("held", 0, 1, "quarantined")
			now = now.Add(31 * 24 * time.Hour)
			expect("a month later", 0, 1, "quarantined")
			hold(false)
			expect("held no longer", 1, 2, "failed")
			if got := folderTexts(t, s, u.ID, "INBOX")[0]; !strings.Contains(got, "at least until "+now.Add(mailbox.UnsentKeepFor).Format("2 January 2006")) {
				t.Errorf("no last day in\n%s", got)
			}
		})
	}
}
