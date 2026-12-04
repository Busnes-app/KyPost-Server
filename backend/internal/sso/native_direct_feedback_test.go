//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

type transientDirectCount struct {
	*state.Store
	calls int
}

func (f *transientDirectCount) AcceptDirectDelivery(ctx context.Context, id string) error {
	f.calls++
	if f.calls == 1 {
		return errors.New("temporary accounting outage")
	}
	return f.Store.AcceptDirectDelivery(ctx, id)
}

func TestNativeDirectFeedbackAttributionPrecedesWireAndCannotRetryUncertainty(t *testing.T) {
	ctx := context.Background()
	sender, u, job := outboundFixture(t)
	ledger, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	feedback := &transientDirectCount{Store: ledger}
	sender.Feedback = feedback
	_, err = mailmsg.SaveDomainRelay(ctx, filepath.Join(sender.ConfigDir, "native-relay.json"), sender.keyPath(), mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "mail.example.test", SourceIP: "8.8.4.4", FeedbackDomain: "feedback.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	job.Deliveries[0].Recipients = []string{"one@example.net", "two@example.net"}
	job.Deliveries[0].Raw = append([]byte("X-KyPost-Delivery-ID: sender-written\r\nX-KyPost-Delivery-ID : second-forgery\r\n folded-forgery\r\n"), job.Deliveries[0].Raw...)
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	mailmsg.SetDirectTransportForTest(func(from string, recipients []string, raw []byte) error {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		token := m.Header.Get("X-KyPost-Delivery-ID")
		if token == "" || bytes.Contains(raw, []byte("forgery")) || bytes.Contains(raw, []byte("sender-written")) || len(m.Header["X-Kypost-Delivery-Id"]) != 1 || from != "b+"+token+"@feedback.example.test" {
			t.Fatal("sender selected attribution or bounce identity", from, string(raw))
		}
		d, err := ledger.DirectDelivery(ctx, token)
		if err != nil || d.UserID != u.ID || d.OrgID != u.OrgID || d.Mailbox != u.ID || d.Job != id || d.Sequence != len(seen) || d.Recipient != recipients[0] {
			t.Fatal("network preceded durable frozen attribution", d, err)
		}
		seen = append(seen, token)
		if len(seen) == 1 {
			return mailmsg.ErrSMTPAcceptanceUncertain
		}
		return nil
	})
	t.Cleanup(func() { mailmsg.SetDirectTransportForTest(nil) })
	if err := sender.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	if err := sender.Recover(ctx, u.ID, id); !errors.Is(err, mailmsg.ErrSMTPAcceptanceUncertain) || len(seen) != 2 || seen[0] == seen[1] {
		t.Fatal("independent direct attempts", seen, err)
	}
	if feedback.calls != 2 {
		t.Fatal("transient accounting failure was not retried", feedback.calls)
	}
	if _, err := ledger.ApplyDirectFeedback(ctx, seen[0], "one@example.net", state.SESHard, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := sender.Recover(ctx, u.ID, id); err != nil || len(seen) != 2 {
		t.Fatal("report retried uncertain or accepted delivery", err, len(seen))
	}
	statuses, _, err := sender.Status(ctx, u.ID, id)
	if err != nil || len(statuses) != 2 || statuses[0].State != "uncertain" || statuses[1].State != "accepted" {
		t.Fatal("report changed transport evidence", statuses, err)
	}
	var suppressed *state.SuppressedError
	if err := ledger.SendRefusal(ctx, u.ID, u.OrgID, []string{"one@example.net"}, time.Now().Unix()); !errors.As(err, &suppressed) || !strings.Contains(err.Error(), "one@example.net") {
		t.Fatal("direct report did not feed policy", err)
	}
}
