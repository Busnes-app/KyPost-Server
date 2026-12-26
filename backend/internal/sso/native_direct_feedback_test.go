//go:build linux

package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type directCountOutage struct {
	*state.Store
	unavailable bool
	calls       int
}

func (f *directCountOutage) AcceptDirectDelivery(ctx context.Context, id string) error {
	f.calls++
	if f.unavailable {
		return errors.New("accounting outage")
	}
	return f.Store.AcceptDirectDelivery(ctx, id)
}

func TestNativeDirectAccountingSurvivesOutageWithoutSentOrReport(t *testing.T) {
	ctx := context.Background()
	sender, u, job := outboundFixture(t)
	ledger, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	feedback := &directCountOutage{Store: ledger, unavailable: true}
	sender.Feedback = feedback
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(sender.ConfigDir, "native-relay.json"), sender.keyPath(), mailmsg.DomainRelay{Mode: "direct", Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "mail.example.test"}); err != nil {
		t.Fatal(err)
	}
	job.Sent = nil
	sends := 0
	mailmsg.SetDirectTransportForTest(func(string, []string, []byte) error { sends++; return nil })
	t.Cleanup(func() { mailmsg.SetDirectTransportForTest(nil) })
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := sender.Send(ctx, u.ID, id, job); err != nil || !result.Accepted || sends != 1 {
		t.Fatal(result, err, sends)
	}
	pending, err := sender.Pending(ctx, u.ID, 10)
	if err != nil || len(pending) != 1 || pending[0] != id {
		t.Fatal("accepted accounting work disappeared after the outage", pending, err)
	}
	// A new coordinator opens the durable accepted work, not another SMTP claim.
	restarted := sender
	feedback.unavailable = false
	if err := restarted.Recover(ctx, u.ID, id); err != nil {
		t.Fatal(err)
	}
	if pending, err := restarted.Pending(ctx, u.ID, 10); err != nil || len(pending) != 0 || sends != 1 || feedback.calls < 2 {
		t.Fatal("accounting did not reconcile independently of SMTP", pending, err, sends, feedback.calls)
	}
}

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
	if feedback.calls != 1 {
		t.Fatal("accepted accounting attempt missing", feedback.calls)
	}
	if _, err := ledger.ApplyDirectFeedback(ctx, seen[0], "one@example.net", state.SESHard, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := sender.Recover(ctx, u.ID, id); err != nil || len(seen) != 2 || feedback.calls != 2 {
		t.Fatal("accounting recovery retried uncertain or accepted delivery", err, len(seen), feedback.calls)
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

type deadlineCheckFeedback struct {
	*state.Store
	relayBindDeadlines int
	missingDeadline    bool
}

func (f *deadlineCheckFeedback) RecordRelayDirectMessage(ctx context.Context, messageID, directID string, now int64) error {
	if _, ok := ctx.Deadline(); !ok {
		f.missingDeadline = true
	} else {
		f.relayBindDeadlines++
	}
	return f.Store.RecordRelayDirectMessage(ctx, messageID, directID, now)
}

func TestRelayCellFeedbackCountsRecipientOnce(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	const orgA = "11111111-1111-4111-8111-111111111111"
	cfgDir, root, secrets := t.TempDir(), t.TempDir(), t.TempDir()
	accounts, err := users.LoadOrMigrate(ctx, cfgDir, filepath.Join(cfgDir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	life := NewLifecycleStore(cfgDir)
	domains := provenNativeDomain(t, cfgDir)
	hostedDomainsFixture(t, cfgDir)
	hostedDesired(t, life, "alice", "alice@login.test", "alice@example.test", 1)
	u, err := life.AllocateNativeAccount(ctx, root, nativeIssuer, "alice", domains, accounts, nativeLimits, orgA)
	if err != nil {
		t.Fatal(err)
	}
	settings := NewStore(cfgDir)
	if err := settings.Save(SSOSettings{Enabled: true, IssuerURL: nativeIssuer}); err != nil {
		t.Fatal(err)
	}
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(cfgDir, "native-relay.json"), filepath.Join(secrets, "native-relay.key"), mailmsg.DomainRelay{
		Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 465, Username: "operator", Password: "test-only",
	}); err != nil {
		t.Fatal(err)
	}
	cache, err := tenancy.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	if err := tenancy.ApplyOrg(ctx, cache, suitedir.Org{
		ID: orgA, Status: suitedir.OrgActive, HomeRegion: "eu-central-1", Enabled: true, Revision: 1, Quotas: json.RawMessage(`{}`),
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindSubject(ctx, cache, nativeIssuer, u.SSOSub, orgA); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindUser(ctx, cache, u.ID, orgA); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.SetSendDomains(ctx, cache, []string{"other-cell.test"}, now); err != nil {
		t.Fatal(err)
	}
	ledger, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	admitter := sendadmit.Admitter{Store: ledger, Tenancy: cache, LocalDomains: domains.InternalSendDomains()}
	checkedFeedback := &deadlineCheckFeedback{Store: ledger}
	signer, _ := testCellSigner(t, secrets)
	sender := NativeOutbound{
		ConfigDir:       cfgDir,
		StateRoot:       root,
		SecretDir:       secrets,
		Accounts:        accounts,
		Domains:         domains,
		Settings:        settings,
		SendLedger:      ledger,
		Feedback:        checkedFeedback,
		CellSigner:      signer,
		Orgs:            &tenancy.Gate{DB: cache, Cells: []string{"eu-central-1"}},
		CheckEncryption: func(context.Context, mailbox.OutboundJob) error { return nil },
		Sealed:          func(context.Context, mailbox.OutboundDelivery) (bool, error) { return true, nil },
		Admission:       admitter.AdmitFrom,
		Install:         config.HostedSendQuota,
	}

	// 98 prior recipients + 1 hard bounce: one more hard bounce on the 99th
	// delivery must pause the account (2/99 > 2%), which fails if the 99th
	// delivery is counted once by the relay ID and again by direct feedback (2/100).
	nowUnix := now.Unix()
	if err := ledger.RecordSESMessage(ctx, "prior-98", u.ID, orgA, 98, nowUnix); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.RecordSESEvent(ctx, "prior-98:hard:b0@example.net", u.ID, "prior-98", state.SESHard, "b0@example.net", nowUnix); err != nil {
		t.Fatal(err)
	}

	var token string
	var wire []byte
	mailmsg.SetRelayTransportForTest(func(_ string, _ []string, raw []byte) (string, error) {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		token = m.Header.Get("X-KyPost-Delivery-ID")
		wire = bytes.Clone(raw)
		return "ses-cross-cell-99", nil
	})
	t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })

	job := mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: u.NativeSendEpoch,
		PGPRevision:     u.PGPRevision,
		Deliveries: []mailbox.OutboundDelivery{{
			Recipients: []string{"peer@other-cell.test"},
			Raw:        []byte("From: alice@example.test\r\nTo: peer@other-cell.test\r\nSubject: cross-cell\r\n\r\nhello\r\n"),
		}},
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	// A hosted cell never relays mail unsigned: the provider-signed profile
	// holds the send until it is saved with KyPost signing.
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	if res, err := sender.Send(ctx, u.ID, id, job); err == nil || res.Accepted || token != "" {
		t.Fatalf("hosted unsigned relay sent: res=%+v err=%v", res, err)
	}
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(cfgDir, "native-relay.json"), filepath.Join(secrets, "native-relay.key"), mailmsg.DomainRelay{
		Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 465, Username: "operator", Password: "test-only", SignRelay: true,
	}); err != nil {
		t.Fatal(err)
	}
	if id, err = fsutil.NewUUIDv4(); err != nil {
		t.Fatal(err)
	}
	res, err := sender.Send(ctx, u.ID, id, job)
	if err != nil || !res.Accepted || token == "" {
		t.Fatalf("cross-cell relay send: res=%+v token=%q err=%v", res, token, err)
	}
	// SignFeedback signed once with the customer key and once with the cell
	// key; the relay path added no second customer signature.
	if bytes.Count(wire, []byte("DKIM-Signature:")) != 2 || !bytes.Contains(wire, []byte("d=example.test;")) {
		t.Fatalf("hosted relay wire signatures:\n%s", wire)
	}
	if checkedFeedback.missingDeadline || checkedFeedback.relayBindDeadlines != 1 {
		t.Fatalf("RecordRelayDirectMessage must run with a bounded deadline: missing=%v count=%d", checkedFeedback.missingDeadline, checkedFeedback.relayBindDeadlines)
	}
	if gotUser, gotOrg, err := ledger.SESMessageAccount(ctx, "ses-cross-cell-99"); err != nil || gotUser != u.ID || gotOrg != orgA {
		t.Fatalf("SESMessageAccount(relay ID) = (%q, %q, %v)", gotUser, gotOrg, err)
	}
	if got, err := ledger.ApplyDirectFeedback(ctx, token, "peer@other-cell.test", state.SESHard, nowUnix); err != nil || got.UserID != u.ID {
		t.Fatalf("ApplyDirectFeedback = (%+v, %v)", got, err)
	}
	if err := ledger.SendRefusal(ctx, u.ID, orgA, []string{"fresh@other-cell.test"}, nowUnix); !errors.Is(err, state.ErrSendPaused) {
		t.Fatalf("relay-backed cell feedback failed to trigger threshold pause (double-counted denominator?): %v", err)
	}
}
