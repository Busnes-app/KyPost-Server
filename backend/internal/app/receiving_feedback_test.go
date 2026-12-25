//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const testFeedbackDomain = "a.fb.krotrimail.com"

type feedbackFixture struct {
	sign func(string, string, string, string) []byte
	dns  func(context.Context, string) ([]string, error)
}

func feedbackProvider(t *testing.T) feedbackFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.DirectReportersEnv, `[
		{"signer":"reporter.test","from":"reports@reporter.test","recipientDomain":"external.test","kind":"complaint"},
		{"signer":"reporter.test","from":"reports@reporter.test","recipientDomain":"external.test","kind":"hard"}
	]`)
	return feedbackFixture{
		sign: func(id, kind, recipient, human string) []byte {
			t.Helper()
			report, machine := "feedback-report", "Feedback-Type: abuse\r\nUser-Agent: fixture\r\nVersion: 1\r\n"
			if kind == state.SESHard {
				report = "delivery-status"
				machine = "Reporting-MTA: dns; mx.reporter.test\r\n\r\nFinal-Recipient: rfc822; " + recipient + "\r\nAction: failed\r\nStatus: 5.1.1\r\n"
			}
			if kind == state.SESComplaint && recipient != "" {
				machine += "Original-Rcpt-To: " + recipient + "\r\n"
			}
			raw := "From: reports@reporter.test\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nContent-Type: multipart/report; report-type=" + report + "; boundary=fixture\r\n\r\n" +
				"--fixture\r\nContent-Type: text/plain\r\n\r\n" + human + "\r\n" +
				"--fixture\r\nContent-Type: message/" + report + "\r\n\r\n" + machine + "\r\n" +
				"--fixture\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: sender@customer.test\r\nX-KyPost-Delivery-ID: " + id + "\r\n\r\n--fixture--\r\n"
			var signed bytes.Buffer
			if err := dkim.Sign(&signed, strings.NewReader(raw), &dkim.SignOptions{Domain: "reporter.test", Selector: "report", Signer: key, HeaderKeys: []string{"From", "Date", "Content-Type"}}); err != nil {
				t.Fatal(err)
			}
			return signed.Bytes()
		},
		dns: func(_ context.Context, name string) ([]string, error) {
			if name != "report._domainkey.reporter.test." {
				return nil, errors.New("unexpected DKIM lookup")
			}
			return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}, nil
		},
	}
}

func recordFeedbackFixture(t *testing.T, st *state.Store, user, org, id, recipient string) {
	t.Helper()
	err := st.RecordDirectAttempt(context.Background(), state.DirectDelivery{ID: id, Recipient: recipient, UserID: user, OrgID: org, Mailbox: user, Job: id}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
}

func TestCellFeedbackRoutingRefusesForeignAndOversizedReports(t *testing.T) {
	f := feedbackProvider(t)
	ctx := context.Background()
	r := &receivingRuntime{feedbackDomain: testFeedbackDomain, stateDir: t.TempDir()}
	st, err := state.New(r.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r.state = st
	lookups := 0
	r.hostedLookupTXT = func(ctx context.Context, name string) ([]string, error) {
		lookups++
		return f.dns(ctx, name)
	}
	id := strings.Repeat("a", 48)
	for _, recipient := range []string{"fbl@b.fb.krotrimail.com", "fbl@missing.fb.krotrimail.com", "fbl@fb.krotrimail.com", "alice@" + testFeedbackDomain, "b+bad@" + testFeedbackDomain} {
		if code := receivingExit(r.bindFrom(ctx, "tx", "", recipient, "")); code != 3 {
			t.Fatalf("foreign or invalid feedback recipient %s: exit %d", recipient, code)
		}
		if code := receivingExit(r.receiveFeedback(ctx, "tx", recipient, strings.NewReader("irrelevant"))); code != 4 {
			t.Fatalf("DATA to foreign or invalid feedback recipient %s: exit %d", recipient, code)
		}
	}
	if lookups != 0 {
		t.Fatal("invalid feedback address reached DKIM")
	}

	recordFeedbackFixture(t, st, "sender", "", id, "frozen@external.test")
	raw := f.sign(id, state.SESComplaint, "", "Report")
	oversized := append(bytes.Clone(raw), bytes.Repeat([]byte("x"), directfeedback.MaxReport-len(raw)+1)...)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	if code := receivingExit(r.receiveFeedback(ctx, "large", "fbl@"+testFeedbackDomain, bytes.NewReader(oversized))); code != receivingFeedbackTooLarge || lookups != 0 || !strings.Contains(logs.String(), `"result":"report_too_large"`) {
		t.Fatalf("oversized report exit=%d, DKIM lookups=%d, logs=%s", code, lookups, &logs)
	}
	if code := receivingExit(r.receiveFeedback(ctx, "forged", "fbl@"+testFeedbackDomain, bytes.NewReader(bytes.Replace(raw, []byte("Report"), []byte("Forged"), 1)))); code != 4 || lookups != 1 {
		t.Fatalf("tampered outer DKIM exit=%d, DKIM lookups=%d", code, lookups)
	}
	if err := r.receiveFeedback(ctx, "wrong-frozen-address", "fbl@"+testFeedbackDomain, bytes.NewReader(f.sign(id, state.SESComplaint, "other@external.test", "Report"))); err != nil {
		t.Fatalf("a frozen address mismatch should be ignored without disclosure: %v", err)
	}
	if got, err := st.Suppressions(ctx, "sender", time.Now().Unix()); err != nil || len(got) != 0 {
		t.Fatalf("refused reports changed policy: %v, %v", got, err)
	}
	wrongBounce := "b+" + strings.Repeat("b", 48) + "@" + testFeedbackDomain
	if err := r.receiveFeedback(ctx, "bad-bounce", "fbl@"+testFeedbackDomain+"\n"+wrongBounce, bytes.NewReader(raw)); err == nil || receivingExit(err) != 4 {
		t.Fatalf("DATA accepted mismatched bounce tag: %v", err)
	}
	if err := r.receiveFeedback(ctx, "valid", "fbl@"+testFeedbackDomain, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Suppressions(ctx, "sender", time.Now().Unix()); err != nil || len(got) != 1 || got[0].Address != "frozen@external.test" {
		t.Fatalf("valid report failed frozen attribution: %v, %v", got, err)
	}
}

func TestMixedMailboxAndFeedbackRecipientsRefusedBeforeBodyRead(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", tlsStaffOrg)
	t.Setenv("KY_CELLS", "cell-a")
	mixedLists := []string{
		"victim@example.test\nfbl@" + testFeedbackDomain,
		"fbl@" + testFeedbackDomain + "\nvictim@example.test",
	}
	for _, list := range mixedLists {
		if err := checkReceivingArgs([]string{"feedback", "tx-mixed", list}); receivingExit(err) != 4 {
			t.Fatalf("checkReceivingArgs feedback (%q) exit=%d, want 4", list, receivingExit(err))
		}
		if err := checkReceivingArgs([]string{"accept", "tx-mixed", "sender@outside.test", "198.51.100.1", "mx.outside.test", list}); receivingExit(err) != 4 {
			t.Fatalf("checkReceivingArgs accept (%q) exit=%d, want 4", list, receivingExit(err))
		}
	}
	if err := checkReceivingArgs([]string{"accept", "tx-fb-only", "sender@outside.test", "198.51.100.1", "mx.outside.test", "fbl@" + testFeedbackDomain}); receivingExit(err) != 4 {
		t.Fatalf("checkReceivingArgs accept feedback-only exit=%d, want 4", receivingExit(err))
	}
	if err := checkReceivingArgs([]string{"feedback", "tx-mb-only", "victim@example.test"}); receivingExit(err) != 4 {
		t.Fatalf("checkReceivingArgs feedback mailbox-only exit=%d, want 4", receivingExit(err))
	}

	r := &receivingRuntime{feedbackDomain: testFeedbackDomain, stateDir: t.TempDir()}
	for _, list := range mixedLists {
		err := r.acceptWithRecipients(context.Background(), "tx-mixed", "sender@outside.test", errReader{errors.New("must not read body")}, list)
		if receivingExit(err) != 4 {
			t.Fatalf("acceptWithRecipients (%q) exit=%d, want 4 (%v)", list, receivingExit(err), err)
		}
		err = r.receiveFeedback(context.Background(), "tx-mixed", list, errReader{errors.New("must not read body")})
		if receivingExit(err) != 4 {
			t.Fatalf("receiveFeedback (%q) exit=%d, want 4 (%v)", list, receivingExit(err), err)
		}
		if code := r.held(context.Background(), "tx-mixed", list); code != 4 {
			t.Fatalf("held (%q) code=%d, want 4", list, code)
		}
	}
}

func TestDedicatedFeedbackListenerConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, leaf := receivingTestCertificate(t, root)
	load := func(context.Context) (receivingConfigReply, error) {
		return receivingConfigReply{Destinations: []string{"example.test"}, FeedbackDomain: testFeedbackDomain}, nil
	}
	t.Setenv(mxProfileEnv, "16gib")
	var out bytes.Buffer
	if err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, "", "", "", false, load, &out); err == nil || out.Len() != 0 {
		t.Fatalf("non-hosted config accepted FeedbackDomain: %v %s", err, out.String())
	}
	if err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, ` "{source_ip}" "{source_host}"`, hostedBindCodes, hostedAcceptCodes, true, load, &out); err != nil {
		t.Fatal(err)
	}
	cfg := out.String()
	fbStart := strings.Index(cfg, `smtp "unix://`+mxFeedbackSocket(root)+`" {`)
	if fbStart < 0 {
		t.Fatalf("hosted feedback config missing dedicated feedback listener:\n%s", cfg)
	}
	mailboxSection := cfg[:fbStart]
	feedbackSection := cfg[fbStart:]
	if strings.Contains(mailboxSection, testFeedbackDomain) {
		t.Fatalf("mailbox listener still routes feedback domain:\n%s", mailboxSection)
	}
	if !strings.Contains(feedbackSection, "max_message_size 320K") || !strings.Contains(feedbackSection, "max_header_size 32K") {
		t.Fatalf("feedback listener missing bounded size caps:\n%s", feedbackSection)
	}
	if !strings.Contains(feedbackSection, "destination "+testFeedbackDomain+" { deliver_to &kypost_feedback_bind }") {
		t.Fatalf("feedback listener missing feedback destination:\n%s", feedbackSection)
	}
	if strings.Contains(feedbackSection[:strings.Index(feedbackSection, "msgpipeline")], "example.test") {
		t.Fatalf("feedback listener routes mailbox domain:\n%s", feedbackSection)
	}
	// Primary + feedback Maddy limits are partitioned out of the single host budget (64, 6000/600);
	// hosted listeners omit ip concurrency because receiving mx-proxy limits sessions per address.
	for _, want := range []string{"proxy_protocol { trust 127.0.0.1 }", "all concurrency 48", "all rate 5400 1m", "ip rate 540 1m"} {
		if !strings.Contains(mailboxSection, want) {
			t.Fatalf("mailbox listener missing %q:\n%s", want, mailboxSection)
		}
	}
	for _, want := range []string{"proxy_protocol { trust 127.0.0.1 }", "all concurrency 16", "all rate 600 1m", "ip rate 60 1m"} {
		if !strings.Contains(feedbackSection, want) {
			t.Fatalf("feedback listener missing %q:\n%s", want, feedbackSection)
		}
	}
	if strings.Contains(cfg, "ip concurrency") {
		t.Fatalf("hosted config must not render ip concurrency (proxy already limits sessions per address):\n%s", cfg)
	}
}
