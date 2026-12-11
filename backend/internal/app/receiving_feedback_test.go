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
