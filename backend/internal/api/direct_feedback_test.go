//go:build linux

package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/emersion/go-msgauth/dkim"
)

func directReportMIME(id, kind, recipient string) string {
	machine := "Reporting-MTA: dns; mx.example.net\r\n\r\nFinal-Recipient: rfc822; " + recipient + "\r\nAction: failed\r\nStatus: 5.1.1\r\n"
	report := "delivery-status"
	if kind == state.SESComplaint {
		report, machine = "feedback-report", "Feedback-Type: abuse\r\nUser-Agent: local-test\r\nVersion: 1\r\n"
		if recipient != "" {
			machine += "Original-Rcpt-To: " + recipient + "\r\n"
		}
	}
	return "From: reports@reporter.example\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nContent-Type: multipart/report; report-type=" + report + "; boundary=report-test\r\n\r\n" +
		"--report-test\r\nContent-Type: text/plain\r\n\r\nReport\r\n" +
		"--report-test\r\nContent-Type: message/" + report + "\r\n\r\n" + machine + "\r\n" +
		"--report-test\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: sender@example.test\r\nX-KyPost-Delivery-ID: " + id + "\r\nX-Ky-Org: attacker-asserted-org\r\n\r\n--report-test--\r\n"
}

type unavailableReportDNS struct{ *recordDNS }

func (unavailableReportDNS) LookupTXT(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "temporary resolver outage", IsTemporary: true}
}

func TestDirectFeedbackAuthenticatesReporterAndFrozenTenant(t *testing.T) {
	t.Setenv(config.SESTopicARNEnv, "")
	t.Setenv(config.SESConfigSetEnv, "")
	t.Setenv(config.DirectReportersEnv, `[{"signer":"reporter.example","from":"reports@reporter.example","recipientDomain":"example.net","kind":"hard"},{"signer":"reporter.example","from":"reports@reporter.example","recipientDomain":"example.net","kind":"complaint"}]`)
	srv := newTestServer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.dnsResolver = &recordDNS{txt: map[string][]string{"report._domainkey.reporter.example.": {"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}}}
	sign := func(raw string, headers ...string) []byte {
		t.Helper()
		if len(headers) == 0 {
			headers = []string{"From", "Date", "Content-Type"}
		}
		var out bytes.Buffer
		if err := dkim.Sign(&out, strings.NewReader(raw), &dkim.SignOptions{Domain: "reporter.example", Selector: "report", Signer: key, Hash: crypto.SHA256, HeaderKeys: headers}); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	post := func(raw []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/feedback/direct", bytes.NewReader(raw))
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, r)
		return w
	}
	ctx, now := context.Background(), time.Now().Unix()
	a := state.DirectDelivery{ID: strings.Repeat("a", 48), UserID: "tenant-a-user", OrgID: "org-a", Mailbox: "a", Job: "a", Recipient: "alice@example.net"}
	b := state.DirectDelivery{ID: strings.Repeat("b", 48), UserID: "tenant-b-user", OrgID: "org-b", Mailbox: "b", Job: "b", Recipient: "bob@example.org"}
	for _, d := range []state.DirectDelivery{a, b} {
		if err := srv.globalStore.RecordDirectAttempt(ctx, d, now); err != nil {
			t.Fatal(err)
		}
	}
	raw := directReportMIME(a.ID, state.SESHard, a.Recipient)
	parsed, err := directfeedback.Parse([]byte(raw))
	if err != nil {
		t.Fatal("report fixture", err)
	}
	valid := sign(raw)
	cases := []struct {
		name string
		raw  []byte
		code int
	}{
		{"unsigned DSN", []byte(raw), 403},
		{"excessive outer folding", append([]byte("Subject: x\r\n"+strings.Repeat(" x\r\n", 65)), valid...), 400},
		{"oversized outer header", append([]byte("Subject: "+strings.Repeat("x", 16<<10)+"\r\n"), valid...), 400},
		{"customer mailbox with genuine provider DKIM", sign(strings.Replace(raw, "reports@reporter.example", "customer@reporter.example", 1)), 403},
		{"reporter From prepended to customer-signed mail", append([]byte("From: reports@reporter.example\r\n"), sign(strings.Replace(raw, "reports@reporter.example", "customer@reporter.example", 1))...), 400},
		{"forged Authentication-Results", []byte("Authentication-Results: trusted; dkim=pass header.d=reporter.example\r\n" + raw), 403},
		{"body token changed to another tenant", bytes.ReplaceAll(valid, []byte(a.ID), []byte(b.ID)), 403},
		{"unsigned MIME type", sign(raw, "From", "Date"), 403},
		{"unsigned date", sign(raw, "From", "Content-Type"), 403},
		{"required fields split across signatures", sign(string(sign(raw, "From", "Date")), "From", "Content-Type"), 403},
		{"enrolled signer but foreign recipient domain", sign(directReportMIME(b.ID, state.SESHard, b.Recipient)), 403},
		{"signed report cannot redirect a recipient", sign(directReportMIME(a.ID, state.SESHard, b.Recipient)), 204},
		{"unsigned ARF", []byte(directReportMIME(a.ID, state.SESComplaint, "")), 403},
		{"unknown delivery", sign(directReportMIME(strings.Repeat("c", 48), state.SESHard, a.Recipient)), 204},
		{"duplicate original delivery header", sign(strings.Replace(raw, "X-KyPost-Delivery-ID: ", "X-KyPost-Delivery-ID: "+b.ID+"\r\nX-KyPost-Delivery-ID: ", 1)), 400},
		{"future signed report", sign(strings.Replace(raw, parsed.Date.Format(time.RFC1123Z), parsed.Date.Add(time.Hour).Format(time.RFC1123Z), 1)), 403},
		{"aggregate report is not a complaint", sign(strings.Replace(raw, "report-type=delivery-status", "report-type=aggregate", 1)), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if w := post(tc.raw); w.Code != tc.code {
				t.Fatal(w.Code, w.Body.String())
			}
			for _, d := range []state.DirectDelivery{a, b} {
				entries, err := srv.globalStore.Suppressions(ctx, d.UserID, now)
				if err != nil || len(entries) != 0 {
					t.Fatal("untrusted report changed tenant policy", entries, err)
				}
			}
		})
	}
	resolver := srv.dnsResolver
	srv.dnsResolver = unavailableReportDNS{&recordDNS{}}
	if w := post(valid); w.Code != http.StatusServiceUnavailable {
		t.Fatal("temporary DNS failure was not retryable", w.Code, w.Body.String())
	}
	srv.dnsResolver = &recordDNS{}
	if w := post(valid); w.Code != http.StatusForbidden {
		t.Fatal("missing signing key authenticated", w.Code, w.Body.String())
	}
	srv.dnsResolver = resolver
	if w := post(valid); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	var suppressed *state.SuppressedError
	if err := srv.globalStore.SendRefusal(ctx, a.UserID, a.OrgID, []string{a.Recipient}, now); !errors.As(err, &suppressed) {
		t.Fatal("authenticated DSN did not suppress", err)
	}
	if err := srv.globalStore.RemoveSuppression(ctx, a.UserID, a.Recipient, false); err != nil {
		t.Fatal(err)
	}
	if w := post(valid); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if entries, err := srv.globalStore.Suppressions(ctx, a.UserID, now); err != nil || len(entries) != 0 {
		t.Fatal("replayed report restored removed suppression", entries, err)
	}
	if w := post(sign(directReportMIME(a.ID, state.SESComplaint, ""))); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	entries, err := srv.globalStore.Suppressions(ctx, a.UserID, now)
	if err != nil || len(entries) != 1 || entries[0].Address != a.Recipient || entries[0].Reason != "complaint" {
		t.Fatal("redacted ARF lost the one attempted recipient", entries, err)
	}
	if entries, err := srv.globalStore.Suppressions(ctx, b.UserID, now); err != nil || len(entries) != 0 {
		t.Fatal("reports crossed tenants", entries, err)
	}
	if w := post(bytes.Repeat([]byte("x"), directfeedback.MaxReport+1)); w.Code != http.StatusBadRequest {
		t.Fatal("unbounded report", w.Code)
	}
	if err := srv.globalStore.Close(); err != nil {
		t.Fatal(err)
	}
	if w := post(valid); w.Code != http.StatusServiceUnavailable {
		t.Fatal("storage failure acknowledged", w.Code)
	}
}

func FuzzDirectFeedbackReport(f *testing.F) {
	f.Add([]byte(directReportMIME(strings.Repeat("a", 48), state.SESHard, "recipient@example.net")))
	f.Add([]byte(directReportMIME(strings.Repeat("b", 48), state.SESComplaint, "")))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := directfeedback.Parse(raw)
		if err == nil && (!directfeedback.ValidID(r.ID) || r.Kind != state.SESHard && r.Kind != state.SESComplaint) {
			t.Fatalf("invalid parsed report: %+v", r)
		}
	})
}
