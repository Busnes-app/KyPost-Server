package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/ky-primitives/xwing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// sealedMarker is in the invitation only: it must never reach a log, an answer or a file.
const sealedMarker = "SEALED-AGENDA-7f3a"

const sealedICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:s1@example.com\r\nSUMMARY:Planning\r\nDESCRIPTION:" + sealedMarker + "\r\nORGANIZER:mailto:alice@example.com\r\nATTENDEE:mailto:bob@x.test\r\nATTENDEE:mailto:carol@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

type sealedFixture struct {
	*kycalFixture
	pub   xwing.PublicKey
	logs  *bytes.Buffer
	saved *atomic.Int32
}

// savingClient counts Sent copies; a sealed send must file none.
type savingClient struct {
	*fakeMailClient
	saved *atomic.Int32
}

func (c savingClient) SaveSent(context.Context, imapadapter.DraftMessage) error {
	c.saved.Add(1)
	return nil
}

// newSealedFixture is newKyCalFixture with a test sending key for us-east-2 (version 3) and
// captured logs. Test keys only: no production key exists in this repository.
func newSealedFixture(t *testing.T) *sealedFixture {
	t.Helper()
	f := newKyCalFixture(t)
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{
		"us-east-2": []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": time.Now().Add(30 * 24 * time.Hour).Unix()}}}})
	keys, err := kycalendar.ParseSealedKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetSealedKeys(keys)
	logs := &bytes.Buffer{}
	if f.srv.logger, err = logging.NewWithOutput(logs); err != nil {
		t.Fatal(err)
	}
	saved := &atomic.Int32{}
	f.srv.userMu.Lock()
	f.srv.userMail[f.userID] = &serverMailEntry{client: savingClient{f.fake, saved}, updatedAt: "test"}
	f.srv.userMu.Unlock()
	return &sealedFixture{kycalFixture: f, pub: priv.Public(), logs: logs, saved: saved}
}

// sealedReq seals ics for mail, then lets tamper change the body after sealing.
func (f *sealedFixture) sealedReq(t *testing.T, mail kycalendar.SealedMail, ics string, tamper func(map[string]any)) map[string]any {
	t.Helper()
	sealed, err := xwing.Seal(f.pub, []byte(kycalendar.SealedInfo), mail.AAD(), []byte(ics))
	if err != nil {
		t.Fatal(err)
	}
	b := map[string]any{"sub": "sub-1", "issuer": kycalIssuer, "org_id": mail.OrgID, "cell": mail.Cell,
		"sender_account": mail.SenderAccount, "from": mail.From, "recipient": mail.Recipient, "method": mail.Method,
		"message_id": mail.MessageID, "key_version": mail.KeyVersion, "expires": mail.Expires, "sealed": sealed}
	if tamper != nil {
		tamper(b)
	}
	return b
}

func sealedMail(id string) kycalendar.SealedMail {
	return kycalendar.SealedMail{Cell: "us-east-2", OrgID: "org-1", SenderAccount: "acct-1", From: "alice@example.com",
		Recipient: "bob@x.test", Method: "REQUEST", MessageID: id, KeyVersion: 3, Expires: time.Now().Add(time.Hour).Unix()}
}

func postSealed(t *testing.T, srv *Server, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	id, _ := body["message_id"].(string)
	h, err := syncauth.Sign(kycalSecret, time.Now(), kycalendar.EventSealed, "kycal-sealed-"+id, raw)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/calendar/itip/sealed", bytes.NewReader(raw))
	h.Apply(req)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

// freshGuard replaces the KyCalendar client, as a restart or another replica would: the
// signature replay guard is empty, so only the message-ID record can catch a retry.
func freshGuard(srv *Server) {
	base, _ := url.Parse("https://cal.example.com")
	srv.SetKyCalendar(kycalendar.New(base, kycalSecret, http.DefaultTransport))
}

// noSealedTrace fails if the invitation's content reached a log or any file KyPost wrote.
func (f *sealedFixture) noSealedTrace(t *testing.T) {
	t.Helper()
	if strings.Contains(f.logs.String(), sealedMarker) || strings.Contains(f.logs.String(), "Planning") {
		t.Fatal("sealed content in the logs")
	}
	for _, root := range []string{f.srv.stateDir, f.srv.configDir} {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if raw, err := os.ReadFile(path); err == nil && bytes.Contains(raw, []byte(sealedMarker)) {
				t.Errorf("sealed content at rest in %s", path)
			}
			return nil
		})
	}
}

// A sealed payload is opened, sent once from the fixed template to its one recipient, with no
// Sent copy and no trace at rest or in logs; a retry, even after the signature guard is gone,
// is a duplicate.
func TestITIPSealedSends(t *testing.T) {
	f := newSealedFixture(t)
	mail := sealedMail("q0Zx1Yw2Vv3Uu4Tt5Ss6Rr")
	body := f.sealedReq(t, mail, sealedICS, nil)
	rec := postSealed(t, f.srv, body)
	if rec.Code != http.StatusAccepted || answerCode(rec) != "sent" {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var raw string
	select {
	case raw = <-f.delivered:
	case <-time.After(smtpWaitTime):
		t.Fatal("nothing delivered")
	}
	if !strings.Contains(raw, "To: bob@x.test\r\n") || !strings.Contains(raw, "Subject: Planning\r\n") || strings.Contains(raw, "carol@x.test\r\n\r\n") {
		t.Fatalf("message:\n%s", raw)
	}
	if f.saved.Load() != 0 {
		t.Fatal("a sealed send filed a Sent copy")
	}
	if again := postSealed(t, f.srv, body); again.Code != http.StatusOK || answerCode(again) != "duplicate" {
		t.Fatalf("signature replay: %d %s", again.Code, again.Body)
	}
	freshGuard(f.srv)
	if again := postSealed(t, f.srv, body); again.Code != http.StatusOK || answerCode(again) != "duplicate" {
		t.Fatalf("message-ID retry: %d %s", again.Code, again.Body)
	}
	noDelivery(t, f.kycalFixture, "retry")
	f.noSealedTrace(t)

	// From its expiry on KyPost answers expired. The row stays a little longer, for a server
	// whose clock is behind, and then goes.
	claim := state.SealedSend{MessageID: state.KyCalendarClaim(f.userID, mail.MessageID), UserID: f.userID, Job: "x", ExpiresAt: 1}
	for past, want := range []bool{false, true} {
		f.srv.sweepSealedSends(context.Background(), time.Unix(mail.Expires, 0).Add(time.Duration(past)*claimKeptPast))
		if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), claim); err != nil || fresh != want {
			t.Fatalf("%v past its expiry: free %v, want %v (%v)", time.Duration(past)*claimKeptPast, fresh, want, err)
		}
	}
}

// Every refusal answers its code, sends nothing, carries no content, and (refused before
// anything went out) lets the same message ID through afterwards.
func TestITIPSealedRefusals(t *testing.T) {
	const id = "AAAAAAAAAAAAAAAAAAAAAA"
	for name, tc := range map[string]struct {
		mail   func(*kycalendar.SealedMail)
		ics    string
		tamper func(map[string]any)
		setup  func(*testing.T, *sealedFixture)
		status int
		code   string
	}{
		"off":            {setup: func(_ *testing.T, f *sealedFixture) { f.srv.SetSealedKeys(nil) }, status: 404, code: "sealed_off"},
		"other cell":     {mail: func(m *kycalendar.SealedMail) { m.Cell = "eu-1" }, status: 404, code: "sealed_off"},
		"expired":        {mail: func(m *kycalendar.SealedMail) { m.Expires = time.Now().Add(-time.Second).Unix() }, status: 410, code: "expired"},
		"too far ahead":  {mail: func(m *kycalendar.SealedMail) { m.Expires = time.Now().Add(25 * time.Hour).Unix() }, status: 400, code: "bad_body"},
		"short id":       {mail: func(m *kycalendar.SealedMail) { m.MessageID = "short" }, status: 400, code: "bad_body"},
		"no payload":     {tamper: func(b map[string]any) { delete(b, "sealed") }, status: 400, code: "bad_body"},
		"unknown user":   {tamper: func(b map[string]any) { b["sub"] = "sub-2" }, status: 404, code: "no_user"},
		"switch off":     {setup: func(t *testing.T, f *sealedFixture) { f.setEnabled(t, false) }, status: 409, code: "sending_off"},
		"foreign from":   {mail: func(m *kycalendar.SealedMail) { m.From = "mallory@example.com" }, status: 409, code: "bad_from"},
		"tampered rcpt":  {tamper: func(b map[string]any) { b["recipient"] = "carol@x.test" }, status: 422, code: "bad_seal"},
		"tampered org":   {tamper: func(b map[string]any) { b["org_id"] = "org-2" }, status: 422, code: "bad_seal"},
		"tampered exp":   {tamper: func(b map[string]any) { b["expires"] = b["expires"].(int64) + 60 }, status: 422, code: "bad_seal"},
		"unknown key":    {mail: func(m *kycalendar.SealedMail) { m.KeyVersion = 4 }, status: 422, code: "bad_seal"},
		"bad ics":        {ics: "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nX:" + sealedMarker + "\r\n", status: 422, code: "bad_ics"},
		"method differs": {mail: func(m *kycalendar.SealedMail) { m.Method = "CANCEL" }, status: 422, code: "bad_ics"},
		"not attendee":   {mail: func(m *kycalendar.SealedMail) { m.Recipient = "dave@x.test" }, status: 409, code: "bad_recipient"},
		// The user owns team@example.com, but the sealed object's ORGANIZER is alice: only the
		// organizer sends a REQUEST.
		"not organizer": {mail: func(m *kycalendar.SealedMail) { m.From = "team@example.com" }, status: 409, code: "bad_recipient"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedFixture(t)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			mail := sealedMail(id)
			if tc.mail != nil {
				tc.mail(&mail)
			}
			ics := sealedICS
			if tc.ics != "" {
				ics = tc.ics
			}
			rec := postSealed(t, f.srv, f.sealedReq(t, mail, ics, tc.tamper))
			if rec.Code != tc.status || answerCode(rec) != tc.code {
				t.Fatalf("status %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
			}
			if strings.Contains(rec.Body.String(), sealedMarker) {
				t.Fatal("refusal carries content")
			}
			noDelivery(t, f.kycalFixture, name)
			f.noSealedTrace(t)
			// The same message ID still sends once the cause is gone.
			if tc.setup == nil && tc.code != "bad_body" {
				freshGuard(f.srv)
				if ok := postSealed(t, f.srv, f.sealedReq(t, sealedMail(id), sealedICS, nil)); ok.Code != http.StatusAccepted {
					t.Fatalf("retry after %s: %d %s", tc.code, ok.Code, ok.Body)
				}
			}
		})
	}
}

// A send the relay refused before accepting releases its message ID, so KyCalendar's retry
// sends; an uncertain one keeps it, so the retry is a duplicate.
func TestITIPSealedSMTPFailureReleasesClaim(t *testing.T) {
	f := newSealedFixture(t)
	good := f.sealedReq(t, sealedMail("BBBBBBBBBBBBBBBBBBBBBB"), sealedICS, nil)
	if err := writeIMAPConfigPayload(f.srv.userIMAPConfigPath(f.userID), f.srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.example.com", Port: 993, Username: "alice@example.com", Password: "pw", Mailbox: "INBOX",
		SMTPHost: "127.0.0.1", SMTPPort: 1, UpdatedAt: "down"}); err != nil {
		t.Fatal(err)
	}
	if rec := postSealed(t, f.srv, good); rec.Code != http.StatusServiceUnavailable || answerCode(rec) != "smtp_failed" {
		t.Fatalf("relay down: %d %s", rec.Code, rec.Body)
	}
	if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), state.SealedSend{MessageID: "BBBBBBBBBBBBBBBBBBBBBB", UserID: "u", Job: "probe", ExpiresAt: 1}); err != nil || !fresh {
		t.Fatal("a send that never went out kept its message ID", fresh, err)
	}
}

// Paid-before-external-send: an org that hasn't paid may send sealed invitations only to
// Krotri; once it has paid, outside recipients get them.
func TestITIPSealedNeedsPaidOrgForOutside(t *testing.T) {
	f := newSealedFixture(t)
	db := makeMultiTenant(t, f.srv)
	u, _ := f.srv.users.Get(f.userID)
	bindOrg(t, f.srv, db, u, orgA)
	if err := tenancy.ApplyOrg(context.Background(), db, suitedir.Org{ID: orgA, Status: "active", Revision: 99, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: testCell}, time.Now(), tenancy.ExternalSend{}); err != nil {
		t.Fatal(err)
	}
	mail := sealedMail("CCCCCCCCCCCCCCCCCCCCCC")
	mail.OrgID = orgA
	if rec := postSealed(t, f.srv, f.sealedReq(t, mail, sealedICS, nil)); rec.Code != http.StatusForbidden || answerCode(rec) != "external_send_blocked" {
		t.Fatalf("trial org outside: %d %s", rec.Code, rec.Body)
	}
	noDelivery(t, f.kycalFixture, "trial org")
	setOrg(t, db, orgA, "active", true, `{}`)
	freshGuard(f.srv)
	if rec := postSealed(t, f.srv, f.sealedReq(t, mail, sealedICS, nil)); rec.Code != http.StatusAccepted {
		t.Fatalf("paid org outside: %d %s", rec.Code, rec.Body)
	}
}

// Unsetting the sending keys stops new sealed sends, not the expiry of ones already taken.
func TestSealedSweeperRunsWithoutKeys(t *testing.T) {
	f := newSealedFixture(t)
	ctx := context.Background()
	if _, fresh, err := f.srv.globalStore.ClaimSealedSend(ctx, state.SealedSend{MessageID: "Z0Zx1Yw2Vv3Uu4Tt5Ss6Rr", UserID: f.userID, Job: "j", ExpiresAt: time.Now().Add(-2 * claimKeptPast).Unix()}); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	f.srv.SetSealedKeys(nil)
	running, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { f.srv.StartSealedSendSweeper(running); close(done) }() // it sweeps at once
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		rows, err := f.srv.globalStore.ExpiredSealedSends(ctx, time.Now().Unix(), 10)
		if err == nil && len(rows) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("expired row kept with the keys unset", rows, err)
		}
	}
}
