//go:build linux

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const nativeInviteICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:n1@example.test\r\nSUMMARY:Native planning\r\nORGANIZER:mailto:one@example.test\r\nATTENDEE:mailto:visible@outside.test\r\nATTENDEE:mailto:other@outside.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

// qualifyNativeITIP sends a KyCalendar invitation from a native mailbox
// through the real outbox and loopback TLS relay (TestNativeOutboundAPIActualTLSAndPGP
// modes kycalendar*). Refusals come first and dial nothing.
func qualifyNativeITIP(t *testing.T, s *Server, userID, mode string) {
	t.Helper()
	base, _ := url.Parse("https://cal.example.com")
	s.SetKyCalendar(kycalendar.New(base, kycalSecret, http.DefaultTransport))
	if strings.HasPrefix(mode, "kycalendar-sealed") {
		qualifyNativeSealed(t, s, userID, mode)
		return
	}
	body := func(from string) map[string]any {
		return map[string]any{"sub": "native-runtime-one", "issuer": "https://idp.example", "from": from,
			"recipients": []string{"visible@outside.test", "other@outside.test"}, "method": "REQUEST", "ics": nativeInviteICS}
	}
	send := func(id, from string) (int, string) {
		rec := signedSend(t, s, kycalSecret, kycalendar.EventSend, id, body(from))
		return rec.Code, answerCode(rec)
	}
	if code, got := send("ev-off", "one@example.test"); code != 409 || got != "sending_off" {
		t.Fatal("switch off:", code, got)
	}
	on := true
	if err := config.UpdateUserSettings(s.userSettingsPath(userID), func(st *config.UserSettings) error { st.KyCalendar = &on; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"nobody@example.test", "one@outside.test"} {
		if code, got := send("ev-from-"+from, from); code != 409 || got != "bad_from" {
			t.Fatal("foreign from:", from, code, got)
		}
	}
	code, got := send("ev-1", "ONE@example.test")
	switch mode {
	case "kycalendar":
		if code != 202 || got != "sent" {
			t.Fatal("native invitation:", code, got)
		}
	default:
		if code != 503 || got != "smtp_failed" {
			t.Fatal("native failure:", code, got)
		}
	}
	// A refusal for good forgets the ID, so the retry is processed again
	// (here refused before sending); anything that went or may go out is kept.
	code, got = send("ev-1", "nobody@example.test")
	if want := map[string]string{"kycalendar": "duplicate", "kycalendar-lost-ack": "duplicate", "kycalendar-refused": "bad_from"}[mode]; got != want {
		t.Fatal("retry of ev-1:", code, got, "want", want)
	}
	a, _, err := s.nativeMailAssignment(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(s.userStateDir(userID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	messages, err := box.List(context.Background(), "Sent", 0, 10)
	if mode != "kycalendar" {
		if err != nil || len(messages) != 0 {
			t.Fatal("unsent invitation filed in Sent", messages, err)
		}
		return
	}
	if err != nil || len(messages) != 1 {
		t.Fatal("Sent missing or duplicated", messages, err)
	}
	sent, err := box.Raw(context.Background(), "Sent", messages[0].ID)
	if err != nil || !bytes.Contains(sent, []byte("text/calendar; method=REQUEST")) || !strings.Contains(string(sent), "Subject: Native planning") {
		t.Fatalf("Sent copy lacks the invitation: %v\n%s", err, sent)
	}
}

// qualifyNativeSealed sends a sealed invitation from a native mailbox through the real outbox
// and TLS relay: no Sent copy, and the outbox keeps no MIME once the job finished. With the
// relay's acknowledgement lost the job stays whole, a retry is not confirmed, and at expiry the
// sweeper ends and compacts it.
func qualifyNativeSealed(t *testing.T, s *Server, userID, mode string) {
	t.Helper()
	ctx := context.Background()
	on := true
	if err := config.UpdateUserSettings(s.userSettingsPath(userID), func(st *config.UserSettings) error { st.KyCalendar = &on; return nil }); err != nil {
		t.Fatal(err)
	}
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{
		"us-east-2": []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": time.Now().Add(time.Hour).Unix()}}}})
	k, err := kycalendar.ParseSealedKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSealedKeys(k)
	f := &sealedFixture{pub: priv.Public()}
	m := sealedMail("NNNNNNNNNNNNNNNNNNNNNN")
	m.From, m.Recipient = "one@example.test", "visible@outside.test"
	body := f.sealedReq(t, m, nativeInviteICS, func(b map[string]any) { b["sub"], b["issuer"] = "native-runtime-one", "https://idp.example" })
	// An earlier attempt stopped between its claim and the outbox: nothing was handed over, so
	// the retry sends, under that attempt's job.
	const job1 = "11111111-1111-4111-8111-111111111111"
	if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, state.SealedSend{MessageID: state.KyCalendarClaim(userID, m.MessageID), UserID: userID, Mailbox: userID, Job: job1, ExpiresAt: m.Expires}); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	rec := postSealed(t, s, body)
	lost := strings.HasSuffix(mode, "lost-ack")
	if want := map[bool]int{false: http.StatusAccepted, true: http.StatusServiceUnavailable}[lost]; rec.Code != want {
		t.Fatalf("native sealed send: %d %s", rec.Code, rec.Body)
	}
	for _, guard := range []string{"kept", "fresh"} {
		if guard == "fresh" {
			freshGuard(s)
		}
		again := postSealed(t, s, body)
		if want := map[bool]string{false: "duplicate", true: "not_confirmed"}[lost]; answerCode(again) != want || (again.Code == http.StatusOK) == lost {
			t.Fatalf("native sealed retry, replay guard %s: %d %s", guard, again.Code, again.Body)
		}
	}
	a, _, err := s.nativeMailAssignment(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(s.userStateDir(userID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if messages, err := box.List(ctx, "Sent", 0, 10); err != nil || len(messages) != 0 {
		t.Fatal("a sealed send filed Sent", messages, err)
	}
	rows, err := s.globalStore.ExpiredSealedSends(ctx, m.Expires, state.SealedSend{}, 10)
	if err != nil || len(rows) != 1 || rows[0].Mailbox != userID || rows[0].Job != job1 {
		t.Fatal("sealed send not indexed", rows, err)
	}
	key, err := cryptutil.LoadKey(filepath.Join(config.SecretDir(), "native-relay.key"))
	if err != nil {
		t.Fatal(err)
	}
	job, statuses, _, err := box.ReadOutbound(ctx, key, rows[0].Job)
	if err != nil || lost && job.ExpiresAt != m.Expires || (job.Deliveries[0].Raw == nil) == lost {
		t.Fatalf("outbox job %+v %+v %v", job, statuses, err)
	}
	// At expiry plus the submission grace, whatever state the job is in, nothing readable stays.
	s.sweepSealedSends(ctx, time.Unix(m.Expires, 0).Add(16*time.Minute))
	job, statuses, _, err = box.ReadOutbound(ctx, key, rows[0].Job)
	if err != nil || job.Deliveries[0].Raw != nil || job.Deliveries[0].Recipients != nil {
		t.Fatalf("expired job still readable: %+v %+v %v", job, statuses, err)
	}
	if rest, err := s.globalStore.ExpiredSealedSends(ctx, m.Expires, state.SealedSend{}, 10); err != nil || len(rest) != 0 {
		t.Fatal("swept row kept", rest, err)
	}
}
