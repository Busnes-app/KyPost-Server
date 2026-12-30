package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// calendarFixture is a hosted server that KyCalendar may use for fx.a. Its relay is a closed port,
// so a stored message waits for its next try.
type calendarFixture struct {
	*ruleFixture
	pub      xwing.PublicKey
	sub, iss string
	n        int
	shared   sharedCalendar
}

// sharedCalendar are the answers KyCalendar knows: the examples of docs/calendar-sealed-send-v2.md.
type sharedCalendar struct {
	Classes []struct {
		Finding, Class string
		Answer         *sharedAnswer
	}
	Answers struct{ Final, Again []sharedAnswer }
	States  []struct{ State, Code string }
}

type sharedAnswer struct {
	Status        int
	Code, Outcome string
}

func (a sharedAnswer) String() string { return fmt.Sprint(a.Status, " ", a.Code+a.Outcome) }

func newCalendarFixture(t *testing.T) *calendarFixture {
	t.Helper()
	fx := newRuleFixture(t)
	s := fx.srv
	base, _ := url.Parse("https://cal.example.com")
	s.SetKyCalendar(kycalendar.New(base, kycalSecret, http.DefaultTransport))
	priv := must1(xwing.Generate())
	key := []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": time.Now().Add(time.Hour).Unix()}}
	raw, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{"us-east-2": key, testCell: key}})
	s.SetSealedKeys(must1(kycalendar.ParseSealedKeys(raw)))
	check(fx.orgFixture, os.WriteFile(filepath.Join(config.SecretDir(), "calendar-hash.key"), []byte("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="), 0o600))
	on := true
	check(fx.orgFixture, config.UpdateUserSettings(s.userSettingsPath(fx.a.ID), func(st *config.UserSettings) error { st.KyCalendar = &on; return nil }))
	check(fx.orgFixture, tenancy.SetSendDomains(t.Context(), s.tenancy, []string{"example.test", "other-krotri.test"}, time.Now()))
	out := &calendarFixture{ruleFixture: fx, pub: priv.Public(), sub: fx.a.SSOSub, iss: fx.a.SSOIssuer}
	check(fx.orgFixture, json.Unmarshal(must1(os.ReadFile("../../../testdata/calendar-sealed-send-v2.json")), &out.shared))
	return out
}

// signed posts body as KyCalendar does and returns the status, the outcome or code, and the answer.
func (fx *calendarFixture) signed(path, event, id string, body map[string]any) (int, string, *httptest.ResponseRecorder) {
	fx.t.Helper()
	raw, _ := json.Marshal(body)
	h := must1(syncauth.Sign(kycalSecret, time.Now(), event, id, raw))
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	h.Apply(req)
	rec := httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(rec, req)
	return rec.Code, answerCode(rec), rec
}

func (fx *calendarFixture) id() string { fx.n++; return fmt.Sprintf("message-%016d", fx.n) }

func (fx *calendarFixture) event(method, from, to string, sequence int) string {
	guest, status := "ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:"+to, "STATUS:CONFIRMED"
	organizer := from
	switch method {
	case "CANCEL":
		guest, status = "ATTENDEE:mailto:"+to, "STATUS:CANCELLED"
	case "REPLY":
		guest, status, organizer = "ATTENDEE;PARTSTAT=ACCEPTED:mailto:"+from, "", to
	}
	lines := []string{"BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//t//EN", "METHOD:" + method, "BEGIN:VEVENT", "UID:event-1", fmt.Sprint("SEQUENCE:", sequence),
		"DTSTAMP:20261225T090000Z", "DTSTART:20270112T120000Z", "DTEND:20270112T130000Z", status, "SUMMARY:" + sealedMarker, "ORGANIZER:mailto:" + organizer, guest, "END:VEVENT", "END:VCALENDAR", ""}
	return strings.Join(slices.DeleteFunc(lines[:len(lines)-1], func(l string) bool { return l == "" }), "\r\n") + "\r\n"
}

// body seals ics for m as the organizer's browser does.
func (fx *calendarFixture) body(m kycalendar.SealedMailV2, ics string) map[string]any {
	return fx.bodyWith(m, ics, "")
}

func (fx *calendarFixture) bodyWith(m kycalendar.SealedMailV2, ics, record string) map[string]any {
	fx.t.Helper()
	var plain []byte
	for _, f := range []string{ics, record} {
		plain = append(append(plain, byte(len(f)>>24), byte(len(f)>>16), byte(len(f)>>8), byte(len(f))), f...)
	}
	sealed := must1(xwing.Seal(fx.pub, []byte(kycalendar.SealedInfoV2), m.AAD(), plain))
	var b map[string]any
	raw, _ := json.Marshal(m)
	_ = json.Unmarshal(raw, &b)
	b["expires"], b["key_version"] = m.Expires, m.KeyVersion
	b["sub"], b["issuer"], b["sealed"] = fx.sub, fx.iss, sealed
	return b
}

func (fx *calendarFixture) mail(method, to string) kycalendar.SealedMailV2 {
	return kycalendar.SealedMailV2{Version: 2, Class: "outside", SealedMail: kycalendar.SealedMail{Cell: "us-east-2", OrgID: fx.a.OrgID, SenderAccount: "acct-1",
		From: fx.from, Recipient: to, Method: method, MessageID: fx.id(), KeyVersion: 3, Expires: time.Now().Add(time.Hour).Unix()}}
}

func (fx *calendarFixture) post(b map[string]any) (int, string) {
	fx.t.Helper()
	status, code, _ := fx.signed("/api/calendar/itip/sealed", kycalendar.EventSealed, fmt.Sprint("kycal-sealed-", b["message_id"]), b)
	if got := (sharedAnswer{Status: status, Code: code}).String(); !slices.ContainsFunc(slices.Concat(fx.shared.Answers.Final, fx.shared.Answers.Again), func(a sharedAnswer) bool { return a.String() == got }) {
		fx.t.Errorf("KyCalendar doesn't know the answer %s", got)
	}
	return status, code
}

func (fx *calendarFixture) row(id string) state.CalendarSend {
	fx.t.Helper()
	id = state.KyCalendarClaim(fx.a.ID, id)
	return must1(fx.srv.globalStore.CalendarSends(fx.t.Context(), fx.a.ID, []string{id}))[id]
}

// states asks as KyCalendar's server does.
func (fx *calendarFixture) ask(ids ...string) []string {
	fx.t.Helper()
	status, _, rec := fx.signed("/api/calendar/itip/states", kycalendar.EventStates, newID(fx.orgFixture), map[string]any{"sub": fx.sub, "issuer": fx.iss, "org_id": fx.a.OrgID, "message_ids": ids})
	var out struct {
		States []struct {
			MessageID string `json:"message_id"`
			State     string
			Code      string
		}
		Missed *int
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || status != http.StatusOK || out.Missed == nil || len(out.States) != len(ids) {
		fx.t.Fatalf("states: %d %s", status, rec.Body)
	}
	var got []string
	for i, s := range out.States {
		if s.MessageID != ids[i] {
			fx.t.Fatalf("answered in another order: %s", rec.Body)
		}
		if !slices.Contains(fx.shared.States, struct{ State, Code string }{s.State, s.Code}) {
			fx.t.Errorf("KyCalendar doesn't know the state %s %s", s.State, s.Code)
		}
		got = append(got, strings.TrimSpace(s.State+" "+s.Code))
	}
	return got
}

// A payload for a guest outside goes into the outbox once, as mail from the fixed text, and
// KyCalendar hears what becomes of it. Nothing of it reaches the log or the sender's mailbox.
func TestCalendarSendQueues(t *testing.T) {
	fx := newCalendarFixture(t)
	m := fx.mail("REQUEST", outsider)
	b := fx.body(m, fx.event("REQUEST", fx.from, outsider, 0))
	if status, got := fx.post(b); status != http.StatusAccepted || got != "queued" {
		t.Fatal(status, got, fx.logs.take())
	}
	row := fx.row(m.MessageID)
	fx.dueNow(row.Job)
	job, _, _, err := fx.box.ReadOutbound(t.Context(), fx.key, row.Job)
	check(fx.orgFixture, err)
	raw := string(job.Deliveries[0].Raw)
	for _, want := range []string{"To: " + outsider + "\r\n", "From: " + fx.from + "\r\n", "Subject: Invitation: " + sealedMarker, "multipart/alternative", "text/calendar; method=REQUEST"} {
		if !strings.Contains(raw, want) {
			t.Errorf("no %q in\n%s", want, raw)
		}
	}
	if strings.Contains(raw, m.MessageID) || strings.Contains(raw, "attachment") || job.Calendar != "outside" || job.Account == "" || job.ExpiresAt != m.Expires || len(job.Sent) != 0 || !row.Queued {
		t.Errorf("%+v\n%s", row, raw)
	}
	for range 2 { // with the replay guard and without it
		if status, got := fx.post(b); status != http.StatusOK || got != "duplicate" {
			t.Fatal(status, got)
		}
		freshGuard(fx.srv)
	}
	if got := fx.ask(m.MessageID, "somebody-elses-message-id"); !slices.Equal(got, []string{"waiting", "unknown"}) {
		t.Error(got)
	}
	if n := len(fx.texts(fx.a, "Sent")) + len(fx.texts(fx.a, "INBOX")); n != 0 || strings.Contains(fx.logs.take(), sealedMarker) {
		t.Error("it left a trace", n)
	}
}

// The organizer's page says whether it is the guest's first message about the event, whatever the
// event's version is.
func TestCalendarSendNamesAChange(t *testing.T) {
	fx := newCalendarFixture(t)
	for i, record := range []string{"", "changed"} {
		m := fx.mail("REQUEST", fmt.Sprintf("guest%d@outside.test", i))
		if status, got := fx.post(fx.bodyWith(m, fx.event("REQUEST", fx.from, m.Recipient, 3-3*i), record)); status != http.StatusAccepted || got != "queued" {
			t.Fatal(status, got)
		}
		row := fx.row(m.MessageID)
		fx.dueNow(row.Job)
		job, _, _, err := fx.box.ReadOutbound(t.Context(), fx.key, row.Job)
		check(fx.orgFixture, err)
		if want := []string{"Subject: Invitation: ", "Subject: Changed: "}[i]; !strings.Contains(string(job.Deliveries[0].Raw), want) {
			t.Errorf("no %q in\n%s", want, job.Deliveries[0].Raw)
		}
		if job.CalendarKind != state.CalendarNew {
			t.Error("the word of the page counted:", job.CalendarKind)
		}
	}
	m := fx.mail("CANCEL", outsider)
	if status, got := fx.post(fx.bodyWith(m, fx.event("CANCEL", fx.from, outsider, 4), "changed")); status != 422 || got != "bad_seal" {
		t.Error("a cancellation as a change:", status, got)
	}
}

// Every refusal, before anything is charged or stored: the same body may come again.
func TestCalendarSendRefuses(t *testing.T) {
	fx := newCalendarFixture(t)
	b, _ := fx.equip(fx.b)
	ics := fx.event("REQUEST", fx.from, outsider, 0)
	bodyOf := func(change func(*kycalendar.SealedMailV2)) map[string]any {
		m := fx.mail("REQUEST", outsider)
		if change != nil {
			change(&m)
		}
		return fx.body(m, ics)
	}
	set := func(key string, v any) map[string]any { x := bodyOf(nil); x[key] = v; return x }
	without := func(key string) map[string]any { x := bodyOf(nil); delete(x, key); return x }
	to := func(address, class string) map[string]any {
		m := fx.mail("REQUEST", address)
		m.Class = class
		return fx.body(m, fx.event("REQUEST", fx.from, address, 0))
	}
	for name, tc := range map[string]struct {
		body map[string]any
		want string
	}{
		"no version":                {without("version"), "400 bad_body"},
		"version 1":                 {set("version", 1), "400 bad_body"},
		"version 3":                 {set("version", 3), "400 bad_body"},
		"no class":                  {without("class"), "400 bad_body"},
		"unknown field":             {set("note", "x"), "400 bad_body"},
		"too far ahead":             {bodyOf(func(m *kycalendar.SealedMailV2) { m.Expires = time.Now().Add(25 * time.Hour).Unix() }), "400 bad_body"},
		"too large":                 {set("sealed", make([]byte, kycalendar.MaxSealed+1)), "400 bad_body"},
		"expired":                   {bodyOf(func(m *kycalendar.SealedMailV2) { m.Expires = time.Now().Unix() }), "410 expired"},
		"another cell":              {bodyOf(func(m *kycalendar.SealedMailV2) { m.Cell = "eu-west-9" }), "404 sealed_off"},
		"another organisation":      {bodyOf(func(m *kycalendar.SealedMailV2) { m.OrgID = fx.b.OrgID }), "404 no_user"},
		"nobody":                    {set("sub", "nobody"), "404 no_user"},
		"another class than sealed": {set("class", "krotri"), "422 bad_seal"},
		"somebody else's From":      {bodyOf(func(m *kycalendar.SealedMailV2) { m.From = b }), "409 bad_from"},
		"another guest":             {bodyOf(func(m *kycalendar.SealedMailV2) { m.Recipient = "x@outside.test" }), "409 bad_recipient"},
		"two guests":                {fx.body(fx.mail("REQUEST", outsider), strings.Replace(ics, "END:VEVENT", "ATTENDEE:mailto:x@outside.test\r\nEND:VEVENT", 1)), "422 bad_ics"},
		"answer without invitation": {fx.body(fx.mail("REPLY", outsider), fx.event("REPLY", fx.from, outsider, 0)), "409 no_invitation"},
		"outside, seen as Krotri":   {to(outsider, "krotri"), "409 now_outside"},
		"a member with a key":       {to(b, "outside"), "409 encryption_required"},
		"a member, seen as Krotri":  {to(b, "krotri"), "409 krotri_no_key"},
		"nobody's address here":     {to("nobody@example.test", "outside"), "409 encryption_required"},
		"nobody's, seen as Krotri":  {to("nobody@example.test", "krotri"), "409 krotri_no_key"},
		"another server":            {to("x@other-krotri.test", "outside"), "409 encryption_required"},
		"another server, as Krotri": {to("x@other-krotri.test", "krotri"), "409 krotri_no_key"},
	} {
		status, got := fx.post(tc.body)
		if fmt.Sprint(status, " ", got) != tc.want {
			t.Errorf("%s: %d %s, want %s", name, status, got, tc.want)
		}
		id := fmt.Sprint(tc.body["message_id"])
		if fx.row(id).Job != "" {
			t.Errorf("%s: left a claim", name)
		}
	}
	// Each class against each finding, as KyCalendar's tests have it.
	classes := func(finding, address string) {
		n := 0
		for _, c := range fx.shared.Classes {
			if c.Finding != finding || c.Answer == nil {
				continue
			}
			n++
			if status, got := fx.post(to(address, c.Class)); fmt.Sprint(status, " ", got) != c.Answer.String() {
				t.Errorf("%s as %s: %d %s, want %s", finding, c.Class, status, got, c.Answer)
			}
		}
		if n == 0 {
			t.Errorf("no example for %s", finding)
		}
	}
	classes("outside", outsider)
	classes("krotri_key", b)
	classes("krotri_no_key", hostedAddress(fx.orgFixture, fx.other.User, ""))
	classes("own_domain_nobody", "nobody@example.test")
	classes("other_krotri_server", "x@other-krotri.test")
	// Without a list, or with an old one, nobody is outside.
	good := bodyOf(nil)
	check(fx.orgFixture, tenancy.SetSendDomains(t.Context(), fx.srv.tenancy, []string{"example.test"}, time.Now().Add(-tenancy.StaleAfter-time.Minute)))
	if status, got := fx.post(good); status != 503 || got != "directory_unavailable" {
		t.Error("old list:", status, got)
	}
	classes("list_stale", outsider)
	must1(fx.srv.tenancy.Exec(`DELETE FROM send_domains`))
	if status, got := fx.post(good); status != 503 || got != "directory_unavailable" {
		t.Error("no list:", status, got)
	}
	classes("list_missing", outsider)
	check(fx.orgFixture, tenancy.SetSendDomains(t.Context(), fx.srv.tenancy, []string{"example.test"}, time.Now()))
	var paid string
	check(fx.orgFixture, fx.srv.tenancy.QueryRow(`SELECT external_send FROM orgs WHERE id = ?`, fx.a.OrgID).Scan(&paid))
	must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = 'none' WHERE id = ?`, fx.a.OrgID))
	if status, got := fx.post(good); status != 403 || got != "external_send_blocked" {
		t.Error("unpaid:", status, got)
	}
	if ids := must1(fx.box.PendingOutbound(t.Context(), 10)); len(ids) != 0 {
		t.Error("stored", ids)
	}
	must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = ? WHERE id = ?`, paid, fx.a.OrgID))
	if status, got := fx.post(good); status != 202 || got != "queued" {
		t.Error("the same body again:", status, got)
	}
}

// An answer goes only to an organizer whose signed invitation this person got by mail.
func TestCalendarAnswerNeedsItsInvitation(t *testing.T) {
	fx := newCalendarFixture(t)
	tags := must1(kycalendar.LoadTags())
	dir := filepath.Join(fx.srv.stateDir, "receiving")
	must1(ingress.Open(dir, ingress.ReceivingLimits)).Close()
	fx.exec(filepath.Join(dir, "ingress.db"), ingress.Kind, `INSERT INTO calendar_invitations(owner,tag,seen) VALUES(?,?,?)`, fx.a.ID, tags.Invitation(fx.a.ID, "event-1", outsider), time.Now().Unix())
	for to, want := range map[string]string{outsider: "queued", "other@outside.test": "no_invitation"} {
		if _, got := fx.post(fx.body(fx.mail("REPLY", to), fx.event("REPLY", fx.from, to, 0))); got != want {
			t.Error(to, got)
		}
	}
}

// A signed invitation that names somebody else as organizer reaches the calendar, but no answer goes
// to that address. The arrival is app's TestCalendarInvitationIsRecordedForItsOrganizer.
func TestCalendarAnswerToAnotherOrganizerIsRefused(t *testing.T) {
	fx := newCalendarFixture(t)
	tags := must1(kycalendar.LoadTags())
	dir := filepath.Join(fx.srv.stateDir, "receiving")
	must1(ingress.Open(dir, ingress.ReceivingLimits)).Close()
	for _, c := range []struct{ signedBy, want string }{{"third@outside.test", "409 no_invitation"}, {outsider, "202 queued"}} {
		o, code := calpart.Parse(t.Context(), []byte(fx.event("REQUEST", outsider, fx.from, 0)), "REQUEST")
		if code != calpart.None || o.Organizer != outsider {
			t.Fatal(code)
		}
		if o.Recorded(c.signedBy, calpart.Sender) { // as the receiving process does
			fx.exec(filepath.Join(dir, "ingress.db"), ingress.Kind, `INSERT INTO calendar_invitations(owner,tag,seen) VALUES(?,?,?)`, fx.a.ID, tags.Invitation(fx.a.ID, o.UID, o.Organizer), time.Now().Unix())
		}
		if status, got := fx.post(fx.body(fx.mail("REPLY", outsider), fx.event("REPLY", fx.from, outsider, 0))); fmt.Sprint(status, " ", got) != c.want {
			t.Error("signed by", c.signedBy, status, got, "want", c.want)
		}
	}
}

// A change or a cancellation ends what still waits for the same guest about the same event, and
// nothing else. A request that comes again after a crash finds its message.
func TestCalendarSendSupersedes(t *testing.T) {
	fx := newCalendarFixture(t)
	send := func(method, to string, sequence int) string {
		t.Helper()
		m := fx.mail(method, to)
		if status, got := fx.post(fx.body(m, fx.event(method, fx.from, to, sequence))); status != 202 || got != "queued" {
			t.Fatal(method, status, got)
		}
		fx.dueNow(fx.row(m.MessageID).Job)
		return m.MessageID
	}
	first, other := send("REQUEST", outsider, 0), send("REQUEST", "other@outside.test", 0)
	cancel := send("CANCEL", outsider, 1)
	if got := fx.ask(first, other, cancel); !slices.Equal(got, []string{"failed superseded", "waiting", "waiting"}) {
		t.Error(got)
	}

	// Being sent right now: the newer one comes again, and takes nothing from the older.
	row := fx.row(other)
	_, claim, err := fx.box.ClaimOutbound(t.Context(), fx.key, row.Job, 0, fx.generation(row.Job))
	check(fx.orgFixture, err)
	m := fx.mail("REQUEST", "other@outside.test")
	b := fx.body(m, fx.event("REQUEST", fx.from, "other@outside.test", 1))
	if status, got := fx.post(b); status != 503 || got != "unavailable" || fx.row(m.MessageID).Job != "" || fx.row(other).Code != "" {
		t.Error("beside a running attempt:", status, got, fx.row(other))
	}
	check(fx.orgFixture, fx.box.CompleteOutbound(t.Context(), fx.key, row.Job, 0, claim, nil))
	if status, got := fx.post(b); status != 202 || got != "queued" {
		t.Error("after it:", status, got)
	}
	if got := fx.ask(other); got[0] != "handed_over" {
		t.Error(got)
	}

	// The process ended between storing the message and the mark.
	fx.exec(filepath.Join(fx.srv.stateDir, "state.db"), state.Kind, `UPDATE calendar_sealed_sends SET queued = 0 WHERE message_id = ?`, state.KyCalendarClaim(fx.a.ID, m.MessageID))
	if status, got := fx.post(b); status != 503 || got != "unavailable" {
		t.Error("too early:", status, got)
	}
	fx.exec(filepath.Join(fx.srv.stateDir, "state.db"), state.Kind, `UPDATE calendar_sealed_sends SET claimed_at = claimed_at - 120 WHERE message_id = ?`, state.KyCalendarClaim(fx.a.ID, m.MessageID))
	if status, got := fx.post(b); status != 200 || got != "duplicate" || !fx.row(m.MessageID).Queued {
		t.Error("the message is there:", status, got)
	}
}

// An older message that comes again after a newer one is stored neither ends that one nor goes out
// after it. While the newer one isn't known to be stored, it is asked to come again.
func TestCalendarSendRepeatedAfterANewerOne(t *testing.T) {
	fx := newCalendarFixture(t)
	path := filepath.Join(fx.srv.stateDir, "state.db")
	claimed := func(m kycalendar.SealedMailV2, change string, args ...any) {
		fx.exec(path, state.Kind, `UPDATE calendar_sealed_sends SET `+change+` WHERE message_id = ?`, append(args, state.KyCalendarClaim(fx.a.ID, m.MessageID))...)
	}
	old := fx.mail("REQUEST", outsider)
	b := fx.body(old, fx.event("REQUEST", fx.from, outsider, 0))
	tags := must1(kycalendar.LoadTags())
	row := state.CalendarSend{SealedSend: state.SealedSend{MessageID: state.KyCalendarClaim(fx.a.ID, old.MessageID), UserID: fx.a.ID, Mailbox: fx.a.ID, Job: newID(fx.orgFixture), ExpiresAt: old.Expires},
		Event: tags.Event(fx.a.OrgID, fx.a.ID, "event-1", fx.from, outsider)}
	if got, err := fx.srv.globalStore.ClaimCalendarSend(t.Context(), &row, time.Now().Add(-3*time.Minute)); err != nil || got != state.SealedFree {
		t.Fatal(got, err)
	}
	cancel := fx.mail("CANCEL", outsider)
	if status, got := fx.post(fx.body(cancel, fx.event("CANCEL", fx.from, outsider, 1))); status != 202 || got != "queued" {
		t.Fatal(status, got)
	}
	fx.dueNow(fx.row(cancel.MessageID).Job)
	claimed(cancel, "queued = 0")
	if status, got := fx.post(b); status != 503 || got != "unavailable" {
		t.Error("while the newer one isn't known to be stored:", status, got)
	}
	claimed(cancel, "queued = 1")
	if status, got := fx.post(b); status != 200 || got != "duplicate" {
		t.Error("after the newer one:", status, got)
	}
	if got := fx.ask(old.MessageID, cancel.MessageID); !slices.Equal(got, []string{"failed superseded", "waiting"}) {
		t.Error(got)
	}
	if ids := must1(fx.box.PendingOutbound(t.Context(), 10)); len(ids) != 1 {
		t.Error("waiting to go out:", ids)
	}
}

// A repeat that took a claim over and is refused leaves it with its job ID, which the attempt before
// it may still store. The next repeat sends under the same one.
func TestCalendarSendRefusedAfterATakeover(t *testing.T) {
	fx := newCalendarFixture(t)
	m := fx.mail("REQUEST", outsider)
	b := fx.body(m, fx.event("REQUEST", fx.from, outsider, 0))
	tags := must1(kycalendar.LoadTags())
	first := newID(fx.orgFixture)
	row := state.CalendarSend{SealedSend: state.SealedSend{MessageID: state.KyCalendarClaim(fx.a.ID, m.MessageID), UserID: fx.a.ID, Mailbox: fx.a.ID, Job: first, ExpiresAt: m.Expires},
		Event: tags.Event(fx.a.OrgID, fx.a.ID, "event-1", fx.from, outsider)}
	if got, err := fx.srv.globalStore.ClaimCalendarSend(t.Context(), &row, time.Now().Add(-3*time.Minute)); err != nil || got != state.SealedFree {
		t.Fatal(got, err)
	}
	// Another message about the event is being stored, so this one is told to come again.
	before := row
	before.MessageID, before.Job = state.KyCalendarClaim(fx.a.ID, fx.id()), newID(fx.orgFixture)
	if got, err := fx.srv.globalStore.ClaimCalendarSend(t.Context(), &before, time.Now()); err != nil || got != state.SealedFree {
		t.Fatal(got, err)
	}
	path := filepath.Join(fx.srv.stateDir, "state.db")
	fx.exec(path, state.Kind, `UPDATE calendar_sealed_sends SET arrival = 0 WHERE message_id = ?`, before.MessageID)
	if status, got := fx.post(b); status != 503 || got != "unavailable" || fx.row(m.MessageID).Job != first {
		t.Fatal("refused:", status, got, fx.row(m.MessageID))
	}
	fx.exec(path, state.Kind, `DELETE FROM calendar_sealed_sends WHERE message_id = ?`, before.MessageID)
	if status, got := fx.post(b); status != 202 || got != "queued" || fx.row(m.MessageID).Job != first {
		t.Error("again:", status, got, fx.row(m.MessageID))
	}
}

// The plain route is for self-hosted servers: here a message comes sealed or not at all.
func TestCalendarPlainRouteIsSelfHosted(t *testing.T) {
	fx := newCalendarFixture(t)
	if status, got, _ := fx.signed("/api/calendar/itip/send", kycalendar.EventSend, newID(fx.orgFixture), map[string]any{"sub": fx.sub, "issuer": fx.iss, "from": fx.from,
		"recipients": []string{outsider}, "method": "REQUEST", "subject": "Lunch", "text": "Lunch", "ics": fx.event("REQUEST", fx.from, outsider, 0)}); status != 404 || got != "kycalendar_off" {
		t.Error(status, got)
	}
	if ids := must1(fx.box.PendingOutbound(t.Context(), 10)); len(ids) != 0 {
		t.Error("stored", ids)
	}
}

// Every guest knows an event's UID. Messages of two people, in one organization or in two, with the
// same UID to the same guest neither end each other nor wait for each other.
func TestCalendarSendSupersedesOnlyOnesOwn(t *testing.T) {
	fx := newCalendarFixture(t)
	mine := fx.a
	as := func(m orgMember) {
		on := true
		check(fx.orgFixture, config.UpdateUserSettings(fx.srv.userSettingsPath(m.ID), func(st *config.UserSettings) error { st.KyCalendar = &on; return nil }))
		fx.a, fx.from, fx.sub, fx.iss = m, hostedAddress(fx.orgFixture, m.User, ""), m.SSOSub, m.SSOIssuer
	}
	send := func(method string, sequence int) string {
		t.Helper()
		m := fx.mail(method, outsider)
		if status, got := fx.post(fx.body(m, fx.event(method, fx.from, outsider, sequence))); status != 202 || got != "queued" {
			t.Fatal(method, fx.sub, status, got)
		}
		fx.dueNow(fx.row(m.MessageID).Job)
		return m.MessageID
	}
	people := []orgMember{mine, fx.other, fx.b}
	var first []string
	for _, m := range people {
		as(m)
		first = append(first, send("REQUEST", 0))
	}
	for i, m := range people {
		as(m)
		if got := fx.ask(first[i]); got[0] != "waiting" {
			t.Errorf("%s: %s after the others' messages", m.SSOSub, got)
		}
	}
	for i, m := range people {
		as(m)
		if got := fx.ask(first[i], send("CANCEL", 1)); !slices.Equal(got, []string{"failed superseded", "waiting"}) {
			t.Errorf("%s: %s after a cancellation of one's own", m.SSOSub, got)
		}
		for j := i + 1; j < len(people); j++ {
			as(people[j])
			if got := fx.ask(first[j]); got[0] != "waiting" {
				t.Errorf("%s: %s after another's cancellation", people[j].SSOSub, got)
			}
		}
	}

	// Nor does a message ID that somebody else has used say anything, or take anything away.
	used := first[0]
	as(people[1])
	if got := fx.ask(used); got[0] != "unknown" {
		t.Error("somebody else's message ID:", got)
	}
	m := fx.mail("REQUEST", "own-id@outside.test")
	m.MessageID = used
	if status, got := fx.post(fx.body(m, fx.event("REQUEST", fx.from, m.Recipient, 0))); status != 202 || got != "queued" {
		t.Error("a message ID used by somebody else:", status, got)
	}
}

// A waiting message is checked again before it goes, and its end is told to KyCalendar alone.
func TestCalendarSendEnds(t *testing.T) {
	fx := newCalendarFixture(t)
	send := func(to string) (string, string) {
		t.Helper()
		m := fx.mail("REQUEST", to)
		if status, got := fx.post(fx.body(m, fx.event("REQUEST", fx.from, to, 0))); status != 202 {
			t.Fatal(status, got)
		}
		job := fx.row(m.MessageID).Job
		fx.dueNow(job)
		return m.MessageID, job
	}
	recover := func(job string) { _ = fx.srv.nativeOutbound().Recover(t.Context(), fx.a.ID, job) }

	// Nobody can tell: it waits, in every mode of the rule for members.
	t.Setenv(config.InternalEncryptionEnv, "report")
	id, job := send("a@outside.test")
	must1(fx.srv.tenancy.Exec(`DELETE FROM send_domains`))
	recover(job)
	if got := fx.ask(id); got[0] != "waiting" {
		t.Error("without a list:", got)
	}
	check(fx.orgFixture, tenancy.SetSendDomains(t.Context(), fx.srv.tenancy, []string{"example.test", "outside.test"}, time.Now()))
	recover(job)
	if got := fx.ask(id); got[0] != "failed encryption_required" {
		t.Error("on Krotri since:", got)
	}
	check(fx.orgFixture, tenancy.SetSendDomains(t.Context(), fx.srv.tenancy, []string{"example.test"}, time.Now()))

	refused, job := send("b@outside.test")
	_, claim, err := fx.box.ClaimOutbound(t.Context(), fx.key, job, 0, fx.generation(job))
	check(fx.orgFixture, err)
	check(fx.orgFixture, fx.box.CompleteOutbound(t.Context(), fx.key, job, 0, claim, &textproto.Error{Code: 550, Msg: "no such user"}))
	unsure, unsureJob := send("c@outside.test")
	_, claim, err = fx.box.ClaimOutbound(t.Context(), fx.key, unsureJob, 0, fx.generation(unsureJob))
	check(fx.orgFixture, err)
	check(fx.orgFixture, fx.box.CompleteOutbound(t.Context(), fx.key, unsureJob, 0, claim, mailmsg.ErrSMTPAcceptanceUncertain))
	waiting, waitingJob := send("d@outside.test")
	// Broken off while it was being sent: nobody will ever say whether it went out.
	cut, cutJob := send("e@outside.test")
	_, _, err = fx.box.ClaimOutbound(t.Context(), fx.key, cutJob, 0, fx.generation(cutJob))
	check(fx.orgFixture, err)
	want := []string{"failed refused_by_server", "failed uncertain", "waiting"}
	if got := fx.ask(refused, unsure, waiting); !slices.Equal(got, want) {
		t.Error(got)
	}

	// After a day the outbox keeps nothing, and the ends stay for 30 days.
	over := time.Now().Add(2 * time.Hour)
	fx.srv.sweepSealedSends(t.Context(), over)
	want[2] = "expired"
	if got := fx.ask(refused, unsure, waiting); !slices.Equal(got, want) {
		t.Error("after its time:", got)
	}
	if got := fx.ask(cut); got[0] != "failed uncertain" {
		t.Error("broken off, after its time:", got)
	}
	for _, job := range []string{unsureJob, waitingJob, cutJob} {
		if kept, _, _, err := fx.box.ReadOutbound(t.Context(), fx.key, job); err != nil || kept.Deliveries[0].Raw != nil {
			t.Error("the outbox still has the mail", err)
		}
	}
	if r := fx.row(waiting); r.Job != "" || r.Mailbox != "" || r.Event != "" {
		t.Errorf("more than the end is kept: %+v", r)
	}
	fx.srv.sweepSealedSends(t.Context(), over.Add(state.SealedStateKept-time.Minute))
	if got := fx.ask(waiting); got[0] != "expired" {
		t.Error("forgotten too early:", got)
	}
	fx.srv.sweepSealedSends(t.Context(), over.Add(state.SealedStateKept+claimKeptPast))
	if got := fx.ask(waiting); got[0] != "unknown" {
		t.Error("kept too long:", got)
	}
	if n := len(fx.texts(fx.a, "INBOX")) + len(fx.texts(fx.a, "Drafts")); n != 0 {
		t.Error("the sender got a notice by mail", n)
	}
}

// The limits of section 3c as KyCalendar meets them, with the text a guest gets and what each
// message is charged for.
func TestCalendarSendLimits(t *testing.T) {
	fx := newCalendarFixture(t)
	left := func() (n struct{ Left int }) {
		_, _, rec := fx.signed("/api/calendar/recipients", kycalendar.EventRecipients, newID(fx.orgFixture), map[string]any{"sub": fx.sub, "issuer": fx.iss, "org_id": fx.a.OrgID, "recipients": []string{outsider}})
		check(fx.orgFixture, json.Unmarshal(rec.Body.Bytes(), &n))
		return n
	}
	send := func(method, to, want string) mailbox.OutboundJob {
		t.Helper()
		m := fx.mail(method, to)
		if status, got := fx.post(fx.body(m, fx.event(method, fx.from, to, fx.n))); got != want {
			t.Fatal(method, to, status, got, "want", want)
		}
		row := fx.row(m.MessageID)
		if row.Job == "" {
			return mailbox.OutboundJob{}
		}
		fx.dueNow(row.Job)
		return must1(fx.read(row.Job))
	}
	charged := func() int {
		t.Helper()
		_, n, err := fx.srv.globalStore.OrgSendUsage(t.Context(), []string{fx.a.ID}, time.Now().Unix())
		check(fx.orgFixture, err)
		return n
	}
	for i := range 25 {
		if n := left(); n.Left != 25-i {
			t.Fatal("left", n.Left, "after", i)
		}
		send("REQUEST", fmt.Sprintf("guest%d@outside.test", i), "queued")
	}
	if n := charged(); n != 25 {
		t.Fatal("recipients of the day:", n)
	}
	send("REQUEST", "guest25@outside.test", "invite_limit")

	// The first one is refused by its server, which frees its place.
	first := fx.lastJobs(t)[0]
	fx.exec(filepath.Join(fx.srv.userStateDir(fx.a.ID), "mailbox", "mailbox.db"), mailbox.Kind, `UPDATE outbox_deliveries SET state='failed' WHERE job=?`, first)
	job := send("REQUEST", "guest25@outside.test", "queued")
	if job.CalendarKind != state.CalendarNew {
		t.Error("the first message:", job.CalendarKind)
	}

	// Once it has left, the next one is a change, and only new ones are charged.
	fx.exec(filepath.Join(fx.srv.userStateDir(fx.a.ID), "mailbox", "mailbox.db"), mailbox.Kind, `UPDATE outbox_deliveries SET state='accepted'`)
	before := charged()
	if job = send("REQUEST", "guest25@outside.test", "queued"); job.CalendarKind != state.CalendarChange {
		t.Error("a change:", job.CalendarKind)
	}
	if job = send("CANCEL", "guest25@outside.test", "queued"); job.CalendarKind != state.CalendarCancel || charged() != before {
		t.Error("a cancellation:", job.CalendarKind, charged(), before)
	}
	// It left after a newer one had stopped waiting for it, so the next one is late.
	fx.exec(filepath.Join(fx.srv.userStateDir(fx.a.ID), "mailbox", "mailbox.db"), mailbox.Kind, `UPDATE outbox_deliveries SET state='accepted'`)
	fx.exec(filepath.Join(fx.srv.stateDir, "state.db"), state.Kind, `UPDATE calendar_sealed_sends SET busy_since = 1 WHERE state = '' AND kind = 'cancel'`)
	if job = send("CANCEL", "guest25@outside.test", "queued"); job.CalendarKind != state.CalendarLate || charged() != before+1 {
		t.Error("a second cancellation:", job.CalendarKind, charged(), before)
	}
	before = charged()
	if job = send("CANCEL", "nobody@outside.test", "queued"); job.CalendarKind != state.CalendarLate || charged() != before+1 {
		t.Error("a late cancellation:", job.CalendarKind, charged(), before)
	}
}

// The last tenth of the server's outside budget lets the cancellation of an open invitation through,
// not an invitation, not a change and not a cancellation nobody expects.
func TestCalendarBudgetReserve(t *testing.T) {
	fx := newCalendarFixture(t)
	t.Setenv("KYPOST_CALENDAR_SENDING_KEYS_FILE", "/run/keys")
	t.Setenv(config.ExternalCellRecipientsPerDay.Key, "10")
	for _, c := range []struct {
		method, guest string
		used          int
	}{{"REQUEST", "first", 1}, {"REQUEST", "second", 9}, {"REQUEST", "first", 9}, {"CANCEL", "third", 9}, {"CANCEL", "first", 10}} {
		to := c.guest + "@outside.test"
		if status, got := fx.post(fx.body(fx.mail(c.method, to), fx.event(c.method, fx.from, to, 0))); status != 202 || got != "queued" {
			t.Fatal(c.method, status, got)
		}
		if b := must1(fx.srv.globalStore.ExternalCellUsage(t.Context(), 10, 1, time.Now())); b.Used != c.used {
			t.Error(c.method, c.guest, b.Used, "want", c.used)
		}
		if c.used == 1 { // ordinary mail takes the rest up to 90 %
			must1(fx.srv.globalStore.SpendExternalCell(t.Context(), "mail", 8, 10, 1, time.Now()))
		}
	}
}

func (fx *calendarFixture) read(job string) (mailbox.OutboundJob, error) {
	j, _, _, err := fx.box.ReadOutbound(fx.t.Context(), fx.key, job)
	return j, err
}

// lastJobs lists the waiting jobs, the oldest first.
func (fx *calendarFixture) lastJobs(t *testing.T) (jobs []string) {
	t.Helper()
	for _, r := range must1(fx.srv.globalStore.WaitingCalendarSends(t.Context(), fx.a.ID, 100)) {
		jobs = append(jobs, r.Job)
	}
	return jobs
}

// A message whose time ends just as it is tried is left to the sweeper: nothing refused it.
func TestCalendarSendExpiresDuringATry(t *testing.T) {
	fx := newCalendarFixture(t)
	m := fx.mail("REQUEST", outsider)
	m.Expires = time.Now().Add(3 * time.Second).Unix()
	if status, got := fx.post(fx.body(m, fx.event("REQUEST", fx.from, outsider, 0))); status != 202 {
		t.Fatal(status, got)
	}
	job := fx.row(m.MessageID).Job
	fx.dueNow(job)
	time.Sleep(time.Until(time.Unix(m.Expires, 0)) + 100*time.Millisecond)
	sender, asked := fx.srv.nativeOutbound(), 0
	sender.Now = func() time.Time {
		if asked++; asked == 1 {
			return time.Unix(m.Expires-1, 0)
		}
		return time.Now()
	}
	_ = sender.Recover(t.Context(), fx.a.ID, job)
	if got := fx.ask(m.MessageID); got[0] != "waiting" || fx.row(m.MessageID).Code != "" || asked < 2 {
		t.Error("after the try:", got, fx.row(m.MessageID).Code, asked)
	}
	fx.srv.sweepSealedSends(t.Context(), time.Now())
	if got := fx.ask(m.MessageID); got[0] != "expired" {
		t.Error("after the sweep:", got)
	}
}

// Claims that can't end now, more than the sweep reads at once, don't keep a later one from ending.
func TestSweepPassesWhatCannotEnd(t *testing.T) {
	fx := newCalendarFixture(t)
	now := time.Now()
	for i := range sealedSweepPage {
		// The outbox never answers for a job with such a name.
		r := state.SealedSend{MessageID: fmt.Sprintf("m%03d", i), UserID: fx.a.ID, Mailbox: fx.a.ID, Job: "unreadable", ExpiresAt: now.Unix() - 1000}
		if _, _, err := fx.srv.globalStore.ClaimSealedSend(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	last := state.SealedSend{MessageID: "z", UserID: fx.a.ID, Mailbox: fx.a.ID, Job: newID(fx.orgFixture), ExpiresAt: now.Unix() - 900}
	if _, _, err := fx.srv.globalStore.ClaimSealedSend(t.Context(), last); err != nil {
		t.Fatal(err)
	}
	fx.srv.sweepSealedSends(t.Context(), now)
	rows := must1(fx.srv.globalStore.ExpiredSealedSends(t.Context(), now.Unix(), state.SealedSend{}, 2*sealedSweepPage))
	if len(rows) != sealedSweepPage || slices.ContainsFunc(rows, func(r state.CalendarSend) bool { return r.MessageID == "z" }) {
		t.Error("left after the sweep:", len(rows))
	}
}

// While the organisation is on hold nothing new goes out and nobody is looked up. What became of an
// earlier message can still be asked.
func TestCalendarOrganisationOnHold(t *testing.T) {
	fx := newCalendarFixture(t)
	before := fx.mail("REQUEST", outsider)
	if status, got := fx.post(fx.body(before, fx.event("REQUEST", fx.from, outsider, 0))); status != 202 || got != "queued" {
		t.Fatal(status, got)
	}
	fx.dueNow(fx.row(before.MessageID).Job)
	setOrg(t, fx.srv.tenancy, fx.a.OrgID, "suspended", true, `{}`)
	m := fx.mail("CANCEL", outsider)
	if status, got := fx.post(fx.body(m, fx.event("CANCEL", fx.from, outsider, 1))); status != 503 || got != "unavailable" || fx.row(m.MessageID).Job != "" {
		t.Error("sent:", status, got)
	}
	if status, got, _ := fx.signed("/api/calendar/recipients", kycalendar.EventRecipients, newID(fx.orgFixture),
		map[string]any{"sub": fx.sub, "issuer": fx.iss, "org_id": fx.a.OrgID, "recipients": []string{outsider}}); status != 503 || got != "unavailable" {
		t.Error("looked up:", status, got)
	}
	if got := fx.ask(before.MessageID); got[0] != "waiting" {
		t.Error("asked:", got)
	}
}

// Before the first payment a grant opens ordinary mail, not calendar mail: nothing is claimed,
// counted or stored for it. Only the cancellation of an invitation that reached its guest goes.
func TestCalendarSendUnderAGrant(t *testing.T) {
	fx := newCalendarFixture(t)
	mailDB, stateDB := filepath.Join(fx.srv.userStateDir(fx.a.ID), "mailbox", "mailbox.db"), filepath.Join(fx.srv.stateDir, "state.db")
	stored := func(external string, date int64) {
		t.Helper()
		must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = ?, external_send_since = ? WHERE id = ?`, external, date, fx.a.OrgID))
	}
	paid := func() { t.Helper(); stored("plan", time.Now().Add(-8*24*time.Hour).Unix()) }
	granted := func() { t.Helper(); stored("granted", time.Now().Add(time.Hour).Unix()) }
	bodyOf := func(method, to string) (string, map[string]any) {
		m := fx.mail(method, to)
		return m.MessageID, fx.body(m, fx.event(method, fx.from, to, fx.n))
	}
	send := func(method, to string) string {
		t.Helper()
		id, b := bodyOf(method, to)
		if status, got := fx.post(b); status != 202 || got != "queued" {
			t.Fatal(method, to, status, got)
		}
		fx.dueNow(fx.row(id).Job)
		return id
	}
	usage := func() string {
		t.Helper()
		messages, recipients, err := fx.srv.globalStore.OrgSendUsage(t.Context(), []string{fx.a.ID}, time.Now().Unix())
		check(fx.orgFixture, err)
		left := must1(fx.srv.globalStore.CalendarInvitesLeft(t.Context(), fx.a.ID, fx.a.OrgID, time.Now()))
		return fmt.Sprint(messages, recipients, left, len(must1(fx.box.PendingOutbound(t.Context(), 100))))
	}
	refused := func(what, method, to string) {
		t.Helper()
		before := usage()
		id, b := bodyOf(method, to)
		if status, got := fx.post(b); status != 403 || got != "external_send_blocked" {
			t.Error(what, status, got)
		}
		if after := usage(); after != before || fx.row(id).Job != "" {
			t.Errorf("%s left something: %s, before %s, claim %q", what, after, before, fx.row(id).Job)
		}
	}
	tags := must1(kycalendar.LoadTags())
	dir := filepath.Join(fx.srv.stateDir, "receiving")
	must1(ingress.Open(dir, ingress.ReceivingLimits)).Close()
	fx.exec(filepath.Join(dir, "ingress.db"), ingress.Kind, `INSERT INTO calendar_invitations(owner,tag,seen) VALUES(?,?,?)`, fx.a.ID, tags.Invitation(fx.a.ID, "event-1", outsider), time.Now().Unix())

	// Two invitations from a paid time: one left, one still waits.
	const reached, waits = "reached@outside.test", "waits@outside.test"
	paid()
	first := send("REQUEST", reached)
	fx.exec(mailDB, mailbox.Kind, `UPDATE outbox_deliveries SET state='accepted' WHERE job=?`, fx.row(first).Job)
	waiting := send("REQUEST", waits)

	granted()
	refused("an invitation", "REQUEST", outsider)
	refused("a change", "REQUEST", reached)
	refused("an answer", "REPLY", outsider)
	refused("a cancellation without an invitation", "CANCEL", outsider)
	refused("a cancellation of one that hasn't left", "CANCEL", waits)
	noneLeft := func(what string) {
		t.Helper()
		_, _, rec := fx.signed("/api/calendar/recipients", kycalendar.EventRecipients, newID(fx.orgFixture), map[string]any{"sub": fx.sub, "issuer": fx.iss, "org_id": fx.a.OrgID, "recipients": []string{outsider}})
		if !strings.Contains(rec.Body.String(), `"left":0`) {
			t.Error(what, "recipients:", rec.Body)
		}
	}
	noneLeft("a grant")

	// A grant with a limit of 0 (stored as -1) lets nothing out, not even that cancellation.
	limits := func(hour, day int) {
		t.Helper()
		must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send_per_hour = ?, external_recipients_per_day = ? WHERE id = ?`, hour, day, fx.a.OrgID))
	}
	for _, l := range [][2]int{{-1, 30}, {10, -1}} {
		limits(l[0], l[1])
		refused(fmt.Sprint("limits ", l), "REQUEST", outsider)
		refused(fmt.Sprint("limits ", l), "CANCEL", reached)
		noneLeft(fmt.Sprint("limits ", l))
	}
	limits(0, 0)

	// What was stored before stays where it is.
	attempts := func(id string) (n int) {
		t.Helper()
		var db *sql.DB
		if dbbackend.Postgres() {
			db = must1(dbbackend.Open(mailDB, dbbackend.Options{Kind: mailbox.Kind}))
		} else {
			db = must1(dbbackend.OpenSQLiteFile(mailDB, "_pragma=busy_timeout(5000)"))
		}
		defer db.Close()
		check(fx.orgFixture, db.QueryRowContext(t.Context(), `SELECT attempts FROM outbox_deliveries WHERE job=?`, fx.row(id).Job).Scan(&n))
		return n
	}
	try := func(id string) error {
		_, err := fx.srv.nativeOutbound().Submit(t.Context(), fx.a.ID, fx.row(id).Job, 0)
		return err
	}
	before := attempts(waiting)
	if err := try(waiting); !errors.Is(err, sso.ErrNativeOutboundHeld) || attempts(waiting) != before {
		t.Error("an invitation stored before the grant:", err)
	}

	for name, end := range map[string]func(){
		"ended":          func() { stored("granted", time.Now().Add(-time.Second).Unix()) },
		"without an end": func() { stored("granted", 0) },
		"unknown state":  func() { stored("later", time.Now().Add(time.Hour).Unix()) },
		"no state":       func() { stored("none", 0) },
	} {
		end()
		refused(name, "CANCEL", reached)
		refused(name, "REQUEST", outsider)
	}

	granted()
	id, b := bodyOf("CANCEL", reached)
	recipients := usage()
	if status, got := fx.post(b); status != 202 || got != "queued" {
		t.Fatal("the cancellation:", status, got)
	}
	fx.dueNow(fx.row(id).Job)
	job := must1(fx.read(fx.row(id).Job))
	if job.CalendarKind != state.CalendarCancel || usage()[:strings.LastIndex(usage(), " ")] != recipients[:strings.LastIndex(recipients, " ")] {
		t.Error("the cancellation:", job.CalendarKind, usage(), "before", recipients)
	}
	if err := try(id); errors.Is(err, sso.ErrNativeOutboundHeld) || attempts(id) == 0 {
		t.Error("the cancellation wasn't tried:", err)
	}
	fx.exec(mailDB, mailbox.Kind, `UPDATE outbox_deliveries SET state='accepted' WHERE job=?`, fx.row(id).Job)
	if got := fx.ask(id); got[0] != "handed_over" {
		t.Error(got)
	}
	freshGuard(fx.srv)
	if status, got := fx.post(b); status != 200 || got != "duplicate" {
		t.Error("the cancellation again:", status, got)
	}
	refused("a second cancellation", "CANCEL", reached)

	// The first payment brings the ordinary rules at once.
	stored("ramp", time.Now().Unix())
	fx.exec(stateDB, state.Kind, `UPDATE calendar_sealed_sends SET busy_since = 0`)
	send("REQUEST", outsider)
	send("REQUEST", waits)
	send("CANCEL", "late@outside.test")
}

// Under a grant the message itself is read: mail that a client built with a calendar part stays in,
// also when it was stored in a paid time. Other mail goes, and so does a calendar part within Krotri.
func TestClientBuiltCalendarMailUnderAGrant(t *testing.T) {
	fx := newCalendarFixture(t)
	stored := func(external string, date int64) {
		t.Helper()
		must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = ?, external_send_since = ? WHERE id = ?`, external, date, fx.a.OrgID))
	}
	calendar := "Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\n\r\nhi\r\n--x\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n" + fx.event("REQUEST", fx.from, outsider, 0) + "--x--\r\n"
	signed := "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=s\r\n\r\n--s\r\n" + calendar + "--s\r\nContent-Type: application/pgp-signature\r\n\r\nx\r\n--s--\r\n"
	queue := func(content string, to ...string) (string, error) {
		u, id := must1(fx.srv.users.Get(fx.a.ID)), newID(fx.orgFixture)
		job := mailbox.OutboundJob{From: fx.from, Account: u.ID, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision}
		for _, r := range to {
			job.Deliveries = append(job.Deliveries, mailbox.OutboundDelivery{Recipients: []string{r}, Raw: []byte("From: " + fx.from + "\r\nTo: " + r + "\r\nSubject: s\r\nMIME-Version: 1.0\r\n" + content)})
		}
		return id, fx.srv.nativeOutbound().Queue(t.Context(), fx.a.ID, id, job)
	}
	usage := func() string {
		messages, recipients, err := fx.srv.globalStore.OrgSendUsage(t.Context(), []string{fx.a.ID}, time.Now().Unix())
		check(fx.orgFixture, err)
		return fmt.Sprint(messages, recipients, len(must1(fx.box.PendingOutbound(t.Context(), 100))))
	}

	stored("plan", time.Now().Add(-8*24*time.Hour).Unix())
	waiting, err := queue(calendar, outsider)
	check(fx.orgFixture, err)

	stored("granted", time.Now().Add(time.Hour).Unix())
	before := usage()
	for name, content := range map[string]string{"readable": calendar, "signed": signed} {
		var refused *tenancy.ExternalSendError
		if _, err := queue(content, outsider); !errors.As(err, &refused) || !refused.Calendar || usage() != before {
			t.Error(name, err, usage(), "before", before)
		}
	}
	if _, err := fx.srv.nativeOutbound().Submit(t.Context(), fx.a.ID, waiting, 0); !errors.Is(err, sso.ErrNativeOutboundHeld) {
		t.Error("stored before the grant:", err)
	}
	if _, err := queue("\r\nContent-Type: text/calendar\r\n", outsider); err != nil {
		t.Error("mail that only names one:", err)
	}
	if _, err := queue(calendar, "nobody@other-krotri.test"); err != nil {
		t.Error("a calendar part within Krotri:", err)
	}
	stored("ramp", time.Now().Unix())
	if _, err := queue(calendar, outsider); err != nil {
		t.Error("after the first payment:", err)
	}
}

// Whom the organizer types: told for the organisation's own people and others alike, counted as a
// key lookup, and never "outside" while nobody can tell.
func TestCalendarRecipients(t *testing.T) {
	fx := newCalendarFixture(t)
	b, _ := fx.equip(fx.b)
	ask := func(addresses ...string) (int, string, string) {
		t.Helper()
		status, code, rec := fx.signed("/api/calendar/recipients", kycalendar.EventRecipients, newID(fx.orgFixture), map[string]any{"sub": fx.sub, "issuer": fx.iss, "org_id": fx.a.OrgID, "recipients": addresses})
		return status, code, rec.Body.String()
	}
	status, _, body := ask(outsider, b, "nobody@example.test", "x@other-krotri.test")
	want := `{"left":25,"recipients":[{"address":"` + outsider + `","class":"outside"},{"address":"` + b + `","class":"krotri"},{"address":"nobody@example.test","class":"krotri_no_key"},{"address":"x@other-krotri.test","class":"krotri_no_key"}]}`
	if status != 200 || strings.TrimSpace(body) != want {
		t.Fatalf("%d %s\nwant %s", status, body, want)
	}
	if n := 0; fx.srv.tenancy.QueryRow(`SELECT count(*) FROM key_lookups`).Scan(&n) != nil || n != 3 {
		t.Error("counted lookups:", n)
	}
	for name, bad := range map[string][]string{"none": {}, "capitals": {"X@outside.test"}, "a name": {"X <x@outside.test>"}, "no domain": {"bob@"}, "a trailing dot": {"bob@outside.test."}, "too many": slices.Repeat([]string{outsider}, 26)} {
		if status, code, _ := ask(bad...); status != 400 || code != "bad_body" {
			t.Error(name, status, code)
		}
	}
	// Where nothing can be sent, nobody is looked up either.
	keys := fx.srv.sealedKeys
	fx.srv.SetSealedKeys(nil)
	if status, code, _ := ask(outsider); status != 404 || code != "sealed_off" {
		t.Error("without sending keys:", status, code)
	}
	fx.srv.SetSealedKeys(keys)
	cells := fx.srv.cells
	fx.srv.cells = []string{"eu-west-9"}
	if status, code, _ := ask(outsider); status != 404 || code != "sealed_off" {
		t.Error("without keys for the organisation's cell:", status, code)
	}
	fx.srv.cells = cells
	hash := filepath.Join(config.SecretDir(), "calendar-hash.key")
	check(fx.orgFixture, os.Rename(hash, hash+".away"))
	if status, code, _ := ask(outsider); status != 404 || code != "sealed_off" {
		t.Error("without the hash key:", status, code)
	}
	check(fx.orgFixture, os.Rename(hash+".away", hash))
	must1(fx.srv.tenancy.Exec(`DELETE FROM send_domains`))
	if status, code, _ := ask(outsider); status != 503 || code != "directory_unavailable" {
		t.Error("without a list:", status, code)
	}
	fx.srv.calendarAsks = newKeyedLimiter(1, 0.001)
	ask(outsider)
	if status, code, _ := ask(outsider); status != 429 || code != "rate_limited" {
		t.Error("too often:", status, code)
	}
	must1(fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = 'none' WHERE id = ?`, fx.a.OrgID))
	fx.srv.calendarAsks = nil
	if status, code, _ := ask(outsider); status != 403 || code != "external_send_blocked" {
		t.Error("unpaid:", status, code)
	}
}

func (fx *calendarFixture) generation(job string) string {
	fx.t.Helper()
	j, _, _, err := fx.box.ReadOutbound(context.Background(), fx.key, job)
	check(fx.orgFixture, err)
	return j.RelayGeneration
}

func (fx *calendarFixture) exec(path, kind, query string, args ...any) {
	fx.t.Helper()
	var db *sql.DB
	var err error
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(path, dbbackend.Options{Kind: kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(path, "_pragma=busy_timeout(5000)")
	}
	check(fx.orgFixture, err)
	defer db.Close()
	must1(db.ExecContext(fx.t.Context(), query, args...))
}

// dueNow makes job wait for its next try now, as after a temporary refusal. Nobody can tell what
// became of an attempt at the closed port.
func (fx *calendarFixture) dueNow(job string) {
	fx.exec(filepath.Join(fx.srv.userStateDir(fx.a.ID), "mailbox", "mailbox.db"), mailbox.Kind, `UPDATE outbox_deliveries SET state='retryable',next_attempt=0 WHERE job=?`, job)
}
