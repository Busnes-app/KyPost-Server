package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Booking mail (docs/calendar-sealed-send.md section 5). The markers are the visitor's name and
// note: they may reach the recipient only, never a log, an answer or a file.
const (
	bookingName  = "Vera NAME-MARK-41c9"
	bookingNote  = "Bring the NOTE-MARK-8d2e plans,\n\tand coffee; please"
	bookingUID   = "0123456789abcdef0123456789abcdef"
	bookingToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bookingCopy  = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	bookingRooms = "https://chat-admin.example"
	bookingGuest = bookingRooms + "/meet#CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

const bookingPrefix = "https://cal.example/book/m#" + bookingUID + "."

func bookingLink() string { return bookingPrefix + bookingToken + "." + bookingCopy }

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func bindFields(fields ...string) []byte {
	var b []byte
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// newBookingFixture is newSealedFixture with keys for us-east-2 and testCell, and a KyMessages
// console for us-east-2 only.
func newBookingFixture(t *testing.T) *sealedFixture {
	t.Helper()
	f := newSealedFixture(t)
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key := []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": time.Now().Add(30 * 24 * time.Hour).Unix()}}
	raw, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{"us-east-2": key, testCell: key},
		"rooms": map[string]string{"us-east-2": bookingRooms}})
	keys, err := kycalendar.ParseSealedKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetSealedKeys(keys)
	f.pub = priv.Public()
	return f
}

func bookingMail(id string) kycalendar.SealedMail {
	return kycalendar.SealedMail{Cell: "us-east-2", OrgID: "org-1", From: "alice@example.com", Recipient: "visitor@x.test",
		Method: "REQUEST", MessageID: id, KeyVersion: 3, Expires: time.Now().Add(time.Hour).Unix()}
}

func testBooking(kind string) kycalendar.Booking {
	b := kycalendar.Booking{Kind: kind, UID: bookingUID, Sequence: 1, TypeName: "30-minute call", HostName: "Alice Example",
		Start: "2026-12-10T15:00:00Z", End: "2026-12-10T15:30:00Z", TZID: "Europe/Berlin", ManagePrefix: bookingPrefix,
		AccessTokenHash: tokenHash(bookingToken), GuestLink: bookingGuest}
	if kind == "cancelled" {
		b.GuestLink = ""
	}
	return b
}

// bookingReq seals plain (bind fields) under the section 5a AAD with aadUID as the UID, then
// lets tamper change the body after sealing.
func (f *sealedFixture) bookingReq(t *testing.T, m kycalendar.SealedMail, b kycalendar.Booking, aadUID string, plain []byte, tamper func(map[string]any)) map[string]any {
	t.Helper()
	aad := bindFields(m.Cell, m.OrgID, aadUID, m.From, m.Recipient, b.Kind, strconv.FormatUint(m.KeyVersion, 10))
	sealed, err := xwing.Seal(f.pub, []byte(kycalendar.BookingInfo), aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"sub": "sub-1", "issuer": kycalIssuer, "org_id": m.OrgID, "cell": m.Cell, "from": m.From,
		"recipient": m.Recipient, "method": m.Method, "message_id": m.MessageID, "key_version": m.KeyVersion, "expires": m.Expires,
		"sealed": sealed, "kind": b.Kind, "uid": b.UID, "sequence": b.Sequence, "type_name": b.TypeName, "host_name": b.HostName,
		"start": b.Start, "end": b.End, "tzid": b.TZID, "manage_prefix": b.ManagePrefix, "access_token_hash": b.AccessTokenHash,
		"guest_link": b.GuestLink}
	if tamper != nil {
		tamper(body)
	}
	return body
}

func postBooking(t *testing.T, srv *Server, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	id, _ := body["message_id"].(string)
	h, err := syncauth.Sign(kycalSecret, time.Now(), kycalendar.EventBooking, "kycal-booking-"+id, raw)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/calendar/booking/sealed", bytes.NewReader(raw))
	h.Apply(req)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

// noBookingTrace fails if the visitor's name or note reached a log or a file KyPost wrote.
func (f *sealedFixture) noBookingTrace(t *testing.T) {
	t.Helper()
	for _, marker := range []string{"NAME-MARK-41c9", "NOTE-MARK-8d2e", bookingToken, bookingCopy, bookingGuest} {
		if strings.Contains(f.logs.String(), marker) {
			t.Fatal("booking content in the logs")
		}
		walkFiles(t, []string{f.srv.stateDir, f.srv.configDir}, marker)
	}
}

var boundaryRE = regexp.MustCompile(`boundary=([0-9a-f]+)`)

// sameAsTemplate fails unless raw is exactly the template's rendering of b, apart from the MIME
// boundary, which is random per message. Date and Message-ID come from raw, as Stamp sets them.
func sameAsTemplate(t *testing.T, raw string, b kycalendar.Booking, from, rcpt string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	date, err := mail.ParseDate(msg.Header.Get("Date"))
	if err != nil {
		t.Fatal(err)
	}
	want := kycalendar.RenderBooking(b, kycalendar.BookingPayload{Name: bookingName, Note: bookingNote, Link: bookingLink()}, from, rcpt, date)
	want.MessageID = msg.Header.Get("Message-ID")
	wire := string(want.Build())
	got, exp := boundaryRE.FindStringSubmatch(raw), boundaryRE.FindStringSubmatch(wire)
	if got == nil || exp == nil {
		t.Fatalf("no MIME boundary:\n%s", raw)
	}
	if strings.ReplaceAll(raw, got[1], exp[1]) != wire {
		t.Fatalf("sent message is not the template's:\n--- sent\n%s\n--- template\n%s", raw, wire)
	}
}

// Confirm, reschedule and cancel each send exactly the template's message, to the booking's
// email only, with no Sent copy and nothing at rest; a retry is a duplicate.
func TestBookingSealedSendsTheTemplate(t *testing.T) {
	for i, kind := range []string{"confirmed", "rescheduled", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f := newBookingFixture(t)
			m := bookingMail(strings.Repeat(string(rune('D'+i)), 22))
			if kind == "cancelled" {
				m.Method = "CANCEL"
			}
			b := testBooking(kind)
			body := f.bookingReq(t, m, b, bookingUID, bindFields(bookingUID, bookingName, bookingNote, bookingLink()), nil)
			if rec := postBooking(t, f.srv, body); rec.Code != http.StatusAccepted || answerCode(rec) != "sent" {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			var raw string
			select {
			case raw = <-f.delivered:
			case <-time.After(smtpWaitTime):
				t.Fatal("nothing delivered")
			}
			sameAsTemplate(t, raw, b, m.From, m.Recipient)
			if !strings.Contains(raw, "To: visitor@x.test\r\n") || !strings.Contains(raw, "text/calendar; method="+m.Method) {
				t.Fatalf("message:\n%s", raw)
			}
			if f.saved.Load() != 0 {
				t.Fatal("booking mail filed a Sent copy")
			}
			freshGuard(f.srv)
			if again := postBooking(t, f.srv, body); again.Code != http.StatusOK || answerCode(again) != "duplicate" {
				t.Fatalf("retry: %d %s", again.Code, again.Body)
			}
			noDelivery(t, f.kycalFixture, "retry")
			f.noBookingTrace(t)
		})
	}
}

// The rendered template carries what section 5c lists, and nothing the payload could add.
func TestBookingTemplateText(t *testing.T) {
	b := testBooking("confirmed")
	m := kycalendar.RenderBooking(b, kycalendar.BookingPayload{Name: bookingName, Note: bookingNote, Link: bookingLink()},
		"alice@example.com", "visitor@x.test", time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	for _, want := range []string{"Hello " + bookingName + ",\r\n", "Your booking is confirmed.", "What: 30-minute call\r\n",
		"With: Alice Example\r\n", "When: Thursday 10 December 2026, 16:00 to 16:30 (Europe/Berlin)\r\n",
		"Your note:\r\n  Bring the NOTE-MARK-8d2e plans,\r\n  \tand coffee; please\r\n", "Join as a guest: " + bookingGuest + "\r\n",
		"To change or cancel this booking, open:\r\n" + bookingLink() + "\r\n"} {
		if !strings.Contains(m.Body, want) {
			t.Fatalf("body lacks %q:\n%s", want, m.Body)
		}
	}
	if m.Subject != "Booking confirmed: 30-minute call" || m.From != "alice@example.com" || len(m.To) != 1 || m.To[0] != "visitor@x.test" {
		t.Fatalf("header %+v", m)
	}
	ics := string(m.Calendar)
	for _, want := range []string{"METHOD:REQUEST\r\n", "UID:" + bookingUID + "\r\n", "SEQUENCE:1\r\n", "DTSTAMP:20261209T120000Z\r\n",
		"DTSTART:20261210T150000Z\r\n", "DTEND:20261210T153000Z\r\n", "ORGANIZER;CN=\"Alice Example\":mailto:alice@example.com\r\n", "STATUS:CONFIRMED\r\n"} {
		if !strings.Contains(ics, want) {
			t.Fatalf("calendar lacks %q:\n%s", want, ics)
		}
	}
	for _, l := range strings.Split(ics, "\r\n") {
		if len(l) > 75 {
			t.Fatalf("unfolded line %q", l)
		}
	}
	caret := kycalendar.RenderBooking(b, kycalendar.BookingPayload{Name: "A^nB", Link: bookingLink()}, "alice@example.com", "visitor@x.test", time.Now())
	if !strings.Contains(string(caret.Calendar), `ATTENDEE;CN="A^^nB";`) {
		t.Fatalf("attendee CN not escaped:\n%s", caret.Calendar)
	}
	c := kycalendar.RenderBooking(testBooking("cancelled"), kycalendar.BookingPayload{Name: bookingName, Link: bookingLink()},
		"alice@example.com", "visitor@x.test", time.Now())
	if strings.Contains(c.Body, bookingLink()) || strings.Contains(c.Body, "Your note") || !strings.Contains(string(c.Calendar), "STATUS:CANCELLED\r\n") {
		t.Fatalf("cancel mail:\n%s\n%s", c.Body, c.Calendar)
	}
}

// A type title and host name may hold '"' (KyCalendar allows it): the mail sends, and the
// calendar escapes it (RFC 6868) rather than ending the parameter.
func TestBookingQuotedNames(t *testing.T) {
	f := newBookingFixture(t)
	b := testBooking("confirmed")
	b.TypeName, b.HostName = `"Quick" call`, `Al "Ace" ^x`
	m := bookingMail("GGGGGGGGGGGGGGGGGGGGGG")
	if rec := postBooking(t, f.srv, f.bookingReq(t, m, b, bookingUID, bindFields(bookingUID, bookingName, bookingNote, bookingLink()), nil)); rec.Code != http.StatusAccepted {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	select {
	case raw := <-f.delivered:
		sameAsTemplate(t, raw, b, m.From, m.Recipient)
	case <-time.After(smtpWaitTime):
		t.Fatal("nothing delivered")
	}
	ics := string(kycalendar.RenderBooking(b, kycalendar.BookingPayload{Name: bookingName, Link: bookingLink()}, m.From, m.Recipient, time.Now()).Calendar)
	if !strings.Contains(ics, "ORGANIZER;CN=\"Al ^'Ace^' ^^x\":mailto:alice@example.com\r\n") || !strings.Contains(ics, "SUMMARY:\"Quick\" call\r\n") {
		t.Fatalf("calendar:\n%s", ics)
	}
}

// Every refusal of section 5 answers its code, sends nothing and carries no content, and the
// same message ID still sends once the cause is gone.
func TestBookingSealedRefusals(t *testing.T) {
	const id = "EEEEEEEEEEEEEEEEEEEEEE"
	link := bookingLink()
	good := func(name, note, l string) []byte { return bindFields(bookingUID, name, note, l) }
	otherUID := "fedcba9876543210fedcba9876543210"
	for name, tc := range map[string]struct {
		plain   []byte
		aadUID  string
		booking func(*kycalendar.Booking)
		tamper  func(map[string]any)
		mail    func(*kycalendar.SealedMail)
		setup   func(*sealedFixture)
		status  int
		code    string
	}{
		// The payload (5a).
		"extra field":      {plain: bindFields(bookingUID, bookingName, bookingNote, link, "Subject: free money"), status: 422, code: "bad_booking"},
		"three fields":     {plain: bindFields(bookingUID, bookingName, link), status: 422, code: "bad_booking"},
		"trailing bytes":   {plain: append(good(bookingName, bookingNote, link), 0, 0), status: 422, code: "bad_booking"},
		"other UID":        {plain: bindFields(otherUID, bookingName, bookingNote, link), status: 422, code: "bad_booking"},
		"other AAD UID":    {aadUID: otherUID, status: 422, code: "bad_seal"},
		"name too long":    {plain: good(strings.Repeat("é", 101), bookingNote, link), status: 422, code: "bad_booking"},
		"name empty":       {plain: good("", bookingNote, link), status: 422, code: "bad_booking"},
		"name quote":       {plain: good(`Vera "V"`, bookingNote, link), status: 422, code: "bad_booking"},
		"name hidden":      {plain: good("Vera\u202eX", bookingNote, link), status: 422, code: "bad_booking"},
		"name newline":     {plain: good("Vera\r\nBcc: x@y", bookingNote, link), status: 422, code: "bad_booking"},
		"name untrimmed":   {plain: good(" Vera", bookingNote, link), status: 422, code: "bad_booking"},
		"name bad utf8":    {plain: good("Vera\xff", bookingNote, link), status: 422, code: "bad_booking"},
		"note too long":    {plain: good(bookingName, strings.Repeat("ü", 1001), link), status: 422, code: "bad_booking"},
		"note CR":          {plain: good(bookingName, "a\r\nb", link), status: 422, code: "bad_booking"},
		"note hidden":      {plain: good(bookingName, "a\u200bb", link), status: 422, code: "bad_booking"},
		"note untrimmed":   {plain: good(bookingName, "a\n", link), status: 422, code: "bad_booking"},
		"link elsewhere":   {plain: good(bookingName, bookingNote, "https://evil.example/book/m#"+bookingUID+"."+bookingToken+"."+bookingCopy), status: 422, code: "bad_booking"},
		"link other token": {plain: good(bookingName, bookingNote, bookingPrefix+strings.Repeat("b", 64)+"."+bookingCopy), status: 422, code: "bad_booking"},
		"link upper token": {plain: good(bookingName, bookingNote, bookingPrefix+strings.ToUpper(bookingToken)+"."+bookingCopy),
			booking: func(b *kycalendar.Booking) { b.AccessTokenHash = tokenHash(strings.ToUpper(bookingToken)) }, status: 422, code: "bad_booking"},
		"link short copy key": {plain: good(bookingName, bookingNote, bookingPrefix+bookingToken+"."+bookingCopy[1:]), status: 422, code: "bad_booking"},
		"link suffix":         {plain: good(bookingName, bookingNote, link+"&x=1"), status: 422, code: "bad_booking"},
		"link no copy key":    {plain: good(bookingName, bookingNote, bookingPrefix+bookingToken), status: 422, code: "bad_booking"},
		"link no prefix":      {plain: good(bookingName, bookingNote, bookingToken+"."+bookingCopy), status: 422, code: "bad_booking"},
		// guest_link (5b): the cell's format only.
		"guest other origin": {booking: func(b *kycalendar.Booking) { b.GuestLink = "https://evil.example/meet#" + bookingCopy }, status: 422, code: "bad_booking"},
		"guest bad token":    {booking: func(b *kycalendar.Booking) { b.GuestLink = bookingRooms + "/meet#short" }, status: 422, code: "bad_booking"},
		"guest other path":   {booking: func(b *kycalendar.Booking) { b.GuestLink = bookingRooms + "/x/meet#" + bookingCopy }, status: 422, code: "bad_booking"},
		"guest no rooms":     {setup: func(f *sealedFixture) { noRooms(f) }, status: 422, code: "bad_booking"},
		"guest bare path":    {setup: func(f *sealedFixture) { noRooms(f) }, booking: func(b *kycalendar.Booking) { b.GuestLink = "/meet#" + bookingCopy }, status: 422, code: "bad_booking"},
		// testCell has a sending key but no console: us-east-2's guest link isn't its.
		"guest other cell": {mail: func(m *kycalendar.SealedMail) { m.Cell = testCell }, status: 422, code: "bad_booking"},
		"guest on cancel": {booking: func(b *kycalendar.Booking) { b.Kind = "cancelled" },
			tamper: func(m map[string]any) { m["method"] = "CANCEL" }, status: 400, code: "bad_body"},
		// The public fields (5b).
		"kind method":    {booking: func(b *kycalendar.Booking) { b.Kind = "cancelled"; b.GuestLink = "" }, status: 400, code: "bad_body"},
		"kind unknown":   {booking: func(b *kycalendar.Booking) { b.Kind = "invited" }, status: 400, code: "bad_body"},
		"reply method":   {tamper: func(m map[string]any) { m["method"] = "REPLY" }, status: 400, code: "bad_body"},
		"unknown field":  {tamper: func(m map[string]any) { m["subject"] = "free money" }, status: 400, code: "bad_body"},
		"sender account": {tamper: func(m map[string]any) { m["sender_account"] = "acct-1" }, status: 400, code: "bad_body"},
		"uid charset": {booking: func(b *kycalendar.Booking) {
			b.UID, b.ManagePrefix = "a.b", "https://cal.example/book/m#a.b."
		}, status: 400, code: "bad_body"},
		"type name hidden":    {booking: func(b *kycalendar.Booking) { b.TypeName = "Call\r\nBcc: x@y" }, status: 400, code: "bad_body"},
		"type name empty":     {booking: func(b *kycalendar.Booking) { b.TypeName = "" }, status: 400, code: "bad_body"},
		"host name hidden":    {booking: func(b *kycalendar.Booking) { b.HostName = "A\u200bB" }, status: 400, code: "bad_body"},
		"type name long":      {booking: func(b *kycalendar.Booking) { b.TypeName = strings.Repeat("x", 201) }, status: 400, code: "bad_body"},
		"type name untrimmed": {booking: func(b *kycalendar.Booking) { b.TypeName = "Call " }, status: 400, code: "bad_body"},
		"start not UTC":       {booking: func(b *kycalendar.Booking) { b.Start = "2026-12-10T16:00:00+01:00" }, status: 400, code: "bad_body"},
		"end before":          {booking: func(b *kycalendar.Booking) { b.End = "2026-12-10T14:00:00Z" }, status: 400, code: "bad_body"},
		"eight days":          {booking: func(b *kycalendar.Booking) { b.End = "2026-12-18T15:00:01Z" }, status: 400, code: "bad_body"},
		"bad zone":            {booking: func(b *kycalendar.Booking) { b.TZID = "Mars/Olympus" }, status: 400, code: "bad_body"},
		"negative seq":        {booking: func(b *kycalendar.Booking) { b.Sequence = -1 }, status: 400, code: "bad_body"},
		"prefix http":         {booking: func(b *kycalendar.Booking) { b.ManagePrefix = "http://cal.example/book/m#" + bookingUID + "." }, status: 400, code: "bad_body"},
		"prefix other uid":    {booking: func(b *kycalendar.Booking) { b.ManagePrefix = "https://cal.example/book/m#" + otherUID + "." }, status: 400, code: "bad_body"},
		"prefix query":        {booking: func(b *kycalendar.Booking) { b.ManagePrefix = "https://cal.example/book/m?x=1#" + bookingUID + "." }, status: 400, code: "bad_body"},
		"prefix user":         {booking: func(b *kycalendar.Booking) { b.ManagePrefix = "https://u@cal.example/book/m#" + bookingUID + "." }, status: 400, code: "bad_body"},
		"hash upper":          {booking: func(b *kycalendar.Booking) { b.AccessTokenHash = strings.ToUpper(tokenHash(bookingToken)) }, status: 400, code: "bad_body"},
		// Section 3's rows, on this route.
		"off":          {setup: func(f *sealedFixture) { f.srv.SetSealedKeys(nil) }, status: 404, code: "sealed_off"},
		"tampered org": {tamper: func(m map[string]any) { m["org_id"] = "org-2" }, status: 422, code: "bad_seal"},
		// A stored payload can't be sent to anyone else, from anyone else, or as another kind.
		"tampered rcpt": {tamper: func(m map[string]any) { m["recipient"] = "thief@x.test" }, status: 422, code: "bad_seal"},
		"tampered from": {tamper: func(m map[string]any) { m["from"] = "team@example.com" }, status: 422, code: "bad_seal"},
		"tampered kind": {tamper: func(m map[string]any) { m["kind"] = "rescheduled" }, status: 422, code: "bad_seal"},
		"foreign from":  {tamper: func(m map[string]any) { m["from"] = "mallory@example.com" }, status: 409, code: "bad_from"},
		"unknown user":  {tamper: func(m map[string]any) { m["sub"] = "sub-2" }, status: 404, code: "no_user"},
		"expired":       {tamper: func(m map[string]any) { m["expires"] = time.Now().Add(-time.Second).Unix() }, status: 410, code: "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBookingFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			b := testBooking("confirmed")
			if tc.booking != nil {
				tc.booking(&b)
			}
			plain := tc.plain
			if plain == nil {
				plain = good(bookingName, bookingNote, link)
			}
			aad := tc.aadUID
			if aad == "" {
				aad = b.UID
			}
			m := bookingMail(id)
			if tc.mail != nil {
				tc.mail(&m)
			}
			rec := postBooking(t, f.srv, f.bookingReq(t, m, b, aad, plain, tc.tamper))
			if rec.Code != tc.status || answerCode(rec) != tc.code {
				t.Fatalf("status %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
			}
			if strings.Contains(rec.Body.String(), "MARK") || strings.Contains(rec.Body.String(), bookingToken) {
				t.Fatal("refusal carries content")
			}
			noDelivery(t, f.kycalFixture, name)
			f.noBookingTrace(t)
			if tc.setup == nil {
				freshGuard(f.srv)
				ok := postBooking(t, f.srv, f.bookingReq(t, bookingMail(id), testBooking("confirmed"), bookingUID, good(bookingName, bookingNote, link), nil))
				if ok.Code != http.StatusAccepted {
					t.Fatalf("retry after %s: %d %s", tc.code, ok.Code, ok.Body)
				}
			}
		})
	}
}

// noRooms keeps the sending keys but names no KyMessages console for any cell.
func noRooms(f *sealedFixture) {
	priv, _ := xwing.Generate()
	raw, _ := json.Marshal(map[string]any{"format": "kypost-sending-keys/1", "cells": map[string]any{
		"us-east-2": []map[string]any{{"version": 3, "seed": priv.Seed(), "not_after": time.Now().Add(time.Hour).Unix()}}}})
	keys, _ := kycalendar.ParseSealedKeys(raw)
	f.srv.SetSealedKeys(keys)
	f.pub = priv.Public()
}

// Multi-tenant: the call's cell must be the org's, and an org that hasn't paid sends booking
// mail only to Krotri.
func TestBookingSealedMultiTenant(t *testing.T) {
	f := newBookingFixture(t)
	db := makeMultiTenant(t, f.srv)
	u, _ := f.srv.users.Get(f.userID)
	bindOrg(t, f.srv, db, u, orgA)
	if err := tenancy.ApplyOrg(context.Background(), db, suitedir.Org{ID: orgA, Status: "active", Revision: 99, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: testCell}, time.Now(), tenancy.ExternalSend{}); err != nil {
		t.Fatal(err)
	}
	send := func(cell, guest string) *httptest.ResponseRecorder {
		m := bookingMail("FFFFFFFFFFFFFFFFFFFFFF")
		m.OrgID, m.Cell = orgA, cell
		b := testBooking("confirmed")
		b.GuestLink = guest
		freshGuard(f.srv)
		return postBooking(t, f.srv, f.bookingReq(t, m, b, bookingUID, bindFields(bookingUID, bookingName, bookingNote, bookingLink()), nil))
	}
	if rec := send("us-east-2", bookingGuest); rec.Code != http.StatusBadRequest || answerCode(rec) != "bad_body" {
		t.Fatalf("another cell: %d %s", rec.Code, rec.Body)
	}
	if rec := send(testCell, ""); rec.Code != http.StatusForbidden || answerCode(rec) != "external_send_blocked" {
		t.Fatalf("trial org outside: %d %s", rec.Code, rec.Body)
	}
	if err := tenancy.ApplyOrg(context.Background(), db, suitedir.Org{ID: orgA, Status: "active", Revision: 100, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: testCell}, time.Now(), tenancy.ExternalSend{State: "granted", Until: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if rec := send(testCell, ""); rec.Code != http.StatusForbidden || answerCode(rec) != "external_send_blocked" {
		t.Fatalf("granted org outside: %d %s", rec.Code, rec.Body)
	}
	noDelivery(t, f.kycalFixture, "multi")
	setOrg(t, db, orgA, "active", true, `{}`)
	if rec := send(testCell, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("paid org: %d %s", rec.Code, rec.Body)
	}
	f.noBookingTrace(t)
}

// walkFiles fails if marker is in any file under roots.
func walkFiles(t *testing.T, roots []string, marker string) {
	t.Helper()
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if raw, err := os.ReadFile(path); err == nil && bytes.Contains(raw, []byte(marker)) {
				t.Errorf("booking content at rest in %s", path)
			}
			return nil
		})
	}
}
