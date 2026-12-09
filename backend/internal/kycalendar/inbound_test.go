package kycalendar

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
)

const inboundMarker = "CONTENT-7c1e"

const inboundICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y\r\nMETHOD:REQUEST\r\nX-WR-CALNAME:" + inboundMarker + "\r\n" +
	"BEGIN:VTIMEZONE\r\nTZID:Europe/Paris\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:" + inboundMarker + "\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n" +
	"BEGIN:VEVENT\r\nUID:e1@example.com\r\nDTSTART;TZID=Europe/Paris:20261215T150000\r\nSEQUENCE:2\r\nSUMMARY:" + inboundMarker + "\r\n" +
	"DESCRIPTION:long\r\n  " + inboundMarker + "\r\nLOCATION:" + inboundMarker + "\r\n" +
	"ORGANIZER;CN=\"Alice; " + inboundMarker + ":x\";SENT-BY=\"mailto:" + inboundMarker + "@x\":mailto:alice@example.com\r\n" +
	"ATTENDEE;CN=Bob " + inboundMarker + ";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@x.test\r\n" +
	"X-ALT-DESC:" + inboundMarker + "\r\nATTACH:https://" + inboundMarker + "\r\n" +
	"BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:" + inboundMarker + "\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n" +
	"END:VEVENT\r\nEND:VCALENDAR\r\n"

func TestSkeletonKeepsOnlyTheReadableSet(t *testing.T) {
	got := string(Skeleton([]byte(inboundICS)))
	want := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y\r\nMETHOD:REQUEST\r\n" +
		"BEGIN:VTIMEZONE\r\nTZID:Europe/Paris\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n" +
		"BEGIN:VEVENT\r\nUID:e1@example.com\r\nDTSTART;TZID=Europe/Paris:20261215T150000\r\nSEQUENCE:2\r\n" +
		"ORGANIZER:mailto:alice@example.com\r\n" +
		"ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@x.test\r\n" +
		"END:VEVENT\r\nEND:VCALENDAR\r\n"
	if got != want {
		t.Fatalf("skeleton:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, inboundMarker) {
		t.Fatal("content in the skeleton")
	}
	// A readable component somewhere it can't be is dropped with everything in it.
	odd := "BEGIN:VCALENDAR\r\nBEGIN:VALARM\r\nBEGIN:VEVENT\r\nUID:" + inboundMarker + "\r\nEND:VEVENT\r\nEND:VALARM\r\nEND:VCALENDAR\r\n"
	if got := string(Skeleton([]byte(odd))); got != "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n" {
		t.Fatalf("nested skeleton %q", got)
	}
}

func testInboxKey(t *testing.T) (InboxKey, xwing.PrivateKey) {
	t.Helper()
	priv, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return InboxKey{Cell: "us-east-2", OrgID: "org-1", Account: "acct-1", Version: 3, Key: priv.Public().Bytes()}, priv
}

func TestSealInboundBindsEveryField(t *testing.T) {
	k, priv := testInboxKey(t)
	sealed, err := SealInbound(k, "alice@example.com", "ev-1", []byte(inboundICS))
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{"us-east-2", "org-1", "acct-1", "alice@example.com", "ev-1", "3"}
	if plain, err := xwing.Open(priv, []byte(InboundInfo), bind(fields...), sealed); err != nil || string(plain) != inboundICS {
		t.Fatal("open", err)
	}
	for n := range fields {
		changed := append([]string(nil), fields...)
		changed[n] += "x"
		if _, err := xwing.Open(priv, []byte(InboundInfo), bind(changed...), sealed); err == nil {
			t.Errorf("opened with field %d changed", n)
		}
	}
	if _, err := xwing.Open(priv, []byte("kycalendar/e2ee/v2/kypost-mail"), bind(fields...), sealed); err == nil {
		t.Error("opened under another label")
	}
	for _, bad := range []InboxKey{{}, {Cell: "c", OrgID: "o", Account: "a", Key: k.Key}, {Cell: "c", OrgID: "o", Account: "a", Version: 1, Key: []byte("short")}} {
		if _, err := SealInbound(bad, "a@b", "e", []byte("x")); err == nil {
			t.Errorf("sealed to %+v", bad)
		}
	}
}

func newTestDeferred(t *testing.T) (Deferred, string) {
	t.Helper()
	dir := t.TempDir()
	return OpenDeferred(filepath.Join(dir, "user"), "u1", filepath.Join(dir, "secret", "deferred.key")), filepath.Join(dir, "user")
}

func TestDeferredHoldsEncrypted(t *testing.T) {
	d, dir := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("empty mark due", held, err)
	}
	if ex, live, err := d.Take(now); ex != nil || live != nil || err != nil {
		t.Fatal("empty take", ex, live, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "kycalendar-deferred.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("nothing held but a file was written", err)
	}
	item := DeferredItem{EventID: "ev-1", From: "alice@example.com", Method: "REQUEST", ICS: []byte(inboundICS)}
	if err := d.Hold(item, now, false); err != nil {
		t.Fatal(err)
	}
	if err := d.Hold(item, now, false); err != nil { // the same event again is kept once
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "kycalendar-deferred.json"))
	if err != nil || bytes.Contains(raw, []byte(inboundMarker)) || bytes.Contains(raw, []byte("BEGIN:VCALENDAR")) {
		t.Fatalf("held file readable: %v\n%s", err, raw)
	}
	var stored deferredFile // []byte fields are base64 in the file: look at the stored bytes too
	if err := json.Unmarshal(raw, &stored); err != nil || len(stored.Items) != 1 || bytes.Contains(stored.Items[0].Sealed, []byte(inboundMarker)) {
		t.Fatalf("held item readable: %v %+v", err, stored.Items)
	}
	// Just checked by the hold: a tick before DeferCheckEvery takes nothing.
	if ex, live, err := d.Take(now.Add(DeferCheckEvery - time.Second)); len(ex)+len(live) != 0 || err != nil {
		t.Fatal("taken before the check interval", ex, live, err)
	}
	_, live, err := d.Take(now.Add(DeferCheckEvery))
	if err != nil || len(live) != 1 || string(live[0].ICS) != inboundICS || live[0].Expires != now.Add(DeferRetention).Unix() {
		t.Fatal("take after the interval", live, err)
	}
	// Given back, it keeps its expiry; marked due, the next tick takes it at once.
	if err := d.Hold(live[0], now.Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("mark due", held, err)
	}
	_, live, err = d.Take(now.Add(DeferCheckEvery + time.Second))
	if err != nil || len(live) != 1 || live[0].Expires != now.Add(DeferRetention).Unix() {
		t.Fatal("due take", live, err)
	}
	// Retention ends: expired whether or not the queue is due.
	if err := d.Hold(live[0], now, false); err != nil {
		t.Fatal(err)
	}
	ex, live, err := d.Take(now.Add(DeferRetention))
	if err != nil || len(ex) != 1 || len(live) != 0 || string(ex[0].ICS) != inboundICS {
		t.Fatal("expired take", ex, live, err)
	}
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("expired item still held", held, err)
	}
}

func TestDeferredKeyIsPerUser(t *testing.T) {
	d, dir := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	if err := d.Hold(DeferredItem{EventID: "ev-1", ICS: []byte(inboundICS)}, now, true); err != nil {
		t.Fatal(err)
	}
	other := OpenDeferred(dir, "u2", d.keyPath) // another user's key over this user's file
	_, live, err := other.Take(now)
	if err != nil || len(live) != 1 || live[0].ICS != nil {
		t.Fatal("another user's key opened the item", live, err)
	}
}

func TestDeferredFull(t *testing.T) {
	d, _ := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	for n := range maxDeferredItems {
		if err := d.Hold(DeferredItem{EventID: "ev-" + strconv.Itoa(n), ICS: []byte("x")}, now, false); err != nil {
			t.Fatal(n, err)
		}
	}
	if err := d.Hold(DeferredItem{EventID: "one-more", ICS: []byte("x")}, now, false); !errors.Is(err, ErrDeferFull) {
		t.Fatal("over the item cap", err)
	}
	d2, _ := newTestDeferred(t)
	big := bytes.Repeat([]byte("x"), maxDeferredBytes/2)
	if err := d2.Hold(DeferredItem{EventID: "a", ICS: big}, now, false); err != nil {
		t.Fatal(err)
	}
	if err := d2.Hold(DeferredItem{EventID: "b", ICS: big}, now, false); !errors.Is(err, ErrDeferFull) {
		t.Fatal("over the byte cap", err)
	}
}
