package kycalendar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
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
	if ex, live, err := d.Pending(now); ex != nil || live != nil || err != nil {
		t.Fatal("empty pending", ex, live, err)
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
	// Just checked by the hold: a tick before DeferCheckEvery gets nothing.
	if ex, live, err := d.Pending(now.Add(DeferCheckEvery - time.Second)); len(ex)+len(live) != 0 || err != nil {
		t.Fatal("pending before the check interval", ex, live, err)
	}
	_, live, err := d.Pending(now.Add(DeferCheckEvery))
	if err != nil || len(live) != 1 || string(live[0].ICS) != inboundICS || live[0].Expires != now.Add(DeferRetention).Unix() {
		t.Fatal("pending after the interval", live, err)
	}
	// Not finished (say the process died mid-delivery): still held, and checked just now.
	if _, live, err := d.Pending(now.Add(DeferCheckEvery + time.Second)); err != nil || len(live) != 0 {
		t.Fatal("pending again before the next interval", live, err)
	}
	// Marked due, the next tick gets it at once, with its expiry.
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("mark due", held, err)
	}
	_, live, err = d.Pending(now.Add(DeferCheckEvery + 2*time.Second))
	if err != nil || len(live) != 1 || live[0].Expires != now.Add(DeferRetention).Unix() {
		t.Fatal("due pending", live, err)
	}
	// Retention ends: expired whether or not the queue is due.
	ex, live, err := d.Pending(now.Add(DeferRetention))
	if err != nil || len(ex) != 1 || len(live) != 0 || string(ex[0].ICS) != inboundICS {
		t.Fatal("expired pending", ex, live, err)
	}
	if err := d.Done(ex[0].EventID); err != nil {
		t.Fatal(err)
	}
	if held, err := d.MarkDue(); held || err != nil {
		t.Fatal("finished item still held", held, err)
	}
}

func TestDeferredKeyIsPerUser(t *testing.T) {
	d, dir := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	if err := d.Hold(DeferredItem{EventID: "ev-1", ICS: []byte(inboundICS)}, now, true); err != nil {
		t.Fatal(err)
	}
	other := OpenDeferred(dir, "u2", d.keyPath) // another user's key over this user's file
	_, live, err := other.Pending(now)
	if err != nil || len(live) != 1 || live[0].ICS != nil {
		t.Fatal("another user's key opened the item", live, err)
	}
}

func TestDeferredFull(t *testing.T) {
	d, _ := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	for n := range maxDeferredItems {
		from := "a@d" + strconv.Itoa(n%maxDeferredItems/maxDeferredPerDomain) + ".example"
		if err := d.Hold(DeferredItem{EventID: "ev-" + strconv.Itoa(n), From: from, ICS: []byte("x")}, now, false); err != nil {
			t.Fatal(n, err)
		}
	}
	if err := d.Hold(DeferredItem{EventID: "one-more", From: "a@fresh.example", ICS: []byte("x")}, now, false); !errors.Is(err, ErrDeferFull) {
		t.Fatal("over the item cap", err)
	}
	// The byte cap across domains: 1 MiB objects from distinct domains, each under its own
	// domain's share, still stop at 8 MiB stored.
	d2, _ := newTestDeferred(t)
	big := bytes.Repeat([]byte("x"), 1<<20)
	for n := range 8 {
		err := d2.Hold(DeferredItem{EventID: "b" + strconv.Itoa(n), From: "a@d" + strconv.Itoa(n) + ".example", ICS: big}, now, false)
		if errors.Is(err, ErrDeferFull) {
			if n < 4 {
				t.Fatal("refused before the byte cap", n)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("over the byte cap")
}

func TestDeferredDomainCap(t *testing.T) {
	d, _ := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	for n := range maxDeferredPerDomain {
		if err := d.Hold(DeferredItem{EventID: "ev-" + strconv.Itoa(n), From: "x" + strconv.Itoa(n) + "@Spam.example", ICS: []byte("x")}, now, false); err != nil {
			t.Fatal(n, err)
		}
	}
	if err := d.Hold(DeferredItem{EventID: "over", From: "y@spam.EXAMPLE", ICS: []byte("x")}, now, false); !errors.Is(err, ErrDeferFull) {
		t.Fatal("over the domain cap", err)
	}
	if err := d.Hold(DeferredItem{EventID: "other", From: "alice@example.com", ICS: []byte("x")}, now, false); err != nil {
		t.Fatal("another domain refused", err)
	}
	if ok, err := d.ClaimFullNotice(now); !ok || err != nil {
		t.Fatal("first full notice", ok, err)
	}
	if ok, err := d.ClaimFullNotice(now.Add(23 * time.Hour)); ok || err != nil {
		t.Fatal("second full notice within a day", ok, err)
	}
	if ok, err := d.ClaimFullNotice(now.Add(24 * time.Hour)); !ok || err != nil {
		t.Fatal("full notice a day later", ok, err)
	}
}

func TestE2EEMarker(t *testing.T) {
	dir := t.TempDir()
	m := OpenE2EEMarker(dir)
	if m.Seen() {
		t.Fatal("fresh marker seen")
	}
	if err := m.Mark(time.Unix(1_800_000_000, 0)); err != nil || !m.Seen() || !OpenE2EEMarker(dir).Seen() {
		t.Fatal("marker not kept", err)
	}
	if none := OpenE2EEMarker(""); none.Seen() || none.Mark(time.Now()) != nil {
		t.Fatal("an unconfigured marker kept something")
	}
}

// memVol is a table-mode volume in memory: nothing it holds is on this host's disk.
type memVol struct {
	mu   sync.Mutex
	docs map[string][]byte
	revs map[string]int64
}

func (v *memVol) Read(_ context.Context, path string) ([]byte, int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	body, ok := v.docs[path]
	if !ok {
		return nil, 0, fs.ErrNotExist
	}
	return append([]byte(nil), body...), v.revs[path], nil
}

func (v *memVol) Write(_ context.Context, path string, body []byte, rev int64) (int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.revs[path] != rev {
		return 0, vol.ErrStale
	}
	v.docs[path], v.revs[path] = append([]byte(nil), body...), rev+1
	return rev + 1, nil
}

func (v *memVol) Remove(_ context.Context, path string, rev int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.docs, path)
	delete(v.revs, path)
	return nil
}

func (v *memVol) List(context.Context, string) ([]string, error) { return nil, nil }

// In table mode (multi-tenant, or a migrated install) the held file lives in the database:
// enrollment and the tick must still find it.
func TestDeferredInTableMode(t *testing.T) {
	d, dir := newTestDeferred(t)
	release, err := vol.Mount(dir, &memVol{docs: map[string][]byte{}, revs: map[string]int64{}})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	now := time.Unix(1_800_000_000, 0)
	if err := d.Hold(DeferredItem{EventID: "ev-1", From: "a@b.example", ICS: []byte(inboundICS)}, now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "kycalendar-deferred.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("table mode wrote a host file", err)
	}
	if held, err := d.MarkDue(); !held || err != nil {
		t.Fatal("enrollment found nothing held", held, err)
	}
	if _, live, err := d.Pending(now.Add(time.Second)); err != nil || len(live) != 1 || string(live[0].ICS) != inboundICS {
		t.Fatal("tick found nothing held", live, err)
	}
}

// One sender domain's share is bounded by size too: a few large invitations can't fill the
// 8 MiB queue for everyone else.
func TestDeferredDomainByteCap(t *testing.T) {
	d, _ := newTestDeferred(t)
	now := time.Unix(1_800_000_000, 0)
	big := bytes.Repeat([]byte("x"), 1<<20)
	var refused bool
	for n := range 8 {
		err := d.Hold(DeferredItem{EventID: "big-" + strconv.Itoa(n), From: "a@one.example", ICS: big}, now, false)
		if errors.Is(err, ErrDeferFull) {
			refused = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !refused {
		t.Fatal("one domain held 8 MiB")
	}
	if err := d.Hold(DeferredItem{EventID: "other", From: "b@two.example", ICS: big}, now, false); err != nil {
		t.Fatal("another domain refused", err)
	}
}

// A queue that empties is removed, and a tick with nothing to change writes nothing.
func TestDeferredWritesOnlyChanges(t *testing.T) {
	d, dir := newTestDeferred(t)
	path := filepath.Join(dir, "kycalendar-deferred.json")
	now := time.Unix(1_800_000_000, 0)
	if err := d.Hold(DeferredItem{EventID: "ev-1", From: "a@b.example", ICS: []byte("x")}, now, false); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, _, err := d.Pending(now.Add(time.Minute)); err != nil { // not due: nothing to change
		t.Fatal(err)
	}
	if after, err := os.Stat(path); err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("an idle tick rewrote the queue", err)
	}
	if err := d.Done("ev-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an empty queue kept its file", err)
	}
}

func TestSkeletonAcceptsBareLF(t *testing.T) {
	lf := strings.ReplaceAll(inboundICS, "\r\n", "\n")
	if got, want := string(Skeleton([]byte(lf))), string(Skeleton([]byte(inboundICS))); got != want || got == "" {
		t.Fatalf("LF skeleton:\n%s\nwant:\n%s", got, want)
	}
}
