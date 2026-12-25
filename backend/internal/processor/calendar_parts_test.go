package processor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const partsOrg, partsIssuer = "org-1", "https://id.example.test"

// partsFixture is a hosted account with a calendar, the store of waiting parts and KyCalendar.
type partsFixture struct {
	p     *Poller
	fake  *fakeKyCalendar
	store *ingress.Store
	user  users.User
	priv  xwing.PrivateKey
	n     int
}

func newPartsFixture(t *testing.T) *partsFixture {
	t.Helper()
	t.Setenv("SECRET_DIR", t.TempDir())
	p, fake := newForwardPoller(t)
	p.orgGate = &tenancy.Gate{}
	accounts, err := users.LoadOrMigrate(t.Context(), p.configDir, "")
	if err != nil {
		t.Fatal(err)
	}
	p.users = accounts
	u, err := p.users.CreateSSOUserIssuer(partsIssuer, "bob", users.RoleUser, "sub-1", "bob", "bob@x.test", partsOrg)
	if err != nil {
		t.Fatal(err)
	}
	f := &partsFixture{p: p, fake: fake, user: u}
	f.calendar(t, true)
	if f.priv, err = xwing.Generate(); err != nil {
		t.Fatal(err)
	}
	fake.inboxKey = func() (int, string) { return http.StatusOK, f.keyAnswer(f.key()) }
	fake.answer = `{"outcome":"pending"}`
	if f.store, err = ingress.Open(filepath.Join(t.TempDir(), "holding"), ingress.ReceivingLimits); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	if err := f.store.SetTenancy(t.Context(), func(context.Context, string, string) (string, error) { return partsOrg, nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetRoute(t.Context(), ingress.Route{Address: "bob@x.test", Issuer: partsIssuer, Subject: "sub-1", Mailbox: u.ID, Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p.SetCalendarParts(f.store)
	previous := openOrg
	openOrg = func(_ context.Context, _, issuer, subject, org string, aad, sealed []byte) ([]byte, error) {
		if row, ok := bytes.CutPrefix(sealed, append([]byte(issuer+subject+org), aad...)); ok {
			return row, nil
		}
		return nil, errors.New("doesn't open")
	}
	t.Cleanup(func() { openOrg = previous })
	return f
}

func (f *partsFixture) calendar(t *testing.T, on bool) {
	t.Helper()
	if err := config.UpdateUserSettings(f.p.userSettingsPath(f.user.ID), func(s *config.UserSettings) error { s.KyCalendar = &on; return nil }); err != nil {
		t.Fatal(err)
	}
}

func (f *partsFixture) key() kycalendar.InboxKey {
	pub := f.priv.Public().Bytes()
	sum := sha256.Sum256(pub)
	return kycalendar.InboxKey{Cell: "us-east-2", OrgID: partsOrg, Account: "acct-1", Version: 4, Key: pub, Hash: hex.EncodeToString(sum[:])}
}

func (f *partsFixture) keyAnswer(k kycalendar.InboxKey) string {
	b, _ := json.Marshal(map[string]any{"enrolled": true, "cell": k.Cell, "org_id": k.OrgID, "account": k.Account,
		"inbox_key_version": k.Version, "inbox_key": k.Key, "inbox_key_hash": k.Hash})
	return string(b)
}

func (f *partsFixture) stored(t *testing.T) ingress.CalendarKey {
	t.Helper()
	k, err := f.store.CalendarKeyOf(t.Context(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// accept takes one mail for the account that brings part.
func (f *partsFixture) accept(t *testing.T, part *ingress.CalendarPart) {
	t.Helper()
	f.n++
	id := "mail-" + string(rune('a'+f.n))
	if err := f.store.Bind(t.Context(), "g", id, "", "bob@x.test"); err != nil {
		t.Fatal(err)
	}
	part.Owner, part.Org = f.user.ID, partsOrg
	if err := f.store.AcceptStamped(t.Context(), "g", id, "", []byte("m"), []byte("m"), map[string]ingress.Copy{f.user.ID: {Raw: []byte("c"), Kind: ingress.CopyOwner, Calendar: part}},
		nil, nil, ingress.ScanUnknown, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// arrive stores a sealed part, as the receiving process does, and returns its ID.
func (f *partsFixture) arrive(t *testing.T) string {
	t.Helper()
	id := kycalendar.NewArrivalID()
	a, err := kycalendar.SealArrival(f.key(), id, kycalendar.Arrival{From: "alice@example.com", Method: "REQUEST", Proof: "sender", Skeleton: "BEGIN:VCALENDAR\r\n"}, []byte(deferICS))
	if err != nil {
		t.Fatal(err)
	}
	row, _ := json.Marshal(a)
	sealed := append(append([]byte(partsIssuer+"sub-1"+partsOrg), kycalendar.ArrivalAAD(partsOrg, f.user.ID, id)...), row...)
	f.accept(t, &ingress.CalendarPart{ID: id, Sender: "s", Domain: "d", Sealed: sealed})
	return id
}

func (f *partsFixture) waiting(t *testing.T) int {
	t.Helper()
	n, err := f.store.CalendarRows(t.Context(), []string{f.user.ID})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// openV2 opens a version 2 body as the contract binds it.
func (f *partsFixture) openV2(t *testing.T, b map[string]any, eventID, proof string) string {
	t.Helper()
	k := f.key()
	if b["version"] != float64(2) || b["sub"] != "sub-1" || b["issuer"] != partsIssuer || b["org_id"] != partsOrg || b["from"] != "alice@example.com" ||
		b["method"] != "REQUEST" || b["proof"] != proof || b["inbox_key_version"] != float64(4) || b["inbox_key_hash"] != k.Hash || b["skeleton"] == "" || len(b) != 11 {
		t.Fatalf("body %v", b)
	}
	var aad []byte
	for _, field := range []string{"2", "us-east-2", partsOrg, "acct-1", "alice@example.com", "REQUEST", eventID, "4", k.Hash, proof} {
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(field)))
		aad = append(aad, field...)
	}
	sealed, _ := base64.StdEncoding.DecodeString(b["sealed"].(string))
	plain, err := xwing.Open(f.priv, []byte("kycalendar/e2ee/v3/kypost-inbound"), aad, sealed)
	if err != nil {
		t.Fatal(err)
	}
	return string(plain)
}

func TestCalendarPartIsHandedOver(t *testing.T) {
	f := newPartsFixture(t)
	id := f.arrive(t)
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 1 || f.fake.ids[0] != id {
		t.Fatalf("posted %v", f.fake.ids)
	}
	if f.openV2(t, f.fake.bodies[0], id, "sender") != deferICS {
		t.Fatal("another object")
	}
	if f.waiting(t) != 0 {
		t.Fatal("a part that was handed over stays")
	}
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 1 {
		t.Fatal("handed over twice")
	}
}

// Every row of contract 4b's table: what is done, counted, and asked for again.
func TestCalendarPartAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		status  int
		answer  string
		done    bool
		missed  bool
		refresh bool
	}{
		"pending":              {http.StatusOK, `{"outcome":"pending"}`, true, false, false},
		"duplicate":            {http.StatusOK, `{"outcome":"duplicate"}`, true, false, false},
		"the previous key":     {http.StatusOK, `{"outcome":"pending","refresh_key":true}`, true, false, true},
		"bad body":             {http.StatusBadRequest, `{"outcome":"bad_body"}`, true, true, false},
		"bad meeting":          {http.StatusUnprocessableEntity, `{"outcome":"bad_itip"}`, true, true, false},
		"no account":           {http.StatusNotFound, `{"outcome":"no_user"}`, true, false, false},
		"another 404":          {http.StatusNotFound, `not found`, false, false, false},
		"stale key":            {http.StatusConflict, `{"outcome":"stale_key"}`, true, true, true},
		"full":                 {http.StatusConflict, `{"outcome":"inbox_full"}`, false, false, false},
		"not signed":           {http.StatusUnauthorized, `{"outcome":"bad_signature"}`, false, false, false},
		"forbidden":            {http.StatusForbidden, ``, false, false, false},
		"too many":             {http.StatusTooManyRequests, ``, false, false, false},
		"broken":               {http.StatusInternalServerError, `{"outcome":"pending"}`, false, false, false},
		"an unknown 200":       {http.StatusOK, `<html>`, false, false, false},
		"a 400 from elsewhere": {http.StatusBadRequest, `<html>`, false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPartsFixture(t)
			f.arrive(t)
			f.fake.status, f.fake.answer = c.status, c.answer
			f.p.HandOverCalendarParts(t.Context())
			if len(f.fake.bodies) != 1 {
				t.Fatalf("posted %d", len(f.fake.bodies))
			}
			part, err := f.store.ClaimCalendarPart(t.Context(), time.Now().Add(2*time.Hour))
			if err != nil || (part == nil) != c.done {
				t.Fatalf("still there: %v %v", part != nil, err)
			}
			wanted, err := f.store.ClaimCalendarKeys(t.Context(), time.Now(), 5)
			if err != nil || len(wanted) == 1 != c.refresh {
				t.Fatalf("asks again: %v %v", wanted, err)
			}
			rows := 0
			for _, yes := range []bool{!c.done, c.missed, c.refresh} {
				if yes {
					rows++
				}
			}
			if n := f.waiting(t); n != rows {
				t.Fatalf("%d rows, want %d", n, rows)
			}
		})
	}
}

// One failing hand-over ends the pass, so that an outage costs one request, not one for each part.
func TestCalendarPartsWaitTogether(t *testing.T) {
	f := newPartsFixture(t)
	for range 3 {
		f.arrive(t)
	}
	f.fake.status = http.StatusServiceUnavailable
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 1 {
		t.Fatalf("%d requests to a server that is down", len(f.fake.bodies))
	}
	f.fake.status = http.StatusOK
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 3 {
		t.Fatalf("%d requests: the two others should have gone out", len(f.fake.bodies))
	}
}

// KyPost acts for nobody who is paused, and holds nothing for somebody who is gone or doesn't want it.
func TestCalendarPartsFollowTheAccount(t *testing.T) {
	f := newPartsFixture(t)
	f.arrive(t)
	if _, err := f.p.users.SetPaused(f.user.ID, true); err != nil {
		t.Fatal(err)
	}
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 0 || f.waiting(t) != 1 {
		t.Fatal("handed over for a paused person, or dropped")
	}
	if _, err := f.p.users.SetPaused(f.user.ID, false); err != nil {
		t.Fatal(err)
	}
	f.arrive(t)
	f.calendar(t, false)
	if err := f.store.WantCalendarKey(t.Context(), f.user.ID, partsOrg); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetCalendarKey(t.Context(), ingress.CalendarKey{Owner: f.user.ID, Hash: "x"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 0 || f.waiting(t) != 2 || f.stored(t).Hash != "" { // the first part's pause, and the key row
		t.Fatalf("switched off: %d posted, %d rows, key %q", len(f.fake.bodies), f.waiting(t), f.stored(t).Hash)
	}
	f.arrive(t)
	if _, err := f.p.users.RemoveUsers([]string{f.user.ID}); err != nil {
		t.Fatal(err)
	}
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 0 || f.waiting(t) != 0 {
		t.Fatalf("%d rows of a deleted person", f.waiting(t))
	}
}

// Somebody without a calendar any more has no key either: nothing more is sealed to it.
func TestCalendarKeyGoesWithTheCalendar(t *testing.T) {
	f := newPartsFixture(t)
	f.accept(t, &ingress.CalendarPart{Ask: true})
	f.arrive(t)
	f.fake.status, f.fake.answer = http.StatusNotFound, `{"outcome":"no_user"}`
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 1 || f.stored(t).Hash != "" {
		t.Fatalf("%d posted, key %q", len(f.fake.bodies), f.stored(t).Hash)
	}
}

func TestCalendarPartThatDoesNotOpenStays(t *testing.T) {
	f := newPartsFixture(t)
	f.accept(t, &ingress.CalendarPart{ID: "kypost-inbound-x", Sender: "s", Domain: "d", Sealed: []byte("other")})
	f.arrive(t)
	f.p.HandOverCalendarParts(t.Context())
	if len(f.fake.bodies) != 1 || f.waiting(t) != 1 {
		t.Fatalf("%d posted, %d rows", len(f.fake.bodies), f.waiting(t))
	}
}

func TestCalendarKeyAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		answer func(f *partsFixture) (int, string)
		stored bool
		again  bool
	}{
		"usable": {func(f *partsFixture) (int, string) { return 200, f.keyAnswer(f.key()) }, true, false},
		"an older KyCalendar": {func(f *partsFixture) (int, string) {
			k := f.key()
			k.Hash = ""
			return 200, f.keyAnswer(k)
		}, false, false},
		"the hash of another key": {func(f *partsFixture) (int, string) {
			k := f.key()
			k.Hash = strings.Repeat("0", 64)
			return 200, f.keyAnswer(k)
		}, false, false},
		"another organisation": {func(f *partsFixture) (int, string) {
			k := f.key()
			k.OrgID = "org-2"
			return 200, f.keyAnswer(k)
		}, false, true},
		"not set up": {func(*partsFixture) (int, string) { return 200, `{"enrolled":false}` }, false, false},
		"no account": {func(*partsFixture) (int, string) { return 404, `{"outcome":"no_user"}` }, false, false},
		"down":       {func(*partsFixture) (int, string) { return 503, `` }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPartsFixture(t)
			f.fake.inboxKey = func() (int, string) { return c.answer(f) }
			f.accept(t, &ingress.CalendarPart{Ask: true})
			f.p.HandOverCalendarParts(t.Context())
			f.p.HandOverCalendarParts(t.Context())
			if f.fake.keyAsks != 1 {
				t.Fatalf("asked %d times", f.fake.keyAsks)
			}
			if k := f.stored(t); (k.Hash != "") != c.stored || c.stored && (k.Hash != f.key().Hash || k.Org != partsOrg || k.Version != 4 || k.Account != "acct-1") {
				t.Fatalf("stored %+v", k)
			}
			if again, err := f.store.ClaimCalendarKeys(t.Context(), time.Now().Add(ingress.CalendarKeyEvery), 5); err != nil || len(again) == 1 != c.again {
				t.Fatal(again, err)
			}
		})
	}
}

// Mail that arrived after the account's key was known is the receiving process's: the poller
// forwards only what came before, and what came into another mailbox.
func TestPollerLeavesPartsTakenAtArrival(t *testing.T) {
	f := newPartsFixture(t)
	stubAlignment(t, map[string]string{"From: alice@example.com": "alice@example.com"})
	uc := userCtx{id: f.user.ID, kycalSub: "sub-1", kycalIssuer: partsIssuer, kycalOrg: partsOrg,
		mail: inviteMailClient{&noopMailClient{}, map[int][]byte{7: inviteMail("alice@example.com", deferICS)}}}
	forward := func(uc userCtx, at time.Time) int {
		t.Helper()
		before := len(f.fake.bodies)
		f.p.forwardInvitation(t.Context(), uc, imapadapter.Message{ID: "7", HasAttachments: true, AtUTC: at.UTC().Format(time.RFC3339)})
		return len(f.fake.bodies) - before
	}
	later := time.Now().Add(time.Hour)
	if forward(uc, later) != 1 {
		t.Fatal("without a key the poller forwards as before")
	}
	// To a KyCalendar that takes version 2 it goes as such, with the weaker proof.
	if f.openV2(t, f.fake.bodies[0], f.fake.ids[0], string(calpart.SenderPartly)) != deferICS {
		t.Fatal("another object")
	}
	f.accept(t, &ingress.CalendarPart{Ask: true})
	f.p.HandOverCalendarParts(t.Context())
	if f.stored(t).Hash == "" {
		t.Fatal("no key")
	}
	if forward(uc, later) != 0 {
		t.Fatal("handed over twice")
	}
	if forward(uc, time.Now().Add(-time.Hour)) != 1 {
		t.Fatal("mail from before the key is lost")
	}
	extra := uc
	extra.mailbox = "another-mailbox"
	if forward(extra, later) != 1 {
		t.Fatal("another mailbox's mail is lost")
	}
}

// The invitation to a repeating event stays open for 90 days after its guest answered.
func TestAnswerProlongsTheInvitation(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "calendar-hash.key")
	if err := os.WriteFile(secrets, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_CALENDAR_HASH_KEY_FILE", secrets)
	tags, err := kycalendar.LoadTags()
	if err != nil {
		t.Fatal(err)
	}
	f := newPartsFixture(t)
	if f.p.globalStore, err = state.New(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.p.globalStore.Close() })
	now := time.Now()
	kind := func(id, guest, method string, at time.Time) string {
		t.Helper()
		row := state.CalendarSend{SealedSend: state.SealedSend{MessageID: id + guest, UserID: "u", Mailbox: "u", Job: id + guest, ExpiresAt: at.Unix() + 60}, Event: tags.Event("u", "uid-1", "me@example.test", guest)}
		if _, err := f.p.globalStore.ClaimCalendarSend(t.Context(), &row, at); err != nil {
			t.Fatal(err)
		}
		kind, _, err := f.p.globalStore.CountCalendarSend(t.Context(), state.CalendarCount{MessageID: row.MessageID, UserID: "u", Event: row.Event, Method: method, Repeats: true, Ends: at.Add(24 * time.Hour)}, at)
		if err != nil {
			t.Fatal(err)
		}
		return kind
	}
	for _, guest := range []string{"answers@guests.test", "silent@guests.test"} {
		kind("invitation-", guest, "REQUEST", now)
	}
	skeleton := "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nORGANIZER:mailto:me@example.test\r\nUID:uid-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	f.p.prolongInvite(t.Context(), "u", kycalendar.Arrival{From: "answers@guests.test", Method: "REPLY", Skeleton: skeleton})
	at := now.Add(89 * 24 * time.Hour)
	if a, b := kind("end-", "answers@guests.test", "CANCEL", at), kind("end-", "silent@guests.test", "CANCEL", at); a != state.CalendarCancel || b != state.CalendarLate {
		t.Fatal(a, b)
	}
}
